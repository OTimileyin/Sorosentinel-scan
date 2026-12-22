# Sandbox

`Dockerfile` builds a static musl `sorosentinel-scan` on a pinned Rust builder
image and copies only the binary into an empty `scratch` stage, which runs as
the non-root user `65534:65534`. `run.sh` runs one scan with:
- no network;
- a read-only root filesystem;
- all capabilities dropped, and `no-new-privileges`;
- the syscall allowlist in `seccomp.json`;
- a non-root user;
- memory, CPU and PID limits;
- a configurable timeout (`SCAN_TIMEOUT`, default `30` seconds).

## Timeout enforcement

`run.sh` wraps each container invocation in a timeout controlled by
`SCAN_TIMEOUT` (default `30` seconds, configurable via environment variable):

```sh
SCAN_TIMEOUT=15 sandbox/run.sh path/to/contract.wasm
```

- `SCAN_TIMEOUT` must be a positive integer (seconds); invalid or non-positive
  values fail immediately with exit code `2` before launching a container.
- If the container does not finish before `SCAN_TIMEOUT` elapses, the watcher
  kills it with `docker kill`, prints `{"error":"timeout"}` to stderr, and
  exits `1` (which Intel treats as `unanalyzable`).
- An `EXIT` trap runs `docker rm -f` on the container name so timed-out or
  interrupted runs do not leave stopped containers behind.

## seccomp.json

Default action: fail the call with `EPERM`. Allowed, in two groups:

- **The scanner:** the syscalls `sorosentinel-scan` makes on every path (valid
  module, known-bad hash list, file argument, garbage, oversized input, empty
  stdin, bad or missing hash list, usage error, missing file). Names differ by
  architecture (`open`/`poll`/`arch_prctl` on x86_64, `openat`/`ppoll` on
  aarch64); names an architecture lacks are skipped when the profile loads.
- **runc init:** with no-new-privileges, runc loads the filter and then still
  runs a few steps of its own before `execve`, so those syscalls must be
  allowed too.

Only native x86_64 and aarch64 are allowed (`archMap` with no
sub-architectures), so 32-bit syscall entry points are refused.

The profile allows nothing the traces didn't show. A blocked call returns an
error, so if the list is incomplete the scan fails visibly (`unreadable_input`,
an error exit, or a container that won't start) instead of returning a clean
report.

### How the list was derived

Re-run these steps when the binary, Rust toolchain, base image or Docker/runc
version changes. Inputs (a valid upgradeable module, garbage, a module over
1 MiB, a hash list with the module's hash, a malformed hash list) go in a
directory under `$HOME`, since Colima only shares `$HOME`.

1. **Scanner, aarch64.** Build an Alpine image with `strace` and the binary
   copied from `sorosentinel-scan` (`FROM sorosentinel-scan AS bin`,
   `FROM alpine:3.21`, `apk add strace`, `COPY --from=bin`). In it, run every
   case under `strace -f -o <file>` (container started with
   `--cap-add SYS_PTRACE --security-opt seccomp=unconfined`) and collect the
   syscall names after the `execve("/sorosentinel-scan", ...)` line.
2. **Scanner, x86_64.** Build an x86_64 binary with the same pinned Rust image
   (`docker run --platform linux/amd64 <rust image> cargo build --locked
   --release -p scan-cli`) and run every case under qemu-user with
   `QEMU_STRACE=1`, which logs the guest's syscalls.
3. **runc init.** Run every case through the real sandbox options with a copy
   of the profile whose `defaultAction` is `SCMP_ACT_LOG`, and read the
   `type=1326` audit lines from the kernel log (`colima ssh -- sudo dmesg`).
   Lift the kernel's printk rate limit while doing this
   (`sysctl kernel.printk_ratelimit=0`, then restore it), or lines are dropped.
   Every logged call came from `runc:[2:INIT]`; the scanner logged none.
4. Switch back to `SCMP_ACT_ERRNO` and run each case repeatedly.

Traced on 2026-10-27 with Docker 29.5.2 under Colima on aarch64.
TODO(verify): the runc group was traced on aarch64 only. Before production use
on x86_64, repeat step 3 on an x86_64 Docker host as below.

### Re-tracing runc init on x86_64

runc's own syscalls depend on the host's architecture, kernel and runc
version, so they must come from a real x86_64 Docker host; qemu-user (step 2)
only covers the scanner. Any of these works:

- **An x86_64 Linux machine** with Docker (a VM or a cloud host).
- **Colima on an Apple Silicon Mac**, with a second, fully emulated x86_64 VM
  (slow, but runc and the kernel are then x86_64):
  `colima start --profile amd64 --arch x86_64 --vm-type qemu`, then
  `docker context use colima-amd64`. Read the kernel log with
  `colima ssh --profile amd64 -- sudo dmesg`. Stop it afterwards with
  `colima stop --profile amd64` and switch back with
  `docker context use colima`.
- **A GitHub-hosted `ubuntu-latest` runner** (x86_64, Docker preinstalled,
  passwordless `sudo dmesg`), from a manually dispatched workflow on a branch.

On that host:

1. `make sandbox`, and record `docker version` and `uname -r`.
2. Copy `seccomp.json` to `seccomp-log.json` with `defaultAction` set to
   `SCMP_ACT_LOG`, and use a scratch copy of `run.sh` whose `SECCOMP=` line
   points at it (do not commit either copy).
3. `sudo sysctl kernel.printk_ratelimit=0` (note the old value first).
4. Run every input listed under "How the list was derived" through `run.sh`.
5. Collect the logged calls:
   `sudo dmesg | grep 'type=1326' | grep -o 'syscall=[0-9]*' | sort -u`.
   The numbers are x86_64 syscall numbers; translate them with
   `ausyscall x86_64 <n>` (auditd) or the kernel's
   `arch/x86/entry/syscalls/syscall_64.tbl`. Check that the `comm=` field of
   every line is `runc:[2:INIT]`; anything logged by `sorosentinel-scan`
   belongs to the scanner group.
6. Restore `kernel.printk_ratelimit`.
7. Add any missing names to the runc group in `seccomp.json`, then run each
   input repeatedly with `SCMP_ACT_ERRNO` on both x86_64 and aarch64
   before committing. Update the "Traced on" line and remove this TODO.

### Checking that other syscalls are blocked

The scanner image has no shell, so use busybox under the same options and
profile. On aarch64:

```sh
O="--rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user 65534:65534"
docker run $O --security-opt seccomp=sandbox/seccomp.json alpine:3.21 ls -l /etc/hostname
# ls: /etc/hostname: Operation not permitted   (newfstatat is not allowed)
```

Adding only `writev` (busybox's output path) to a copy of the profile,
`uname -m` prints nothing; adding `writev` and `uname` prints `aarch64`.

## Testing run.sh

The isolation contract is checked two ways:

- **Automated, no daemon.** `make verify` runs
  `crates/scan-cli/tests/sandbox.rs`, which reads `run.sh` and `Dockerfile` as
  text and asserts the flags the README promises: `--network none`,
  `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, an
  attached `seccomp` profile, a non-root `--user`, bounded
  `--memory`/`--memory-swap`/`--cpus`/`--pids-limit`, and a `scratch` runtime
  stage with a digest-pinned builder. On Unix it also runs `run.sh` against a
  fake `docker` binary to prove a hung scan is killed on expiry and invalid
  `SCAN_TIMEOUT` values fail fast. None of this needs a real Docker daemon.
- **End to end, needs Docker.** `make sandbox` builds the pinned image, then
  `sandbox/run.sh path/to/contract.wasm` scans one module and prints the
  `ScanReport` JSON. An optional second argument supplies a known-bad-hash list:
  `sandbox/run.sh contract.wasm known-bad.txt`.

## Diagnosing a blocked syscall (`EPERM`)

`seccomp.json` refuses everything not on its allowlist: the default action is
`SCMP_ACT_ERRNO` with `defaultErrnoRet: 1`, i.e. `EPERM`. A missing entry
therefore surfaces as a scan that fails visibly, not as a silent wrong answer.
If a scan starts erroring after a toolchain upgrade, a new syscall was likely
introduced:

1. Re-run the failing input through the tracing steps in
   "How the list was derived" (or "Re-tracing runc init on x86_64") and read
   the `type=1326` audit lines to identify the blocked call.
2. For a quick aarch64 confirmation, run busybox under the same options and
   profile as in "Checking that other syscalls are blocked": a denied call
   prints `Operation not permitted`.
3. Add the name to the correct group (`sorosentinel-scan` or `runc init`) in
   `seccomp.json`, then re-run every input repeatedly on both architectures
   before committing.

Do not broaden the list to silence an error without a trace: the profile only
ever contains what tracing observed, and anything unobserved stays refused.

## Network syscalls are denied

Network access is stopped by two independent layers, both of which must stay in
place:

- **Namespace.** `run.sh` passes `--network none`, so the container has no
  network interface to begin with.
- **seccomp.** `socket`, `connect`, `bind`, `listen`, `accept`, `sendto`,
  `recvfrom`, `sendmsg`, `recvmsg`, `socketpair` and the other socket calls are
  absent from the allowlist, so they return `EPERM` even if the namespace were
  ever misconfigured.

When re-tracing syscalls, keep both layers intact and never add socket calls to
the allowlist.
