//! End-to-end CLI tests: a real process, real exit codes, both output formats.
//! Scan has no server, so the process boundary is its integration surface.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use scan_core::limits::MAX_MODULE_BYTES;

/// A valid core module with no `contractspecv0`, so it reports `S-NO-SPEC`.
const EMPTY_MODULE: &[u8] = b"\0asm\x01\0\0\0";
/// One exported no-op function and an empty `contractspecv0` section: a valid
/// module that lists no indicators, only `not_checked` codes.
const NO_INDICATOR_MODULE: &[u8] = b"\0asm\x01\0\0\0\
    \x01\x04\x01\x60\x00\x00\
    \x03\x02\x01\x00\
    \x07\x09\x01\x05hello\x00\x00\
    \x0a\x04\x01\x02\x00\x0b\
    \x00\x0f\x0econtractspecv0";
/// Right magic, wrong body: parses as nothing.
const NOT_WASM: &[u8] = b"\0asm\x01\x01\x01\x01";

/// Per-process so parallel test runs cannot read each other's fixtures.
fn scratch_dir() -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("sorosentinel-scan-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn fixture(name: &str, bytes: &[u8]) -> PathBuf {
    let mut path = scratch_dir();
    path.push(name);
    let mut file = std::fs::File::create(&path).expect("create fixture");
    file.write_all(bytes).expect("write fixture");
    path
}

/// Runs the binary with `args`, feeding stdin when `input` is `Some`.
fn run(args: &[&str], input: Option<&[u8]>) -> (i32, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sorosentinel-scan"))
        .args(args)
        // Piped explicitly: inherited streams would reach the terminal instead
        // of `Output`, and an assertion on an empty string proves nothing.
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    if let Some(bytes) = input {
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(bytes)
            .expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait");
    (
        out.status.code().expect("exit code"),
        String::from_utf8(out.stdout).expect("utf-8 stdout"),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn stdout_json(args: &[&str]) -> serde_json::Value {
    let (code, stdout, stderr) = run(args, None);
    assert_eq!(code, 0, "exit {code}: {stderr}");
    serde_json::from_str(&stdout).expect("json on stdout")
}

fn rule_ids(log: &serde_json::Value) -> Vec<String> {
    let mut ids: Vec<String> = log["runs"][0]["results"]
        .as_array()
        .expect("results")
        .iter()
        .map(|r| r["ruleId"].as_str().expect("ruleId").to_owned())
        .collect();
    ids.sort();
    ids
}

#[test]
fn json_is_the_default_and_is_the_scan_report() {
    let file = fixture("default.json.wasm", EMPTY_MODULE);
    let report = stdout_json(&[file.to_str().expect("utf-8 path")]);
    assert_eq!(report["wasm_sha256"].as_str().expect("hash").len(), 64);
    assert_eq!(report["ruleset_version"], scan_core::RULESET_VERSION);
    assert_eq!(report["indicators"][0]["code"], "S-NO-SPEC");
    assert!(report["not_checked"].as_array().expect("nc").len() > 1);
}

#[test]
fn sarif_reports_the_same_codes_as_json_and_nothing_else() {
    let file = fixture("both-formats.wasm", EMPTY_MODULE);
    let path = file.to_str().expect("utf-8 path");
    let report = stdout_json(&[path]);
    let log = stdout_json(&[path, "--format", "sarif"]);
    assert_eq!(log["version"], "2.1.0");
    assert_eq!(log["runs"].as_array().expect("runs").len(), 1);
    let mut expected: Vec<String> = report["indicators"]
        .as_array()
        .expect("indicators")
        .iter()
        .map(|i| i["code"].as_str().expect("code").to_owned())
        .chain(
            report["not_checked"]
                .as_array()
                .expect("not_checked")
                .iter()
                .map(|c| c.as_str().expect("code").to_owned()),
        )
        .collect();
    expected.sort();
    assert_eq!(rule_ids(&log), expected);
    // Declared rules and reported results agree, so no consumer sees an unknown id.
    let declared: Vec<String> = log["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .map(|r| r["id"].as_str().expect("id").to_owned())
        .collect();
    let mut sorted_declared = declared.clone();
    sorted_declared.sort();
    assert_eq!(sorted_declared, expected);
}

#[test]
fn a_known_bad_hash_is_a_review_result_in_sarif() {
    let file = fixture("known-bad.wasm", EMPTY_MODULE);
    let path = file.to_str().expect("utf-8 path");
    let sha = stdout_json(&[path])["wasm_sha256"]
        .as_str()
        .expect("hash")
        .to_owned();
    let list = fixture("known-bad.txt", format!("{sha}\n").as_bytes());
    let list_path = list.to_str().expect("utf-8 path");
    let log = stdout_json(&[path, "--known-bad-hashes", list_path, "--format", "sarif"]);
    let results = log["runs"][0]["results"].as_array().expect("results");
    let bad = results
        .iter()
        .find(|r| r["ruleId"] == "S-KNOWN-BAD-HASH")
        .expect("indicator");
    assert_eq!(bad["kind"], "review");
    assert_eq!(bad["level"], "none");
}

#[test]
fn stdin_and_a_file_give_the_identical_log() {
    let file = fixture("stdin-parity.wasm", EMPTY_MODULE);
    let from_file = stdout_json(&[file.to_str().expect("utf-8 path"), "--format", "sarif"]);
    let (code, stdout, stderr) = run(&["-", "--format", "sarif"], Some(EMPTY_MODULE));
    assert_eq!(code, 0, "exit {code}: {stderr}");
    let from_stdin: serde_json::Value = serde_json::from_str(&stdout).expect("json");
    assert_eq!(from_stdin, from_file);
}

/// JSON text with the whitespace between tokens removed; whitespace inside
/// strings is kept.
fn without_layout(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    let (mut in_string, mut escaped) = (false, false);
    for c in json.chars() {
        if in_string {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
        } else if c == '"' {
            in_string = true;
            out.push(c);
        } else if !c.is_whitespace() {
            out.push(c);
        }
    }
    out
}

#[test]
fn test_cli_pretty_json_equivalence() {
    let file = fixture("pretty.wasm", EMPTY_MODULE);
    let path = file.to_str().expect("utf-8 path");
    for format in [&[][..], &["--format", "sarif"][..]] {
        let compact_args = [&[path][..], format].concat();
        let pretty_args = [&[path][..], format, &["--pretty"][..]].concat();
        let (code, compact, stderr) = run(&compact_args, None);
        assert_eq!(code, 0, "exit {code}: {stderr}");
        let (code, pretty, stderr) = run(&pretty_args, None);
        assert_eq!(code, 0, "exit {code}: {stderr}");

        // The default stays one line for pipes; --pretty spreads the same value
        // over many lines, indented two spaces per level.
        assert_eq!(compact.lines().count(), 1, "{format:?}: {compact}");
        assert!(pretty.lines().count() > 1, "{format:?}: {pretty}");
        assert!(pretty.starts_with("{\n  \""), "{format:?}: {pretty}");
        assert!(
            pretty.lines().all(|line| {
                let indent = line.len() - line.trim_start_matches(' ').len();
                indent % 2 == 0 && !line.starts_with('\t')
            }),
            "{format:?}: {pretty}"
        );

        let compact_value: serde_json::Value = serde_json::from_str(&compact).expect("json");
        let pretty_value: serde_json::Value = serde_json::from_str(&pretty).expect("json");
        assert_eq!(pretty_value, compact_value, "{format:?}");
        // Only whitespace differs: no key, value or key order changed.
        assert_eq!(
            without_layout(&pretty),
            without_layout(&compact),
            "{format:?}"
        );
    }

    // stdin gives the same pretty output as the file.
    let (code, from_stdin, stderr) = run(&["-", "--pretty"], Some(EMPTY_MODULE));
    assert_eq!(code, 0, "exit {code}: {stderr}");
    assert_eq!(from_stdin, run(&[path, "--pretty"], None).1);
}

#[test]
fn failures_are_loud_on_stderr_and_empty_on_stdout() {
    let bad = fixture("invalid.wasm", NOT_WASM);
    let (code, stdout, stderr) = run(
        &[bad.to_str().expect("utf-8 path"), "--format", "sarif"],
        None,
    );
    // Intel treats any error as unanalyzable, so the code must be machine-readable.
    assert_eq!(code, 1);
    assert_eq!(stdout, "");
    assert_eq!(stderr.trim(), r#"{"error":"invalid_wasm"}"#);

    let mut absent = scratch_dir();
    absent.push("this-file-does-not-exist.wasm");
    let missing = run(&[absent.to_str().expect("utf-8 path")], None);
    assert_eq!(missing.0, 1);
    assert_eq!(missing.1, "");
    assert_eq!(missing.2.trim(), r#"{"error":"unreadable_input"}"#);
}

#[test]
fn an_oversized_module_is_an_error_never_a_truncated_scan() {
    let mut bytes = EMPTY_MODULE.to_vec();
    bytes.resize(MAX_MODULE_BYTES + 1, 0);
    let (code, stdout, stderr) = run(&["-", "--format", "sarif"], Some(&bytes));
    assert_eq!(code, 1);
    assert_eq!(stdout, "");
    assert_eq!(stderr.trim(), r#"{"error":"too_large"}"#);
}

#[test]
fn a_usage_error_exits_2_and_guesses_nothing() {
    for args in [
        vec![],
        vec!["--format", "yaml"],
        vec!["--bogus", "x"],
        vec!["m.wasm", "--format", "sarif", "--format", "json"],
        vec!["m.wasm", "second.wasm"],
        vec!["m.wasm", "--fail-on-indicator", "--fail-on-indicator"],
        vec!["m.wasm", "--help"],
        vec!["m.wasm", "--pretty", "--pretty"],
    ] {
        let (code, stdout, stderr) = run(&args, None);
        assert_eq!(code, 2, "{args:?}");
        assert_eq!(stdout, "");
        assert!(stderr.starts_with("usage:"), "{args:?} -> {stderr}");
    }
}

/// Strict CI gating is opt-in: without the flag a report with indicators still
/// exits 0, and with it the exit status is 3, distinct from errors (1) and usage
/// (2). The report, `not_checked` included, is printed either way.
#[test]
fn test_cli_fail_on_indicator_flag() {
    let flagged = fixture("fail-on-indicator.wasm", EMPTY_MODULE);
    let flagged_path = flagged.to_str().expect("utf-8 path");
    let none = fixture("fail-on-indicator-none.wasm", NO_INDICATOR_MODULE);
    let none_path = none.to_str().expect("utf-8 path");

    // Default behaviour is unchanged.
    let baseline = stdout_json(&[flagged_path]);
    assert_eq!(baseline["indicators"][0]["code"], "S-NO-SPEC");

    // Indicators present: exit 3, same report on stdout, nothing on stderr.
    let (code, stdout, stderr) = run(&[flagged_path, "--fail-on-indicator"], None);
    assert_eq!(code, 3, "{stderr}");
    assert_eq!(stderr, "");
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("json on stdout");
    assert_eq!(report, baseline);
    assert!(report["not_checked"].as_array().expect("nc").len() > 1);

    // The flag works in either position and with SARIF.
    let sarif_baseline = stdout_json(&[flagged_path, "--format", "sarif"]);
    let (code, stdout, stderr) = run(
        &["--fail-on-indicator", flagged_path, "--format", "sarif"],
        None,
    );
    assert_eq!(code, 3, "{stderr}");
    let log: serde_json::Value = serde_json::from_str(&stdout).expect("sarif on stdout");
    assert_eq!(log, sarif_baseline);

    // No indicators: exit 0, and `not_checked` is still disclosed.
    let (code, stdout, stderr) = run(&[none_path, "--fail-on-indicator"], None);
    assert_eq!(code, 0, "{stderr}");
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("json on stdout");
    assert!(
        report["indicators"]
            .as_array()
            .expect("indicators")
            .is_empty()
    );
    assert!(!report["not_checked"].as_array().expect("nc").is_empty());

    // Stdin takes the same path.
    let (code, _, stderr) = run(&["-", "--fail-on-indicator"], Some(EMPTY_MODULE));
    assert_eq!(code, 3, "{stderr}");

    // A module that cannot be analyzed is still an error, never a pass or a gate.
    let bad = fixture("fail-on-indicator-invalid.wasm", NOT_WASM);
    let (code, stdout, stderr) = run(
        &[bad.to_str().expect("utf-8 path"), "--fail-on-indicator"],
        None,
    );
    assert_eq!(code, 1);
    assert_eq!(stdout, "");
    assert_eq!(stderr.trim(), r#"{"error":"invalid_wasm"}"#);
}

#[test]
fn help_documents_the_flags_and_exit_statuses() {
    for flag in ["--help", "-h"] {
        let (code, stdout, stderr) = run(&[flag], None);
        assert_eq!(code, 0, "{flag}");
        assert_eq!(stderr, "", "{flag}");
        assert!(stdout.starts_with("usage:"), "{flag} -> {stdout}");
        assert!(stdout.contains("--fail-on-indicator"), "{flag}");
        assert!(stdout.contains("  3  "), "{flag}");
    }
}

#[test]
fn test_cli_directory_path_error() {
    let dir = scratch_dir();
    let (code, stdout, stderr) = run(&[dir.to_str().expect("utf-8 path")], None);
    assert_ne!(code, 0);
    assert_eq!(stdout, "");
    assert_eq!(stderr.trim(), r#"{"error":"unreadable_input"}"#);
}

#[test]
fn test_cli_invalid_flags_stderr_only() {
    for args in [vec!["--format", "xml"], vec!["--unknown-flag"]] {
        let (code, stdout, stderr) = run(&args, None);
        assert_eq!(code, 2, "{args:?}");
        assert_eq!(stdout, "");
        assert!(stderr.starts_with("usage:"), "{args:?} -> {stderr}");
    }
}

/// Idempotent so a second run inside the same process does not trip over the
/// link the first one left behind.
fn symlink(target: &std::path::Path, link: &std::path::Path) {
    let _ = std::fs::remove_file(link);
    std::os::unix::fs::symlink(target, link).expect("create symlink");
}

/// Build systems point `latest.wasm` at the real artifact, so a valid link must
/// scan the bytes it resolves to and a dangling one must fail exactly like any
/// other unreadable input rather than inventing an empty module.
#[test]
fn test_cli_symlink_handling() {
    let target = fixture("symlink-target.wasm", EMPTY_MODULE);
    let linked = scratch_dir().join("symlink-latest.wasm");
    symlink(&target, &linked);

    let path = linked.to_str().expect("utf-8 path");
    let via_target = stdout_json(&[target.to_str().expect("utf-8 path")]);
    let via_link = stdout_json(&[path]);
    // Every field matches, including `wasm_sha256`: a report that named the
    // input path, or a link resolved to different bytes, would break this.
    assert_eq!(via_link, via_target);
    assert_eq!(via_link["indicators"][0]["code"], "S-NO-SPEC");

    let dangling = scratch_dir().join("symlink-dangling.wasm");
    symlink(&scratch_dir().join("never-written.wasm"), &dangling);
    let (code, stdout, stderr) = run(&[dangling.to_str().expect("utf-8 path")], None);
    assert_eq!(code, 1);
    assert_eq!(stdout, "");
    assert_eq!(stderr.trim(), r#"{"error":"unreadable_input"}"#);
}

#[test]
fn test_cli_version_output() {
    let (code, stdout, stderr) = run(&["--version"], None);
    assert_eq!(code, 0, "{stderr}");
    assert_eq!(
        stdout,
        format!(
            "sorosentinel-scan {} (ruleset_version {})\n",
            env!("CARGO_PKG_VERSION"),
            scan_core::RULESET_VERSION
        )
    );
}

#[test]
fn test_cli_output_file_on_success_and_error() {
    let dir = scratch_dir().join("output");
    std::fs::create_dir_all(&dir).expect("output dir");
    let good = fixture("output-good.wasm", EMPTY_MODULE);
    let bad = fixture("output-bad.wasm", NOT_WASM);
    let (good, bad) = (good.to_str().unwrap(), bad.to_str().unwrap());

    for format in ["json", "sarif"] {
        let path = dir.join(format!("report.{format}"));
        let target = path.to_str().unwrap();
        let args = [good, "--format", format, "--output", target];
        let (code, stdout, stderr) = run(&args, None);
        assert_eq!((code, stdout.as_str()), (0, ""), "{stderr}");
        let written = std::fs::read_to_string(&path).expect("report written");
        serde_json::from_str::<serde_json::Value>(&written).expect("complete JSON");

        // A failed scan leaves an existing report alone and creates no new one.
        let (code, _, _) = run(&[bad, "--output", target], None);
        assert_eq!(code, 1);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), written);
    }
    // The gate changes the exit status, not where the report goes.
    let gated = dir.join("gated.json");
    let args = [
        good,
        "--output",
        gated.to_str().unwrap(),
        "--fail-on-indicator",
    ];
    let (code, stdout, stderr) = run(&args, None);
    assert_eq!((code, stdout.as_str()), (3, ""), "{stderr}");
    assert!(gated.exists());

    let missing = dir.join("never.json");
    let (code, _, _) = run(&[bad, "--output", missing.to_str().unwrap()], None);
    assert_eq!(code, 1);
    assert!(!missing.exists());

    // A directory as the target fails at the rename and leaves no temporary.
    let taken = dir.join("taken");
    std::fs::create_dir_all(&taken).expect("taken dir");
    let (code, _, stderr) = run(&[good, "--output", taken.to_str().unwrap()], None);
    assert_eq!(code, 1);
    assert_eq!(stderr.trim(), r#"{"error":"unwritable_output"}"#);
    let leftovers = std::fs::read_dir(&dir)
        .unwrap()
        .filter(|e| e.as_ref().unwrap().path().extension() == Some("tmp".as_ref()))
        .count();
    assert_eq!(leftovers, 0);
}

/// The artifact URI is the module's hash, so nothing in a caller's path can
/// reach the SARIF log.
#[test]
fn sarif_artifact_uri_ignores_spaces_dot_segments_and_unicode_in_the_path() {
    let nested = scratch_dir().join("sarif paths").join("a b");
    std::fs::create_dir_all(&nested).expect("nested dir");
    std::fs::write(nested.join("módule ü.wasm"), EMPTY_MODULE).expect("write fixture");
    let awkward = nested.join("..").join("a b").join("módule ü.wasm");

    let log = stdout_json(&[awkward.to_str().unwrap(), "--format", "sarif"]);
    let uri = log["runs"][0]["artifacts"][0]["location"]["uri"]
        .as_str()
        .expect("uri");
    let hash = log["runs"][0]["artifacts"][0]["hashes"]["sha-256"]
        .as_str()
        .expect("hash");
    assert_eq!(uri, format!("{hash}.wasm"));
}

/// An empty, readable spec suppresses S-NO-SPEC without claiming a token API.
/// The six not_checked disclosures must remain even when no indicator fires.
const ZERO_INDICATOR_MODULE: &[u8] = b"\0asm\x01\0\0\0\0\x0f\x0econtractspecv0";

#[test]
fn test_cli_exit_code_matrix() {
    let cases = [
        ("matrix-zero.wasm", ZERO_INDICATOR_MODULE, 0, None),
        ("matrix-indicator.wasm", EMPTY_MODULE, 0, None),
        ("matrix-malformed.wasm", NOT_WASM, 1, Some("invalid_wasm")),
    ];
    for format in ["json", "sarif"] {
        for (name, bytes, expected_code, error) in cases {
            let file = fixture(name, bytes);
            let (code, stdout, stderr) =
                run(&[file.to_str().expect("path"), "--format", format], None);
            assert_eq!(code, expected_code, "{name} {format}: {stderr}");
            if let Some(error) = error {
                assert!(stdout.is_empty(), "{name} {format}: {stdout}");
                assert_eq!(
                    serde_json::from_str::<serde_json::Value>(&stderr).unwrap(),
                    serde_json::json!({"error": error})
                );
            } else {
                assert!(stderr.is_empty(), "{name} {format}: {stderr}");
                let value: serde_json::Value = serde_json::from_str(&stdout).expect("report");
                if format == "json" {
                    assert_eq!(
                        value["indicators"].as_array().unwrap().len(),
                        usize::from(bytes == EMPTY_MODULE)
                    );
                    assert!(!value["not_checked"].as_array().unwrap().is_empty());
                } else {
                    assert_eq!(
                        rule_ids(&value).contains(&"S-NO-SPEC".to_owned()),
                        bytes == EMPTY_MODULE
                    );
                }
            }
        }
        let absent = scratch_dir().join(format!("matrix-missing-{format}.wasm"));
        assert!(!absent.exists(), "missing-input fixture must not exist");
        let (code, stdout, stderr) =
            run(&[absent.to_str().expect("path"), "--format", format], None);
        assert_eq!(code, 1);
        assert!(stdout.is_empty());
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&stderr).unwrap(),
            serde_json::json!({"error": "unreadable_input"})
        );
    }
}

/// A valid module right at the byte cap. An uninterpreted custom section fills
/// the remaining space; the length itself is encoded as unsigned LEB128.
fn module_at_size_cap() -> Vec<u8> {
    let mut bytes = ZERO_INDICATOR_MODULE.to_vec();
    let payload_len = MAX_MODULE_BYTES - bytes.len() - 4; // section id + 3-byte length
    assert!((1 << 14..1 << 21).contains(&payload_len));
    bytes.push(0);
    let mut length = payload_len;
    loop {
        let low = (length & 0x7f) as u8;
        length >>= 7;
        bytes.push(low | if length == 0 { 0 } else { 0x80 });
        if length == 0 {
            break;
        }
    }
    bytes.push(0); // empty custom-section name
    bytes.resize(MAX_MODULE_BYTES, 0);
    bytes
}

#[test]
fn test_cli_stdin_and_size_cap() {
    let at_cap = module_at_size_cap();
    let mut over_cap = at_cap.clone();
    over_cap.push(0);
    for format in ["json", "sarif"] {
        for (name, bytes) in [
            ("small", ZERO_INDICATOR_MODULE),
            ("at-cap", at_cap.as_slice()),
        ] {
            let file = fixture(&format!("stdin-{name}-{format}.wasm"), bytes);
            let file_output = run(&[file.to_str().expect("path"), "--format", format], None);
            let stdin_output = run(&["-", "--format", format], Some(bytes));
            assert_eq!(file_output.0, 0, "{name} {format}: {}", file_output.2);
            assert!(!file_output.1.is_empty());
            assert!(file_output.2.is_empty());
            // Compare the serialized bytes, including the final newline, not JSON values.
            assert_eq!(stdin_output, file_output, "{name} {format}");
        }
        let file = fixture(&format!("stdin-over-cap-{format}.wasm"), &over_cap);
        for output in [
            run(&[file.to_str().expect("path"), "--format", format], None),
            run(&["-", "--format", format], Some(&over_cap)),
        ] {
            assert_eq!(output.0, 1);
            assert!(output.1.is_empty());
            assert_eq!(output.2.trim(), r#"{"error":"too_large"}"#);
        }
    }
}

#[test]
fn test_cli_sarif_required_fields() {
    for (name, bytes) in [("zero", ZERO_INDICATOR_MODULE), ("indicator", EMPTY_MODULE)] {
        let file = fixture(&format!("sarif-fields-{name}.wasm"), bytes);
        let value = stdout_json(&[file.to_str().expect("path"), "--format", "sarif"]);
        assert_eq!(
            value["$schema"],
            "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
        );
        assert_eq!(value["version"], "2.1.0");
        let runs = value["runs"].as_array().expect("runs array");
        assert_eq!(runs.len(), 1);
        let driver = &runs[0]["tool"]["driver"];
        assert_eq!(driver["name"], "sorosentinel-scan");
        assert_eq!(driver["version"], scan_core::RULESET_VERSION);
        let rules = driver["rules"].as_array().expect("rules array");
        let mut ids = BTreeSet::new();
        for rule in rules {
            let id = rule["id"].as_str().expect("string rule ID");
            assert!(!id.is_empty());
            assert!(ids.insert(id), "duplicate rule ID {id}");
        }
        let results = runs[0]["results"].as_array().expect("results array");
        assert!(
            !results.is_empty(),
            "not_checked disclosures remain visible"
        );
        for result in results {
            let id = result["ruleId"].as_str().expect("string ruleId");
            assert!(ids.contains(id), "undeclared result {id}");
            assert!(
                !result["message"]["text"]
                    .as_str()
                    .expect("message text")
                    .is_empty()
            );
        }
    }
}
