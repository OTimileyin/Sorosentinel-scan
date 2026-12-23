# One-shot sandbox image for sorosentinel-scan (docs/project_structure.md §4).
# Static musl binary on an empty base: no shell, no package manager, no network tools.
# Build from the repo root: docker build -f sandbox/Dockerfile -t sorosentinel-scan .

# Pinned by digest. rust-toolchain.toml still decides which compiler builds Scan.
FROM rust:1.100.0-alpine@sha256:8d0e82abfdf9a38071e07cabc5afba4ddbe077631a80e4e742a760c38beadc33 AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN cargo build --locked --release -p scan-cli

FROM scratch
COPY --from=build /src/target/release/sorosentinel-scan /sorosentinel-scan
USER 65534:65534
ENTRYPOINT ["/sorosentinel-scan"]
