FROM rust:1.99.1-bookworm AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates/attestation-core crates/attestation-core
COPY crates/attestation-providers crates/attestation-providers
COPY crates/attestation-verifier crates/attestation-verifier

# Build release binary. The build context is the repository root:
#   docker build -t attestation-verifier:local .
RUN cargo build --release --locked -p attestation-verifier --bin attestation-verifier

# Runtime image
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/target/release/attestation-verifier /usr/local/bin/

# Default SQLite history path (override with --database or ATTESTATION_DB_PATH)
ENV ATTESTATION_DB_PATH=/data/attestation.sqlite3

ENTRYPOINT ["attestation-verifier"]
# `run` with no flags uses ATTESTATION_DB_PATH; enable providers first with
# `attestation-verifier provider enable <slug> --database /data/attestation.sqlite3`
CMD ["run"]
