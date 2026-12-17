# Vault container image. Built and published by .github/workflows/image.yml.
# UNTESTED until the first CI run: this file was written without a Docker CLI available.
#
#   docker build -t vault .
#   docker run -d --name vault -p 127.0.0.1:8787:8787 -v vault-data:/data \
#     -e VAULT_HOST=vault.example.org vault
#
# Everything lives in /data (config, keys, notes, audit log). See docs/BROTHER-SETUP.md.

# ---- build stage ----
FROM rust:1-slim-bookworm AS builder
# ring (the TLS crypto provider) compiles C and assembly with a plain C compiler; no OpenSSL, no cmake.
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
# Dependency layer first: only the manifests, with a stub crate, so source edits do not rebuild deps.
COPY server/Cargo.toml server/Cargo.lock ./
RUN mkdir -p src && echo "" > src/lib.rs && echo "fn main() {}" > src/main.rs \
 && cargo build --release --locked \
 && rm -rf src target/release/deps/vault* target/release/deps/libvault* target/release/vault* target/release/.fingerprint/vault-*
COPY server/src ./src
# touch: the real sources can carry older mtimes than the stub build above, and cargo would then reuse
# the stub binary (`fn main() {}`: exits 0, prints nothing). Then verify the binary is the real one.
RUN touch src/lib.rs src/main.rs \
 && cargo build --release --locked \
 && strip target/release/vault \
 && ./target/release/vault --version | grep -q '^vault ' \
 && ./target/release/vault init --help 2>&1 | grep -q 'vault init'

# ---- runtime stage ----
FROM debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 vault \
 && useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin vault \
 && mkdir /data && chown 10001:10001 /data \
 && chmod 700 /data

COPY --from=builder /src/target/release/vault /usr/local/bin/vault
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 755 /usr/local/bin/vault /usr/local/bin/docker-entrypoint.sh

# VAULT_DATA and VAULT_BIND make every CLI call inside the container (docker exec) use the right
# folder and address without extra flags.
# MALLOC_MMAP_THRESHOLD_ caps peak RSS under concurrent requests (load test: 400-640 MB -> ~85 MB).
ENV VAULT_DATA=/data \
    VAULT_BIND=0.0.0.0:8787 \
    MALLOC_MMAP_THRESHOLD_=1048576
USER 10001:10001
VOLUME /data
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/vault", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["vault", "serve", "--data", "/data", "--bind", "0.0.0.0:8787"]
