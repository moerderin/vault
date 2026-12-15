# Shelf container image. Built and published by .github/workflows/image.yml.
# UNTESTED until the first CI run: this file was written without a Docker CLI available.
#
#   docker build -t shelf .
#   docker run -d --name shelf -p 127.0.0.1:8787:8787 -v shelf-data:/data \
#     -e SHELF_HOST=shelf.example.org shelf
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
 && rm -rf src target/release/deps/shelf* target/release/deps/libshelf* target/release/shelf* target/release/.fingerprint/shelf-*
COPY server/src ./src
# touch: the real sources can carry older mtimes than the stub build above, and cargo would then reuse
# the stub binary (`fn main() {}`: exits 0, prints nothing). Then verify the binary is the real one.
RUN touch src/lib.rs src/main.rs \
 && cargo build --release --locked \
 && strip target/release/shelf \
 && ./target/release/shelf --version | grep -q '^shelf ' \
 && ./target/release/shelf init --help 2>&1 | grep -q 'shelf init'

# ---- runtime stage ----
FROM debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 shelf \
 && useradd --system --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin shelf \
 && mkdir /data && chown 10001:10001 /data \
 && chmod 700 /data

COPY --from=builder /src/target/release/shelf /usr/local/bin/shelf
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod 755 /usr/local/bin/shelf /usr/local/bin/docker-entrypoint.sh

# SHELF_DATA and SHELF_BIND make every CLI call inside the container (docker exec) use the right
# folder and address without extra flags.
# MALLOC_MMAP_THRESHOLD_ caps peak RSS under concurrent requests (load test: 400-640 MB -> ~85 MB).
ENV SHELF_DATA=/data \
    SHELF_BIND=0.0.0.0:8787 \
    MALLOC_MMAP_THRESHOLD_=1048576
USER 10001:10001
VOLUME /data
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/shelf", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["shelf", "serve", "--data", "/data", "--bind", "0.0.0.0:8787"]
