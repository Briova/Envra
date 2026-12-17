FROM rust:bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY web/admin-selfhosted/index.html ./web/admin-selfhosted/index.html
RUN cargo build --release --locked -p envra-server

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/lib/envra
COPY --from=builder /app/target/release/envra-server /usr/local/bin/envra-server
ENV ENVRA_MODE=self_hosted
ENV ENVRA_RUNTIME=docker
ENV ENVRA_DATA_DIR=/var/lib/envra
VOLUME ["/var/lib/envra"]
EXPOSE 8080
# Match the server's precedence. PaaS platforms often provide only PORT.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD addr="${ENVRA_BIND:-127.0.0.1:${ENVRA_PORT:-${PORT:-8080}}}"; \
        case "$addr" in \
            0.0.0.0:*) addr="127.0.0.1:${addr##*:}" ;; \
            "[::]":*) addr="[::1]:${addr##*:}" ;; \
        esac; \
        curl --noproxy '*' -fsS "http://$addr/health" >/dev/null || exit 1
CMD ["envra-server"]
