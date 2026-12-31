# syntax=docker/dockerfile:1

FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS node-base

# Prepare the public files independently of both builds. Even with umask 077,
# the service needs to traverse the directories and read the files.
FROM node-base AS runtime-files
COPY models/ocr/ /assets/ocr/
COPY LICENSE NOTICE /assets/
RUN chmod -R u=rwX,go=rX /assets

# ==============================================================================
# Stage 1: Build React + TypeScript + Tailwind SPA (frontend/dist)
# ==============================================================================
FROM node-base AS frontend-builder

WORKDIR /app/frontend

COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci

COPY frontend/ ./
RUN npm run build

# ==============================================================================
# Stage 2: Build standalone Rust binary (embedding frontend/dist via rust-embed)
# ==============================================================================
FROM rust:bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19 AS rust-builder

ARG CARGO_FEATURES=""

# Records the packages used inside the program, so that scanners can see them.
RUN cargo install cargo-auditable --version 0.7.8 --locked

WORKDIR /app

COPY Cargo.toml Cargo.lock* ./
COPY crates/ ./crates/
COPY vendor/ ./vendor/
COPY --from=frontend-builder /app/frontend/dist ./frontend/dist

RUN if [ -n "$CARGO_FEATURES" ]; then \
        cargo auditable build --locked --release -p gantry-server --features "$CARGO_FEATURES" --bin gantry; \
    else \
        cargo auditable build --locked --release -p gantry-server --bin gantry; \
    fi \
    && strip /app/target/release/gantry \
    && mkdir -p /gantry-data/filestore /gantry-data/connectors \
    && chown -R 65532:65532 /gantry-data

# ==============================================================================
# Stage 3: Zero-shell Distroless non-root runtime image (minimal CVE surface)
# ==============================================================================
# The program needs one library more than the base image has. The image that comes with it also has OpenSSL, the C++
# library, and others that nothing here uses, and that scanners complain about.
FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd AS libgcc

FROM gcr.io/distroless/base-nossl-debian13:nonroot@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b AS runtime

LABEL org.opencontainers.image.title="Gantry" \
      org.opencontainers.image.description="Automated file triage, Zero-Trust CDR sanitization, and malware analysis pipeline in a single Rust binary" \
      org.opencontainers.image.url="https://github.com/yumaitau/gantry" \
      org.opencontainers.image.source="https://github.com/yumaitau/gantry" \
      org.opencontainers.image.documentation="https://github.com/yumaitau/gantry#readme" \
      org.opencontainers.image.licenses="Apache-2.0"

# With what dpkg knows about it, so that scanners and the list of components still see it.
COPY --from=libgcc /usr/lib/*-linux-gnu/libgcc_s.so.1 /usr/lib/
COPY --from=libgcc /var/lib/dpkg/status.d/libgcc-s1 /var/lib/dpkg/status.d/libgcc-s1.md5sums /var/lib/dpkg/status.d/gcc-14-base /var/lib/dpkg/status.d/
COPY --from=rust-builder --chown=65532:65532 /gantry-data /data
COPY --from=rust-builder /app/target/release/gantry /usr/local/bin/gantry
COPY --from=runtime-files /assets/ /usr/share/gantry/

ENV GANTRY_BIND=0.0.0.0:8080 \
    GANTRY_DATA_DIR=/data \
    GANTRY_CDR_SANDBOX=true \
    GANTRY_OCR_MODELS=/usr/share/gantry/ocr \
    RUST_LOG=info,gantry=info

USER 65532:65532
WORKDIR /data

VOLUME ["/data"]
EXPOSE 8080 1344 2525

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/gantry", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/gantry"]
