# -------- Stage 1: Build --------
FROM rust:1.89 AS builder
WORKDIR /app

# buildx envriment variables
ARG TARGETPLATFORM
ARG TARGETARCH
ARG TARGETVARIANT

RUN case "$TARGETARCH" in \
      "amd64")  RUST_TARGET="x86_64-unknown-linux-musl" ;; \
      "arm64")  RUST_TARGET="aarch64-unknown-linux-musl" ;; \
      *) echo "Unsupported architecture: $TARGETARCH" && exit 1 ;; \
    esac && \
    rustup target add $RUST_TARGET

COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main(){}' > src/main.rs
RUN cargo fetch

COPY . .

RUN case "$TARGETARCH" in \
      "amd64")  RUST_TARGET="x86_64-unknown-linux-musl" ;; \
      "arm64")  RUST_TARGET="aarch64-unknown-linux-musl" ;; \
    esac && \
    cargo build --release --target $RUST_TARGET

# -------- Stage 2: Runtime (Distroless) --------
FROM gcr.io/distroless/static
COPY --from=builder /app/target/*/release/spftool /usr/local/bin/spftool
ENTRYPOINT ["/usr/local/bin/spftool"]