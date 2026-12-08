FROM rust:1.98.1-slim AS builder
WORKDIR /app

# Build the dependencies on their own first, against an empty crate, so that this layer only
# changes with Cargo.toml / Cargo.lock and a cached copy of it can be reused across builds.
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
RUN mkdir src \
    && echo 'fn main() {}' > src/main.rs \
    && touch src/lib.rs \
    && cargo build --release \
    && rm -rf src

COPY . .
# COPY keeps the files' own timestamps, which can be older than the empty crate's: touch them so
# cargo rebuilds moidc itself.
RUN touch src/main.rs src/lib.rs && cargo build --release

FROM gcr.io/distroless/cc-debian12
COPY --from=builder /app/settings.yaml /
COPY --from=builder /app/private-key.pem /
COPY --from=builder /app/target/release/moidc /
CMD ["./moidc"]
