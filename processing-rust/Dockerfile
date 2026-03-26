FROM rust:1.90 as builder
WORKDIR /app
COPY Cargo.toml build.rs ./
COPY c-src ./c-src
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
WORKDIR /app
COPY --from=builder /app/target/release/processing-rust /usr/local/bin/processing-rust
RUN mkdir -p /data
CMD ["/usr/local/bin/processing-rust"]
