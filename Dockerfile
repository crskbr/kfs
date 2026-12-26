FROM rust:1-trixie AS build
WORKDIR /src
# Set to a small number on machines with little memory.
ARG CARGO_BUILD_JOBS=default
COPY Cargo.toml Cargo.lock ./
# Build the dependencies in a layer of their own, which is reused until they change.
RUN mkdir src && echo 'fn main() {}' > src/main.rs && cargo build --release --locked && rm -r src
COPY src src
COPY build.rs ./
ARG KFS_BUILD=0
# The copied file can be older than the placeholder, and cargo compares times.
RUN touch src/main.rs && cargo build --release --locked

FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates fuse3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/kfs /usr/local/libexec/kfs
COPY docker/kfs /usr/local/bin/kfs
# Pools and identities live in /data/.kfs, mounted pools in /data/kfs.
ENV HOME=/data
VOLUME /data
ENTRYPOINT ["kfs"]
CMD ["start", "--no-mount"]
