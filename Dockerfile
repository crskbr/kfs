# SPDX-License-Identifier: MPL-2.0
FROM rust:1-trixie AS build
WORKDIR /src
# Set to a small number on machines with little memory.
ARG CARGO_BUILD_JOBS=default
COPY Cargo.toml Cargo.lock ./
COPY ios/engine/Cargo.toml ios/engine/
RUN mkdir -p ios/engine/src && touch ios/engine/src/lib.rs ios/engine/src/bindgen.rs
# Build the dependencies in a layer of their own, which is reused until they change.
RUN mkdir src && echo 'fn main() {}' > src/main.rs && cargo build --release --locked && rm -r src
COPY src src
COPY build.rs ./
ARG PUDDLE_BUILD=0
# The copied file can be older than the placeholder, and cargo compares times.
RUN touch src/main.rs && cargo build --release --locked

FROM debian:trixie-slim
LABEL org.opencontainers.image.licenses="MPL-2.0" org.opencontainers.image.source="https://github.com/puddlefs/puddle"
COPY LICENSE SOURCE.txt /usr/share/doc/puddle/
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates fuse3 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/puddle /usr/local/libexec/puddle
COPY docker/puddle /usr/local/bin/puddle
# Pools and identities live in /data/.puddle, mounted pools in /data/puddle.
ENV HOME=/data
VOLUME /data
ENTRYPOINT ["puddle"]
CMD ["start", "--no-mount"]
