# Builds the Linux and Windows programs, and the container image. See the Makefile.
# Everything is cross-compiled, so nothing is slowed down by CPU emulation.

FROM --platform=$BUILDPLATFORM docker.io/library/rust:1.96-bookworm AS build
# Few jobs, because podman's VM on a Mac often has only 2 GB of memory.
ENV CARGO_BUILD_JOBS=2
RUN apt-get update \
    && apt-get install -y --no-install-recommends gcc-mingw-w64-x86-64 python3-pip \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --break-system-packages --no-cache-dir cargo-zigbuild \
    && rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl x86_64-pc-windows-gnu
WORKDIR /src
COPY build-all.sh Cargo.toml Cargo.lock ./
COPY .cargo .cargo
# Dependencies first, in their own layer, so a rule change rebuilds quickly.
RUN mkdir src && echo 'fn main() {}' > src/main.rs && touch src/lib.rs && ./build-all.sh && rm -r src /out
COPY . .
ARG COMMIT=
ENV MALSCANIT_COMMIT=$COMMIT
RUN touch src/lib.rs src/main.rs && ./build-all.sh

FROM scratch AS artifacts
COPY --from=build /out /

FROM scratch AS image
ARG TARGETARCH
COPY --from=build /out/malscanit-linux-$TARGETARCH /malscanit
# Mount a volume here to keep the combined whitelist between runs.
ENV XDG_CACHE_HOME=/cache
ENTRYPOINT ["/malscanit"]
