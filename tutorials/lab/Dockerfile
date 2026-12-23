# One image, every machine. Nothing in here is fastatp-specific beyond installing fastatp.
# Built from the fastatp repo root, so the machines run the fastatp in this tree, the
# exact commit the guide is tested against, and the demo engine can carry the guides.

# The browser peer: fastatp's Rust core compiled to WebAssembly, from this tree,
# with the same pinned tools CI and the release use (scripts/wasm-tools.env,
# hash-checked). A pip install of a release gets this bundle inside the wheel;
# the lab builds it, so the browser runs this commit too and the reader needs
# Docker and nothing else. The tools are published for x86_64, and the bundle
# is the same bytes on any machine, so this one stage is built as amd64 (on an
# arm64 computer, Docker emulates it).
FROM --platform=linux/amd64 rust:1.100.1-slim-bookworm AS wasm
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates python3 \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY rust-toolchain.toml pyproject.toml ./
COPY scripts/wasm-tools.env scripts/install-wasm-tools.sh scripts/build-wasm.sh scripts/set_version.py ./scripts/
COPY rust/Cargo.lock ./rust/
RUN scripts/install-wasm-tools.sh /opt/wasm-tools   # checks wasm-bindgen against Cargo.lock
COPY rust ./rust
# The crates downloaded and compiled are kept between builds (cache mounts,
# never in the image), so a change to pyproject.toml or rust/ rebuilds only
# what it touched; the bundle the next stage copies is written outside them.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/rust/target \
    mkdir -p fastatp/browser && PATH="/opt/wasm-tools:$PATH" scripts/build-wasm.sh

# fastatp's wheel, built from this tree: the Python package, the Rust core it
# runs on (compiled here, for the machine's own architecture) and the browser
# bundle from the stage above. A pip install of a release downloads a wheel
# like this one; the lab builds it, so the machines run this commit. maturin
# is the version uv.lock pins, hash-checked.
FROM rust:1.100.1-slim-bookworm AS wheel
COPY --from=ghcr.io/astral-sh/uv:0.13.7 /uv /bin/uv
ENV UV_PYTHON_INSTALL_DIR=/opt/python
RUN uv python install 3.15
WORKDIR /src
COPY pyproject.toml uv.lock ./
RUN uv export --frozen --extra dev --no-emit-project --format requirements-txt --no-header > /tmp/build-constraints.txt
COPY README.md LICENSE rust-toolchain.toml ./
COPY rust ./rust
COPY fastatp ./fastatp
COPY --from=wasm /src/fastatp/browser/static ./fastatp/browser/static
# As in the stage above, what cargo downloads and compiles is kept between
# builds, so editing fastatp's Python recompiles nothing.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/rust/target \
    --mount=type=cache,target=/root/.cache/uv \
    MATURIN_PEP517_ARGS=--locked uv build --wheel --python 3.15 \
        --build-constraints /tmp/build-constraints.txt --require-hashes --out-dir /wheel

FROM python:3.15-slim AS machine
RUN apt-get update \
 && apt-get install -y --no-install-recommends wireguard-tools iproute2 iputils-ping curl tcpdump procps \
 && rm -rf /var/lib/apt/lists/*
# fastatp's runtime dependencies exactly as the repo's uv.lock pins them, hashes
# checked; then fastatp itself, the wheel built above. No version is named
# anywhere. The dependencies are their own layer, so editing fastatp's source
# rebuilds only the wheel and the last step, and downloads nothing again.
COPY --from=ghcr.io/astral-sh/uv:0.13.7 /uv /bin/uv
COPY pyproject.toml uv.lock /src/
RUN cd /src && uv export --frozen --no-dev --no-emit-project --format requirements-txt --no-header > requirements.txt \
 && uv pip install --system --require-hashes -r requirements.txt && rm -rf /src
COPY --from=wheel /wheel /wheel
RUN uv pip install --system --no-deps /wheel/*.whl && rm -rf /wheel
ENV PYTHONUNBUFFERED=1
WORKDIR /srv
COPY tutorials/lab/entrypoint.sh tutorials/lab/lexicons.py tutorials/lab/dids.py tutorials/lab/peer.py \
     tutorials/lab/pair.py tutorials/lab/follow.py tutorials/lab/tail.py tutorials/lab/verify.py tutorials/lab/blocks.py \
     tutorials/lab/words.py tutorials/lab/words.txt tutorials/lab/rotate.py tutorials/lab/chain.py ./
# Backstage, for `./lab.sh conductor` only: this machine's player in the demo engine.
COPY tutorials/lab/backstage.py tutorials/lab/player.py ./
COPY tutorials/lab/music.py tutorials/lab/orchestra.py tutorials/lab/trace.py tutorials/lab/replay.py ./
COPY tutorials/lab/ride.py tutorials/lab/rider.py tutorials/lab/concierge.py tutorials/lab/bank.py \
     tutorials/lab/company.py tutorials/lab/cab.py tutorials/lab/custody.py tutorials/lab/peek.py ./
COPY tutorials/lab/geese.py ./
COPY tutorials/lab/geese ./geese
RUN chmod +x entrypoint.sh
ENTRYPOINT ["./entrypoint.sh"]

# The conductor's page, built once; `./lab.sh up` never builds this stage.
FROM node:22.23.4-slim AS page
WORKDIR /page
COPY tutorials/conductor/package.json tutorials/conductor/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tutorials/conductor/index.html tutorials/conductor/vite.config.js ./
COPY tutorials/conductor/src ./src
COPY tutorials/conductor/public ./public
RUN npx vite build

# The conductor: a peer of its own, the scores built from the guides, and the page.
FROM machine AS conductor
COPY tutorials/conductor/conductor.py tutorials/tools/md_manifest.py tutorials/tools/play.py ./
COPY tutorials/sketches ./sketches
# One line per guide: its markdown, and the score built from it. The opener
# comes first, then the five parts of Getting Started, in order.
COPY tutorials/SIGNED_NOTE.md tutorials/PEER.md tutorials/FOLLOWER.md tutorials/ROTATION.md tutorials/PRIVATE.md tutorials/ADMISSION.md \
     tutorials/CONDUCTOR_AND_ORCHESTRA.md tutorials/HOOT.md tutorials/GEESE.md ./
RUN python md_manifest.py SIGNED_NOTE.md > SIGNED_NOTE.json
RUN python md_manifest.py PEER.md > PEER.json
RUN python md_manifest.py FOLLOWER.md > FOLLOWER.json
RUN python md_manifest.py ROTATION.md > ROTATION.json
RUN python md_manifest.py PRIVATE.md > PRIVATE.json
RUN python md_manifest.py ADMISSION.md > ADMISSION.json
RUN python md_manifest.py CONDUCTOR_AND_ORCHESTRA.md > CONDUCTOR_AND_ORCHESTRA.json
RUN python md_manifest.py HOOT.md > HOOT.json
RUN python md_manifest.py GEESE.md > GEESE.json
COPY --from=page /page/dist ./page/
ENTRYPOINT ["python", "conductor.py"]
