# Toolchain for verify/prove.py: the Sail compiler, Isla (symbolic executor),
# the sail-x86 instruction-set model, and the Bitwuzla and Z3 SMT solvers,
# all pinned. Building from scratch takes 20-30 minutes; CI caches the layers.
FROM ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        bubblewrap binutils build-essential ca-certificates clang cmake curl git \
        libclang-dev libgmp-dev libz3-dev m4 opam perl pkg-config python3 \
        python3-venv unzip z3 zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

# opam-repository snapshot, so OCaml package versions do not drift.
ARG OPAM_REPOSITORY=2742c21c0f81b5f563d561a658cdff4d4353e4d6
ARG OCAML_VERSION=5.2.1
ENV OPAMROOT=/opt/opam OPAMYES=1 OPAMCOLOR=never OPAMCONFIRMLEVEL=unsafe-yes
RUN opam init --bare --disable-sandboxing -n default \
        "git+https://github.com/ocaml/opam-repository.git#${OPAM_REPOSITORY}" \
    && opam switch create default "${OCAML_VERSION}" \
    && opam install dune menhir base64 yojson ott lem pprint dune-site linksem zarith \
    && opam clean -a -c -s --logs

# Fetch one commit of a GitHub repository into a directory.
RUN printf '#!/bin/sh\nset -e\nmkdir -p "$3" && cd "$3" && git init -q && git remote add origin "https://github.com/$1" && git fetch -q --depth 1 origin "$2" && git checkout -q FETCH_HEAD\n' \
        > /usr/local/bin/fetch-rev && chmod +x /usr/local/bin/fetch-rev

ARG SAIL_REV=5f46c04158c9beaacfb923e0efdc5733a943656f
RUN fetch-rev rems-project/sail "${SAIL_REV}" /opt/sail && cd /opt/sail \
    && opam install --deps-only . \
    && eval "$(opam env)" \
    && dune build --release libsail.install src/bin/sail.exe \
    && dune install --release libsail \
    && opam clean -a -c -s --logs

ARG RUST_VERSION=1.100.1
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/cargo/bin:$PATH
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain "${RUST_VERSION}"

ARG ISLA_REV=e9b5d945394277656593a0d429466d7fa0a2b4b3
RUN fetch-rev rems-project/isla "${ISLA_REV}" /opt/isla && cd /opt/isla \
    && eval "$(opam env)" \
    && (cd isla-sail && dune build --release) \
    && cargo build --release --bin isla-execute-function \
    && find target/release -mindepth 1 -maxdepth 1 ! -name isla-execute-function -exec rm -rf {} + \
    && rm -rf /opt/cargo/registry /opt/cargo/git

# sail-x86 (MIT, https://github.com/shina-lab/sail-x86) with a 1 KiB symbolic
# memory window (the stock window is 256 bytes) and CR4 pinned to zero.
ARG SAIL_X86_REV=518a8d48c2e6b5d776c0c260022957a08e38ae05
COPY sail-x86.patch /tmp/sail-x86.patch
RUN fetch-rev shina-lab/sail-x86 "${SAIL_X86_REV}" /opt/sail-x86 && cd /opt/sail-x86 \
    && git apply /tmp/sail-x86.patch && rm /tmp/sail-x86.patch

# Compile the model once so Sail's constraint-solver cache (model/sail_smt_cache)
# is in the image: a cold cache makes every proof run about 10 minutes slower.
RUN cd /opt/sail-x86/model && eval "$(opam env)" && export SAIL_DIR=/opt/sail \
    && /opt/sail/_build/default/src/bin/sail.exe \
        --plugin /opt/isla/isla-sail/_build/default/sail_plugin_isla.cmxs --isla -D ISLA \
        -splice ../verify/splice_ours.sail -o /tmp/warm \
        $(sed -n 's/^ *\([^ ,]*\.sail\).*/\1/p' x86.sail_project) \
    && rm -f /tmp/warm.ir && test -s sail_smt_cache

ARG BITWUZLA_VERSION=0.11.1
RUN python3 -m venv /opt/py && /opt/py/bin/pip install --no-cache-dir "bitwuzla==${BITWUZLA_VERSION}"

ENV PATH=/opt/py/bin:$PATH SAIL_X86=/opt/sail-x86 SAIL_SRC=/opt/sail ISLA_DIR=/opt/isla
