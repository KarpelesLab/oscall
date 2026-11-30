#!/usr/bin/env bash
# Everything that can be verified on a Linux x86_64 host, before CI does the
# rest (macOS and Windows only run there):
#
#   scripts/check.sh          format, lint every target, run every test
#   scripts/check.sh lint     format and lint only
#   scripts/check.sh test     tests only
#
# Tests run natively, as 32-bit x86, on WASI (under Node) and, when docker is
# available, as fullrust binaries for its four targets (aarch64 and armv7
# under the image's qemu-user). Extra arguments after `test` go to the test
# binaries' cargo invocation, e.g. `scripts/check.sh test --test fs`.
set -euo pipefail
cd "$(dirname "$0")/.."

mode="${1:-all}"
[ $# -gt 0 ] && shift
# A target directory per checkout: several checkouts can build at once.
export CARGO_TARGET_DIR="${OSCALL_TARGET_DIR:-$PWD/target}"

LINT_TARGETS=(
    x86_64-unknown-linux-gnu i686-unknown-linux-gnu aarch64-unknown-linux-gnu
    armv7-unknown-linux-gnueabihf riscv64gc-unknown-linux-gnu
    x86_64-apple-darwin aarch64-apple-darwin
    x86_64-pc-windows-msvc i686-pc-windows-msvc aarch64-pc-windows-msvc
    wasm32-wasip1
)
FULLRUST_TARGETS=(
    x86_64-unknown-linux-fullrust i686-unknown-linux-fullrust
    aarch64-unknown-linux-fullrust armv7-unknown-linux-fullrusteabihf
)
FULLRUST_IMAGE="${FULLRUST_IMAGE:-ghcr.io/karpeleslab/fullrust:latest}"

lint() {
    cargo fmt --all --check
    for target in "${LINT_TARGETS[@]}"; do
        for features in --all-features --no-default-features; do
            echo "== clippy $target $features"
            cargo clippy -q --all-targets "$features" --target "$target" -- -D warnings
        done
    done
    for features in --all-features --no-default-features; do
        echo "== clippy wasm32-unknown-unknown $features"
        cargo clippy -q --lib "$features" --target wasm32-unknown-unknown -- -D warnings
    done
    echo "== doc"
    RUSTDOCFLAGS="-D warnings" cargo doc -q --no-deps --all-features
}

tests() {
    for features in --all-features --no-default-features; do
        echo "== test native $features"
        cargo test -q "$features" "$@"
        echo "== test i686 $features"
        CARGO_TARGET_I686_UNKNOWN_LINUX_MUSL_LINKER=rust-lld \
            cargo test -q "$features" --target i686-unknown-linux-musl "$@"
        echo "== test wasi $features"
        CARGO_TARGET_WASM32_WASIP1_RUNNER="node $PWD/scripts/wasi-run.mjs" \
            cargo test -q "$features" --target wasm32-wasip1 "$@"
    done
    echo "== test native --release"
    cargo test -q --release --all-features "$@"
    if command -v docker >/dev/null; then
        for target in "${FULLRUST_TARGETS[@]}"; do
            echo "== test $target"
            # Doc-tests are skipped: the fullrust toolchain ships no rustdoc.
            # No ecosystem patches: there are no dependencies to patch, and
            # they would add [[patch.unused]] entries to Cargo.lock.
            docker run --rm --user "$(id -u):$(id -g)" -v "$PWD":/src -w /src \
                -e CARGO_TARGET_DIR=/src/target/fullrust \
                -e "CARGO_BUILD_TARGET=$target" \
                -e FULLRUST_NO_ECOSYSTEM=1 \
                "$FULLRUST_IMAGE" test -q --lib --tests --all-features "$@"
        done
    else
        echo "== docker not found: fullrust tests skipped"
    fi
}

case "$mode" in
    lint) lint ;;
    test) tests "$@" ;;
    # Not `lint && tests`: that would switch `set -e` off inside `lint`.
    all)
        lint
        tests "$@"
        ;;
    *) echo "usage: $0 [lint|test|all]" >&2; exit 1 ;;
esac
echo "== ok"
