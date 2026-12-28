#!/bin/bash
# Build a statically linked oum-ti for one Linux architecture.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TI_DIR="$ROOT/src/oum/ti"
ARTIFACT_DIR="$ROOT/artifacts"
CACHE_DIR="${OUM_BUILD_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/oum-build}"
ZIG_VERSION="0.17.1"
RUST_TOOLCHAIN="${OUM_RUST_TOOLCHAIN:-stable}"

usage() {
    echo "Usage: $0 <x86_64|aarch64|amd64|arm64>" >&2
    exit 1
}

normalize_arch() {
    case "$1" in
        x86_64|amd64) echo x86_64 ;;
        aarch64|arm64) echo aarch64 ;;
        *) usage ;;
    esac
}

host_arch() {
    normalize_arch "$(uname -m)"
}

zig_shasum() {
    case "$1" in
        x86_64) echo 3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a ;;
        aarch64) echo a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795 ;;
        *) usage ;;
    esac
}

ensure_rustup() {
    export PATH="$HOME/.cargo/bin:$PATH"
    if ! command -v rustup >/dev/null 2>&1; then
        curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
            | sh -s -- -y --profile minimal --default-toolchain "$RUST_TOOLCHAIN"
    fi
    rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal >/dev/null
    rustup target add --toolchain "$RUST_TOOLCHAIN" \
        x86_64-unknown-linux-musl aarch64-unknown-linux-musl
}

ensure_zig() {
    local arch tarball url dest
    arch="$(host_arch)"
    dest="$CACHE_DIR/zig-$ZIG_VERSION-$arch"
    if [ -x "$dest/zig" ]; then
        echo "$dest/zig"
        return
    fi

    mkdir -p "$CACHE_DIR"
    tarball="zig-$arch-linux-$ZIG_VERSION.tar.xz"
    url="https://ziglang.org/download/$ZIG_VERSION/$tarball"
    curl -fsSL "$url" -o "$CACHE_DIR/$tarball"
    echo "$(zig_shasum "$arch")  $CACHE_DIR/$tarball" | sha256sum -c - >&2
    rm -rf "$dest"
    mkdir -p "$dest"
    tar -C "$dest" --strip-components=1 -xJf "$CACHE_DIR/$tarball"
    printf '%s\n' "$dest/zig"
}

write_linker() {
    local zig="$1" target="$2" wrapper="$3"
    cat > "$wrapper" <<EOF
#!/bin/bash
# rustc passes a GNU ld erratum flag that Zig's linker does not accept.
filtered=()
for arg in "\$@"; do
    case "\$arg" in
        -Wl,--fix-cortex-a53-843419) continue ;;
    esac
    filtered+=("\$arg")
done
exec "$zig" cc -target $target "\${filtered[@]}"
EOF
    chmod 755 "$wrapper"
}

assert_static() {
    local bin="$1" arch="$2"
    local info
    info="$(file -b "$bin")"
    echo "$info"
    case "$arch" in
        x86_64)
            echo "$info" | grep -q 'x86-64'
            ;;
        aarch64)
            echo "$info" | grep -q 'ARM aarch64'
            ;;
    esac
    echo "$info" | grep -Eq 'statically linked|static-pie linked'
    if readelf -l "$bin" | grep -q 'Requesting program interpreter'; then
        echo "ERROR: $bin is dynamically linked" >&2
        exit 1
    fi
}

for cmd in curl tar xz sha256sum file readelf install; do
    command -v "$cmd" >/dev/null 2>&1 || {
        echo "ERROR: required command not found: $cmd" >&2
        exit 1
    }
done

if [ $# -ne 1 ]; then
    usage
fi

ARCH="$(normalize_arch "$1")"
case "$ARCH" in
    x86_64)
        RUST_TARGET="x86_64-unknown-linux-musl"
        ZIG_TARGET="x86_64-linux-musl"
        LINKER_ENV="CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER"
        ;;
    aarch64)
        RUST_TARGET="aarch64-unknown-linux-musl"
        ZIG_TARGET="aarch64-linux-musl"
        LINKER_ENV="CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER"
        ;;
esac

ensure_rustup
ZIG="$(ensure_zig)"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
LINKER="$WORKDIR/${ZIG_TARGET}-cc"
write_linker "$ZIG" "$ZIG_TARGET" "$LINKER"

export PATH="$HOME/.cargo/bin:$PATH"
export "$LINKER_ENV=$LINKER"
# Zig supplies musl CRT; rustc's self-contained objects would duplicate _start.
case "$ARCH" in
    x86_64)
        export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C link-self-contained=no -C link-arg=-Wl,--build-id=sha1"
        ;;
    aarch64)
        export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C link-self-contained=no -C link-arg=-Wl,--build-id=sha1"
        ;;
esac

mkdir -p "$ARTIFACT_DIR"
(
    cd "$TI_DIR"
    CARGO_TARGET_DIR="$TI_DIR/target" \
        cargo "+$RUST_TOOLCHAIN" build --release --locked --target "$RUST_TARGET"
)

BIN="$TI_DIR/target/$RUST_TARGET/release/oum-ti"
install -m755 "$BIN" "$ARTIFACT_DIR/oum-ti-$ARCH"
strip "$ARTIFACT_DIR/oum-ti-$ARCH" 2>/dev/null || true
assert_static "$ARTIFACT_DIR/oum-ti-$ARCH" "$ARCH"
ls -la "$ARTIFACT_DIR/oum-ti-$ARCH"
