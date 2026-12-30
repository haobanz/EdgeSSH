#!/bin/sh
# Run in this directory with a wasm32-wasip1 Rust standard library and Clang.
set -eu
export CC_wasm32_wasip1="${CC_wasm32_wasip1:-clang}"
if command -v llvm-ar >/dev/null 2>&1; then
  export AR_wasm32_wasip1="${AR_wasm32_wasip1:-llvm-ar}"
else
  export AR_wasm32_wasip1="${AR_wasm32_wasip1:-ar}"
fi
# Keep build-machine paths out of the Wasm module.
sep=$(printf '\037')
flags="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo${sep}--remap-path-prefix=$PWD=/rdp-tls"
if test -n "${RDP_SYSROOT:-}"; then
  flags="${flags}${sep}--sysroot=$RDP_SYSROOT"
fi
export CARGO_ENCODED_RUSTFLAGS="$flags"
export CARGO_TARGET_DIR="$PWD/target"
# Apple's ar may omit the wasm symbol table. Pass the objects to lld directly.
if test "$(uname -s)" = Darwin && test "$AR_wasm32_wasip1" = ar; then
  mkdir -p "$CARGO_TARGET_DIR"
  cargo build --locked --release --target wasm32-wasip1 -p ring --message-format=json-render-diagnostics "$@" > "$CARGO_TARGET_DIR/ring.json"
  ring_out=$(python3 -c '
import json, sys
for line in sys.stdin:
    event = json.loads(line)
    if event["reason"] == "build-script-executed" and "#ring@" in event["package_id"]:
        print(event["out_dir"])
        break
else:
    sys.exit("ring build output missing")
' < "$CARGO_TARGET_DIR/ring.json")
  set -- "$@" --
  for obj in "$ring_out"/*.o; do
    case "$obj" in *-constant_time_test.o) continue;; esac
    set -- "$@" -C "link-arg=$obj"
  done
fi
cargo rustc --locked --release --target wasm32-wasip1 -p edgessh-rdp-tls "$@"
mkdir -p ../frontend/public/rdp
cp "$CARGO_TARGET_DIR/wasm32-wasip1/release/edgessh_rdp_tls.wasm" ../frontend/public/rdp/tls.wasm
chmod 644 ../frontend/public/rdp/tls.wasm
