#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."

ndk=${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to the NDK directory}
toolchain=$ndk/toolchains/llvm/prebuilt
target_dir=${CARGO_TARGET_DIR:-target}
wrapper=$(mktemp)
trap 'rm -f "$wrapper"' EXIT
if (( $# == 0 )); then set -- arm64-v8a; fi

for abi in "$@"; do
    case "$abi" in
        arm64-v8a) target=aarch64-linux-android ;;
        x86_64) target=x86_64-linux-android ;;
        *) echo "Unsupported ABI: $abi" >&2; exit 2 ;;
    esac
    key=${target//-/_}
    if [[ -d $toolchain/linux-x86_64 ]]; then
        bin=$toolchain/linux-x86_64/bin
        cc=$bin/${target}26-clang
        ar=$bin/llvm-ar
    elif [[ -d $toolchain/windows-x86_64 ]]; then
        # WSL can use the Windows NDK headers and runtimes with matching Linux LLVM.
        export NDK_SYSROOT=$toolchain/windows-x86_64/sysroot
        NDK_CLANG_DIR=$toolchain/windows-x86_64/lib/clang/$(clang -dumpversion | cut -d. -f1)
        export NDK_CLANG_DIR
        test -d "$NDK_CLANG_DIR" || { echo "Install the NDK's matching LLVM major" >&2; exit 1; }
        export NDK_TARGET=${target}26
        cc=$wrapper
        cat > "$cc" <<'CLANG'
#!/bin/sh
exec clang --target="$NDK_TARGET" --sysroot="$NDK_SYSROOT" -resource-dir="$NDK_CLANG_DIR" -fuse-ld=lld -Qunused-arguments "$@"
CLANG
        chmod 755 "$cc"
        ar=llvm-ar
    else
        echo "Expected an Android NDK for Linux or Windows" >&2
        exit 1
    fi
    export "CC_$key=$cc" "AR_$key=$ar" "CARGO_TARGET_${key^^}_LINKER=$cc"
    bash tools/cargo.sh rustc --locked -p meshtern-android --lib --profile release-lite \
        --target "$target" -- -C link-arg=-Wl,-z,max-page-size=16384
    install -Dm755 "$target_dir/$target/release-lite/libmeshtern_android.so" \
        "out/android/jniLibs/$abi/libmeshtern_android.so"
done
bash tools/edge-licenses.sh "$PWD/out/android/assets/licenses"
