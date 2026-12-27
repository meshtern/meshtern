#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
export LC_ALL=C
src=apps/openwrt
files=$src/meshtern/files
luci=$src/luci-app-meshtern
out=$PWD/out/openwrt
version=$(sed -n 's/^PKG_VERSION:=//p' "$src/meshtern/Makefile")-$(sed -n 's/^PKG_RELEASE:=//p' "$src/meshtern/Makefile")
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
arm_arch=${OPENWRT_ARM_ARCH:-aarch64_generic}
[[ $arm_arch =~ ^aarch64_[a-z0-9_+-]+$ ]] || { echo "Invalid OpenWrt ARM64 package architecture" >&2; exit 2; }
po2lmo=${PO2LMO:-po2lmo}
command -v "$po2lmo" >/dev/null || { echo "Set PO2LMO to LuCI's po2lmo" >&2; exit 1; }

archive() {
    tar --format=gnu --sort=name --mtime="@${SOURCE_DATE_EPOCH:-0}" --numeric-owner --owner=0 --group=0 -czf "$@"
}

package() {
    local name=$1 arch=$2 depends=$3 desc=$4
    local ipk=$out/${name}_${version}_${arch}.ipk
    local stage=$work/$name-$arch
    mkdir -p "$stage/control"
    printf '2.0\n' > "$stage/debian-binary"
    cat > "$stage/control/control" <<EOF
Package: $name
Version: $version
Architecture: $arch
Depends: $depends
Section: net
Priority: optional
Maintainer: MeshTern
Installed-Size: $(du -sb "$stage/data" | cut -f1)
Description: $desc
EOF
    archive "$stage/control.tar.gz" -C "$stage/control" .
    archive "$stage/data.tar.gz" -C "$stage/data" .
    archive "$ipk" -C "$stage" ./debian-binary ./control.tar.gz ./data.tar.gz
    tar -xOzf "$ipk" ./debian-binary | grep -qx '2.0'
    tar -xOzf "$ipk" ./control.tar.gz | tar -xOzf - ./control | grep -Fx "Package: $name"
    tar -xOzf "$ipk" ./data.tar.gz | tar -tzf - >/dev/null
    stat -c '%n %s bytes' "$ipk"
}

for cpu in x86_64 aarch64; do
    arch=$cpu
    machine='Advanced Micro Devices X86-64'
    if [[ $cpu == aarch64 ]]; then
        arch=$arm_arch
        machine=AArch64
    fi
    target=$cpu-unknown-linux-musl
    sdk=OPENWRT_${cpu^^}_SDK
    if [[ -n ${!sdk:-} ]]; then
        export STAGING_DIR="${!sdk}/staging_dir"
        compiler=("$STAGING_DIR"/toolchain-"$cpu"*/bin/"$cpu"-openwrt-linux-musl-gcc)
        if [[ ${#compiler[@]} -ne 1 || ! -x ${compiler[0]} ]]; then
            echo "Expected one $cpu musl toolchain in $STAGING_DIR" >&2
            exit 1
        fi
        key=${target//-/_}
        export "CC_$key=${compiler[0]}" "AR_$key=${compiler[0]%gcc}ar" "CARGO_TARGET_${key^^}_LINKER=${compiler[0]}"
    fi
    bash tools/cargo.sh build --locked -p meshtern --bin meshtern-agent --no-default-features \
        --features engine --profile release-lite --target "$target"
    binary=${CARGO_TARGET_DIR:-target}/$target/release-lite/meshtern-agent
    readelf -h "$binary" | grep -F "$machine" >/dev/null
    if readelf -d "$binary" | grep -F '(NEEDED)'; then
        echo "Expected a static musl agent" >&2
        exit 1
    fi
    stage=$work/meshtern-agent-$arch
    data=$stage/data
    install -Dm755 "$binary" "$data/usr/bin/meshtern-agent"
    install -Dm755 "$files/meshtern-enroll.sh" "$data/usr/bin/meshtern-enroll"
    install -Dm644 "$files/meshtern-common.sh" "$data/usr/lib/meshtern/config.sh"
    install -Dm755 "$files/meshtern.init" "$data/etc/init.d/meshtern"
    install -Dm600 "$files/meshtern.config" "$data/etc/config/meshtern"
    for chain in forward srcnat; do
        install -Dm644 "$files/meshtern-$chain.nft" "$data/usr/share/nftables.d/chain-pre/$chain/meshtern.nft"
    done
    bash tools/edge-licenses.sh "$data/usr/share/licenses/meshtern"
    mkdir -p "$stage/control"
    echo /etc/config/meshtern > "$stage/control/conffiles"
    cat > "$stage/control/postinst" <<'SH'
#!/bin/sh
[ -z "$IPKG_INSTROOT" ] || exit 0
/etc/init.d/meshtern enable
/etc/init.d/meshtern start
SH
    cat > "$stage/control/prerm" <<'SH'
#!/bin/sh
[ -z "$IPKG_INSTROOT" ] || exit 0
/etc/init.d/meshtern stop
/etc/init.d/meshtern disable
SH
    chmod 755 "$stage/control/postinst" "$stage/control/prerm"
    package meshtern-agent "$arch" 'kmod-tun, ca-bundle, ip-full, nftables-json, firewall4' 'MeshTern edge agent'
done

stage=$work/luci-app-meshtern-all
data=$stage/data
mkdir -p "$stage/control" "$data/www" "$data/usr/lib/lua/luci/i18n"
cp -R "$luci"/root/. "$data/"
cp -R "$luci"/htdocs/. "$data/www/"
find "$data" -type d -exec chmod 755 {} +
find "$data" -type f -exec chmod 644 {} +
chmod 755 "$data/usr/libexec/rpcd/meshtern"
"$po2lmo" "$luci/po/zh_Hans/meshtern.po" "$data/usr/lib/lua/luci/i18n/meshtern.zh-cn.lmo"
cat > "$stage/control/postinst" <<'SH'
#!/bin/sh
[ -z "$IPKG_INSTROOT" ] || exit 0
rm -f /tmp/luci-indexcache*
/etc/init.d/rpcd reload
SH
chmod 755 "$stage/control/postinst"
package luci-app-meshtern all 'meshtern-agent, luci-base, rpcd, jsonfilter, openssl-util' 'LuCI support for MeshTern'
