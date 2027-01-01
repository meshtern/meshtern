#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
export LC_ALL=C
src=apps/openwrt
files=$src/meshtern/files
luci=$src/luci-app-meshtern
out=$PWD/out/openwrt
pkg_version=$(sed -n 's/^PKG_VERSION:=//p' "$src/meshtern/Makefile")
pkg_release=$(sed -n 's/^PKG_RELEASE:=//p' "$src/meshtern/Makefile")
version=$pkg_version-$pkg_release
# opkg sorts 0.1.2-rc.1-1 above 0.1.2-1. Keep the release filenames and APK versions unchanged.
ipk_version=$version
if [[ $pkg_version != *-* ]]; then
    ipk_version=$pkg_version-stable-$pkg_release
fi
apk_version=$(printf '%s' "$pkg_version" | sed -E 's/-(alpha|beta|rc)\.([0-9]+)$/_\1\2/')-r$pkg_release
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
read -r -a arm_archs <<< "${OPENWRT_ARM_ARCHS:-${OPENWRT_ARM_ARCH:-aarch64_generic aarch64_cortex-a53}}"
(( ${#arm_archs[@]} )) || { echo "Missing OpenWrt ARM64 package architecture" >&2; exit 2; }
for arch in "${arm_archs[@]}"; do
    [[ $arch =~ ^aarch64_[a-z0-9_+-]+$ ]] || { echo "Invalid OpenWrt ARM64 package architecture" >&2; exit 2; }
done
po2lmo=${PO2LMO:-po2lmo}
command -v "$po2lmo" >/dev/null || { echo "Set PO2LMO to LuCI's po2lmo" >&2; exit 1; }
apk_bin=${APK-apk}
if ! apk_host=$("$apk_bin" --version 2>/dev/null) || [[ $apk_host != 'apk-tools 3.'* ]]; then
    if [[ -v APK || ${REQUIRE_APK:-0} == 1 ]]; then
        echo "Set APK to an apk-tools 3.x binary with mkpkg support" >&2
        exit 1
    fi
    apk_bin=
fi
if [[ -n $apk_bin ]]; then
    for tool in fakeroot jq; do
        command -v "$tool" >/dev/null || { echo "Install $tool for OpenWrt APK packaging" >&2; exit 1; }
    done
fi

archive() {
    tar --format=gnu --sort=name --mtime="@${SOURCE_DATE_EPOCH:-0}" --numeric-owner --owner=0 --group=0 -czf "$@"
}

verify_apk() {
    local stage=$1 apk_file=$2 name=$3 apk_arch=$4 depends=$5
    local verify_root=$stage/verify path
    local expected=(usr/bin/meshtern-agent etc/config/meshtern
        usr/share/nftables.d/ruleset-pre/meshtern.nft usr/share/nftables.d/chain-post/input/meshtern.nft
        usr/share/nftables.d/chain-post/input_wan/meshtern.nft)
    if [[ $name == luci-app-meshtern ]]; then
        expected=(usr/lib/lua/luci/i18n/meshtern.zh-cn.lmo)
    fi
    "$apk_bin" adbdump --format json "$apk_file" |
        jq -e --arg name "$name" --arg version "$apk_version" --arg arch "$apk_arch" --arg depends "$depends" --args '
            .info.name == $name and .info.version == $version and .info.arch == $arch and
            (.info.depends | sort) == ($depends | split(" ") | sort) and
            ($ARGS.positional - [.paths[] | .name as $dir | .files[]? | $dir + "/" + .name] == [])
        ' "${expected[@]}" >/dev/null || { echo "Invalid APK metadata or payload: $apk_file" >&2; exit 1; }

    # apk add has no --nodeps. Supply the router dependencies only inside the offline test root.
    mkdir "$verify_root"
    "$apk_bin" mkpkg --info name:openwrt-deps --info version:1 --info arch:noarch \
        --info "provides:$depends" --output "$stage/deps.apk"
    "$apk_bin" add --allow-untrusted --initdb --usermode --root "$verify_root" --arch "$apk_arch" \
        --no-scripts --no-network --force-missing-repositories "$stage/deps.apk" "$apk_file"
    find "$stage/apk" -type f,l -printf '%P\n' | while IFS= read -r path; do
        diff --no-dereference "$stage/apk/$path" "$verify_root/$path"
    done
}

package_apk() {
    local stage=$1 name=$2 apk_arch=$3 depends=${4//,/} desc=$5
    local license=AGPL-3.0-only data=$stage/apk control=$stage/control
    local meta=$data/lib/apk/packages/$name path checksum
    if [[ $apk_arch == all ]]; then
        apk_arch=noarch
    fi
    local apk_file=$out/${name}_${apk_version}_${apk_arch}.apk
    cp -a "$stage/data" "$data"
    mkdir -p "$data/lib/apk/packages"
    find "$stage/data" -type f,l -printf '/%P\n' | sort > "$meta.list"
    if [[ -f $control/conffiles ]]; then
        cp "$control/conffiles" "$meta.conffiles"
        while IFS= read -r path; do
            checksum=$(sha256sum "$data$path")
            printf '%s %s\n' "$path" "${checksum%% *}"
        done < "$meta.conffiles" > "$meta.conffiles_static"
    fi
    sed '1a export PKG_UPGRADE=1' "$control/postinst" > "$stage/post-upgrade"
    local scripts=(--script "post-install:$control/postinst" --script "post-upgrade:$stage/post-upgrade")
    if [[ -f $control/prerm ]]; then
        scripts+=(--script "pre-deinstall:$control/prerm")
    fi
    if [[ $name == meshtern-agent ]]; then
        license+=' AND LGPL-3.0-only'
    fi
    SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0} fakeroot "$apk_bin" mkpkg \
        --info "name:$name" --info "version:$apk_version" --info "description:$desc" \
        --info "arch:$apk_arch" --info "license:$license" --info "url:https://github.com/meshtern/meshtern" \
        --info "maintainer:MeshTern" --info "depends:$depends" "${scripts[@]}" \
        --files "$data" --output "$apk_file"
    verify_apk "$stage" "$apk_file" "$name" "$apk_arch" "$depends"
    stat -c '%n %s bytes' "$apk_file"
}

package() {
    local name=$1 arch=$2 depends=$3 desc=$4
    local ipk=$out/${name}_${version}_${arch}.ipk
    local stage=$work/$name-$arch
    mkdir -p "$stage/control"
    printf '2.0\n' > "$stage/debian-binary"
    cat > "$stage/control/control" <<EOF
Package: $name
Version: $ipk_version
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
    tar -xOzf "$ipk" ./control.tar.gz | tar -xOzf - ./control | cmp - "$stage/control/control"
    tar -xOzf "$ipk" ./data.tar.gz | tar -tzf - >/dev/null
    stat -c '%n %s bytes' "$ipk"
    if [[ -n $apk_bin ]]; then
        package_apk "$stage" "$name" "$arch" "$depends" "$desc"
    fi
}

package_agent() {
    local binary=$1 arch=$2 stage data chain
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
    install -Dm644 "$files/meshtern-sets.nft" "$data/usr/share/nftables.d/ruleset-pre/meshtern.nft"
    install -Dm644 "$files/meshtern-input.nft" "$data/usr/share/nftables.d/chain-post/input/meshtern.nft"
    install -Dm644 "$files/meshtern-wan.nft" "$data/usr/share/nftables.d/chain-post/input_wan/meshtern.nft"
    bash tools/edge-licenses.sh "$data/usr/share/licenses/meshtern"
    mkdir -p "$stage/control"
    echo /etc/config/meshtern > "$stage/control/conffiles"
    cat > "$stage/control/preinst" <<'SH'
#!/bin/sh
[ -z "$IPKG_INSTROOT" ] && [ "${PKG_UPGRADE:-}" = 1 ] || exit 0
# The legacy IPK prerm unconditionally removed both boot links before preinst.
if grep -Fqx '/etc/init.d/meshtern disable' /usr/lib/opkg/info/meshtern-agent.prerm 2>/dev/null &&
    [ "$(uci -q get meshtern.main.enabled)" = 1 ]; then
    /etc/init.d/meshtern enable
fi
SH
    cat > "$stage/control/postinst" <<'SH'
#!/bin/sh
[ -z "$IPKG_INSTROOT" ] || exit 0
if [ "${PKG_UPGRADE:-}" = 1 ]; then
    /etc/init.d/meshtern enabled || exit 0
    exec /etc/init.d/meshtern restart
fi
/etc/init.d/meshtern enable && /etc/init.d/meshtern start
SH
    cat > "$stage/control/prerm" <<'SH'
#!/bin/sh
[ -z "$IPKG_INSTROOT" ] || exit 0
/etc/init.d/meshtern stop
if [ "${PKG_UPGRADE:-}" != 1 ]; then
    /etc/init.d/meshtern disable
fi
SH
    chmod 755 "$stage/control/preinst" "$stage/control/postinst" "$stage/control/prerm"
    package meshtern-agent "$arch" 'kmod-tun, ca-bundle, ip-full, ss, kmod-inet-diag, nftables-json, firewall4' 'MeshTern edge agent'
}

for cpu in x86_64 aarch64; do
    archs=("$cpu")
    machine='Advanced Micro Devices X86-64'
    if [[ $cpu == aarch64 ]]; then
        archs=("${arm_archs[@]}")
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
    for arch in "${archs[@]}"; do
        package_agent "$binary" "$arch"
    done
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
