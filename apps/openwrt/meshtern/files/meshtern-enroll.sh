#!/bin/sh
set +x
umask 077
key=${MESHTERN_ENROLLMENT_KEY-}
unset MESHTERN_ENROLLMENT_KEY
if [ -z "$key" ]; then
	IFS= read -r key || exit 1
fi
case "$key" in *[!A-Za-z0-9_-]*) exit 1 ;; esac
[ "${#key}" -eq 43 ] || exit 1
. /usr/lib/meshtern/config.sh
if ! meshtern_load || [ ! -r "$ca_file" ]; then
	echo "Check the MeshTern configuration and CA file" >&2
	exit 1
fi
name=$(uci -q get 'system.@system[0].hostname') || name=OpenWrt
case "$name" in ''|-*|*[!a-zA-Z0-9._-]*) exit 1 ;; esac
export MESHTERN_ENROLLMENT_KEY="$key"
exec /usr/bin/meshtern-agent --home "$home" enroll --name "$name" \
	--server "$server_url" --grpc "$grpc_url" --ca "$ca_file"
