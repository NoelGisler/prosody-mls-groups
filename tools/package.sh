#!/bin/sh
# package.sh <folder with amd64/xmpp_mls.so and arm64/xmpp_mls.so> <license file> <output>
# The same input always gives the same archive.
set -eu
libraries=$(realpath "$1") licenses=$(realpath "$2") output=$(realpath -m "$3")
cd "$(dirname "$0")/.."
tree=$(mktemp -d)
trap 'rm -r "$tree"' EXIT
for arch in amd64 arm64; do
	install -Dm755 "$libraries/$arch/xmpp_mls.so" "$tree/$arch/lib/lua/5.4/xmpp_mls.so"
done
mkdir -p "$tree/common/share/prosody-mls-groups"
cp -r modules/. "$tree/common/share/prosody-mls-groups/"
install -Dm644 README.md "$tree/common/share/doc/prosody-mls-groups/README.md"
install -Dm644 "$licenses" "$tree/common/share/doc/prosody-mls-groups/THIRD-PARTY-LICENSES.txt"
chmod -R u=rwX,go=rX "$tree"
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C "$tree" -cf - amd64 arm64 common | gzip -n9 > "$output"
