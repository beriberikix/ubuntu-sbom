#!/bin/sh
# Installs an ubuntu-sbom release binary and verifies its checksum.
# Usage: install.sh [VERSION|latest] [DEST_DIR]
set -eu
VERSION="${1:-latest}"
DEST="${2:-/usr/local/bin}"
REPO="${UBUNTU_SBOM_REPO:-beriberikix/ubuntu-sbom}"

case "$(uname -m)" in
	x86_64) ARCH=amd64 ;;
	aarch64 | arm64) ARCH=arm64 ;;
	armv7l) ARCH=armhf ;;
	riscv64) ARCH=riscv64 ;;
	s390x) ARCH=s390x ;;
	ppc64le) ARCH=ppc64el ;;
	*) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac

if [ "$VERSION" = "latest" ]; then
	URL="https://github.com/$REPO/releases/latest/download"
else
	URL="https://github.com/$REPO/releases/download/$VERSION"
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
ASSET="ubuntu-sbom_linux_${ARCH}.tar.gz"
curl -fsSL --retry 3 -o "$TMP/$ASSET" "$URL/$ASSET"
curl -fsSL --retry 3 -o "$TMP/checksums.txt" "$URL/checksums.txt"
(cd "$TMP" && grep " $ASSET\$" checksums.txt | sha256sum -c - >/dev/null) || {
	echo "checksum verification failed for $ASSET" >&2
	exit 1
}
mkdir -p "$DEST"
tar -xzf "$TMP/$ASSET" -C "$TMP"
install -m 0755 "$TMP/ubuntu-sbom" "$DEST/ubuntu-sbom"
"$DEST/ubuntu-sbom" version
