#!/bin/sh
# Regenerates third_party/grant: a copy of the license engine
# (github.com/anchore/grant) without its blank import of modernc.org/sqlite.
#
# Why: grant's library package registers the "sqlite" database/sql driver
# from modernc.org/sqlite, and the vulnerability engine (grype) registers a
# driver of the same name from github.com/glebarez/go-sqlite. Linking both
# into one binary panics at start-up. ubuntu-sbom does not read RPM
# databases, which is what that import exists for.
#
# Delete third_party/grant and the replace directive in go.mod once grant
# moves the import out of its library package.
set -eu
VERSION="${1:-v0.8.0}"
cd "$(dirname "$0")/.."
SRC="$(go mod download -json "github.com/anchore/grant@${VERSION}" | sed -n 's/^\t"Dir": "\(.*\)",$/\1/p')"
rm -rf third_party/grant
mkdir -p third_party/grant
cp "$SRC/go.mod" "$SRC/go.sum" "$SRC/LICENSE" third_party/grant/
(cd "$SRC" && find grant internal event -name '*.go' ! -name '*_test.go') | while read -r f; do
	mkdir -p "third_party/grant/$(dirname "$f")"
	cp "$SRC/$f" "third_party/grant/$f"
done
(cd "$SRC" && find internal -path '*/testdata' -prune -o -type f ! -name '*.go' -print) | while read -r f; do
	mkdir -p "third_party/grant/$(dirname "$f")"
	cp "$SRC/$f" "third_party/grant/$f"
done
chmod -R u+w third_party/grant
sed -i '/_ "modernc.org\/sqlite"/d' third_party/grant/grant/case.go
echo "grant ${VERSION} copied to third_party/grant (sqlite driver import removed)"
