#!/bin/sh
# Fetch the pinned OWASP CRS release into third_party/crs/.
#
# YingShield's rules are based on the OWASP Core Rule Set (CRS),
# Apache-2.0, https://github.com/coreruleset/coreruleset. The CRS tree
# itself is not committed to this repository; this script downloads the
# exact pinned release, verifies its SHA-256 against the digest GitHub
# publishes for the release asset, and unpacks it with its LICENSE
# preserved. Conversion/filtering tooling reads from third_party/crs/.
#
# Usage:
#   tools/crs-fetch/fetch.sh [--force]
#
# Environment:
#   CRS_DEST        destination directory (default: <repo>/third_party/crs)
#   CRS_VERIFY_GPG  set to 1 to also verify the release GPG signature
#                   against the CRS project key (requires gpg + network)
set -eu

CRS_VERSION="4.32.0"
CRS_TARBALL="coreruleset-${CRS_VERSION}-minimal.tar.gz"
CRS_URL="https://github.com/coreruleset/coreruleset/releases/download/v${CRS_VERSION}/${CRS_TARBALL}"
# SHA-256 of the release asset, cross-checked against the digest in
# GET https://api.github.com/repos/coreruleset/coreruleset/releases/tags/v4.32.0
CRS_SHA256="becbc0aee4c02ef34916127292805b6cc0fcb3f6335dbf1cfa82dbf8e0576f9c"
CRS_GPG_FINGERPRINT="36006F0E0BA167832158821138EEACA1AB8A6E72"

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "${script_dir}/../.." && pwd)
dest="${CRS_DEST:-${repo_root}/third_party/crs}"

force=0
for arg in "$@"; do
    case "$arg" in
        --force) force=1 ;;
        *) echo "fetch.sh: unknown argument: $arg" >&2; exit 2 ;;
    esac
done

if [ -e "$dest" ] && [ -n "$(ls -A "$dest" 2>/dev/null)" ] && [ "$force" -ne 1 ]; then
    echo "fetch.sh: $dest already exists and is not empty (use --force to replace)" >&2
    exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

echo "Downloading OWASP CRS ${CRS_VERSION} (minimal) ..."
curl -fsSL -o "${tmp}/${CRS_TARBALL}" "$CRS_URL"

# Checksum verification (mandatory; fail closed on mismatch).
if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "${tmp}/${CRS_TARBALL}" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 "${tmp}/${CRS_TARBALL}" | awk '{print $1}')
else
    echo "fetch.sh: need sha256sum or shasum to verify the download" >&2
    exit 1
fi
if [ "$actual" != "$CRS_SHA256" ]; then
    echo "fetch.sh: SHA-256 mismatch for ${CRS_TARBALL}" >&2
    echo "  expected: $CRS_SHA256" >&2
    echo "  actual:   $actual" >&2
    exit 1
fi
echo "SHA-256 verified: $actual"

# Optional GPG signature verification against the CRS project key.
if [ "${CRS_VERIFY_GPG:-0}" = "1" ]; then
    command -v gpg >/dev/null 2>&1 || { echo "fetch.sh: gpg not found" >&2; exit 1; }
    curl -fsSL -o "${tmp}/${CRS_TARBALL}.asc" "${CRS_URL}.asc"
    curl -fsSL -o "${tmp}/security.asc" "https://coreruleset.org/security.asc"
    export GNUPGHOME="${tmp}/gnupg"
    mkdir -p "$GNUPGHOME" && chmod 700 "$GNUPGHOME"
    gpg --batch --quiet --import "${tmp}/security.asc"
    fingerprint=$(gpg --batch --with-colons --list-keys | awk -F: '$1=="fpr"{print $10; exit}')
    if [ "$fingerprint" != "$CRS_GPG_FINGERPRINT" ]; then
        echo "fetch.sh: CRS signing key fingerprint mismatch: $fingerprint" >&2
        exit 1
    fi
    gpg --batch --verify "${tmp}/${CRS_TARBALL}.asc" "${tmp}/${CRS_TARBALL}"
    echo "GPG signature verified (key $CRS_GPG_FINGERPRINT)"
fi

# Unpack into a staging dir first so a failed extract never leaves a
# half-written tree at the destination.
mkdir -p "${tmp}/tree"
tar -xzf "${tmp}/${CRS_TARBALL}" -C "${tmp}/tree" --strip-components=1 \
    --no-same-owner --no-same-permissions

# License preservation is a hard requirement (Apache-2.0 attribution).
if [ ! -f "${tmp}/tree/LICENSE" ]; then
    echo "fetch.sh: LICENSE missing from CRS tarball; refusing to install" >&2
    exit 1
fi
if [ ! -d "${tmp}/tree/rules" ]; then
    echo "fetch.sh: rules/ missing from CRS tarball; refusing to install" >&2
    exit 1
fi

cat > "${tmp}/tree/.yingshield-provenance" <<EOF
name: OWASP Core Rule Set (CRS)
version: ${CRS_VERSION}
source: ${CRS_URL}
sha256: ${CRS_SHA256}
license: Apache-2.0 (see LICENSE in this directory)
fetched_by: tools/crs-fetch/fetch.sh
EOF

mkdir -p "$(dirname -- "$dest")"
rm -rf "$dest"
cp -R "${tmp}/tree" "$dest"

echo "OWASP CRS ${CRS_VERSION} installed at $dest"
echo "License: Apache-2.0 (preserved at $dest/LICENSE)"
