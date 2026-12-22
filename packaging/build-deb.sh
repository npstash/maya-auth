#!/usr/bin/env bash
# Build the Debian package maya-creds_<VERSION>_all.deb. Needs no root.
#   packaging/build-deb.sh [OUT_DIR]    default OUT_DIR: dist/ of the repository
# The bash completion comes from argcomplete. The script takes the Python of $PYTHON,
# else .venv/bin/python of the repository (run.sh makes it), else python3.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(dirname "$here")"
package=maya-creds
out="${1:-$root/dist}"

version="$(tr -d '[:space:]' < "$here/VERSION")"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "error: $here/VERSION must hold one version X.Y.Z, not '$version'" >&2
    exit 1
fi

python="${PYTHON:-}"
if [[ -z "$python" ]]; then
    if [[ -x "$root/.venv/bin/python" ]]; then python="$root/.venv/bin/python"; else python=python3; fi
fi
if ! completion="$("$python" -c 'import argcomplete; print(argcomplete.shellcode(["creds"], shell="bash"))')"; then
    echo "error: $python has no argcomplete; run run.sh --help to make .venv/, or set PYTHON" >&2
    exit 1
fi

umask 022
stage="$root/.local_assets/deb/${package}_${version}_all"
rm -rf "$stage"
mkdir -p "$stage/DEBIAN" "$stage/opt/$package/src" "$stage/usr/bin" "$stage/usr/share/bash-completion/completions"

# The CLI with its templates, also the hidden files. No bytecode.
cp -R "$root/src/maya_creds_cli" "$stage/opt/$package/src/"
find "$stage/opt/$package/src" -depth \( -name __pycache__ -o -name '*.py[co]' \) -exec rm -rf {} +

sed "s/@VERSION@/$version/g" "$here/requirements.txt.in" > "$stage/opt/$package/requirements.txt"
cp "$here/creds" "$stage/usr/bin/creds"
printf '%s\n' "$completion" > "$stage/usr/share/bash-completion/completions/creds"
cp "$here/postinst" "$here/postrm" "$stage/DEBIAN/"

# The owner root comes from --root-owner-group. Only the owner can write. Keep the execute bits of the sources.
find "$stage" -type d -exec chmod 755 {} +
find "$stage" -type f -perm /111 -exec chmod 755 {} +
find "$stage" -type f ! -perm /111 -exec chmod 644 {} +
chmod 755 "$stage/usr/bin/creds" "$stage/DEBIAN/postinst" "$stage/DEBIAN/postrm"

size="$(du -sk --exclude=DEBIAN "$stage" | cut -f 1)"
sed -e "s/@VERSION@/$version/g" -e "s/@INSTALLED_SIZE@/$size/g" "$here/control.in" > "$stage/DEBIAN/control"

mkdir -p "$out"
dpkg-deb --root-owner-group --build "$stage" "$out/${package}_${version}_all.deb"
