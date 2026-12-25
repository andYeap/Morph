#!/usr/bin/env bash
# Seluruh verifikasi repo dalam satu perintah: aturan teks, alat saksi, tes Cargo, tes Gradle.
# --text-only hanya menjalankan aturan teks.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

fail=0
forbid() { # forbid <pesan> <regex> <pathspec...>
    local label=$1 regex=$2 status=0
    shift 2
    git grep -nI --untracked -P "$regex" -- "$@" || status=$?
    case $status in
        0) echo "check: $label" >&2; fail=1 ;;
        1) ;;
        *) echo "check: git grep gagal ($status)" >&2; exit "$status" ;;
    esac
}

self=':!scripts/check.sh'
forbid "em-dash atau en-dash tidak dipakai" '(*UTF8)\x{2013}|\x{2014}' . ':!LICENSE' ':!gradlew' ':!gradlew.bat'
forbid "kata sambung 'di mana' tidak dipakai" '(?i)\bdi[ ]mana\b' . "$self"
forbid "path home pribadi tidak boleh ada di kode" '/home/[a-z]|/Users/[A-Za-z]' '*.kt' '*.kts' '*.rs' '*.sh' "$self"
[ "$fail" -eq 0 ] || exit 1

[ "${1:-}" = "--text-only" ] && exit 0

for tool in cargo cargo-auditable clang ld.lld; do
    command -v "$tool" >/dev/null || { echo "check: $tool tidak ada di PATH" >&2; exit 1; }
done

cargo test --manifest-path morph-native/Cargo.toml --locked
./gradlew test --offline
