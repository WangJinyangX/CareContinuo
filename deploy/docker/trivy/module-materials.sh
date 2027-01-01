#!/bin/sh
# Collect the exact regular Go module metadata/source files in one selected cache.
# The caller is responsible for the isolated cache identity and later semantic checks.
module_materials() (
    set -eu
    [ "$#" -eq 1 ]
    cd "$1/cache/download"
    material_list=$(mktemp "${TMPDIR:-/tmp}/carecontinuo-trivy-materials.XXXXXXXX")
    sorted_list="$material_list.sorted"
    trap 'rm -f -- "$material_list" "$sorted_list"' EXIT
    trap 'exit 1' HUP INT TERM
    # A find failure must be visible; a successful sort/while must not hide it.
    find . -type f -path '*/@v/*' \( -name '*.mod' -o -name '*.info' -o -name '*.zip' \) -print > "$material_list"
    [ -s "$material_list" ] || { printf '%s\n' 'Empty actual public module material inventory' >&2; exit 1; }
    LC_ALL=C sort "$material_list" > "$sorted_list"
    while IFS= read -r item; do
        [ -f "$item" ] && [ ! -L "$item" ] || exit 1
        digest_line=$(sha256sum "$item")
        digest=${digest_line%% *}
        [ "${#digest}" -eq 64 ]
        case "$digest" in *[!0-9a-f]*|'') exit 1;; esac
        printf '%s  %s\n' "$digest" "$item"
    done < "$sorted_list"
)
