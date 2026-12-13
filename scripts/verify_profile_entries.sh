#!/usr/bin/env bash
# Verify each callable independently. Preserve any existing package build outputs.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cellc=$(command -v "${CELLC:-cellc}")
[[ "$cellc" = /* ]] || cellc="$PWD/$cellc"
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
work=$(cd "$work" && pwd)

entries() {
    jq -er '(.actions[] | ["action", .name]), (.locks[] | ["lock", .name]) | @tsv' "$1"
}

verify_entry() {
    local source=$1 kind=$2 name=$3 mode=$4 artifact
    local flags=(--target riscv64-elf --target-profile ckb "--entry-$kind" "$name")
    if [[ "$mode" = package ]]; then
        "$cellc" build --frozen "${flags[@]}" --artifact-assurance independent --json > selected.json
        artifact=$(jq -er 'select(.dependency_lock_mode == "frozen") | .artifact' selected.json)
    else
        artifact=selected.elf
        "$cellc" "$source" "${flags[@]}" --artifact-assurance independent -o "$artifact"
    fi
    entries "$artifact.meta.json" > selected.tsv
    printf '%s\t%s\n' "$kind" "$name" | diff -u - selected.tsv
    "$cellc" verify-artifact "$artifact" --artifact-assurance independent
    "$cellc" "$source" "${flags[@]}" --artifact-assurance compiled -o control.elf
    cmp "$artifact" control.elf
    printf '%s\t%s\t%s\t%s\n' "$profile" "$source" "$kind" "$name" >> "$work/verified.tsv"
}

for manifest in "$root"/*/Cell.toml; do
    package=$(dirname "$manifest")
    profile=$(basename "$package")
    mkdir "$work/$profile"
    cp -R "$package"/{Cell.toml,Cell.lock,src} "$work/$profile/"
    cd "$work/$profile"
    "$cellc" check --frozen --target-profile ckb
    "$cellc" build --frozen --target riscv64-asm --target-profile ckb --json > package.json
    metadata=$(jq -er 'select(.dependency_lock_mode == "frozen") | .metadata' package.json)
    stem=$(basename "$metadata" .s.meta.json)
    entries "$metadata" > package.tsv
    while IFS=$'\t' read -r kind name; do
        verify_entry "src/$stem.cell" "$kind" "$name" package
    done < package.tsv
done

# Additional source roots outside the package entry modules.
while read -r profile source kind name; do
    cd "$work/$profile"
    verify_entry "src/$source.cell" "$kind" "$name" standalone
done <<'ENTRIES'
agreement-profile-v0 nova_agreement_lifecycle_type action nova_agreement_lifecycle
fungible-xudt-profile-v0 nova_fungible_xudt_lifecycle_type action nova_fungible_xudt_lifecycle
rwa-receipt-profile-v0 nova_rwa_receipt_lifecycle_type action nova_rwa_receipt_lifecycle
v0-mvp-skeleton nova_state_lifecycle_type action novaseal_lifecycle
v0-mvp-skeleton nova_btc_authority_lock lock btc_authority
ENTRIES

LC_ALL=C sort "$work/verified.tsv" > "$work/actual.tsv"
diff -u "$root/scripts/profile_entries.tsv" "$work/actual.tsv"
cat "$work/actual.tsv"
printf 'Verified %d entries with identical compiled controls.\n' "$(wc -l < "$work/actual.tsv")"
