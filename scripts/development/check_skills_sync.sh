#!/usr/bin/env bash
# Fail when the Auto-invoke tables in AGENTS.md are out of sync with skill metadata.
#
# Runs the skill sync script, then compares each AGENTS.md Auto-invoke section
# against its committed (HEAD) version. Comparison ignores table alignment so a
# Prettier-only reformat (expected for ui/AGENTS.md) does not fail the check.
#
# Usage: bash scripts/development/check_skills_sync.sh   (from anywhere inside the repo)

set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# Extract the Auto-invoke section: from the heading to the next --- or ## line.
# Mirrors the section boundaries used by skills/skill-sync/assets/sync.sh.
extract_section() {
    awk '
        /^###? Auto-invoke Skills/ { in_section = 1 }
        in_section && !/^###? Auto-invoke Skills/ && (/^---$/ || /^## /) { exit }
        in_section { print }
    ' "$1"
}

# Normalize a section for comparison: strip CR, collapse table cell padding,
# and reduce table separator rows to a canonical form (their dash count is
# Prettier-managed and carries no content).
normalize_section() {
    sed -E \
        -e 's/\r$//' \
        -e 's/[[:space:]]*\|[[:space:]]*/|/g' \
        -e 's/^\|[-:| ]*\|$/|-|/'
}

bash skills/skill-sync/assets/sync.sh

status=0
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

for agents_file in AGENTS.md ui/AGENTS.md api/AGENTS.md prowler/AGENTS.md mcp_server/AGENTS.md; do
    [ -f "$agents_file" ] || continue

    if ! git show "HEAD:$agents_file" > "$tmpdir/base_raw.md" 2>/dev/null; then
        : > "$tmpdir/base_raw.md"
    fi

    extract_section "$tmpdir/base_raw.md" | normalize_section > "$tmpdir/base_section.md"
    extract_section "$agents_file" | normalize_section > "$tmpdir/current_section.md"

    if ! diff -u "$tmpdir/base_section.md" "$tmpdir/current_section.md" > "$tmpdir/section.diff"; then
        echo "::error title=Skills sync::$agents_file Auto-invoke table is out of sync with skills metadata."
        echo "Run './skills/skill-sync/assets/sync.sh' locally and commit the updated AGENTS.md files."
        cat "$tmpdir/section.diff"
        status=1
    fi
done

if [ "$status" -eq 0 ]; then
    echo "AGENTS.md Auto-invoke tables are in sync with skills metadata."
fi

exit "$status"
