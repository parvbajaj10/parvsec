#!/usr/bin/env bash
# install-external-skills.sh - fetch the external CTF knowledge base.
#
# parvsec's ctf lane routes to the ctf-skills corpus (MIT, ljagiello/ctf-skills)
# rather than vendoring 117 files into this plugin. This script clones or
# updates it into the plugin's data directory.
#
# No API key is involved: these are markdown skill files consumed by the agent
# in-session.
#
# Usage: install-external-skills.sh [--update] [--dir <path>]

set -euo pipefail

REPO="https://github.com/ljagiello/ctf-skills.git"
DEST="${PARVSEC_EXTERNAL_SKILLS_DIR:-${CLAUDE_PLUGIN_DATA:-$HOME/.parvsec}/external-skills}"
UPDATE=0

while [ $# -gt 0 ]; do
  case "$1" in
    --update) UPDATE=1; shift ;;
    --dir)    [ $# -ge 2 ] || { echo "--dir requires a value" >&2; exit 2; }
              DEST="$2"; shift 2 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

TARGET="$DEST/ctf-skills"
mkdir -p "$DEST"

if [ -d "$TARGET/.git" ]; then
  if [ "$UPDATE" -eq 1 ]; then
    echo "updating $TARGET"
    git -C "$TARGET" pull --ff-only
  else
    echo "already present: $TARGET (pass --update to refresh)"
  fi
else
  echo "cloning ctf-skills into $TARGET"
  git clone --depth 1 "$REPO" "$TARGET"
fi

# Count the category directories at depth 1, then the .md files inside only
# those. A plain `-path '*/ctf-*/*'` glob over-matches, because $TARGET is
# itself named ctf-skills, so every file in the repo has a ctf-* path segment.
COUNT=0
FILES=0
for cat in "$TARGET"/ctf-*; do
  [ -d "$cat" ] || continue
  COUNT=$((COUNT + 1))
  n=$(find "$cat" -type f -name '*.md' 2>/dev/null | wc -l | tr -d ' ' || true)
  FILES=$((FILES + ${n:-0}))
done
SHA=$(git -C "$TARGET" rev-parse --short HEAD 2>/dev/null || echo unknown)
mkdir -p "$DEST"

cat > "$TARGET/../.installed.json" <<JSON
{
  "source": "$REPO",
  "license": "MIT",
  "path": "$TARGET",
  "commit": "$SHA",
  "skill_packages": $COUNT,
  "reference_files": $FILES
}
JSON

echo "ok: $COUNT skill packages, $FILES reference files at commit $SHA"

# Persist the env var so future sessions auto-resolve it
ENV_FILE="$HOME/.parvsec/env.sh"
mkdir -p "$(dirname "$ENV_FILE")"
touch "$ENV_FILE"
grep -q "PARVSEC_EXTERNAL_SKILLS_DIR" "$ENV_FILE" 2>/dev/null \
  || echo "export PARVSEC_EXTERNAL_SKILLS_DIR=$DEST" >> "$ENV_FILE"
echo "export PARVSEC_EXTERNAL_SKILLS_DIR=$DEST"
