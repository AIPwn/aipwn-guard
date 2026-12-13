#!/usr/bin/env bash
# =====================================================================
# install.sh — Install AIPwn Guard skill bundle (multi-harness)
#
# DEFAULT (no flags): installs into ~/.claude/ for Claude Code —
#   - skills/*      -> ~/.claude/skills/      (10 modular skills + bundled engine)
#   - commands/*.md -> ~/.claude/commands/    (7 native slash commands)
#
# MULTI-HARNESS FLAGS (copies all 10 modular skills + bundled engine):
#   --claude       install skills + slash commands -> ~/.claude/
#   --agents       install skills -> ~/.agents/skills/        (OpenAI Codex & OpenCode)
#   --codex        alias for --agents
#   --cursor       install skills -> ~/.cursor/skills/        (Cursor)
#   --hermes       install skills -> ~/.hermes/skills/        (Hermes Agent)
#   --antigravity  install skills -> ~/.gemini/config/skills/ (Google Antigravity)
#   --all          auto-detect installed harnesses on this machine and install to each
#                  (always includes Claude Code if ~/.claude exists or none detected)
#   --home <dir>   override HOME directory (useful for isolated testing)
#   --uninstall    remove AIPwn Guard files tracked by install manifests
#   -h | --help    show this help
#
# Idempotent and non-destructive:
#   - Pre-existing skill folders are backed up OUTSIDE the loading path
#     (<home>/.aipwn-guard-backups/<timestamp>/) so backups never double-load.
#   - Writes footprint manifests under <home>/.aipwn-guard-manifests/ for clean uninstall.
#   - Verifies SHA-256 checksums of the bundled offline engine before installing.
# =====================================================================
set -e

REPO_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )/.." && pwd )"
BUNDLE_NAME="aipwn-guard"
TARGET_HOME="$HOME"

DO_CLAUDE=0
DO_AGENTS=0
DO_CURSOR=0
DO_HERMES=0
DO_ANTIGRAVITY=0
DO_ALL=0
DO_UNINSTALL=0
EXPLICIT_HARNESS=0

usage() {
  sed -n '2,/^# ===/p' "$0" | sed 's/^#\{0,1\} \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --claude)      DO_CLAUDE=1; EXPLICIT_HARNESS=1 ;;
    --agents|--codex) DO_AGENTS=1; EXPLICIT_HARNESS=1 ;;
    --cursor)      DO_CURSOR=1; EXPLICIT_HARNESS=1 ;;
    --hermes)      DO_HERMES=1; EXPLICIT_HARNESS=1 ;;
    --antigravity) DO_ANTIGRAVITY=1; EXPLICIT_HARNESS=1 ;;
    --all)         DO_ALL=1 ;;
    --home)
      shift
      [ $# -gt 0 ] || { echo "Error: --home requires a directory path" >&2; exit 2; }
      TARGET_HOME="$1"
      ;;
    --uninstall)   DO_UNINSTALL=1 ;;
    -h|--help)     usage; exit 0 ;;
    *)             echo "Unknown option: $1 (try --help)" >&2; exit 2 ;;
  esac
  shift
done

MANIFEST_DIR="$TARGET_HOME/.aipwn-guard-manifests"
BACKUP_ROOT="$TARGET_HOME/.aipwn-guard-backups"
TIMESTAMP="$(date +%Y%m%d-%H%M%S)-$$"

verify_source_checksums() {
  local sums_dir="$REPO_DIR/skills/aipwn-guard"
  if [ ! -f "$sums_dir/SHA256SUMS" ]; then
    echo "Error: missing $sums_dir/SHA256SUMS" >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$sums_dir" && sha256sum -c SHA256SUMS >/dev/null)
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$sums_dir" && shasum -a 256 -c SHA256SUMS >/dev/null)
  else
    echo "Warning: neither sha256sum nor shasum found; skipping checksum verification." >&2
  fi
}

backup_if_exists() {
  local dest="$1"
  local label="$2"
  if [ -e "$dest" ]; then
    local backup_dir="$BACKUP_ROOT/$TIMESTAMP/$label"
    mkdir -p "$(dirname "$backup_dir")"
    mv "$dest" "$backup_dir"
    echo "  backed up existing -> $backup_dir"
  fi
}

install_skills_into() {
  local harness_id="$1"
  local skills_dir="$2"
  local manifest_file="$MANIFEST_DIR/$BUNDLE_NAME-$harness_id.txt"

  mkdir -p "$skills_dir" "$MANIFEST_DIR"
  : > "$manifest_file"

  local count=0
  for src_skill in "$REPO_DIR"/skills/*; do
    [ -d "$src_skill" ] || continue
    local skill_name
    skill_name="$(basename "$src_skill")"
    local dest="$skills_dir/$skill_name"
    backup_if_exists "$dest" "$harness_id/skills/$skill_name"
    cp -R "$src_skill" "$dest"
    if [ -d "$dest/scripts" ]; then
      chmod +x "$dest/scripts/"*.mjs 2>/dev/null || true
    fi
    echo "skills/$skill_name" >> "$manifest_file"
    count=$((count + 1))
  done

  echo "Installed $count skills -> $skills_dir"
}

install_claude_commands() {
  local cmd_dir="$TARGET_HOME/.claude/commands"
  local manifest_file="$MANIFEST_DIR/$BUNDLE_NAME-claude-commands.txt"

  mkdir -p "$cmd_dir" "$MANIFEST_DIR"
  : > "$manifest_file"

  local count=0
  for src_cmd in "$REPO_DIR"/commands/*.md; do
    [ -f "$src_cmd" ] || continue
    local cmd_name
    cmd_name="$(basename "$src_cmd")"
    local dest="$cmd_dir/$cmd_name"
    backup_if_exists "$dest" "claude/commands/$cmd_name"
    cp "$src_cmd" "$dest"
    echo "commands/$cmd_name" >> "$manifest_file"
    count=$((count + 1))
  done

  echo "Installed $count Claude Code slash commands -> $cmd_dir"
}

uninstall_manifest() {
  local manifest_file="$1"
  local base_dir="$2"
  [ -f "$manifest_file" ] || return 0

  local removed=0
  while IFS= read -r rel; do
    rel="${rel%$'\r'}"
    [ -z "$rel" ] && continue
    case "$rel" in
      skills/*|commands/*) ;;
      *) echo "  skipping unsafe manifest entry: $rel" >&2; continue ;;
    esac
    local name="${rel#*/}"
    case "$name" in
      */*|''|*..*|[!A-Za-z0-9]*|*[!A-Za-z0-9._-]*)
        echo "  skipping unsafe manifest entry: $rel" >&2; continue ;;
    esac
    local target="$base_dir/$rel"
    if [ -e "$target" ]; then
      rm -rf "$target"
      removed=$((removed + 1))
    fi
  done < "$manifest_file"

  rm -f "$manifest_file"
  echo "Removed $removed entries from $base_dir"
}

if [ "$DO_UNINSTALL" = "1" ]; then
  if [ ! -d "$MANIFEST_DIR" ]; then
    echo "No install manifests found at $MANIFEST_DIR — nothing to uninstall."
    exit 0
  fi
  uninstall_manifest "$MANIFEST_DIR/$BUNDLE_NAME-claude.txt" "$TARGET_HOME/.claude"
  uninstall_manifest "$MANIFEST_DIR/$BUNDLE_NAME-claude-commands.txt" "$TARGET_HOME/.claude"
  uninstall_manifest "$MANIFEST_DIR/$BUNDLE_NAME-agents.txt" "$TARGET_HOME/.agents"
  uninstall_manifest "$MANIFEST_DIR/$BUNDLE_NAME-cursor.txt" "$TARGET_HOME/.cursor"
  uninstall_manifest "$MANIFEST_DIR/$BUNDLE_NAME-hermes.txt" "$TARGET_HOME/.hermes"
  uninstall_manifest "$MANIFEST_DIR/$BUNDLE_NAME-antigravity.txt" "$TARGET_HOME/.gemini/config"
  echo "AIPwn Guard uninstalled cleanly."
  exit 0
fi

# Verify integrity before copying anything into user directories
verify_source_checksums

if [ "$DO_ALL" = "1" ]; then
  local_detected=0
  if [ -d "$TARGET_HOME/.claude" ] || command -v claude >/dev/null 2>&1; then
    DO_CLAUDE=1; local_detected=1
  fi
  if [ -d "$TARGET_HOME/.codex" ] || [ -d "$TARGET_HOME/.agents" ] || command -v codex >/dev/null 2>&1 || command -v opencode >/dev/null 2>&1; then
    DO_AGENTS=1; local_detected=1
  fi
  if [ -d "$TARGET_HOME/.cursor" ] || command -v cursor >/dev/null 2>&1; then
    DO_CURSOR=1; local_detected=1
  fi
  if [ -d "$TARGET_HOME/.hermes" ]; then
    DO_HERMES=1; local_detected=1
  fi
  if [ -d "$TARGET_HOME/.gemini" ]; then
    DO_ANTIGRAVITY=1; local_detected=1
  fi
  if [ "$local_detected" = "0" ]; then
    DO_CLAUDE=1
    DO_AGENTS=1
  fi
elif [ "$EXPLICIT_HARNESS" = "0" ]; then
  DO_CLAUDE=1
fi

echo "Installing AIPwn Guard skill bundle (SHA-256 verified)..."

if [ "$DO_CLAUDE" = "1" ]; then
  install_skills_into "claude" "$TARGET_HOME/.claude/skills"
  install_claude_commands
fi
if [ "$DO_AGENTS" = "1" ]; then
  install_skills_into "agents" "$TARGET_HOME/.agents/skills"
fi
if [ "$DO_CURSOR" = "1" ]; then
  install_skills_into "cursor" "$TARGET_HOME/.cursor/skills"
fi
if [ "$DO_HERMES" = "1" ]; then
  install_skills_into "hermes" "$TARGET_HOME/.hermes/skills"
fi
if [ "$DO_ANTIGRAVITY" = "1" ]; then
  install_skills_into "antigravity" "$TARGET_HOME/.gemini/config/skills"
fi

echo ""
echo "Done! Restart your coding agent session so it discovers the installed skills."
