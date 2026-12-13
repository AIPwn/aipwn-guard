<#
.SYNOPSIS
  Install AIPwn Guard skill bundle on Windows (multi-harness).

.DESCRIPTION
  Installs 10 modular Agent Skills (+ bundled offline engine) and 7 Claude Code
  slash commands with SHA-256 verification and non-destructive backups outside
  the skill loading path.

.EXAMPLE
  pwsh ./scripts/install.ps1
  pwsh ./scripts/install.ps1 -All
  pwsh ./scripts/install.ps1 -Agents
  pwsh ./scripts/install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
  [switch]$Claude,
  [switch]$Agents,
  [switch]$Codex,
  [switch]$Cursor,
  [switch]$Hermes,
  [switch]$Antigravity,
  [switch]$All,
  [switch]$Uninstall,
  [string]$HomeDir = $HOME
)

$ErrorActionPreference = "Stop"

$RepoDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$BundleName = "aipwn-guard"
$ManifestDir = Join-Path $HomeDir ".aipwn-guard-manifests"
$BackupRoot = Join-Path $HomeDir ".aipwn-guard-backups"
$Timestamp = "$(Get-Date -Format 'yyyyMMdd-HHmmss')-$([guid]::NewGuid().ToString().Substring(0,6))"

function Verify-SourceChecksums {
  $SumsFile = Join-Path $RepoDir "skills/aipwn-guard/SHA256SUMS"
  if (-not (Test-Path $SumsFile)) {
    throw "Missing checksum manifest: $SumsFile"
  }
  $SumsDir = Split-Path -Parent $SumsFile
  foreach ($line in Get-Content $SumsFile) {
    $trimmed = $line.Trim()
    if (-not $trimmed) { continue }
    $parts = $trimmed -split '\s+', 2
    $expected = $parts[0].ToLowerInvariant()
    $rel = $parts[1].Trim()
    $target = Join-Path $SumsDir $rel
    if (-not (Test-Path $target)) {
      throw "Missing bundled file: $rel"
    }
    $actual = (Get-FileHash -Algorithm SHA256 -Path $target).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
      throw "SHA-256 mismatch on $rel"
    }
  }
}

function Backup-IfExists([string]$Dest, [string]$Label) {
  if (Test-Path $Dest) {
    $BackupDest = Join-Path (Join-Path $BackupRoot $Timestamp) $Label
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $BackupDest) | Out-Null
    Move-Item -Path $Dest -Destination $BackupDest
    Write-Host "  backed up existing -> $BackupDest"
  }
}

function Install-SkillsInto([string]$HarnessId, [string]$SkillsDir) {
  New-Item -ItemType Directory -Force -Path $SkillsDir | Out-Null
  New-Item -ItemType Directory -Force -Path $ManifestDir | Out-Null
  $ManifestFile = Join-Path $ManifestDir "$BundleName-$HarnessId.txt"
  $Entries = New-Object System.Collections.Generic.List[string]

  foreach ($src in Get-ChildItem -Directory (Join-Path $RepoDir "skills")) {
    $dest = Join-Path $SkillsDir $src.Name
    Backup-IfExists $dest "$HarnessId/skills/$($src.Name)"
    Copy-Item -Recurse -Force -Path $src.FullName -Destination $dest
    $Entries.Add("skills/$($src.Name)")
  }
  Set-Content -Path $ManifestFile -Value $Entries -Encoding UTF8
  Write-Host "Installed $($Entries.Count) skills -> $SkillsDir"
}

function Install-ClaudeCommands {
  $CmdDir = Join-Path $HomeDir ".claude/commands"
  New-Item -ItemType Directory -Force -Path $CmdDir | Out-Null
  New-Item -ItemType Directory -Force -Path $ManifestDir | Out-Null
  $ManifestFile = Join-Path $ManifestDir "$BundleName-claude-commands.txt"
  $Entries = New-Object System.Collections.Generic.List[string]

  foreach ($src in Get-ChildItem -File (Join-Path $RepoDir "commands/*.md")) {
    $dest = Join-Path $CmdDir $src.Name
    Backup-IfExists $dest "claude/commands/$($src.Name)"
    Copy-Item -Force -Path $src.FullName -Destination $dest
    $Entries.Add("commands/$($src.Name)")
  }
  Set-Content -Path $ManifestFile -Value $Entries -Encoding UTF8
  Write-Host "Installed $($Entries.Count) Claude Code slash commands -> $CmdDir"
}

function Uninstall-Manifest([string]$ManifestFile, [string]$BaseDir) {
  if (-not (Test-Path $ManifestFile)) { return }
  $Removed = 0
  foreach ($line in Get-Content $ManifestFile) {
    $rel = $line.Trim()
    if (-not $rel) { continue }
    if ($rel -notmatch '^(skills|commands)/[A-Za-z0-9][A-Za-z0-9._-]*$') {
      Write-Warning "Skipping unsafe manifest entry: $rel"
      continue
    }
    $target = Join-Path $BaseDir $rel
    if (Test-Path $target) {
      Remove-Item -Recurse -Force -Path $target
      $Removed++
    }
  }
  Remove-Item -Force -Path $ManifestFile
  Write-Host "Removed $Removed entries from $BaseDir"
}

if ($Uninstall) {
  if (-not (Test-Path $ManifestDir)) {
    Write-Host "No install manifests found at $ManifestDir — nothing to uninstall."
    exit 0
  }
  Uninstall-Manifest (Join-Path $ManifestDir "$BundleName-claude.txt") (Join-Path $HomeDir ".claude")
  Uninstall-Manifest (Join-Path $ManifestDir "$BundleName-claude-commands.txt") (Join-Path $HomeDir ".claude")
  Uninstall-Manifest (Join-Path $ManifestDir "$BundleName-agents.txt") (Join-Path $HomeDir ".agents")
  Uninstall-Manifest (Join-Path $ManifestDir "$BundleName-cursor.txt") (Join-Path $HomeDir ".cursor")
  Uninstall-Manifest (Join-Path $ManifestDir "$BundleName-hermes.txt") (Join-Path $HomeDir ".hermes")
  Uninstall-Manifest (Join-Path $ManifestDir "$BundleName-antigravity.txt") (Join-Path $HomeDir ".gemini/config")
  Write-Host "AIPwn Guard uninstalled cleanly."
  exit 0
}

Verify-SourceChecksums

$DoAgents = $Agents -or $Codex
$Explicit = $Claude -or $DoAgents -or $Cursor -or $Hermes -or $Antigravity

if ($All) {
  $Detected = $false
  if (Test-Path (Join-Path $HomeDir ".claude")) { $Claude = $true; $Detected = $true }
  if ((Test-Path (Join-Path $HomeDir ".codex")) -or (Test-Path (Join-Path $HomeDir ".agents"))) { $DoAgents = $true; $Detected = $true }
  if (Test-Path (Join-Path $HomeDir ".cursor")) { $Cursor = $true; $Detected = $true }
  if (Test-Path (Join-Path $HomeDir ".hermes")) { $Hermes = $true; $Detected = $true }
  if (Test-Path (Join-Path $HomeDir ".gemini")) { $Antigravity = $true; $Detected = $true }
  if (-not $Detected) { $Claude = $true; $DoAgents = $true }
} elseif (-not $Explicit) {
  $Claude = $true
}

Write-Host "Installing AIPwn Guard skill bundle (SHA-256 verified)..."
if ($Claude) {
  Install-SkillsInto "claude" (Join-Path $HomeDir ".claude/skills")
  Install-ClaudeCommands
}
if ($DoAgents) { Install-SkillsInto "agents" (Join-Path $HomeDir ".agents/skills") }
if ($Cursor) { Install-SkillsInto "cursor" (Join-Path $HomeDir ".cursor/skills") }
if ($Hermes) { Install-SkillsInto "hermes" (Join-Path $HomeDir ".hermes/skills") }
if ($Antigravity) { Install-SkillsInto "antigravity" (Join-Path $HomeDir ".gemini/config/skills") }

Write-Host ""
Write-Host "Done! Restart your coding agent session so it discovers the installed skills."
