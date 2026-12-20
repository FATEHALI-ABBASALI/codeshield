# CodeShield automatic GitHub publish script for Windows PowerShell (safe, zero force-push).
# Usage:
#   .\scripts\publish_to_github.ps1 [-DryRun] [-Public] [-Yes]

param(
    [switch]$DryRun,
    [switch]$Public,
    [switch]$Yes
)

$ErrorActionPreference = "Stop"

# ==================== EDITABLE SETTINGS ====================
$REPO_NAME       = if ($env:REPO_NAME) { $env:REPO_NAME } else { "codeshield" }
$REPO_VISIBILITY = if ($Public) { "public" } elseif ($env:REPO_VISIBILITY) { $env:REPO_VISIBILITY } else { "private" }
$DEFAULT_BRANCH  = if ($env:DEFAULT_BRANCH) { $env:DEFAULT_BRANCH } else { "main" }
$DESCRIPTION     = "Free, local, AI-free code security scanner (web + desktop)"
$TOPICS          = "security,static-analysis,sast,vulnerability-scanner,devsecops,fastapi,react,tauri"
# ===========================================================

function Abort($msg) {
    if ($env:GITHUB_TOKEN) { $msg = $msg.Replace($env:GITHUB_TOKEN, "***") }
    Write-Error "[ABORT] $msg"
    exit 1
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

Write-Host "=== CodeShield GitHub Publish (PowerShell) ==="
Write-Host "Repo:       $REPO_NAME ($REPO_VISIBILITY)"
Write-Host "Branch:     $DEFAULT_BRANCH"
Write-Host "Dry run:    $DryRun"

# Gate 1: Required files
foreach ($req in @("README.md", ".gitignore", ".env.example")) {
    if (-not (Test-Path $req)) { Abort "$req is missing." }
}
Write-Host "[OK] Gate: required files present."

# Gate 2: Star leftovers in production code/docs
$prodTargets = @("backend\app", "frontend\src", "scanner", "docs", ".env.example", "README.md", "CONTRIBUTING.md")
$starHits = @()
foreach ($t in $prodTargets) {
    if (Test-Path $t) {
        $files = if ((Get-Item $t).PSIsContainer) {
            Get-ChildItem -Recurse -File $t | Where-Object { $_.FullName -notmatch "node_modules|__pycache__|dist|official_" }
        } else { @(Get-Item $t) }
        foreach ($f in $files) {
            $m = Select-String -Path $f.FullName -Pattern "\b(starred|stargazer|reverify|STAR_RECHECK|last_star_check|starred_verified|star_status|star_ok|star_verified|star-to-unlock)\b" -CaseSensitive:$false -ErrorAction SilentlyContinue
            if ($m) { $starHits += $m }
        }
    }
}
if ($starHits.Count -gt 0) {
    $starHits | ForEach-Object { Write-Host "$($_.Path):$($_.LineNumber): $($_.Line)" }
    Abort "GitHub-star leftover references found in production files."
}
Write-Host "[OK] Gate: no GitHub-star leftovers in production code/docs."

# Gate 3: Check forbidden / >50 MB files
$allFiles = Get-ChildItem -Recurse -File -Force $RepoRoot | Where-Object {
    $_.FullName -notmatch "\\(\.git|node_modules|__pycache__|dist|\.pytest_cache|\.ruff_cache)\\" -and
    $_.Name -ne ".env"
}
foreach ($f in $allFiles) {
    if ($f.Name -match "(^\.env\.[^e]|ANSWER_KEY|\.pem$|\.key$|\.p12$|\.pfx$|\.zip$)" -or $f.FullName -match "blind_tests") {
        Abort "Forbidden file detected: $($f.FullName)"
    }
    if ($f.Length -gt 52428800) {
        Abort "File exceeds 50 MB limit: $($f.FullName) ($($f.Length) bytes)"
    }
}
Write-Host "[OK] Gate: no forbidden or >50 MB files detected (local .env excluded by .gitignore)."

# Gate 4: Gitleaks check (host CLI or Docker pinned image)
$hasGitleaks = [bool](Get-Command gitleaks -ErrorAction SilentlyContinue)
if (-not $hasGitleaks) {
    Write-Host "[WARN] Host 'gitleaks' CLI not installed; run pinned scanner image:"
    Write-Host "       docker run --rm --network none -v `"${RepoRoot}:/repo:ro`" --entrypoint gitleaks codeshield-scanner detect --source /repo --no-git --config /app/scanner/rules/gitleaks.toml --redact"
}

# Gate 5: git + auth check
$hasGit = [bool](Get-Command git -ErrorAction SilentlyContinue)
$hasGh  = [bool](Get-Command gh -ErrorAction SilentlyContinue)
$hasTok = [bool]$env:GITHUB_TOKEN

if ($DryRun) {
    Write-Host ""
    Write-Host "=== DRY RUN (no changes made) ==="
    Write-Host "Tools detected: git=$hasGit | gh=$hasGh | GITHUB_TOKEN_SET=$hasTok | gitleaks=$hasGitleaks"
    Write-Host "Would initialize git repo on branch '$DEFAULT_BRANCH' (if missing)."
    Write-Host "Would stage all non-ignored files ($($allFiles.Count) files checked) and commit 'Initial commit: CodeShield v6.0.0'."
    Write-Host "Would create $REPO_VISIBILITY repository '$REPO_NAME' (no auto README/LICENSE)."
    Write-Host "Would set description: $DESCRIPTION"
    Write-Host "Would set topics:      $TOPICS"
    Write-Host "Would enable Issues and push '$DEFAULT_BRANCH' (never force-push)."
    exit 0
}

if (-not $hasGit) {
    Abort "'git' is not installed. Install Git for Windows (https://git-scm.com/download/win) and retry."
}
if (-not $hasGitleaks) {
    Abort "Install gitleaks CLI (or verify pinned Docker gitleaks run) before real publish."
}

& gitleaks detect --source $RepoRoot --no-git --config "$RepoRoot\scanner\rules\gitleaks.toml" --redact --exit-code 1
if ($LASTEXITCODE -ne 0) { Abort "Gitleaks found secrets in working tree." }
if (Test-Path ".git") {
    & gitleaks detect --source $RepoRoot --config "$RepoRoot\scanner\rules\gitleaks.toml" --redact --exit-code 1
    if ($LASTEXITCODE -ne 0) { Abort "Gitleaks found secrets in git history. Do NOT publish." }
}

$authMode = ""
$ghUser = ""
if ($hasGh) {
    & gh auth status 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
        $authMode = "gh"
        $ghUser = (& gh api user --jq ".login").Trim()
    }
}
if (-not $authMode -and $hasTok) {
    $authMode = "token"
    $u = Invoke-RestMethod -Uri "https://api.github.com/user" -Headers @{ Authorization = "Bearer $env:GITHUB_TOKEN"; Accept = "application/vnd.github+json" }
    $ghUser = $u.login
}
if (-not $authMode) {
    Abort "Neither logged-in 'gh' CLI nor GITHUB_TOKEN env var found. Install GitHub CLI (https://cli.github.com/) and run 'gh auth login', OR set fine-grained GITHUB_TOKEN (Administration:write + Contents:write)."
}

Write-Host "[OK] Authenticated as: $ghUser (via $authMode)"

if ($authMode -eq "gh") {
    & gh repo view "$ghUser/$REPO_NAME" 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { Abort "Repository $ghUser/$REPO_NAME already exists. Refusing to overwrite or force-push." }
} else {
    try {
        Invoke-RestMethod -Method Get -Uri "https://api.github.com/repos/$ghUser/$REPO_NAME" -Headers @{ Authorization = "Bearer $env:GITHUB_TOKEN"; Accept = "application/vnd.github+json" } | Out-Null
        Abort "Repository $ghUser/$REPO_NAME already exists. Refusing to overwrite or force-push."
    } catch {
        if ($_.Exception.Response.StatusCode.value__ -ne 404) {
            Abort "Failed checking if repository exists: $($_.Exception.Message)"
        }
    }
}

if (-not $Yes) {
    $ans = Read-Host "Create $REPO_VISIBILITY repo $ghUser/$REPO_NAME and push '$DEFAULT_BRANCH'? [y/N]"
    if ($ans -notmatch "^[Yy]$") { Abort "Cancelled by user." }
}

if (-not (Test-Path ".git")) { & git init -b $DEFAULT_BRANCH }
& git branch -M $DEFAULT_BRANCH
& git add -A
& git diff --cached --quiet
if ($LASTEXITCODE -ne 0) {
    & git commit -m "Initial commit: CodeShield v6.0.0 (AI-free local code security scanner)"
}

if ($authMode -eq "gh") {
    & gh repo create "$ghUser/$REPO_NAME" "--$REPO_VISIBILITY" --description $DESCRIPTION --source=. --remote=origin --push
    & gh repo edit "$ghUser/$REPO_NAME" --enable-issues=true --add-topic $TOPICS
} else {
    $isPriv = ($REPO_VISIBILITY -eq "private")
    $body = @{ name = $REPO_NAME; private = $isPriv; description = $DESCRIPTION; has_issues = $true } | ConvertTo-Json
    Invoke-RestMethod -Method Post -Uri "https://api.github.com/user/repos" -Headers @{ Authorization = "Bearer $env:GITHUB_TOKEN"; Accept = "application/vnd.github+json" } -ContentType "application/json" -Body $body | Out-Null
    & git remote get-url origin 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { & git remote add origin "https://github.com/$ghUser/$REPO_NAME.git" }
    & git -c "credential.helper=!f() { echo username=x-access-token; echo password=$env:GITHUB_TOKEN; }; f" push -u origin $DEFAULT_BRANCH
    $topicsBody = @{ names = ($TOPICS -split ",") } | ConvertTo-Json
    Invoke-RestMethod -Method Put -Uri "https://api.github.com/repos/$ghUser/$REPO_NAME/topics" -Headers @{ Authorization = "Bearer $env:GITHUB_TOKEN"; Accept = "application/vnd.github+json" } -ContentType "application/json" -Body $topicsBody | Out-Null
}

Write-Host "[DONE] Published: https://github.com/$ghUser/$REPO_NAME (visibility: $REPO_VISIBILITY)"
