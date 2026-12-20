#!/usr/bin/env bash
# CodeShield automatic GitHub publish script (safe, non-destructive, zero force-push).
# Usage:
#   ./scripts/publish_to_github.sh [--dry-run] [--public] [--yes]

set -euo pipefail

# ==================== EDITABLE SETTINGS ====================
REPO_NAME="${REPO_NAME:-codeshield}"
REPO_VISIBILITY="${REPO_VISIBILITY:-private}"   # default: private; pass --public to flip
DEFAULT_BRANCH="${DEFAULT_BRANCH:-main}"
DESCRIPTION="Free, local, AI-free code security scanner (web + desktop)"
TOPICS="security,static-analysis,sast,vulnerability-scanner,devsecops,fastapi,react,tauri"
# ===========================================================

DRY_RUN=false
AUTO_YES=false
for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=true ;;
    --public)  REPO_VISIBILITY="public" ;;
    --yes)     AUTO_YES=true ;;
    *) echo "Unknown flag: $arg"; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

mask_token() {
  local txt="$1"
  if [[ -n "${GITHUB_TOKEN:-}" ]]; then
    txt="${txt//$GITHUB_TOKEN/***}"
  fi
  printf '%s\n' "$txt"
}

fail() {
  echo "[ABORT] $(mask_token "$1")" >&2
  exit 1
}

echo "=== CodeShield GitHub Publish ==="
echo "Repo:       $REPO_NAME ($REPO_VISIBILITY)"
echo "Branch:     $DEFAULT_BRANCH"
echo "Dry run:    $DRY_RUN"

# -------------------- Safety Gate 1: Required files --------------------
[[ -f "README.md" ]] || fail "README.md is missing."
[[ -f ".gitignore" ]] || fail ".gitignore is missing."
[[ -f ".env.example" ]] || fail ".env.example is missing."

# -------------------- Safety Gate 2: Star leftovers --------------------
if command -v rg >/dev/null 2>&1; then
  STAR_HITS="$(rg -n -i '\b(starred|stargazer|reverify|STAR_RECHECK|last_star_check|starred_verified|star_status|star_ok|star_verified|star-to-unlock)\b' \
    backend/app frontend/src scanner/ docs/ .env.example README.md CONTRIBUTING.md 2>/dev/null || true)"
else
  STAR_HITS="$(grep -RInE '\b(starred|stargazer|reverify|STAR_RECHECK|last_star_check|starred_verified|star_status|star_ok|star_verified|star-to-unlock)\b' \
    backend/app frontend/src scanner/ docs/ .env.example README.md CONTRIBUTING.md 2>/dev/null || true)"
fi
if [[ -n "$STAR_HITS" ]]; then
  echo "$STAR_HITS" >&2
  fail "GitHub-star leftover references found in production files."
fi
echo "[OK] Gate: no GitHub-star leftovers in production code/docs."

# -------------------- Safety Gate 3: Gitleaks --------------------
if command -v gitleaks >/dev/null 2>&1; then
  gitleaks detect --source "$REPO_ROOT" --no-git --config "$REPO_ROOT/scanner/rules/gitleaks.toml" --redact --exit-code 1 \
    || fail "Gitleaks found secrets in working tree. Rotate secrets and remove before publishing."
  if [[ -d ".git" ]]; then
    gitleaks detect --source "$REPO_ROOT" --config "$REPO_ROOT/scanner/rules/gitleaks.toml" --redact --exit-code 1 \
      || fail "Gitleaks found secrets in git history. Do NOT publish; rotate secrets and rewrite history or start fresh."
  fi
  echo "[OK] Gate: Gitleaks clean."
else
  echo "[WARN] Host 'gitleaks' CLI not installed; run pinned gitleaks via Docker before publishing:"
  echo "       docker run --rm --network none -v \"\$PWD:/repo:ro\" --entrypoint gitleaks codeshield-scanner detect --source /repo --no-git --config /app/scanner/rules/gitleaks.toml --redact"
  if [[ "$DRY_RUN" == "false" ]]; then
    fail "gitleaks is required for a real publish."
  fi
fi

# -------------------- Safety Gate 4: Tools & Auth --------------------
if ! command -v git >/dev/null 2>&1; then
  echo "[SETUP] 'git' is not installed. Install Git (https://git-scm.com/) and retry." >&2
  exit 1
fi

AUTH_MODE=""
GH_USER=""
if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
  AUTH_MODE="gh"
  GH_USER="$(gh api user --jq '.login')"
elif [[ -n "${GITHUB_TOKEN:-}" ]]; then
  AUTH_MODE="token"
  GH_USER="$(curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" -H "Accept: application/vnd.github+json" https://api.github.com/user | python3 -c "import sys,json; print(json.load(sys.stdin)['login'])")" \
    || fail "Failed to authenticate with GITHUB_TOKEN."
else
  echo "[SETUP] Neither 'gh' (logged in) nor GITHUB_TOKEN is available." >&2
  echo "        Option A (recommended): install GitHub CLI (https://cli.github.com/) and run 'gh auth login'." >&2
  echo "        Option B: export a fine-grained GITHUB_TOKEN with Administration:write + Contents:write permissions." >&2
  exit 1
fi
echo "[OK] Authenticated as GitHub user: $GH_USER (via $AUTH_MODE)"

# -------------------- Safety Gate 5: Remote must not exist --------------------
if [[ "$AUTH_MODE" == "gh" ]]; then
  if gh repo view "${GH_USER}/${REPO_NAME}" >/dev/null 2>&1; then
    fail "Repository ${GH_USER}/${REPO_NAME} already exists. Refusing to overwrite or force-push."
  fi
else
  HTTP_CODE="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${GITHUB_TOKEN}" https://api.github.com/repos/${GH_USER}/${REPO_NAME})"
  if [[ "$HTTP_CODE" == "200" ]]; then
    fail "Repository ${GH_USER}/${REPO_NAME} already exists. Refusing to overwrite or force-push."
  fi
fi
echo "[OK] Remote repository ${GH_USER}/${REPO_NAME} does not exist yet."

# -------------------- Safety Gate 6: Forbidden & oversized files --------------------
check_staged_or_tree() {
  local files_list
  if [[ -d ".git" ]]; then
    files_list="$(git ls-files --cached --others --exclude-standard)"
  else
    files_list="$(find . -maxdepth 4 -not -path './.git*' -not -path '*/node_modules*' -not -path '*/__pycache__*' -not -path './frontend/dist*' -not -name '.env' -type f)"
  fi
  while IFS= read -r f; do
    [[ -z "$f" || ! -f "$f" ]] && continue
    case "$f" in
      .env|.env.local|*.pem|*.key|*.p12|*.pfx|*ANSWER_KEY*|*blind_tests*|*.zip)
        fail "Forbidden file would be published: $f"
        ;;
    esac
    size_bytes="$(wc -c < "$f")"
    if (( size_bytes > 52428800 )); then
      fail "File exceeds 50 MB limit: $f ($size_bytes bytes)"
    fi
  done <<< "$files_list"
}
check_staged_or_tree
echo "[OK] Gate: no forbidden or >50 MB files detected."

# -------------------- Safety Gate 7: Tests --------------------
if [[ "$DRY_RUN" == "false" ]]; then
  echo "[CHECK] Running backend & frontend tests..."
  (cd backend && pytest -q) || fail "Backend tests failed."
  (cd frontend && npm test -- --run) || fail "Frontend tests failed."
  echo "[OK] Tests passed."
fi

# -------------------- Dry Run Output --------------------
if [[ "$DRY_RUN" == "true" ]]; then
  echo ""
  echo "=== DRY RUN (no changes made) ==="
  echo "Would initialize git repo on branch '$DEFAULT_BRANCH' (if missing)."
  echo "Would stage all non-ignored files and commit 'Initial commit: CodeShield v6.0.0'."
  echo "Would create $REPO_VISIBILITY repo '${GH_USER}/${REPO_NAME}' (no auto README/LICENSE)."
  echo "Would set description: $DESCRIPTION"
  echo "Would set topics:      $TOPICS"
  echo "Would enable Issues and push '$DEFAULT_BRANCH' (never force-push)."
  exit 0
fi

# -------------------- Confirmation Prompt --------------------
if [[ "$AUTO_YES" == "false" ]]; then
  echo ""
  echo "Ready to publish:"
  echo "  Owner:      $GH_USER"
  echo "  Repository: ${GH_USER}/${REPO_NAME} ($REPO_VISIBILITY)"
  echo "  Branch:     $DEFAULT_BRANCH"
  read -r -p "Proceed? [y/N] " ans
  [[ "$ans" =~ ^[Yy]$ ]] || fail "Cancelled by user."
fi

# -------------------- Init, Commit, Create, Push --------------------
if [[ ! -d ".git" ]]; then
  git init -b "$DEFAULT_BRANCH"
fi
git branch -M "$DEFAULT_BRANCH"
git add -A

# Re-verify nothing forbidden was staged
if git diff --cached --name-only | grep -E '(^\.env$|\.env\.[^e]|ANSWER_KEY|blind_tests|\.pem$|\.key$|\.zip$)' >/dev/null; then
  git reset
  fail "Forbidden file detected in git index after staging."
fi

if ! git diff --cached --quiet; then
  git commit -m "Initial commit: CodeShield v6.0.0 (AI-free local code security scanner)"
fi

if [[ "$AUTH_MODE" == "gh" ]]; then
  gh repo create "${GH_USER}/${REPO_NAME}" --"$REPO_VISIBILITY" --description "$DESCRIPTION" --source=. --remote=origin --push
  gh repo edit "${GH_USER}/${REPO_NAME}" --enable-issues=true --add-topic "$TOPICS"
else
  curl -fsSL -X POST -H "Authorization: Bearer ${GITHUB_TOKEN}" -H "Accept: application/vnd.github+json" \
    https://api.github.com/user/repos \
    -d "{\"name\":\"${REPO_NAME}\",\"private\":$([[ "$REPO_VISIBILITY" == "private" ]] && echo true || echo false),\"description\":\"${DESCRIPTION}\",\"has_issues\":true}" >/dev/null
  git remote get-url origin >/dev/null 2>&1 || git remote add origin "https://github.com/${GH_USER}/${REPO_NAME}.git"
  # Use transient credential helper via environment — never save token in .git/config!
  git -c credential.helper='!f() { echo username=x-access-token; echo password=$GITHUB_TOKEN; }; f' push -u origin "$DEFAULT_BRANCH"
  TOPICS_JSON="$(printf '%s' "$TOPICS" | python3 -c "import sys,json; print(json.dumps({'names':[t.strip() for t in sys.stdin.read().split(',') if t.strip()]}))")"
  curl -fsSL -X PUT -H "Authorization: Bearer ${GITHUB_TOKEN}" -H "Accept: application/vnd.github+json" \
    "https://api.github.com/repos/${GH_USER}/${REPO_NAME}/topics" -d "$TOPICS_JSON" >/dev/null
fi

echo ""
echo "[DONE] Published: https://github.com/${GH_USER}/${REPO_NAME} (visibility: $REPO_VISIBILITY)"
