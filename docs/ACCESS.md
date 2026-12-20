# Access Setup Guide (GitHub OAuth for Localhost)

CodeShield uses GitHub OAuth (Web) and GitHub Device Flow (Desktop) solely for verified user identity and the owner check. No passwords or email systems are used.

## 1. Create a GitHub OAuth App

1. Open GitHub Settings -> Developer settings -> OAuth Apps -> **New OAuth App**.
2. Fill in:
   - **Application name:** `CodeShield Local`
   - **Homepage URL:** `http://localhost:5173`
   - **Authorization callback URL:** `http://localhost:8000/auth/github/callback`
3. Click **Register application**.
4. Check **Enable Device Flow** (required for the Tauri desktop app) and save.
5. Copy the **Client ID** and generate a **Client Secret**.

## 2. Configure `.env`

Copy `.env.example` to `.env` and fill in:

```env
GITHUB_CLIENT_ID=your_client_id_here
GITHUB_CLIENT_SECRET=your_client_secret_here
GITHUB_OAUTH_REDIRECT_URI=http://localhost:8000/auth/github/callback

OWNER_GITHUB_LOGIN=fatehali-abbasali
# Recommended: pin your numeric GitHub user ID (find via https://api.github.com/users/YOUR_LOGIN)
OWNER_GITHUB_ID=

LINKEDIN_PROFILE_URL=https://www.linkedin.com/in/fatehali-abbasali/
REQUIRE_LINKEDIN_CONFIRM=true
```

## 3. Minimal GitHub Scope & Immediate Revocation

CodeShield requests only the minimal `read:user` scope to call `GET /user` and obtain your verified GitHub identity (`id` and `login`). The GitHub token is immediately revoked via `DELETE /applications/{client_id}/token` and discarded from memory. It is never stored or logged.

## 4. LinkedIn Unlock Step (Self-Confirmed / Honor System)

LinkedIn provides no public API to verify whether someone followed a profile. On the Unlock screen, users open `LINKEDIN_PROFILE_URL`, tick **"I have followed on LinkedIn"**, and press **Continue**. This stores `linkedin_confirmed_at` on the backend.

This step is **entirely self-confirmed (honor system)** and is a "support the author" prompt rather than technical protection. CodeShield never scrapes LinkedIn, uses unofficial endpoints, or asks for LinkedIn credentials.

The owner account (`OWNER_GITHUB_LOGIN`, optionally pinned by `OWNER_GITHUB_ID`) is never gated.
