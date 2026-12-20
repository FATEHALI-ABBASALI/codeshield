"""GitHub OAuth (web + device flow), identity verification, and immediate token revocation.

GitHub access tokens are used strictly in memory for the single identity
request (`GET /user`), then immediately revoked via GitHub's application-token
revoke endpoint and discarded. They are NEVER stored in PostgreSQL, Redis,
files, or logs.
"""

import logging
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlencode

import httpx

from app.config import Settings, get_settings

logger = logging.getLogger(__name__)


@dataclass
class GitHubVerificationResult:
    github_id: int
    github_login: str
    token_revoked: bool


class GitHubAuthError(Exception):
    def __init__(self, code: str, message: str, status_code: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


def build_authorize_url(
    state: str,
    code_challenge: str,
    settings: Optional[Settings] = None,
) -> str:
    cfg = settings or get_settings()
    if not cfg.GITHUB_CLIENT_ID:
        raise GitHubAuthError(
            "github_not_configured",
            "GITHUB_CLIENT_ID is not configured. Set it in .env and restart the backend.",
            status_code=503,
        )
    params = {
        "client_id": cfg.GITHUB_CLIENT_ID,
        "redirect_uri": cfg.GITHUB_OAUTH_REDIRECT_URI,
        "scope": "read:user",
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    return f"{cfg.GITHUB_OAUTH_BASE.rstrip('/')}/login/oauth/authorize?{urlencode(params)}"


async def exchange_oauth_code(
    code: str,
    code_verifier: str,
    settings: Optional[Settings] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> str:
    cfg = settings or get_settings()
    if not cfg.GITHUB_CLIENT_ID or not cfg.GITHUB_CLIENT_SECRET:
        raise GitHubAuthError(
            "github_not_configured",
            "GitHub OAuth credentials are missing in .env.",
            status_code=503,
        )
    url = f"{cfg.GITHUB_OAUTH_BASE.rstrip('/')}/login/oauth/access_token"
    payload = {
        "client_id": cfg.GITHUB_CLIENT_ID,
        "client_secret": cfg.GITHUB_CLIENT_SECRET,
        "code": code,
        "redirect_uri": cfg.GITHUB_OAUTH_REDIRECT_URI,
        "code_verifier": code_verifier,
    }
    headers = {"Accept": "application/json"}
    async with httpx.AsyncClient(timeout=15.0, transport=transport) as client:
        resp = await client.post(url, data=payload, headers=headers)
    if resp.status_code != 200:
        raise GitHubAuthError("oauth_exchange_failed", "Failed to exchange GitHub authorization code.", 502)
    data = resp.json()
    token = data.get("access_token")
    if not token:
        err = data.get("error_description") or data.get("error") or "Authorization failed."
        raise GitHubAuthError("oauth_exchange_failed", str(err), 401)
    return str(token)


async def start_device_flow(
    settings: Optional[Settings] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> dict:
    cfg = settings or get_settings()
    if not cfg.GITHUB_CLIENT_ID:
        raise GitHubAuthError(
            "github_not_configured",
            "GITHUB_CLIENT_ID is not configured. Set it in .env and enable Device Flow.",
            status_code=503,
        )
    url = f"{cfg.GITHUB_OAUTH_BASE.rstrip('/')}/login/device/code"
    payload = {
        "client_id": cfg.GITHUB_CLIENT_ID,
        "scope": "read:user",
    }
    async with httpx.AsyncClient(timeout=15.0, transport=transport) as client:
        resp = await client.post(url, data=payload, headers={"Accept": "application/json"})
    if resp.status_code != 200:
        raise GitHubAuthError("device_flow_failed", "Failed to start GitHub Device Flow.", 502)
    data = resp.json()
    if not data.get("device_code") or not data.get("user_code"):
        raise GitHubAuthError("device_flow_failed", "GitHub did not return a device code.", 502)
    return {
        "device_code": data["device_code"],
        "user_code": data["user_code"],
        "verification_uri": data.get("verification_uri", "https://github.com/login/device"),
        "expires_in": int(data.get("expires_in", 900)),
        "interval": int(data.get("interval", 5)),
    }


async def poll_device_flow(
    device_code: str,
    settings: Optional[Settings] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> tuple[Optional[str], Optional[str]]:
    """Return (access_token, pending_status). pending_status is None when token is ready."""
    cfg = settings or get_settings()
    if not cfg.GITHUB_CLIENT_ID:
        raise GitHubAuthError("github_not_configured", "GITHUB_CLIENT_ID is not configured.", 503)
    url = f"{cfg.GITHUB_OAUTH_BASE.rstrip('/')}/login/oauth/access_token"
    payload = {
        "client_id": cfg.GITHUB_CLIENT_ID,
        "device_code": device_code,
        "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
    }
    async with httpx.AsyncClient(timeout=15.0, transport=transport) as client:
        resp = await client.post(url, data=payload, headers={"Accept": "application/json"})
    if resp.status_code != 200:
        raise GitHubAuthError("device_poll_failed", "GitHub Device Flow polling failed.", 502)
    data = resp.json()
    if data.get("access_token"):
        return str(data["access_token"]), None
    error = data.get("error", "")
    if error in ("authorization_pending", "slow_down"):
        return None, error
    if error == "expired_token":
        raise GitHubAuthError("device_code_expired", "Device code expired. Please restart sign-in.", 401)
    if error == "access_denied":
        raise GitHubAuthError("access_denied", "GitHub authorization was cancelled.", 403)
    raise GitHubAuthError("device_poll_failed", str(data.get("error_description") or error or "Unknown error"), 400)


async def revoke_github_token(
    github_token: str,
    settings: Optional[Settings] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> bool:
    """Immediately revoke a user's GitHub OAuth token through GitHub's app revoke endpoint."""
    cfg = settings or get_settings()
    if not cfg.GITHUB_CLIENT_ID or not cfg.GITHUB_CLIENT_SECRET or not github_token:
        return False
    url = f"{cfg.GITHUB_API_BASE.rstrip('/')}/applications/{cfg.GITHUB_CLIENT_ID}/token"
    try:
        async with httpx.AsyncClient(timeout=10.0, transport=transport) as client:
            resp = await client.request(
                "DELETE",
                url,
                auth=(cfg.GITHUB_CLIENT_ID, cfg.GITHUB_CLIENT_SECRET),
                json={"access_token": github_token},
                headers={
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            )
        revoked = resp.status_code in (200, 204)
        if not revoked:
            logger.warning("GitHub token revocation returned unexpected status", extra={"status_code": resp.status_code})
        return revoked
    except httpx.HTTPError:
        logger.warning("GitHub token revocation request failed")
        return False


async def verify_identity_then_revoke(
    github_token: str,
    settings: Optional[Settings] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> GitHubVerificationResult:
    """Use the GitHub token ONLY to fetch /user,
    then ALWAYS revoke and discard it in the finally block.
    """
    cfg = settings or get_settings()
    api_base = cfg.GITHUB_API_BASE.rstrip("/")
    headers = {
        "Authorization": f"Bearer {github_token}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token_revoked = False
    try:
        async with httpx.AsyncClient(timeout=15.0, transport=transport) as client:
            user_resp = await client.get(f"{api_base}/user", headers=headers)
            if user_resp.status_code != 200:
                raise GitHubAuthError("github_user_failed", "Could not verify GitHub identity.", 401)
            user_data = user_resp.json()
            gh_id = user_data.get("id")
            gh_login = user_data.get("login")
            if not isinstance(gh_id, int) or not gh_login:
                raise GitHubAuthError("github_user_invalid", "GitHub returned incomplete identity data.", 502)
    finally:
        # Always revoke immediately and discard reference from memory
        token_revoked = await revoke_github_token(github_token, cfg, transport=transport)
        del github_token

    return GitHubVerificationResult(
        github_id=gh_id,
        github_login=str(gh_login),
        token_revoked=token_revoked,
    )
