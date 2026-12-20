"""Structured logging with mandatory secret, token, and source-code scrubbing."""

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

REDACTED = "[REDACTED]"

# Patterns for sensitive tokens, secrets, headers, and credentials.
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Authorization headers
    (re.compile(r"(?i)(authorization\s*[:=]\s*)(?:bearer|basic|token)\s+[^\s,;\"']+"), rf"\1{REDACTED}"),
    # Bearer tokens standalone
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"), rf"\1{REDACTED}"),
    # GitHub tokens
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}\b"), REDACTED),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), REDACTED),
    # JWTs
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), REDACTED),
    # Cookie headers
    (re.compile(r"(?i)(set-cookie|cookie)(\s*[:=]\s*)[^\r\n;]+"), rf"\1\2{REDACTED}"),
    # Key=value secret patterns
    (
        re.compile(
            r"(?i)((?:access_token|refresh_token|client_secret|github_token|nvd_api_key|"
            r"api_key|apikey|password|secret|private_key|code_verifier|device_code|"
            r"jwt_secret_key|authorization|x-api-key)\s*[\"']?\s*[:=]\s*[\"']?)([^\"'\s,&}]+)"
        ),
        rf"\1{REDACTED}",
    ),
    # AWS access keys & private key blocks
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), REDACTED),
]

_SENSITIVE_EXTRA_KEYS = frozenset({
    "authorization",
    "access_token",
    "refresh_token",
    "github_token",
    "client_secret",
    "secret",
    "password",
    "api_key",
    "apikey",
    "nvd_api_key",
    "cookie",
    "set-cookie",
    "code_verifier",
    "device_code",
    "source_code",
    "source",
    "evidence",
    "snippet",
    "code",
    "original_code",
    "proposed_code",
    "file_content",
    "token",
})


def scrub_text(value: str) -> str:
    """Redact tokens, secrets, headers, and private keys from a string."""
    if not value:
        return value
    scrubbed = value
    for pattern, repl in _SECRET_PATTERNS:
        scrubbed = pattern.sub(repl, scrubbed)
    return scrubbed


def scrub_value(obj: Any, key: str = "") -> Any:
    """Recursively scrub dicts/lists/strings of sensitive values and source code."""
    if key and key.lower().replace("-", "_") in _SENSITIVE_EXTRA_KEYS:
        return REDACTED
    if isinstance(obj, str):
        return scrub_text(obj)
    if isinstance(obj, dict):
        return {str(k): scrub_value(v, str(k)) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [scrub_value(item) for item in obj]
    return obj


class SecretScrubbingFilter(logging.Filter):
    """Logging filter that guarantees no tokens, secrets, or source code leak to logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            record.msg = scrub_text(rendered)
            record.args = ()
        except Exception:
            record.msg = "[UNFORMATTABLE LOG MESSAGE REDACTED]"
            record.args = ()

        # Scrub any extra structured fields attached to the record
        standard_attrs = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__.keys())
        for attr in list(record.__dict__.keys()):
            if attr not in standard_attrs and attr not in ("message", "asctime"):
                setattr(record, attr, scrub_value(getattr(record, attr), attr))
        return True


class StructuredJsonFormatter(logging.Formatter):
    """Compact structured JSON log formatter with guaranteed scrubbing."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": scrub_text(record.getMessage()),
        }
        if record.exc_info:
            payload["exception"] = scrub_text(self.formatException(record.exc_info))
        standard_attrs = set(logging.LogRecord("", 0, "", 0, "", (), None).__dict__.keys())
        for attr, val in record.__dict__.items():
            if attr not in standard_attrs and attr not in ("message", "asctime", "msg", "args"):
                payload[attr] = scrub_value(val, attr)
        return json.dumps(payload, default=str)


def configure_logging(level: int = logging.INFO) -> None:
    """Configure root logger with scrubbing filter and JSON formatter."""
    root = logging.getLogger()
    root.setLevel(level)
    scrub_filter = SecretScrubbingFilter()
    formatter = StructuredJsonFormatter()

    if not root.handlers:
        handler = logging.StreamHandler()
        root.addHandler(handler)

    for handler in root.handlers:
        handler.addFilter(scrub_filter)
        handler.setFormatter(formatter)

    # Reduce noisy third-party loggers that might echo URLs/headers
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
