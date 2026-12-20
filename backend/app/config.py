"""Application configuration loaded strictly from environment variables."""

from functools import lru_cache
from typing import Optional

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=True,
    )

    # Application
    APP_ENV: str = "development"
    APP_HOST: str = "127.0.0.1"
    APP_PORT: int = 8000
    FRONTEND_ORIGIN: str = "http://localhost:5173"
    BACKEND_PUBLIC_URL: str = "http://localhost:8000"

    # Security / JWT / Sessions
    JWT_SECRET_KEY: str = Field(default="insecure-dev-placeholder-change-in-env-min-32-chars")
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_MAX_DAYS: int = 7
    REFRESH_TOKEN_IDLE_HOURS: int = 24

    # Database & Redis
    DATABASE_URL: str = "postgresql+asyncpg://codeshield:codeshield@localhost:5432/codeshield"
    DATABASE_URL_SYNC: str = "postgresql+psycopg://codeshield:codeshield@localhost:5432/codeshield"
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/1"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/2"

    # GitHub OAuth (Web & Desktop Device Flow)
    GITHUB_CLIENT_ID: str = ""
    GITHUB_CLIENT_SECRET: str = ""
    GITHUB_OAUTH_REDIRECT_URI: str = "http://localhost:8000/auth/github/callback"
    GITHUB_API_BASE: str = "https://api.github.com"
    GITHUB_OAUTH_BASE: str = "https://github.com"

    # Owner account (never gated; never settable via API)
    OWNER_GITHUB_LOGIN: str = "fatehali-abbasali"
    OWNER_GITHUB_ID: Optional[int] = None

    # Access gate (self-confirmed LinkedIn step) & guard suppression mode
    LINKEDIN_PROFILE_URL: str = "https://www.linkedin.com/in/fatehali-abbasali/"
    REQUIRE_LINKEDIN_CONFIRM: bool = True
    GUARD_SUPPRESSION: str = "strict"

    # Vulnerability Intelligence (Trusted backend only; never sent source code)
    OSV_API_URL: str = "https://api.osv.dev/v1"
    NVD_API_URL: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    NVD_API_KEY: str = ""
    INTEL_CACHE_HOURS: int = 24
    INTEL_TIMEOUT_SECONDS: int = 12
    INTEL_ENABLED: bool = True

    # Upload, archive safety & retention
    MAX_UPLOAD_MB: int = 50
    MAX_ARCHIVE_ENTRIES: int = 10000
    MAX_ARCHIVE_UNCOMPRESSED_MB: int = 200
    MAX_SINGLE_FILE_MB: int = 10
    MAX_COMPRESSION_RATIO: int = 100
    MAX_ARCHIVE_DEPTH: int = 15
    MAX_SCANNER_OUTPUT_MB: int = 25
    SOURCE_RETENTION_HOURS: int = 2
    SCAN_TIMEOUT_SECONDS: int = 300
    SCAN_POLL_INTERVAL_SECONDS: float = 1.5

    # Local directories
    UPLOADS_DIR: str = "/data/uploads"
    SCANNER_INBOX_DIR: str = "/data/scanner_inbox"
    SCANNER_OUTBOX_DIR: str = "/data/scanner_outbox"
    REPORTS_DIR: str = "/data/reports"
    BACKUPS_DIR: str = "/data/backups"

    # Rate limits
    RATE_LIMIT_LOGIN_PER_MIN: int = 20
    RATE_LIMIT_SCAN_PER_MIN: int = 10
    RATE_LIMIT_GENERAL_PER_MIN: int = 120

    @field_validator("OWNER_GITHUB_ID", mode="before")
    @classmethod
    def parse_optional_int(cls, v: object) -> Optional[int]:
        if v is None or v == "":
            return None
        return int(str(v).strip())

    @property
    def max_upload_bytes(self) -> int:
        return self.MAX_UPLOAD_MB * 1024 * 1024

    @property
    def max_archive_uncompressed_bytes(self) -> int:
        return self.MAX_ARCHIVE_UNCOMPRESSED_MB * 1024 * 1024

    @property
    def max_single_file_bytes(self) -> int:
        return self.MAX_SINGLE_FILE_MB * 1024 * 1024

    @property
    def max_scanner_output_bytes(self) -> int:
        return self.MAX_SCANNER_OUTPUT_MB * 1024 * 1024

    @property
    def allowed_origins(self) -> list[str]:
        origins = [
            self.FRONTEND_ORIGIN.rstrip("/"),
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "tauri://localhost",
            "http://tauri.localhost",
            "https://tauri.localhost",
        ]
        # Deduplicate preserving order
        seen: set[str] = set()
        result: list[str] = []
        for o in origins:
            if o and o not in seen:
                seen.add(o)
                result.append(o)
        return result


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
