"""CodeShield FastAPI application entrypoint (local-only, AI-free, free)."""

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app import __version__
from app.api.auth import router as auth_router
from app.api.scans import router as scans_router
from app.config import get_settings
from app.logging_config import configure_logging


@asynccontextmanager
async def lifespan(_app: FastAPI):
    configure_logging()
    yield


def create_app() -> FastAPI:
    cfg = get_settings()
    app = FastAPI(
        title="CodeShield API",
        version=__version__,
        description=(
            "100% AI-free, free, locally operated deterministic code security, code review, "
            "and vulnerability detection platform. GitHub OAuth is used solely for identity "
            "(minimal read:user scope, token immediately revoked); the unlock step is a "
            "self-confirmed LinkedIn follow (honor system)."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/health", tags=["health"])
    async def health():
        return {"status": "ok", "service": "codeshield-api", "version": __version__, "ai_free": True}

    @app.exception_handler(Exception)
    async def safe_unhandled_exception_handler(_request: Request, _exc: Exception):
        return JSONResponse(
            status_code=500,
            content={"detail": {"code": "internal_error", "message": "An unexpected internal error occurred."}},
        )

    app.include_router(auth_router)
    app.include_router(scans_router)
    return app


app = create_app()
