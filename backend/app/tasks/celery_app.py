"""Celery application configured for Redis broker/backend and periodic cleanup."""

from celery import Celery
from celery.schedules import crontab

from app.config import get_settings

settings = get_settings()

celery_app = Celery(
    "codeshield",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=["app.tasks.scan_tasks"],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    worker_prefetch_multiplier=1,
    task_acks_late=True,
    broker_connection_retry_on_startup=True,
    task_routes={
        "app.tasks.scan_tasks.run_scan_job": {"queue": "scans"},
        "app.tasks.scan_tasks.cleanup_expired_artifacts": {"queue": "maintenance"},
    },
    beat_schedule={
        "cleanup-expired-source-every-30m": {
            "task": "app.tasks.scan_tasks.cleanup_expired_artifacts",
            "schedule": crontab(minute="*/30"),
        }
    },
)
