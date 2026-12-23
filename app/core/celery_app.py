from typing import Any

from celery import Celery
from celery.signals import worker_process_init

from app.core.config import settings
from app.managers.minio import minio_manager

celery_app = Celery(
    "ecommerce_worker",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
    include=[
        # Module task files will be registered here as we build them:
        "app.modules.auth.tasks",
        "app.modules.users.tasks",
    ],
)

celery_app.conf.update(
    # Serialization (JSON only — never allow pickle for security)
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    # Timezone
    timezone="UTC",
    enable_utc=True,
    # Reliability & fair distribution
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    # Safety timeouts (seconds)
    task_soft_time_limit=240,
    task_time_limit=300,
    # Prevent task results from filling up Redis RAM forever
    result_expires=3600,
    broker_connection_retry_on_startup=True,
    # Named queues keep fast OTP emails from waiting behind slow image/PDF jobs
    task_default_queue="default",
    task_routes={
        "auth.*": {"queue": "emails"},
        "users.*": {"queue": "media"},
    },
    # Periodic schedules (Celery Beat) — populated in later phases
    beat_schedule={},
)


@worker_process_init.connect
def _init_worker_connections(**_kwargs: Any) -> None:
    """Initialize MinIO client inside each forked Celery worker process.

    FastAPI's lifespan only runs in the web server, NOT in Celery workers.
    Using worker_process_init ensures each preforked worker gets its own clean
    urllib3 connection pool (never shared across Unix fork()).
    """
    minio_manager.connect()


@celery_app.task(name="system.ping")
def ping_task() -> str:
    """Smoke-test task to verify end-to-end Celery worker connectivity."""
    return "pong"