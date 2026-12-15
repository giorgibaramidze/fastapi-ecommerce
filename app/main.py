import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI, status
from fastapi.concurrency import run_in_threadpool
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text

import app.db.models
from app.api.v1.router import api_v1_router
from app.core.config import settings
from app.core.exceptions import register_exception_handlers
from app.core.logging import setup_logging
from app.db.session import AsyncSessionLocal, engine
from app.managers.minio import minio_manager
from app.managers.redis import redis_manager

setup_logging()
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    await redis_manager.connect()
    await run_in_threadpool(minio_manager.connect)
    logger.info("Connected to Redis and MinIO.")
    yield
    await run_in_threadpool(minio_manager.disconnect)
    await redis_manager.disconnect()
    await engine.dispose()
    logger.info("Disconnected from MinIO, Redis, and PostgreSQL.")


def create_app() -> FastAPI:
    is_prod = settings.ENVIRONMENT == "production"

    app = FastAPI(
        title=settings.PROJECT_NAME,
        version="0.1.0",
        debug=settings.DEBUG,
        docs_url=None if is_prod else "/docs",
        redoc_url=None if is_prod else "/redoc",
        openapi_url=None if is_prod else "/openapi.json",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/health", tags=["System"])
    async def health_check() -> JSONResponse:
        checks: dict[str, str] = {"postgres": "error", "redis": "error", "minio": "error"}

        try:
            async with AsyncSessionLocal() as session:
                await session.execute(text("SELECT 1"))
            checks["postgres"] = "ok"
        except Exception:
            logger.exception("PostgreSQL health check failed.")

        try:
            if await redis_manager.ping():
                checks["redis"] = "ok"
        except Exception:
            logger.exception("Redis health check failed.")

        try:
            if await minio_manager.aping():
                checks["minio"] = "ok"
        except Exception:
            logger.exception("MinIO health check failed.")

        all_ok = all(value == "ok" for value in checks.values())
        return JSONResponse(
            status_code=status.HTTP_200_OK if all_ok else status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"status": "ok" if all_ok else "degraded", **checks},
        )

    register_exception_handlers(app)
    app.include_router(api_v1_router)

    return app


app = create_app()
