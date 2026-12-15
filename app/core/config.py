from functools import lru_cache
from typing import Literal
from urllib.parse import quote_plus

from pydantic import computed_field
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    PROJECT_NAME: str = "FastAPI E-Commerce API"
    ENVIRONMENT: Literal["development", "staging", "production"] = "development"
    DEBUG: bool = True
    API_V1_PREFIX: str = "/api/v1"
    CORS_ORIGINS: list[str] = ["http://localhost:3000", "http://localhost"]

    # PostgreSQL
    POSTGRES_USER: str = "ecommerce"
    POSTGRES_PASSWORD: str = "ecommerce_secret"
    POSTGRES_HOST: str = "postgres"
    POSTGRES_PORT: int = 5432
    POSTGRES_DB: str = "ecommerce_db"

    # Redis
    REDIS_HOST: str = "redis"
    REDIS_PORT: int = 6379
    REDIS_DB: int = 0
    REDIS_PASSWORD: str = ""

    # MinIO / S3 Object Storage
    MINIO_HOST: str = "minio"
    MINIO_PORT: int = 9000
    MINIO_ROOT_USER: str = "minioadmin"
    MINIO_ROOT_PASSWORD: str = "minioadmin123"
    MINIO_SECURE: bool = False
    MINIO_PUBLIC_BUCKET: str = "ecommerce-public"
    MINIO_PRIVATE_BUCKET: str = "ecommerce-private"
    MINIO_PUBLIC_BASE_URL: str = "http://localhost/media"
    MAX_UPLOAD_SIZE_MB: int = 10

    # Email / SMTP
    SMTP_HOST: str = "mailpit"
    SMTP_PORT: int = 1025
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_FROM_EMAIL: str = "noreply@ecommerce.local"
    SMTP_FROM_NAME: str = "FastAPI E-Commerce"
    SMTP_STARTTLS: bool = False
    SMTP_SSL_TLS: bool = False

    # Celery
    CELERY_BROKER_DB: int = 1
    CELERY_RESULT_BACKEND_DB: int = 2

    @computed_field
    @property
    def MINIO_ENDPOINT(self) -> str:
        return f"{self.MINIO_HOST}:{self.MINIO_PORT}"

    @computed_field
    @property
    def MAX_UPLOAD_SIZE_BYTES(self) -> int:
        return self.MAX_UPLOAD_SIZE_MB * 1024 * 1024

    @computed_field
    @property
    def DATABASE_URL(self) -> str:
        return URL.create(
            "postgresql+asyncpg",
            username=self.POSTGRES_USER,
            password=self.POSTGRES_PASSWORD,
            host=self.POSTGRES_HOST,
            port=self.POSTGRES_PORT,
            database=self.POSTGRES_DB,
        ).render_as_string(hide_password=False)

    def _build_redis_url(self, db: int) -> str:
        if self.REDIS_PASSWORD:
            pwd = quote_plus(self.REDIS_PASSWORD)
            return f"redis://:{pwd}@{self.REDIS_HOST}:{self.REDIS_PORT}/{db}"
        return f"redis://{self.REDIS_HOST}:{self.REDIS_PORT}/{db}"

    @computed_field
    @property
    def REDIS_URL(self) -> str:
        return self._build_redis_url(self.REDIS_DB)

    @computed_field
    @property
    def CELERY_BROKER_URL(self) -> str:
        return self._build_redis_url(self.CELERY_BROKER_DB)

    @computed_field
    @property
    def CELERY_RESULT_BACKEND(self) -> str:
        return self._build_redis_url(self.CELERY_RESULT_BACKEND_DB)


@lru_cache
def get_settings() -> Settings:
    """Cached singleton so .env is parsed only once per process."""
    return Settings()


settings = get_settings()
