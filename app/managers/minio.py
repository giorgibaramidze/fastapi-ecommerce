import asyncio
import io
import json
from datetime import timedelta
from typing import Annotated

import urllib3
from fastapi import Depends
from minio import Minio
from minio.error import S3Error

from app.core.config import settings


class MinioManager:
    """Infrastructure-only S3/MinIO object storage manager.

    Provides sync methods (for Celery workers) and async wrappers using
    asyncio.to_thread (for FastAPI routes so blocking I/O never stalls the loop).
    """

    def __init__(
        self,
        *,
        endpoint: str,
        access_key: str,
        secret_key: str,
        secure: bool,
        public_bucket: str,
        private_bucket: str,
        public_base_url: str,
    ) -> None:
        self._endpoint = endpoint
        self._access_key = access_key
        self._secret_key = secret_key
        self._secure = secure
        self.public_bucket = public_bucket
        self.private_bucket = private_bucket
        self.public_base_url = public_base_url.rstrip("/")
        self._http_client: urllib3.PoolManager | None = None
        self._client: Minio | None = None

    def connect(self) -> None:
        """Initialize the MinIO client with a sized connection pool and ensure buckets exist."""
        if self._client is None:
            self._http_client = urllib3.PoolManager(
                timeout=urllib3.Timeout(connect=3.0, read=10.0),
                maxsize=50,
                retries=urllib3.Retry(
                    total=2,
                    backoff_factor=0.2,
                    status_forcelist=[500, 502, 503, 504],
                ),
            )
            self._client = Minio(
                self._endpoint,
                access_key=self._access_key,
                secret_key=self._secret_key,
                secure=self._secure,
                http_client=self._http_client,
            )
            self._ensure_buckets()

    def disconnect(self) -> None:
        if self._http_client is not None:
            self._http_client.clear()
            self._http_client = None
        self._client = None

    @property
    def client(self) -> Minio:
        if self._client is None:
            raise RuntimeError("MinioManager is not connected. Call connect() first.")
        return self._client

    def _ensure_buckets(self) -> None:
        client = self.client
        if not client.bucket_exists(self.public_bucket):
            client.make_bucket(self.public_bucket)
            policy = {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": ["*"]},
                        "Action": ["s3:GetObject"],
                        "Resource": [f"arn:aws:s3:::{self.public_bucket}/*"],
                    }
                ],
            }
            client.set_bucket_policy(self.public_bucket, json.dumps(policy))

        if not client.bucket_exists(self.private_bucket):
            client.make_bucket(self.private_bucket)

    def _bucket_name(self, *, private: bool) -> str:
        return self.private_bucket if private else self.public_bucket

    # --- Sync API (used directly by Celery workers) ---

    def ping(self) -> bool:
        return self.client.bucket_exists(self.public_bucket)

    def upload_bytes(
        self,
        object_key: str,
        data: bytes,
        content_type: str,
        *,
        private: bool = False,
    ) -> str:
        self.client.put_object(
            bucket_name=self._bucket_name(private=private),
            object_name=object_key,
            data=io.BytesIO(data),
            length=len(data),
            content_type=content_type,
        )
        return object_key

    def download_bytes(self, object_key: str, *, private: bool = False) -> bytes:
        response = self.client.get_object(
            bucket_name=self._bucket_name(private=private),
            object_name=object_key,
        )
        try:
            return response.read()
        finally:
            response.close()
            response.release_conn()

    def delete_object(self, object_key: str, *, private: bool = False) -> None:
        try:
            self.client.remove_object(
                bucket_name=self._bucket_name(private=private),
                object_name=object_key,
            )
        except S3Error:
            pass

    def get_presigned_url(
        self,
        object_key: str,
        *,
        expires_minutes: int = 15,
        private: bool = True,
    ) -> str:
        return self.client.presigned_get_object(
            bucket_name=self._bucket_name(private=private),
            object_name=object_key,
            expires=timedelta(minutes=expires_minutes),
        )

    def build_public_url(self, object_key: str | None) -> str | None:
        if not object_key:
            return None
        return f"{self.public_base_url}/{object_key.lstrip('/')}"

    # --- Async wrappers (used by FastAPI async routes) ---

    async def aping(self) -> bool:
        return await asyncio.to_thread(self.ping)

    async def aupload_bytes(
        self,
        object_key: str,
        data: bytes,
        content_type: str,
        *,
        private: bool = False,
    ) -> str:
        return await asyncio.to_thread(
            self.upload_bytes, object_key, data, content_type, private=private
        )

    async def adownload_bytes(
        self, object_key: str, *, private: bool = False
    ) -> bytes:
        return await asyncio.to_thread(
            self.download_bytes, object_key, private=private
        )

    async def adelete_object(
        self, object_key: str, *, private: bool = False
    ) -> None:
        await asyncio.to_thread(self.delete_object, object_key, private=private)

    async def aget_presigned_url(
        self,
        object_key: str,
        *,
        expires_minutes: int = 15,
        private: bool = True,
    ) -> str:
        return await asyncio.to_thread(
            self.get_presigned_url,
            object_key,
            expires_minutes=expires_minutes,
            private=private,
        )


minio_manager = MinioManager(
    endpoint=settings.MINIO_ENDPOINT,
    access_key=settings.MINIO_ROOT_USER,
    secret_key=settings.MINIO_ROOT_PASSWORD,
    secure=settings.MINIO_SECURE,
    public_bucket=settings.MINIO_PUBLIC_BUCKET,
    private_bucket=settings.MINIO_PRIVATE_BUCKET,
    public_base_url=settings.MINIO_PUBLIC_BASE_URL,
)


def get_minio() -> MinioManager:
    return minio_manager


MinioDep = Annotated[MinioManager, Depends(get_minio)]