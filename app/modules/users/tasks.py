import asyncio
import io
import logging
import uuid

import redis.asyncio as aioredis
from PIL import Image, ImageOps
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.celery_app import celery_app
from app.core.config import settings
from app.managers.minio import minio_manager
from app.modules.users.models import User
from app.modules.users.repository import UserCacheRepository

logger = logging.getLogger(__name__)

AVATAR_SIZE = (256, 256)
AVATAR_WEBP_QUALITY = 85
MAX_AVATAR_PIXELS = 25_000_000  # 25 MP cap against Decompression Bomb attacks


def render_avatar_webp(raw_bytes: bytes) -> bytes:
    """Fix EXIF rotation, strip EXIF/GPS metadata, center-crop 256x256, encode WebP."""
    Image.MAX_IMAGE_PIXELS = MAX_AVATAR_PIXELS

    with Image.open(io.BytesIO(raw_bytes)) as img:
        transposed = ImageOps.exif_transpose(img)
        target_mode = "RGBA" if transposed.mode in ("RGBA", "LA", "P") else "RGB"
        converted = transposed.convert(target_mode)
        cropped = ImageOps.fit(
            converted,
            AVATAR_SIZE,
            method=Image.Resampling.LANCZOS,
        )

        output = io.BytesIO()
        # Saving without passing exif=... automatically strips camera & GPS metadata
        cropped.save(output, format="WEBP", quality=AVATAR_WEBP_QUALITY, method=6)
        return output.getvalue()


async def _finalize_avatar_update(
    *,
    user_id: str,
    raw_key: str,
    webp_key: str,
) -> bool:
    """Conditionally swap avatar_key in PostgreSQL and invalidate Redis profile cache."""
    user_uuid = uuid.UUID(user_id)
    engine = create_async_engine(settings.DATABASE_URL, poolclass=NullPool)
    redis_client = aioredis.from_url(
        settings.REDIS_URL,
        encoding="utf-8",
        decode_responses=True,
    )
    try:
        session_factory = async_sessionmaker(bind=engine, class_=AsyncSession)
        async with session_factory() as session:
            # Race-Condition Guard: only update if user hasn't uploaded/deleted a newer avatar!
            stmt = (
                update(User)
                .where(
                    User.id == user_uuid,
                    User.deleted_at.is_(None),
                    User.avatar_key == raw_key,
                )
                .values(avatar_key=webp_key)
                .returning(User.id)
            )
            updated_id = await session.scalar(stmt)
            await session.commit()

        if updated_id is not None:
            await UserCacheRepository(redis_client).invalidate_profile(user_uuid)
            return True
        return False
    finally:
        await redis_client.aclose()
        await engine.dispose()


@celery_app.task(
    name="users.process_avatar_webp",
    autoretry_for=(Exception,),
    retry_backoff=True,
    retry_kwargs={"max_retries": 3},
)
def process_user_avatar_webp(
    *,
    user_id: str,
    raw_key: str,
    webp_key: str,
) -> str:
    """Download raw avatar from MinIO, convert to 256x256 WebP, swap DB key, clean raw."""
    raw_bytes = minio_manager.download_bytes(raw_key, private=False)
    webp_bytes = render_avatar_webp(raw_bytes)
    minio_manager.upload_bytes(
        webp_key,
        webp_bytes,
        content_type="image/webp",
        private=False,
    )

    updated = asyncio.run(
        _finalize_avatar_update(
            user_id=user_id,
            raw_key=raw_key,
            webp_key=webp_key,
        )
    )

    if updated:
        minio_manager.delete_object(raw_key, private=False)
        logger.info("Optimized avatar for user %s -> %s", user_id, webp_key)
        return webp_key

    # User deleted or replaced their avatar while we were resizing -> clean up orphan WebP
    minio_manager.delete_object(webp_key, private=False)
    minio_manager.delete_object(raw_key, private=False)
    logger.info("Skipped stale avatar optimization for user %s (%s)", user_id, raw_key)
    return "skipped"
