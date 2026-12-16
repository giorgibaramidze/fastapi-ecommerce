from collections.abc import AsyncGenerator

import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.engine import URL
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import settings
from app.db.models import Base
from app.db.session import get_db
from app.main import create_app
from app.managers.redis import RedisManager, get_redis

TEST_DB_NAME = f"{settings.POSTGRES_DB}_test"
TEST_REDIS_DB = 15


def _build_pg_url(db_name: str) -> str:
    return URL.create(
        "postgresql+asyncpg",
        username=settings.POSTGRES_USER,
        password=settings.POSTGRES_PASSWORD,
        host=settings.POSTGRES_HOST,
        port=settings.POSTGRES_PORT,
        database=db_name,
    ).render_as_string(hide_password=False)


@pytest_asyncio.fixture(scope="session", autouse=True)
async def setup_test_database() -> AsyncGenerator[None, None]:
    """Create the isolated *_test database once per test session and sync schema."""
    admin_engine = create_async_engine(
        _build_pg_url("postgres"),
        isolation_level="AUTOCOMMIT",
        poolclass=NullPool,
    )
    async with admin_engine.connect() as conn:
        exists = await conn.scalar(
            text("SELECT 1 FROM pg_database WHERE datname = :name"),
            {"name": TEST_DB_NAME},
        )
        if not exists:
            await conn.execute(text(f'CREATE DATABASE "{TEST_DB_NAME}"'))
    await admin_engine.dispose()

    test_engine = create_async_engine(_build_pg_url(TEST_DB_NAME), poolclass=NullPool)
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    await test_engine.dispose()
    yield


@pytest_asyncio.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    """Provide an isolated DB session rolled back via SAVEPOINT after each test."""
    engine = create_async_engine(_build_pg_url(TEST_DB_NAME), poolclass=NullPool)
    async with engine.connect() as connection:
        transaction = await connection.begin()
        session_factory = async_sessionmaker(
            bind=connection,
            class_=AsyncSession,
            expire_on_commit=False,
            autoflush=False,
            join_transaction_mode="create_savepoint",
        )
        async with session_factory() as session:
            yield session
        await transaction.rollback()
    await engine.dispose()


@pytest_asyncio.fixture
async def test_redis() -> AsyncGenerator[RedisManager, None]:
    """Provide a clean isolated Redis DB 15 flushed before & after each test."""
    manager = RedisManager(settings._build_redis_url(TEST_REDIS_DB))
    await manager.connect()
    await manager.client.flushdb()
    try:
        yield manager
    finally:
        await manager.client.flushdb()
        await manager.disconnect()


@pytest_asyncio.fixture
async def app(
    db_session: AsyncSession,
    test_redis: RedisManager,
) -> AsyncGenerator[FastAPI, None]:
    test_app = create_app()

    async def _override_get_db() -> AsyncGenerator[AsyncSession, None]:
        yield db_session

    def _override_get_redis():
        return test_redis.client

    test_app.dependency_overrides[get_db] = _override_get_db
    test_app.dependency_overrides[get_redis] = _override_get_redis
    yield test_app
    test_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app: FastAPI) -> AsyncGenerator[AsyncClient, None]:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as async_client:
        yield async_client
