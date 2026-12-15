from fastapi import APIRouter

from app.core.config import settings

api_v1_router = APIRouter(prefix=settings.API_V1_PREFIX)

# Module routers will be plugged in here as we build each domain:
# api_v1_router.include_router(auth_router)
# api_v1_router.include_router(users_router)
# api_v1_router.include_router(catalog_router)
