from fastapi import APIRouter

from app.core.config import settings
from app.modules.auth.router import router as auth_router

api_v1_router = APIRouter(prefix=settings.API_V1_PREFIX)
api_v1_router.include_router(auth_router)
