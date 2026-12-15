from app.db.base import Base

# Import ORM models here as we create each module so Alembic and SQLAlchemy
# relationships always discover every table:
# from app.modules.users.models import User, UserAddress, UserOAuthAccount

__all__ = ["Base"]
