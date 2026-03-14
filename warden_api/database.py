from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.pool import StaticPool
from sqlalchemy.orm import sessionmaker

from warden_api.db_models import Base
from warden_core.settings import WardenSettings


def build_engine(settings: WardenSettings):
    if settings.db_url.startswith("sqlite"):
        connect_args = {"check_same_thread": False}
        if settings.db_url.endswith(":memory:"):
            return create_engine(
                settings.db_url,
                future=True,
                connect_args=connect_args,
                poolclass=StaticPool,
            )
        return create_engine(settings.db_url, future=True, connect_args=connect_args)
    return create_engine(settings.db_url, future=True)


def build_session_factory(settings: WardenSettings):
    engine = build_engine(settings)
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)


def init_db(settings: WardenSettings) -> None:
    engine = build_engine(settings)
    Base.metadata.create_all(engine)
