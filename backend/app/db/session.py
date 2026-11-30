from __future__ import annotations

from collections.abc import Generator

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session as DBSession, sessionmaker

from app.core.config import Settings, get_settings

_engine: Engine | None = None
_session_factory: sessionmaker[DBSession] | None = None


def init_engine(settings: Settings | None = None, *, use_migrator: bool = False) -> Engine:
    cfg = settings or get_settings()
    url = cfg.migrator_db_url if use_migrator else cfg.app_db_url
    return create_engine(
        url,
        connect_args=cfg.db_connect_args,
        pool_pre_ping=True,
        pool_size=10,
        max_overflow=10,
    )


def get_session_factory() -> sessionmaker[DBSession]:
    global _engine, _session_factory
    if _session_factory is None:
        _engine = init_engine()
        _session_factory = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False)
    return _session_factory


def reset_db_engine() -> None:
    global _engine, _session_factory
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _session_factory = None


def get_db() -> Generator[DBSession, None, None]:
    factory = get_session_factory()
    db = factory()
    try:
        yield db
    finally:
        db.close()
