# -*- coding: utf-8 -*-
"""Database layer (PostgreSQL via psycopg3 in production, SQLite locally)."""

import os
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
    inspect,
    text,
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker

Base = declarative_base()


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def normalize_database_url(raw_url: str | None) -> str:
    """Normalize Render/Neon/Supabase PostgreSQL URLs for SQLAlchemy 2.x + psycopg3."""
    url = (raw_url or "").strip()
    if not url:
        return "sqlite:///./local_dev.db"
    if url.startswith("postgres://"):
        url = "postgresql+psycopg://" + url[len("postgres://") :]
    elif url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


DATABASE_URL = normalize_database_url(os.getenv("DATABASE_URL"))
IS_SQLITE = DATABASE_URL.startswith("sqlite:")

_engine_kwargs: dict = {"pool_pre_ping": True}
if IS_SQLITE:
    _engine_kwargs["connect_args"] = {"check_same_thread": False}

engine = create_engine(DATABASE_URL, **_engine_kwargs)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)

    devices = relationship("Device", back_populates="owner", cascade="all, delete-orphan")
    subscriptions = relationship(
        "PushSubscription", back_populates="user", cascade="all, delete-orphan"
    )


class Device(Base):
    __tablename__ = "devices"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(String(64), unique=True, nullable=False, index=True)
    device_token_hash = Column(String(64), nullable=False)
    owner_user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(100), nullable=False)
    board_type = Column(String(32), default="k10", nullable=False)
    cooldown_sec = Column(Integer, default=30, nullable=False)
    sensitivity = Column(Integer, default=5, nullable=False)
    armed = Column(Boolean, default=True, nullable=False)
    last_seen_at = Column(DateTime, nullable=True)
    last_temp_c = Column(Float, nullable=True)
    last_humi_rh = Column(Float, nullable=True)
    last_event_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utcnow, nullable=False)

    owner = relationship("User", back_populates="devices")


class PushSubscription(Base):
    __tablename__ = "push_subscriptions"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    endpoint = Column(Text, unique=True, nullable=False)
    p256dh = Column(String(255), nullable=False)
    auth = Column(String(255), nullable=False)
    user_agent = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=utcnow, nullable=False)
    last_success_at = Column(DateTime, nullable=True)

    user = relationship("User", back_populates="subscriptions")


class MotionEvent(Base):
    __tablename__ = "motion_events"

    id = Column(Integer, primary_key=True, index=True)
    device_id = Column(
        String(64), ForeignKey("devices.device_id", ondelete="CASCADE"), nullable=False, index=True
    )
    score = Column(Integer, nullable=False)
    temp_c = Column(Float, nullable=True)
    humi_rh = Column(Float, nullable=True)
    push_sent_count = Column(Integer, default=0, nullable=False)
    created_at = Column(DateTime, default=utcnow, nullable=False)


def ensure_schema_migrations():
    """Safely upgrade existing tables without losing live data."""
    insp = inspect(engine)
    if "devices" in insp.get_table_names():
        cols = {c["name"] for c in insp.get_columns("devices")}
        if "sensitivity" not in cols:
            with engine.begin() as conn:
                conn.execute(
                    text("ALTER TABLE devices ADD COLUMN sensitivity INTEGER NOT NULL DEFAULT 5")
                )


def init_db():
    Base.metadata.create_all(bind=engine)
    ensure_schema_migrations()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
