# -*- coding: utf-8 -*-
"""BIOSTURK CSI Web Push Alert Backend (FastAPI + PWA + VAPID + PostgreSQL/SQLite)."""

import base64
import hashlib
import hmac
import logging
import os
import secrets
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import timedelta

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

import push_service
from db import (
    IS_SQLITE,
    Device,
    MotionEvent,
    PushSubscription,
    User,
    get_db,
    init_db,
    utcnow,
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
_static_sub = os.path.join(BASE_DIR, "static")
STATIC_DIR = _static_sub if os.path.isdir(_static_sub) else BASE_DIR
load_dotenv(os.path.join(BASE_DIR, ".env"))

logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(levelname)s %(message)s")
logger = logging.getLogger("csi_alert_app")

JWT_SECRET = os.getenv("JWT_SECRET", "").strip() or secrets.token_urlsafe(32)
ALLOW_SELF_REGISTER = os.getenv("ALLOW_SELF_REGISTER", "true").strip().lower() in (
    "1", "true", "yes", "on"
)
SESSION_COOKIE_NAME = "csi_alert_session"
SESSION_TTL_SEC = 30 * 24 * 3600

_rate_buckets: dict[str, deque[float]] = defaultdict(deque)


def check_rate_limit(key: str, max_hits: int, window_sec: float):
    now = time.monotonic()
    q = _rate_buckets[key]
    while q and (now - q[0]) > window_sec:
        q.popleft()
    if len(q) >= max_hits:
        raise HTTPException(status_code=429, detail="Cok fazla istek, lutfen biraz bekleyin.")
    q.append(now)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return "pbkdf2$120000$" + base64.b64encode(salt).decode("ascii") + "$" + base64.b64encode(dk).decode("ascii")


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, iters_s, salt_b64, dk_b64 = stored.split("$", 3)
        if scheme != "pbkdf2":
            return False
        iters = int(iters_s)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def hash_device_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session_token(user_id: int) -> str:
    exp = int(time.time()) + SESSION_TTL_SEC
    payload = f"{user_id}.{exp}".encode("ascii")
    sig = hmac.new(JWT_SECRET.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    raw = f"{user_id}.{exp}.{sig}".encode("ascii")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def verify_session_token(token: str | None) -> int | None:
    if not token:
        return None
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii")).decode("ascii")
        uid_s, exp_s, sig = raw.split(".", 2)
        if int(exp_s) < int(time.time()):
            return None
        payload = f"{uid_s}.{exp_s}".encode("ascii")
        expected = hmac.new(JWT_SECRET.encode("utf-8"), payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        return int(uid_s)
    except Exception:
        return None


def _is_https_request(request: Request) -> bool:
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "").lower()
    env_flag = os.getenv("COOKIE_SECURE", "").strip().lower()
    if env_flag in ("false", "0", "no"):
        return False
    return proto == "https"


def set_session_cookie(response: Response, request: Request, user_id: int) -> str:
    tok = create_session_token(user_id)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=tok,
        max_age=SESSION_TTL_SEC,
        httponly=True,
        samesite="lax",
        secure=_is_https_request(request),
        path="/",
    )
    return tok


def get_current_user(
    request: Request,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> User:
    token = None
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
    if not token:
        token = request.cookies.get(SESSION_COOKIE_NAME)
    uid = verify_session_token(token)
    if not uid:
        raise HTTPException(status_code=401, detail="Oturum gecersiz veya suresi dolmus")
    user = db.query(User).filter(User.id == uid).first()
    if not user:
        raise HTTPException(status_code=401, detail="Kullanici bulunamadi")
    return user


def authenticate_device(
    x_device_id: str | None,
    x_device_token: str | None,
    db: Session,
) -> Device:
    if not x_device_id or not x_device_token:
        raise HTTPException(status_code=401, detail="Eksik cihaz kimlik bilgisi")
    dev = db.query(Device).filter(Device.device_id == x_device_id.strip()).first()
    if not dev:
        raise HTTPException(status_code=401, detail="Bilinmeyen cihaz")
    cand_hash = hash_device_token(x_device_token.strip())
    if not hmac.compare_digest(dev.device_token_hash, cand_hash):
        raise HTTPException(status_code=401, detail="Gecersiz cihaz tokeni")
    return dev


def dispatch_push_to_user(db: Session, user_id: int, payload: dict) -> int:
    subs = db.query(PushSubscription).filter(PushSubscription.user_id == user_id).all()
    sent_count = 0
    now = utcnow()
    for sub in subs:
        sub_info = {
            "endpoint": sub.endpoint,
            "keys": {"p256dh": sub.p256dh, "auth": sub.auth},
        }
        ok, should_delete = push_service.send_web_push(sub_info, payload)
        if ok:
            sent_count += 1
            sub.last_success_at = now
        elif should_delete:
            db.delete(sub)
    db.commit()
    return sent_count


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    logger.info("DB hazir (sqlite=%s), VAPID=%s", IS_SQLITE, push_service.is_vapid_configured())
    yield


app = FastAPI(title="BIOSTURK CSI Web Push Alert", version="1.0.0", lifespan=lifespan)
if os.path.isdir(_static_sub):
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


# =====================================================================
# PYDANTIC SCHEMAS
# =====================================================================
class AuthRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=6, max_length=128)


class DeviceRegisterRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=80)
    board_type: str = Field(default="k10", pattern="^(k10|esp32s3)$")
    cooldown_sec: int = Field(default=30, ge=5, le=3600)
    sensitivity: int = Field(default=5, ge=1, le=10)


class DeviceUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    armed: bool | None = None
    cooldown_sec: int | None = Field(default=None, ge=5, le=3600)
    sensitivity: int | None = Field(default=None, ge=1, le=10)


class PushKeys(BaseModel):
    p256dh: str = Field(..., min_length=8, max_length=255)
    auth: str = Field(..., min_length=8, max_length=255)


class PushSubscribeRequest(BaseModel):
    endpoint: str = Field(..., min_length=10, max_length=2000)
    keys: PushKeys


class UnsubscribeRequest(BaseModel):
    endpoint: str = Field(..., min_length=10, max_length=2000)


class DeviceSensorPayload(BaseModel):
    score: int = Field(default=0, ge=0, le=100)
    temp_c: float | None = Field(default=None, ge=-45.0, le=90.0)
    humi_rh: float | None = Field(default=None, ge=0.0, le=100.0)
    board: str | None = Field(default=None, max_length=32)


# =====================================================================
# PWA STATIC ROUTES
# =====================================================================
@app.get("/")
async def pwa_index():
    return FileResponse(os.path.join(STATIC_DIR, "index.html"))


@app.get("/manifest.json")
async def pwa_manifest():
    return FileResponse(
        os.path.join(STATIC_DIR, "manifest.json"),
        media_type="application/manifest+json",
    )


@app.get("/sw.js")
async def pwa_sw():
    return FileResponse(
        os.path.join(STATIC_DIR, "sw.js"),
        media_type="application/javascript",
        headers={"Service-Worker-Allowed": "/", "Cache-Control": "no-cache"},
    )


@app.get("/icon-192.png")
async def pwa_icon_192():
    return FileResponse(os.path.join(STATIC_DIR, "icon-192.png"), media_type="image/png")


@app.get("/icon-512.png")
async def pwa_icon_512():
    return FileResponse(os.path.join(STATIC_DIR, "icon-512.png"), media_type="image/png")


# =====================================================================
# HEALTH & AUTH ENDPOINTS
# =====================================================================
@app.get("/health")
async def health():
    return {
        "status": "ok",
        "db": "sqlite" if IS_SQLITE else "postgres",
        "vapid_configured": push_service.is_vapid_configured(),
        "self_register": ALLOW_SELF_REGISTER,
    }


@app.post("/api/auth/register")
async def register(
    body: AuthRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(f"auth:{client_ip}", 15, 60.0)
    if not ALLOW_SELF_REGISTER:
        raise HTTPException(status_code=403, detail="Yeni kayit kapali")

    email = body.email.strip().lower()
    if "@" not in email or "." not in email.split("@")[-1]:
        raise HTTPException(status_code=400, detail="Gecerli bir e-posta adresi girin")

    existing = db.query(User).filter(User.email == email).first()
    if existing:
        raise HTTPException(status_code=409, detail="Bu e-posta zaten kayitli")

    user = User(email=email, password_hash=hash_password(body.password))
    db.add(user)
    db.commit()
    db.refresh(user)

    tok = set_session_cookie(response, request, user.id)
    return {"id": user.id, "email": user.email, "token": tok}


@app.post("/api/auth/login")
async def login(
    body: AuthRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
):
    client_ip = request.client.host if request.client else "unknown"
    check_rate_limit(f"auth:{client_ip}", 20, 60.0)

    email = body.email.strip().lower()
    user = db.query(User).filter(User.email == email).first()
    if not user or not verify_password(body.password, user.password_hash):
        raise HTTPException(status_code=401, detail="E-posta veya sifre hatali")

    tok = set_session_cookie(response, request, user.id)
    return {"id": user.id, "email": user.email, "token": tok}


@app.post("/api/auth/logout")
async def logout(response: Response):
    response.delete_cookie(SESSION_COOKIE_NAME, path="/")
    return {"status": "ok"}


@app.get("/api/auth/me")
async def auth_me(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    sub_count = db.query(PushSubscription).filter(PushSubscription.user_id == user.id).count()
    return {"id": user.id, "email": user.email, "push_subscriptions": sub_count}


# =====================================================================
# WEB PUSH ENDPOINTS
# =====================================================================
@app.get("/api/push/vapid-public-key")
async def get_vapid_public_key():
    pub, _, _ = push_service.get_vapid_config()
    return {"publicKey": pub, "configured": bool(pub)}


@app.post("/api/push/subscribe")
async def push_subscribe(
    body: PushSubscribeRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    ua = (request.headers.get("user-agent") or "")[:250]
    existing = db.query(PushSubscription).filter(PushSubscription.endpoint == body.endpoint).first()
    if existing:
        existing.user_id = user.id
        existing.p256dh = body.keys.p256dh
        existing.auth = body.keys.auth
        existing.user_agent = ua
    else:
        sub = PushSubscription(
            user_id=user.id,
            endpoint=body.endpoint,
            p256dh=body.keys.p256dh,
            auth=body.keys.auth,
            user_agent=ua,
        )
        db.add(sub)
    db.commit()
    total = db.query(PushSubscription).filter(PushSubscription.user_id == user.id).count()
    return {"status": "subscribed", "subscriptions": total}


@app.delete("/api/push/unsubscribe")
async def push_unsubscribe(
    body: UnsubscribeRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    deleted = (
        db.query(PushSubscription)
        .filter(PushSubscription.user_id == user.id, PushSubscription.endpoint == body.endpoint)
        .delete()
    )
    db.commit()
    return {"deleted": deleted}


@app.post("/api/push/test")
async def push_test(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not push_service.is_vapid_configured():
        raise HTTPException(status_code=503, detail="VAPID anahtarlari sunucuda tanimli degil")
    payload = {
        "title": "Test Bildirimi — CSI Alarm",
        "body": "Tarayiciniz kilit ekrani push bildirimleri icin hazir.",
        "url": "/",
        "tag": "csi-test",
    }
    sent = dispatch_push_to_user(db, user.id, payload)
    if sent == 0:
        raise HTTPException(
            status_code=400,
            detail="Aktif bildirim aboneligi bulunamadi. Once Bildirimlere Izin Ver butonuna basin.",
        )
    return {"status": "sent", "push_sent": sent}


# =====================================================================
# DEVICE MANAGEMENT ENDPOINTS
# =====================================================================
@app.post("/api/devices/register")
async def register_device(
    body: DeviceRegisterRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    prefix = "k10" if body.board_type == "k10" else "s3"
    device_id = f"{prefix}-{secrets.token_hex(4)}"
    plain_token = secrets.token_urlsafe(24)

    dev = Device(
        device_id=device_id,
        device_token_hash=hash_device_token(plain_token),
        owner_user_id=user.id,
        name=body.name.strip(),
        board_type=body.board_type,
        cooldown_sec=body.cooldown_sec,
        sensitivity=body.sensitivity,
        armed=True,
    )
    db.add(dev)
    db.commit()
    db.refresh(dev)
    return {
        "device_id": dev.device_id,
        "device_token": plain_token,
        "name": dev.name,
        "board_type": dev.board_type,
        "cooldown_sec": dev.cooldown_sec,
        "sensitivity": dev.sensitivity,
        "armed": dev.armed,
    }


@app.get("/api/devices")
async def list_devices(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    now = utcnow()
    rows = (
        db.query(Device)
        .filter(Device.owner_user_id == user.id)
        .order_by(Device.created_at.desc())
        .all()
    )
    items = []
    for d in rows:
        online = bool(d.last_seen_at and (now - d.last_seen_at) <= timedelta(minutes=15))
        items.append(
            {
                "device_id": d.device_id,
                "name": d.name,
                "board_type": d.board_type,
                "cooldown_sec": d.cooldown_sec,
                "sensitivity": d.sensitivity if d.sensitivity is not None else 5,
                "armed": d.armed,
                "online": online,
                "last_seen_at": d.last_seen_at.isoformat() + "Z" if d.last_seen_at else None,
                "last_event_at": d.last_event_at.isoformat() + "Z" if d.last_event_at else None,
                "last_temp_c": d.last_temp_c,
                "last_humi_rh": d.last_humi_rh,
            }
        )
    return {"devices": items}


@app.patch("/api/devices/{device_id}")
async def update_device(
    device_id: str,
    body: DeviceUpdateRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    dev = (
        db.query(Device)
        .filter(Device.device_id == device_id, Device.owner_user_id == user.id)
        .first()
    )
    if not dev:
        raise HTTPException(status_code=404, detail="Cihaz bulunamadi")
    if body.name is not None:
        dev.name = body.name.strip()
    if body.armed is not None:
        dev.armed = body.armed
    if body.cooldown_sec is not None:
        dev.cooldown_sec = body.cooldown_sec
    if body.sensitivity is not None:
        dev.sensitivity = body.sensitivity
    db.commit()
    return {
        "device_id": dev.device_id,
        "name": dev.name,
        "armed": dev.armed,
        "cooldown_sec": dev.cooldown_sec,
        "sensitivity": dev.sensitivity if dev.sensitivity is not None else 5,
    }


@app.delete("/api/devices/{device_id}")
async def delete_device(
    device_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    dev = (
        db.query(Device)
        .filter(Device.device_id == device_id, Device.owner_user_id == user.id)
        .first()
    )
    if not dev:
        raise HTTPException(status_code=404, detail="Cihaz bulunamadi")
    db.delete(dev)
    db.commit()
    return {"status": "deleted"}


@app.get("/api/events")
async def list_events(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    dev_map = {
        d.device_id: d.name
        for d in db.query(Device).filter(Device.owner_user_id == user.id).all()
    }
    if not dev_map:
        return {"events": []}
    events = (
        db.query(MotionEvent)
        .filter(MotionEvent.device_id.in_(list(dev_map.keys())))
        .order_by(MotionEvent.created_at.desc())
        .limit(50)
        .all()
    )
    return {
        "events": [
            {
                "id": e.id,
                "device_id": e.device_id,
                "device_name": dev_map.get(e.device_id, e.device_id),
                "score": e.score,
                "temp_c": e.temp_c,
                "humi_rh": e.humi_rh,
                "push_sent_count": e.push_sent_count,
                "created_at": e.created_at.isoformat() + "Z",
            }
            for e in events
        ]
    }


# =====================================================================
# DEVICE TELEMETRY & MOTION PUSH ENDPOINTS
# =====================================================================
@app.post("/api/heartbeat")
async def device_heartbeat(
    body: DeviceSensorPayload | None = None,
    x_device_id: str | None = Header(default=None),
    x_device_token: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    dev = authenticate_device(x_device_id, x_device_token, db)
    dev.last_seen_at = utcnow()
    if body:
        if body.temp_c is not None:
            dev.last_temp_c = round(body.temp_c, 1)
        if body.humi_rh is not None:
            dev.last_humi_rh = round(body.humi_rh, 1)
    db.commit()
    return {
        "status": "ok",
        "armed": dev.armed,
        "cooldown_sec": dev.cooldown_sec,
        "sensitivity": dev.sensitivity if dev.sensitivity is not None else 5,
    }


@app.post("/api/motion-event")
async def device_motion_event(
    body: DeviceSensorPayload,
    x_device_id: str | None = Header(default=None),
    x_device_token: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    dev = authenticate_device(x_device_id, x_device_token, db)
    check_rate_limit(f"dev:{dev.device_id}", 30, 60.0)

    now = utcnow()
    dev.last_seen_at = now
    if body.temp_c is not None:
        dev.last_temp_c = round(body.temp_c, 1)
    if body.humi_rh is not None:
        dev.last_humi_rh = round(body.humi_rh, 1)

    if not dev.armed:
        db.commit()
        return {
            "status": "disarmed",
            "push_sent": 0,
            "armed": False,
            "cooldown_sec": dev.cooldown_sec,
            "sensitivity": dev.sensitivity if dev.sensitivity is not None else 5,
        }

    if dev.last_event_at and (now - dev.last_event_at).total_seconds() < dev.cooldown_sec:
        db.commit()
        return {
            "status": "cooldown",
            "push_sent": 0,
            "armed": True,
            "cooldown_sec": dev.cooldown_sec,
            "sensitivity": dev.sensitivity if dev.sensitivity is not None else 5,
        }

    dev.last_event_at = now
    parts = [f"Skor: {body.score}/100"]
    if body.temp_c is not None:
        parts.append(f"{body.temp_c:.1f} °C")
    if body.humi_rh is not None:
        parts.append(f"%{body.humi_rh:.0f} nem")

    push_payload = {
        "title": f"Hareket Algılandı — {dev.name}",
        "body": " • ".join(parts),
        "url": "/",
        "tag": f"motion-{dev.device_id}",
    }
    sent = dispatch_push_to_user(db, dev.owner_user_id, push_payload)

    ev = MotionEvent(
        device_id=dev.device_id,
        score=body.score,
        temp_c=round(body.temp_c, 1) if body.temp_c is not None else None,
        humi_rh=round(body.humi_rh, 1) if body.humi_rh is not None else None,
        push_sent_count=sent,
        created_at=now,
    )
    db.add(ev)
    db.commit()

    return {
        "status": "sent",
        "push_sent": sent,
        "armed": dev.armed,
        "cooldown_sec": dev.cooldown_sec,
        "sensitivity": dev.sensitivity if dev.sensitivity is not None else 5,
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "10000")))
