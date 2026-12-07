# -*- coding: utf-8 -*-
"""Web Push sender wrapper (pywebpush + VAPID) with 404/410 dead subscription cleanup."""

import json
import logging
import os

try:
    from pywebpush import WebPushException, webpush
except ImportError:  # Test ortaminda pywebpush kurulu olmayabilir; mock ile calisabilir
    WebPushException = Exception  # type: ignore
    webpush = None  # type: ignore

logger = logging.getLogger("csi_webpush")


def get_vapid_config() -> tuple[str, str, str]:
    pub = os.getenv("VAPID_PUBLIC_KEY", "").strip()
    priv = os.getenv("VAPID_PRIVATE_KEY", "").strip()
    subj = os.getenv("VAPID_SUBJECT", "mailto:admin@example.com").strip()
    return pub, priv, subj


def is_vapid_configured() -> bool:
    pub, priv, subj = get_vapid_config()
    return bool(pub and priv and subj)


def send_web_push(subscription_info: dict, payload: dict) -> tuple[bool, bool]:
    """Send one push notification. Returns (success, should_delete_subscription)."""
    pub, priv, subj = get_vapid_config()
    if not (pub and priv):
        logger.warning("VAPID anahtarlari tanimli degil; push atlandi.")
        return False, False
    if webpush is None:
        logger.warning("pywebpush paketi yuklu degil; push atlandi.")
        return False, False

    try:
        webpush(
            subscription_info=subscription_info,
            data=json.dumps(payload, ensure_ascii=False),
            vapid_private_key=priv,
            vapid_claims={"sub": subj},
            ttl=120,
        )
        return True, False
    except WebPushException as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        if status_code in (404, 410):
            logger.info("Gecersiz push aboneligi silinecek (HTTP %s).", status_code)
            return False, True
        logger.warning("WebPush hatasi (HTTP %s): %s", status_code, exc)
        return False, False
    except Exception as exc:
        logger.warning("Beklenmeyen push hatasi: %s", exc)
        return False, False
