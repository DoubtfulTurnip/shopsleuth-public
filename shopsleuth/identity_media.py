"""Bounded, same-origin raster images for account avatars and login branding."""
import base64
import binascii
import io
import os
import time
from urllib.parse import urlsplit

import requests
from PIL import Image, UnidentifiedImageError

from .db import connection

MAX_IMAGE = 256 * 1024
MAX_ENCODED = ((MAX_IMAGE + 2) // 3) * 4
ICON_ENV = "SHOPSLEUTH_LOGIN_ICON_FILE"


def decode(value):
    if not isinstance(value, str) or not value or len(value) > MAX_ENCODED:
        raise ValueError("Choose a PNG, JPEG or WebP image under 256 KB.")
    try:
        return base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise ValueError("Choose a valid image.") from None


def raster(raw, size=128):
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_IMAGE:
        raise ValueError("Choose a PNG, JPEG or WebP image under 256 KB.")
    try:
        with Image.open(io.BytesIO(raw), formats=["PNG", "JPEG", "WEBP"]) as image:
            if not 0 < image.width <= 2048 or not 0 < image.height <= 2048 or getattr(image, "n_frames", 1) != 1:
                raise ValueError("Choose a still image up to 2048 pixels wide or tall.")
            image.load()
            image.thumbnail((size, size), Image.Resampling.LANCZOS)
            clean = Image.new("RGBA", image.size)
            clean.paste(image.convert("RGBA"))
            result = io.BytesIO()
            clean.save(result, "PNG")
            return result.getvalue()
    except (OSError, ValueError, UnidentifiedImageError, Image.DecompressionBombError):
        raise ValueError("Choose a valid, still PNG, JPEG or WebP image up to 2048 pixels wide or tall.") from None


def avatar(identity, issuer):
    """Use only a signed identity's raster data or its trusted issuer HTTPS origin.

    No credentials, redirects, cookies, query strings, or external hosts.
    Unsupported provider pictures simply use the normal initials fallback.
    """
    picture = identity.get("picture")
    if not isinstance(picture, str) or len(picture) > MAX_ENCODED + 40:
        return None
    try:
        for prefix in ("data:image/png;base64,", "data:image/jpeg;base64,", "data:image/webp;base64,"):
            if picture.startswith(prefix):
                return base64.b64encode(raster(decode(picture[len(prefix):]), 96)).decode("ascii")
        url, approved = urlsplit(picture), urlsplit(issuer)
        if (len(picture) > 1024 or url.scheme != "https" or url.hostname != approved.hostname
                or (url.port or 443) != (approved.port or 443) or url.username or url.password
                or url.query or url.fragment or not url.path.startswith("/") or any(ord(c) < 32 for c in picture)):
            return None
        with requests.Session() as client:
            client.trust_env = False
            deadline = time.monotonic() + 4
            with client.get(picture, timeout=(2, 2), allow_redirects=False, stream=True) as response:
                if response.status_code != 200 or response.headers.get("Content-Type", "").split(";")[0].lower() not in {"image/png", "image/jpeg", "image/webp"}:
                    return None
                raw = bytearray()
                for part in response.iter_content(8192):
                    raw += part
                    if len(raw) > MAX_IMAGE or time.monotonic() > deadline:
                        return None
        return base64.b64encode(raster(bytes(raw), 96)).decode("ascii")
    except (ValueError, OSError, requests.RequestException):
        return None


def icon_status(path):
    if ICON_ENV in os.environ:
        return {"source": "env", "env": ICON_ENV, "configured": icon(path) is not None}
    with connection(path) as db:
        exists = db.execute("SELECT 1 FROM login_icon WHERE id=1").fetchone()
    return {"source": "WebUI" if exists else "default", "env": None, "configured": bool(exists)}


def icon(path):
    if ICON_ENV in os.environ:
        try:
            with open(os.environ[ICON_ENV], "rb") as source:
                return raster(source.read(MAX_IMAGE + 1))
        except (OSError, ValueError):
            return None
    with connection(path) as db:
        row = db.execute("SELECT image FROM login_icon WHERE id=1").fetchone()
    return row["image"] if row else None


def set_icon(path, value):
    if ICON_ENV in os.environ:
        raise ValueError(f"Managed by {ICON_ENV}. Remove it from deployment and redeploy to edit here.")
    image = None if value is None else raster(decode(value))
    with connection(path) as db:
        if image is None:
            db.execute("DELETE FROM login_icon WHERE id=1")
        else:
            db.execute("INSERT INTO login_icon VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET image=excluded.image", (image,))
    return icon_status(path)
