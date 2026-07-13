from __future__ import annotations

import hashlib

from fastapi import Depends, Header, HTTPException, status

from app.config import Settings, get_settings
from app.models import ClientContext


def hash_api_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def authenticate_client(
    authorization: str | None = Header(default=None),
    settings: Settings = Depends(get_settings),
) -> ClientContext:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token",
        )

    raw_key = authorization.split(" ", 1)[1].strip()
    client_id = settings.parsed_client_keys().get(raw_key)
    if not client_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid client API key",
        )

    return ClientContext(client_id=client_id, api_key_hash=hash_api_key(raw_key))
