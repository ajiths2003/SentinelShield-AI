from datetime import datetime, timedelta, timezone
import uuid
import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.config import settings
from app.database.session import get_db
from app.models.entities import User
from app.services.stores import TokenStoreUnavailable, token_store

bearer = HTTPBearer(auto_error=False)


def revoke_token(jti: str, exp: int) -> None:
    token_store.revoke(jti, exp)


def clear_revoked_tokens() -> None:
    token_store.clear()


def is_revoked(jti: str) -> bool:
    return token_store.is_revoked(jti)


def create_token(username: str, role: str = "admin") -> str:
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=settings.token_minutes)
    payload = {
        "sub": username,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def decode_token(cred: HTTPAuthorizationCredentials | None) -> dict:
    if not cred or not cred.credentials:
        raise HTTPException(401, "Sign in again")
    try:
        data = jwt.decode(
            cred.credentials,
            settings.jwt_secret,
            algorithms=["HS256"],
            issuer=settings.jwt_issuer,
            audience=settings.jwt_audience,
            options={"require": ["sub", "exp", "iat", "iss", "aud", "jti"]},
        )
    except jwt.InvalidTokenError:
        raise HTTPException(401, "Sign in again")
    try:
        if is_revoked(data["jti"]):
            raise HTTPException(401, "Sign in again")
    except TokenStoreUnavailable:
        raise HTTPException(503, "Authentication state temporarily unavailable") from None
    return data


def require_admin_claims(
    cred: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> dict:
    data = decode_token(cred)
    user = db.scalar(select(User).where(User.username == data["sub"]))
    if user is None or not user.is_active or user.role != "admin":
        raise HTTPException(403, "Not allowed")
    return data


def require_admin(data: dict = Depends(require_admin_claims)) -> str:
    return data["sub"]
