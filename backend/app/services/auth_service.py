import base64
import hashlib
import hmac
import secrets
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.config import settings
from app.models.entities import AuditLog, User

# scrypt parameters tuned for interactive login with zero native-extension risk on Windows
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_DKLEN = 32


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_DKLEN,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    digest_b64 = base64.b64encode(digest).decode("ascii")
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt_b64}${digest_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, n_s, r_s, p_s, salt_b64, digest_b64 = stored_hash.split("$", 5)
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected = base64.b64decode(digest_b64.encode("ascii"))
        computed = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(computed, expected)
    except (ValueError, TypeError):
        return False


def ensure_bootstrap_admin(db: Session) -> User:
    existing = db.scalar(select(User).where(User.username == settings.admin_username))
    if existing is not None:
        return existing
    user = User(
        username=settings.admin_username,
        password_hash=hash_password(settings.admin_password),
        role="admin",
        is_active=True,
    )
    db.add(user)
    db.add(AuditLog(actor="system", action="user.bootstrap", target=user.username, details="Initial admin created"))
    db.commit()
    db.refresh(user)
    return user


# Precomputed dummy hash to equalize timing when a username does not exist
_DUMMY_HASH = hash_password("sentinelshield-dummy-timing-guard")


def authenticate_user(db: Session, username: str, password: str) -> User | None:
    user = db.scalar(select(User).where(User.username == username))
    if user is None or not user.is_active:
        verify_password(password, _DUMMY_HASH)
        return None
    if not verify_password(password, user.password_hash):
        return None
    return user


def write_audit_log(db: Session, actor: str, action: str, target: str, details: str = "") -> None:
    db.add(AuditLog(actor=actor, action=action, target=target, details=details))
