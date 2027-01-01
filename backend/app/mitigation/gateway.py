from datetime import datetime, timezone
import ipaddress

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.entities import BlockedIP


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def is_expired(entry: BlockedIP, now: datetime | None = None) -> bool:
    if entry.expires_at is None:
        return False
    return _as_utc(entry.expires_at) <= (now or datetime.now(timezone.utc))


def enforcement_status(entry: BlockedIP, now: datetime | None = None) -> str:
    if is_expired(entry, now):
        return "expired"
    return "enforced" if settings.gateway_is_enforcing else "pending_gateway"


def active_block_count(db: Session, now: datetime | None = None) -> int:
    return sum(
        1
        for entry in db.scalars(select(BlockedIP))
        if enforcement_status(entry, now) == "enforced"
    )


def is_client_blocked(db: Session, client_ip: str, now: datetime | None = None) -> bool:
    try:
        address = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    checked_at = now or datetime.now(timezone.utc)
    for entry in db.scalars(select(BlockedIP)):
        if is_expired(entry, checked_at):
            continue
        try:
            network = ipaddress.ip_network(entry.ip_address, strict=False)
        except ValueError:
            continue
        if address.version == network.version and address in network:
            return True
    return False