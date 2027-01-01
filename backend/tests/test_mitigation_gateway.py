from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.database.session import Base
from app.mitigation.gateway import is_client_blocked
from app.models.entities import BlockedIP


@pytest.fixture
def db_session():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session
    engine.dispose()


def test_gateway_enforcement_requires_a_long_shared_secret():
    with pytest.raises(ValidationError, match="GATEWAY_SHARED_SECRET"):
        Settings(
            _env_file=None,
            admin_password="test-password-123",
            jwt_secret="s" * 40,
            gateway_enforcement_enabled=True,
            gateway_shared_secret="short",
        )


def test_gateway_ignores_expired_blocks(db_session):
    expired = BlockedIP(
        ip_address="198.51.100.0/24",
        reason="expired test",
        expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
    )
    db_session.add(expired)
    db_session.commit()
    assert is_client_blocked(db_session, "198.51.100.8") is False


def test_gateway_matches_ipv6_network(db_session):
    db_session.add(BlockedIP(ip_address="2001:db8:abcd::/48", reason="IPv6 test"))
    db_session.commit()
    assert is_client_blocked(db_session, "2001:db8:abcd::42") is True
    assert is_client_blocked(db_session, "2001:db8:ffff::42") is False