from pathlib import Path
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=PROJECT_ROOT / ".env", extra="ignore")
    admin_username: str = Field(default="admin", min_length=1, max_length=64)
    admin_password: str = Field(min_length=12)
    jwt_secret: str = Field(min_length=32)
    jwt_issuer: str = Field(default="sentinelshield-ai", min_length=1)
    jwt_audience: str = Field(default="sentinelshield-dashboard", min_length=1)
    token_minutes: int = Field(default=30, ge=1, le=1440)
    # Comma-separated IPs of reverse proxies allowed to set X-Forwarded-For (e.g. "127.0.0.1")
    trusted_proxies: str = ""
    # SQLite fallback for local development; use postgresql+psycopg://... in production
    database_url: str = Field(default=f"sqlite:///{(PROJECT_ROOT / 'sentinelshield.db').as_posix()}")
    # Optional Redis URL (e.g. redis://localhost:6379/0); falls back to in-memory stores if empty
    redis_url: str = ""
    # Enabled only when requests pass through the configured Nginx auth_request gateway
    gateway_enforcement_enabled: bool = False
    gateway_shared_secret: str = ""

    @model_validator(mode="after")
    def validate_gateway_secret(self):
        if self.gateway_enforcement_enabled and len(self.gateway_shared_secret) < 32:
            raise ValueError("GATEWAY_SHARED_SECRET must contain at least 32 characters when gateway enforcement is enabled")
        return self

    @property
    def gateway_is_enforcing(self) -> bool:
        return self.gateway_enforcement_enabled and len(self.gateway_shared_secret) >= 32

    @property
    def trusted_proxy_set(self) -> frozenset[str]:
        return frozenset(ip.strip() for ip in self.trusted_proxies.split(",") if ip.strip())


settings = Settings()
