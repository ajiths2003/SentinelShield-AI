from pathlib import Path
from pydantic import Field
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

    @property
    def trusted_proxy_set(self) -> frozenset[str]:
        return frozenset(ip.strip() for ip in self.trusted_proxies.split(",") if ip.strip())


settings = Settings()
