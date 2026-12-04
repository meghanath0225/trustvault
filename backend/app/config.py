from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "TrustVault"
    environment: str = "development"  # development | production | test
    database_url: str = "sqlite:///./trustvault.db"

    session_cookie_name: str = "tv_session"
    session_ttl_hours: int = 24
    cookie_secure: bool = False
    cookie_samesite: str = "lax"

    max_upload_bytes: int = 10 * 1024 * 1024  # 10 MB
    audit_signing_secret: str = "dev-only-audit-secret-change-in-production"

    # Optional comma-separated allowed origins for CORS in dev
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Optional bootstrap admin (never exposed via public signup)
    admin_seed_email: str | None = None
    admin_seed_password: str | None = None
    admin_seed_name: str = "System Admin"

    @property
    def sqlalchemy_database_url(self) -> str:
        url = self.database_url.strip()
        if url.startswith("postgres://"):
            return "postgresql+psycopg://" + url[len("postgres://"):]
        if url.startswith("postgresql://") and "+psycopg" not in url:
            return "postgresql+psycopg://" + url[len("postgresql://"):]
        return url

    @property
    def is_sqlite(self) -> bool:
        return self.sqlalchemy_database_url.startswith("sqlite")


settings = Settings()
