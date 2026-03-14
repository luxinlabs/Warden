from pydantic_settings import BaseSettings, SettingsConfigDict


class WardenSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="WARDEN_", env_file=".env", extra="ignore")

    env: str = "dev"
    db_url: str = "sqlite+pysqlite:///./warden.db"
    signing_key: str = "dev-signing-key"
    supervisor_mode: str = "strict"
