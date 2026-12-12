import os
from pathlib import Path
from pydantic_settings import BaseSettings

ROOT_DIR = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    gatehouse_env: str = "development"
    gatehouse_log_level: str = "INFO"
    gemini_api_key: str = ""
    openai_api_key: str = ""
    llm_provider: str = "auto"
    llm_timeout_seconds: float = 8.0
    github_webhook_secret: str = "gatehouse-dev-secret"
    opa_binary_path: str = "opa"
    policy_dir: str = str(ROOT_DIR / "policies")
    ledger_db_path: str = str(ROOT_DIR / "data" / "gatehouse_ledger.db")
    redis_url: str = ""
    cooldown_hours: float = 72.0

    class Config:
        env_file = str(ROOT_DIR / ".env")
        extra = "ignore"


settings = Settings()
os.makedirs(Path(settings.ledger_db_path).parent, exist_ok=True)
