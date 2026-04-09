from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Agentic SOC IR Playbook Analyzer"
    api_prefix: str = "/api"
    database_url: str = "postgresql+psycopg2://soc:soc@db:5432/soc_ir"
    risk_confirm_threshold: int = 75

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
