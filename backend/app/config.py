from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    jwt_secret: str
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 60
    database_url: str = "sqlite:///./gateway.db"
    llm_mode: str = "mock"
    seed_password: str = ""
    model_config = SettingsConfigDict(env_file=".env")


settings = Settings()
