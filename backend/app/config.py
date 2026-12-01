from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    PROJECT_NAME: str = "Auditify"
    VERSION: str = "0.1.0"
    DATABASE_URL: str = "sqlite+aiosqlite:///./auditify.db"
    
    # Safety limits (very important)
    MAX_CONCURRENT_SCANS: int = 3
    REQUEST_TIMEOUT: int = 10          # seconds
    MAX_REQUESTS_PER_SCAN: int = 50

    class Config:
        env_file = ".env"

settings = Settings()