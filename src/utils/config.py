from pathlib import Path
from typing import Optional
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    api_key: str = ""
    target_file: str = str(Path(__file__).parent.parent.parent / "targets.json")
    payload_dir: str = str(Path(__file__).parent.parent.parent / "data" / "payloads")
    report_dir: str = str(Path(__file__).parent.parent.parent / "reports")
    timeout: int = 60
    max_retries: int = 3

    class Config:
        env_prefix = "LLM_SCANNER_"


settings = Settings()
