from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_name: str = "secure-model-serving-gateway"
    environment: str = "local"
    host: str = "0.0.0.0"
    port: int = 8080

    client_api_keys: str = "demo-client-key:demo-client"

    llm_provider: str = "mock"
    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    anthropic_api_key: str = ""
    anthropic_base_url: str = "https://api.anthropic.com"
    ollama_base_url: str = "http://localhost:11434"

    database_url: str = "sqlite:///./data/gateway.db"
    policy_file: Path = Path("./config/policies.yaml")
    audit_log_file: Path = Path("./data/audit.jsonl")

    max_input_chars: int = 12_000
    max_output_chars: int = 20_000
    redact_pii: bool = True
    injection_model_enabled: bool = False
    injection_model_name: str = ""
    input_block_threshold: float = Field(default=0.72, ge=0.0, le=1.0)
    output_approval_threshold: float = Field(default=0.82, ge=0.0, le=1.0)

    per_client_requests_per_minute: int = Field(default=60, ge=1)
    global_requests_per_minute: int = Field(default=600, ge=1)
    anomaly_window_size: int = Field(default=25, ge=3)
    anomaly_similarity_threshold: float = Field(default=0.88, ge=0.0, le=1.0)

    def parsed_client_keys(self) -> dict[str, str]:
        parsed: dict[str, str] = {}
        for pair in self.client_api_keys.split(","):
            if not pair.strip():
                continue
            if ":" not in pair:
                raise ValueError("CLIENT_API_KEYS must use client-key:client-id pairs")
            raw_key, client_id = pair.split(":", 1)
            parsed[raw_key.strip()] = client_id.strip()
        return parsed


@lru_cache
def get_settings() -> Settings:
    return Settings()
