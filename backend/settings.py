"""Every setting, read once from the environment and .env. Nothing here is ever sent to the browser."""

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load(path: Path) -> None:
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        name, separator, value = line.strip().partition("=")
        if separator and not name.startswith("#"):
            os.environ.setdefault(name.strip(), value.strip().strip("\"'"))


def _text(name: str, default: str = "") -> str:
    return os.environ.get(name) or default


def _number(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name) or default)
    except ValueError:
        return default


@dataclass
class Settings:
    environment: str = field(default_factory=lambda: _text("APP_ENV", "local"))
    host: str = field(default_factory=lambda: _text("BACKEND_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: _number("BACKEND_PORT", 5000))
    sample_port: int = field(default_factory=lambda: _number("HONEYSHOP_PORT", 5100))
    decoy_port: int = field(default_factory=lambda: _number("DECOY_PORT", 5200))
    dashboard_url: str = field(default_factory=lambda: _text("DASHBOARD_PUBLIC_URL"))
    sample_url: str = field(default_factory=lambda: _text("SHOP_PUBLIC_URL"))
    decoy_url: str = field(default_factory=lambda: _text("DECOY_PUBLIC_URL"))
    # The addresses the shop and decoy previews end up on after a sign-in redirect, space separated.
    frame_sources: str = field(default_factory=lambda: _text("FRAME_SOURCES"))
    step_delay: float = field(default_factory=lambda: _number("DEMO_STAGE_DELAY_MS", 600) / 1000)
    data: Path = field(default_factory=lambda: (ROOT / _text("DATA_DIRECTORY", ".honeytrap")).resolve())
    twins: Path = field(default_factory=lambda: (ROOT / _text("DECOY_DIRECTORY", "generated-twins")).resolve())
    database: str = field(default_factory=lambda: _text("DATABASE_URL"))
    session_hours: int = field(default_factory=lambda: _number("SESSION_HOURS", 12))
    admin_username: str = field(default_factory=lambda: _text("ADMIN_USERNAME", "admin"))
    admin_password: str = field(default_factory=lambda: _text("ADMIN_PASSWORD"))
    allow_local_sign_in: bool = field(default_factory=lambda: _text("LOCAL_SIGN_IN", "yes") == "yes")
    # An open demo: anyone may use the dashboard without a password, as the guest account.
    open_dashboard: bool = field(default_factory=lambda: _text("OPEN_DASHBOARD", "no") == "yes")
    # Paid: used only when AI_PROVIDER is "bedrock" and a model and region are set.
    ai_provider: str = field(default_factory=lambda: _text("AI_PROVIDER", "deterministic"))
    bedrock_region: str = field(default_factory=lambda: _text("BEDROCK_REGION") or _text("AWS_REGION"))
    bedrock_model: str = field(default_factory=lambda: _text("BEDROCK_MODEL_ID"))
    bedrock_embedding_model: str = field(default_factory=lambda: _text("BEDROCK_EMBEDDING_MODEL_ID"))
    # How often the security documents are fetched again. 0 turns the schedule off.
    knowledge_refresh_days: int = field(default_factory=lambda: _number("KNOWLEDGE_REFRESH_DAYS", 7))
    github_client_id: str = field(default_factory=lambda: _text("GITHUB_APP_CLIENT_ID"))
    github_token: str = field(default_factory=lambda: _text("GITHUB_TOKEN"))
    github_api: str = field(default_factory=lambda: _text("GITHUB_API_URL", "https://api.github.com").rstrip("/"))
    github_web: str = field(default_factory=lambda: _text("GITHUB_WEB_URL", "https://github.com").rstrip("/"))
    cognito_domain: str = field(default_factory=lambda: _text("COGNITO_DOMAIN"))
    cognito_client_id: str = field(default_factory=lambda: _text("COGNITO_CLIENT_ID"))
    cognito_pool: str = field(default_factory=lambda: _text("COGNITO_USER_POOL_ID"))
    encryption_key: str = field(default_factory=lambda: _text("ENCRYPTION_KEY"))
    twin_runtime: str = field(default_factory=lambda: _text("TWIN_RUNTIME", "auto"))

    def __post_init__(self) -> None:
        self.data.mkdir(parents=True, exist_ok=True)
        self.twins.mkdir(parents=True, exist_ok=True)
        self.database = self.database or f"sqlite:///{(self.data / 'honeytrap.db').as_posix()}"
        self.dashboard_url = self.dashboard_url or f"http://localhost:{self.port}"
        self.sample_url = self.sample_url or f"http://localhost:{self.sample_port}"

    @property
    def local(self) -> bool:
        return self.environment == "local"

    @property
    def sample_source(self) -> Path:
        return ROOT / "honeyshop"

    def public_decoy_url(self, port: int) -> str:
        return self.decoy_url if self.decoy_url and port == self.decoy_port else f"http://localhost:{port}"

    def tool(self, name: str) -> Path | None:
        """A command line scanner installed next to this Python, if there is one."""
        path = Path(sys.executable).parent / (f"{name}.exe" if os.name == "nt" else name)
        return path if path.exists() else None


_load(ROOT / ".env")
if os.environ.get("SECRETS_ARN"):
    from cloud.secrets import load

    load(os.environ["SECRETS_ARN"])
settings = Settings()
