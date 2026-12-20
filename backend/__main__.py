"""Starts the platform: python -m backend"""

import uvicorn

from .api import create_app
from .logs import configure
from .settings import settings


def main() -> None:
    configure()
    print(f"HONEYTRAP AI: {settings.dashboard_url}   Sample website: {settings.sample_url}", flush=True)
    uvicorn.run(create_app(), host=settings.host, port=settings.port, log_level="warning", server_header=False, ws_max_size=4096, proxy_headers=False)


if __name__ == "__main__":
    main()
