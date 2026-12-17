import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    poll_interval: int = 10
    wake_timeout: int = 300
    guest_timeout: int = 120
    shutdown_timeout: int = 300
    base_path: str = ""  # optional URL prefix, e.g. "/wakeboard"

    @classmethod
    def from_env(cls) -> "Settings":
        from wakeboard.basepath import normalize
        return cls(data_dir=Path(os.environ.get("WAKEBOARD_DATA", "/data")),
                   base_path=normalize(os.environ.get("WAKEBOARD_BASE_PATH")))
