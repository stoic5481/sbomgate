import json
from pathlib import Path

from manager.models import AuditEvent


class AuditLogger:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def log(self, event: AuditEvent) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event.to_dict(), ensure_ascii=False) + "\n")

