from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path


def safe_segment(value: str, fallback: str = "default") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", (value or "").strip())
    cleaned = cleaned.strip("._-")
    return cleaned or fallback


class WorkspaceStore:
    def __init__(self, workspace_dir: Path) -> None:
        self.workspace_dir = workspace_dir
        self.projects_dir = workspace_dir / "projects"
        self.index_path = workspace_dir / "history_index.json"
        self.projects_dir.mkdir(parents=True, exist_ok=True)
        if not self.index_path.exists():
            self.write_index({"records": []})

    def read_index(self) -> dict:
        if not self.index_path.exists():
            return {"records": []}
        with self.index_path.open("r", encoding="utf-8") as f:
            return json.load(f)

    def write_index(self, data: dict) -> None:
        self.workspace_dir.mkdir(parents=True, exist_ok=True)
        with self.index_path.open("w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    def upsert_record(self, version_id: str, updates: dict) -> dict:
        index = self.read_index()
        records = index.setdefault("records", [])
        for record in records:
            if record.get("version_id") == version_id:
                record.update(updates)
                record["updated_at"] = datetime.now().astimezone().isoformat()
                self.write_index(index)
                return record
        record = {"version_id": version_id, **updates, "updated_at": datetime.now().astimezone().isoformat()}
        records.append(record)
        self.write_index(index)
        return record

    def find_record_by_version(self, version_id: str) -> dict | None:
        for record in self.read_index().get("records", []):
            if record.get("version_id") == version_id:
                return record
        return None

    def find_record_by_prolog(self, prolog_id: str) -> dict | None:
        for record in self.read_index().get("records", []):
            if record.get("prolog", {}).get("prolog_id") == prolog_id:
                return record
        return None

    def version_dir(self, project_id: str, version_id: str) -> Path:
        return self.projects_dir / safe_segment(project_id) / "versions" / safe_segment(version_id)

    def resolve_known_file_name(self, file_name: str) -> Path | None:
        safe_name = Path(file_name).name
        for path in self.workspace_dir.rglob(safe_name):
            if path.is_file():
                return path.resolve()
        return None

    def history(self) -> list[dict]:
        records = self.read_index().get("records", [])
        return sorted(records, key=lambda item: item.get("created_at", ""), reverse=True)
