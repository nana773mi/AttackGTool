from __future__ import annotations

import json
import uuid
from datetime import datetime
from pathlib import Path

from .schemas import SaveRequest, VersionRecord
from .workspace_store import WorkspaceStore, safe_segment


class TopologyVersionManager:
    def __init__(self, user_dir: Path, workspace_store: WorkspaceStore | None = None) -> None:
        self.user_dir = user_dir
        self.user_dir.mkdir(parents=True, exist_ok=True)
        self.index_path = self.user_dir / "version_index.json"
        self.workspace_store = workspace_store
        if not self.index_path.exists():
            self._write_index({"records": []})

    def _read_index(self) -> dict:
        if not self.index_path.exists():
            return {"records": []}
        with self.index_path.open("r", encoding="utf-8") as f:
            return json.load(f)

    def _write_index(self, data: dict) -> None:
        with self.index_path.open("w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)

    def save(self, payload: SaveRequest) -> VersionRecord:
        now = datetime.now().astimezone()
        timestamp = now.strftime("%Y%m%d_%H%M%S")
        version_id = f"{timestamp}_{uuid.uuid4().hex[:8]}"
        project_id = safe_segment(payload.template_id or "custom")
        if self.workspace_store:
            topology_dir = self.workspace_store.version_dir(project_id, version_id)
        else:
            topology_dir = self.user_dir / payload.template_id
        topology_dir.mkdir(parents=True, exist_ok=True)

        file_name = "topology.mmd" if self.workspace_store else f"{timestamp}_{version_id}.mmd"
        file_path = topology_dir / file_name
        file_path.write_text(payload.mermaid, encoding="utf-8")

        record = VersionRecord(
            version_id=version_id,
            file_name=file_name,
            file_path=str(file_path),
            created_at=now,
            template_id=payload.template_id,
            template_name=payload.template_name,
            mode=payload.mode,
            prompt=payload.prompt or "",
            mermaid=payload.mermaid,
        )

        index = self._read_index()
        index["records"].append(record.model_dump(mode="json"))
        self._write_index(index)
        if self.workspace_store:
            meta = record.model_dump(mode="json")
            meta["project_id"] = project_id
            (topology_dir / "topology.meta.json").write_text(
                json.dumps(meta, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            self.workspace_store.upsert_record(
                version_id,
                {
                    "project_id": project_id,
                    "template_id": payload.template_id,
                    "template_name": payload.template_name,
                    "created_at": meta["created_at"],
                    "topology": meta,
                },
            )
        return record
