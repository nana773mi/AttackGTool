from __future__ import annotations

import shutil
import subprocess
import sys
import uuid
import json
from datetime import datetime
from pathlib import Path

from .schemas import AttackGraphRecord
from .workspace_store import WorkspaceStore


class AttackGraphGenerationError(RuntimeError):
    pass


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


class AttackGraphService:
    def __init__(self, repo_root: Path, output_dir: Path, workspace_store: WorkspaceStore | None = None) -> None:
        self.repo_root = repo_root
        self.backend_dir = repo_root / "backend"
        self.data_dir = repo_root / "data"
        self.prolog_dir = self.backend_dir / "prolog"
        self.output_dir = output_dir
        self.workspace_store = workspace_store
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self, prolog_file_path: str, prolog_id: str = "") -> AttackGraphRecord:
        source_path = self._resolve_prolog_file(prolog_file_path)
        run_id = f"{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:8]}"
        output_dir = self._resolve_output_dir(source_path, prolog_id, run_id)
        input_path = self.data_dir / "input_IVN.P"
        raw_dot_path = self.data_dir / "AttackGraph.dot"
        risk_dot_path = self.data_dir / "risk_assess_output.dot"
        risk_png_path = self.data_dir / "risk_assess_output.png"
        risk_pdf_path = self.data_dir / "risk_assess_output.pdf"

        shutil.copyfile(source_path, input_path)

        # 清理旧的输出文件，防止 Docker 静默失败时使用残留文件
        for old_path in (raw_dot_path, risk_dot_path, risk_png_path, risk_pdf_path):
            if old_path.exists():
                old_path.unlink()

        docker_log = self._run_command(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{self.data_dir}:/data",
                "carval-final",
                "/bin/sh",
                "-lc",
                "./carval_infer.sh -v /data/input_IVN.P && cp AttackGraph.dot /data/",
            ],
            cwd=self.data_dir,
            timeout=180,
            label="Docker attack graph inference",
            success_file=raw_dot_path,
        )

        if not raw_dot_path.exists():
            raise AttackGraphGenerationError("Docker completed but AttackGraph.dot was not generated.")

        risk_log = self._run_command(
            [sys.executable, str(self.data_dir / "risk_assessment.py")],
            cwd=self.data_dir,
            timeout=120,
            label="risk assessment rendering",
        )

        if not risk_dot_path.exists():
            raise AttackGraphGenerationError("risk_assessment.py completed but risk_assess_output.dot was not generated.")
        if not risk_png_path.exists():
            raise AttackGraphGenerationError("risk_assessment.py completed but risk_assess_output.png was not generated.")

        raw_dot_target = output_dir / f"{run_id}_AttackGraph.dot"
        risk_dot_target = output_dir / f"{run_id}_risk_assess_output.dot"
        png_target = output_dir / f"{run_id}_risk_assess_output.png"
        pdf_target = output_dir / f"{run_id}_risk_assess_output.pdf"
        styled_dot_target = output_dir / f"{run_id}_styled_attack_graph.dot"
        styled_png_target = output_dir / f"{run_id}_styled_attack_graph.png"

        shutil.copyfile(raw_dot_path, raw_dot_target)
        shutil.copyfile(risk_dot_path, risk_dot_target)
        shutil.copyfile(risk_png_path, png_target)
        if risk_pdf_path.exists():
            shutil.copyfile(risk_pdf_path, pdf_target)

        display_png = png_target
        display_dot = risk_dot_target
        try:
            self._write_styled_graph(risk_dot_target, styled_dot_target, styled_png_target)
            if styled_dot_target.exists():
                display_dot = styled_dot_target
            if styled_png_target.exists():
                display_png = styled_png_target
        except Exception:
            # Styling is an enhancement. Keep the original risk graph available if Graphviz/pydot fails.
            pass

        record = AttackGraphRecord(
            attack_graph_id=run_id,
            prolog_id=prolog_id,
            raw_dot_file_name=raw_dot_target.name,
            risk_dot_file_name=risk_dot_target.name,
            styled_dot_file_name=display_dot.name,
            png_file_name=display_png.name,
            raw_dot_file_path=str(raw_dot_target),
            risk_dot_file_path=str(risk_dot_target),
            styled_dot_file_path=str(display_dot),
            png_file_path=str(display_png),
            png_url=f"/api/attackgraph/files/{display_png.name}",
            dot_url=f"/api/attackgraph/files/{display_dot.name}",
            created_at=datetime.now(),
            logs=self._shorten_log(docker_log + "\n" + risk_log),
        )
        self._write_attackgraph_meta(source_path, prolog_id, record)
        return record

    def _resolve_output_dir(self, source_path: Path, prolog_id: str, run_id: str) -> Path:
        version_dir = None
        if source_path.parent.name == "prolog":
            version_dir = source_path.parent.parent
        if self.workspace_store and prolog_id:
            history_record = self.workspace_store.find_record_by_prolog(prolog_id)
            if history_record and history_record.get("topology", {}).get("file_path"):
                version_dir = Path(history_record["topology"]["file_path"]).resolve().parent
        if version_dir and self.workspace_store:
            output_dir = version_dir / "attackgraph" / run_id
        else:
            output_dir = self.output_dir / run_id
        output_dir.mkdir(parents=True, exist_ok=True)
        return output_dir

    def _write_attackgraph_meta(self, source_path: Path, prolog_id: str, record: AttackGraphRecord) -> None:
        meta = record.model_dump(mode="json")
        meta_path = Path(record.raw_dot_file_path).resolve().parent / "meta.json"
        meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
        if not self.workspace_store:
            return
        history_record = self.workspace_store.find_record_by_prolog(prolog_id)
        if not history_record and source_path.parent.name == "prolog":
            version_id = source_path.parent.parent.name
            history_record = self.workspace_store.find_record_by_version(version_id)
        if history_record:
            self.workspace_store.upsert_record(history_record["version_id"], {"attack_graph": meta})

    def _resolve_prolog_file(self, prolog_file_path: str) -> Path:
        if not prolog_file_path:
            raise AttackGraphGenerationError("Prolog file path is required.")

        path = Path(prolog_file_path)
        if not path.is_absolute():
            path = self.repo_root / path
        resolved = path.resolve()
        allowed_paths = [self.prolog_dir.resolve()]
        if self.workspace_store:
            allowed_paths.append(self.workspace_store.workspace_dir.resolve())
        try:
            if not any(_is_relative_to(resolved, allowed) for allowed in allowed_paths):
                raise ValueError
        except ValueError as exc:
            raise AttackGraphGenerationError("Only files under backend/prolog or backend/workspace can be used as attack graph input.") from exc
        if not resolved.exists() or not resolved.is_file():
            raise AttackGraphGenerationError(f"Prolog file not found: {resolved}")
        return resolved

    def _run_command(
        self,
        command: list[str],
        cwd: Path,
        timeout: int,
        label: str,
        success_file: Path | None = None,
    ) -> str:
        try:
            completed = subprocess.run(
                command,
                cwd=str(cwd),
                text=True,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError as exc:
            raise AttackGraphGenerationError(f"{label} failed: executable not found ({command[0]}).") from exc
        except subprocess.TimeoutExpired as exc:
            raise AttackGraphGenerationError(f"{label} timed out after {timeout} seconds.") from exc

        output = "\n".join(part for part in [completed.stdout, completed.stderr] if part)
        if completed.returncode != 0 and not (success_file and success_file.exists()):
            raise AttackGraphGenerationError(f"{label} failed with exit code {completed.returncode}.\n{output}")
        if completed.returncode != 0:
            output = (
                f"{label} exited with code {completed.returncode}, "
                f"but {success_file.name} was generated and the pipeline continued.\n{output}"
            )
        return output

    def _write_styled_graph(self, source_dot: Path, styled_dot: Path, styled_png: Path) -> None:
        import pydot

        graphs = pydot.graph_from_dot_file(str(source_dot))
        if not graphs:
            return
        graph = graphs[0]
        graph.set_rankdir("BT")
        graph.set_bgcolor("#f8fbff")
        graph.set_splines("spline")
        graph.set_overlap("false")
        graph.set_nodesep("0.45")
        graph.set_ranksep("0.75")

        outgoing_sources = {edge.get_source().strip('"') for edge in graph.get_edges()}
        goal_candidates = set()
        for node in graph.get_nodes():
            name = node.get_name().strip('"')
            label = (node.get_label() or "").strip('"')
            shape = (node.get_shape() or "").strip('"')
            if "attackGoal" in label or (shape == "diamond" and name not in outgoing_sources):
                goal_candidates.add(name)

        for node in graph.get_nodes():
            name = node.get_name().strip('"')
            if name in {"node", "graph", "edge"}:
                continue
            label = (node.get_label() or "").strip('"')
            shape = (node.get_shape() or "").strip('"')
            self._style_node(node, label, shape, is_goal=name in goal_candidates)

        for edge in graph.get_edges():
            edge.set_color("#64748b")
            edge.set_penwidth("1.4")
            edge.set_arrowsize("0.8")

        graph.write_raw(str(styled_dot))
        graph.write_png(str(styled_png))

    def _style_node(self, node, label: str, shape: str, is_goal: bool) -> None:
        node.set_style("filled")
        node.set_fontname("Microsoft YaHei")
        node.set_fontsize("11")
        node.set_color("#64748b")
        node.set_penwidth("1.4")

        if "attackerCanAccess" in label:
            node.set_shape("box")
            node.set_style("rounded,filled,bold")
            node.set_fillcolor("#dcfce7")
            node.set_color("#16a34a")
        elif is_goal:
            node.set_shape("doubleoctagon")
            node.set_style("filled,bold")
            node.set_fillcolor("#fee2e2")
            node.set_color("#dc2626")
        elif "RULE" in label or shape == "ellipse":
            node.set_shape("ellipse")
            node.set_fillcolor("#ffedd5")
            node.set_color("#f97316")
        elif "vulExists" in label:
            node.set_shape("box")
            node.set_style("rounded,filled")
            node.set_fillcolor("#fef3c7")
            node.set_color("#d97706")
        elif shape == "diamond":
            node.set_shape("diamond")
            node.set_fillcolor("#e0f2fe")
            node.set_color("#0284c7")
        else:
            node.set_shape("box")
            node.set_style("rounded,filled")
            node.set_fillcolor("#e2e8f0")

    def _shorten_log(self, value: str, max_length: int = 6000) -> str:
        value = value.strip()
        if len(value) <= max_length:
            return value
        return value[-max_length:]
