from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel

from .attack_graph_service import AttackGraphGenerationError, AttackGraphService
from .llm_service import apply_llm_modification
from .prolog_service import (
    PrologFactFileManager,
    build_prolog_facts,
    get_topology_entities,
    infer_attack_candidates,
    infer_topology_facts,
    infer_vulnerability_facts,
    infer_vulnerability_recommendations,
    load_vulnerability_library,
    validate_prolog_facts_text,
)
from .schemas import (
    AttackGraphGenerateRequest,
    AttackGraphGenerateResponse,
    AttackGraphReportGenerateRequest,
    AttackGraphReportGenerateResponse,
    HistoryResponse,
    ModifyRequest,
    ModifyResponse,
    PrologCandidatesRequest,
    PrologCandidatesResponse,
    PrologDraftRequest,
    PrologDraftResponse,
    PrologSaveRequest,
    PrologSaveResponse,
    PrologValidateRequest,
    PrologValidateResponse,
    SaveRequest,
    SaveResponse,
    TemplatesResponse,
    VulnerabilityContextRequest,
    VulnerabilityContextResponse,
    VulnerabilityRecommendRequest,
    VulnerabilityRecommendResponse,
)
from .tara_report_service import TaraReportGenerationError, TaraReportService
from .template_store import TemplateStore
from .version_manager import TopologyVersionManager
from .workspace_store import WorkspaceStore


class HealthResponse(BaseModel):
    status: str


app = FastAPI(title="CarV2X Topology Tool", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

template_store = TemplateStore()
workspace_dir = Path(__file__).resolve().parent.parent / "workspace"
workspace_store = WorkspaceStore(workspace_dir=workspace_dir)
user_dir = Path(__file__).resolve().parent.parent / "user"
version_manager = TopologyVersionManager(user_dir=user_dir, workspace_store=workspace_store)
prolog_dir = Path(__file__).resolve().parent.parent / "prolog"
prolog_file_manager = PrologFactFileManager(prolog_dir=prolog_dir, workspace_store=workspace_store)
vulnerability_csv_path = Path(__file__).resolve().parent.parent / "vul_exist.csv"
repo_root = Path(__file__).resolve().parents[2]
attackgraph_dir = Path(__file__).resolve().parent.parent / "attackgraph"
attack_graph_service = AttackGraphService(repo_root=repo_root, output_dir=attackgraph_dir, workspace_store=workspace_store)
tara_report_service = TaraReportService(output_dir=attackgraph_dir, workspace_store=workspace_store)


@app.get("/api/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(status="ok")


@app.get("/api/templates", response_model=TemplatesResponse)
def get_templates() -> TemplatesResponse:
    return TemplatesResponse(templates=template_store.list_templates())


@app.post("/api/modify", response_model=ModifyResponse)
def modify_mermaid(payload: ModifyRequest) -> ModifyResponse:
    modified = apply_llm_modification(payload.mermaid, payload.prompt)
    return ModifyResponse(
        original_mermaid=payload.mermaid,
        modified_mermaid=modified,
        used_prompt=payload.prompt,
        engine="deepseek-v4-pro",
    )


@app.post("/api/save", response_model=SaveResponse)
def save_mermaid(payload: SaveRequest) -> SaveResponse:
    record = version_manager.save(payload)
    return SaveResponse(message="Topology saved locally.", record=record)


@app.post("/api/prolog/candidates", response_model=PrologCandidatesResponse)
def get_prolog_candidates(payload: PrologCandidatesRequest) -> PrologCandidatesResponse:
    attack_entries, attack_goals, warnings = infer_attack_candidates(payload.mermaid)
    topology_facts = infer_topology_facts(payload.mermaid)
    vulnerability_facts = infer_vulnerability_facts(payload.mermaid)
    return PrologCandidatesResponse(
        attack_entries=attack_entries,
        attack_goals=attack_goals,
        topology_facts=topology_facts,
        vulnerability_facts=vulnerability_facts,
        warnings=warnings,
    )


@app.post("/api/prolog/draft", response_model=PrologDraftResponse)
def draft_prolog_facts(payload: PrologDraftRequest) -> PrologDraftResponse:
    facts, counts = build_prolog_facts(
        mermaid=payload.mermaid,
        selected_attack_entries=payload.selected_attack_entries,
        selected_attack_goals=payload.selected_attack_goals,
        extra_vulnerability_facts=payload.extra_vulnerability_facts,
    )
    return PrologDraftResponse(
        facts=facts,
        facts_text="\n".join(facts),
        topology_fact_count=counts["topology"],
        entry_fact_count=counts["entry"],
        goal_fact_count=counts["goal"],
        vulnerability_fact_count=counts["vulnerability"],
    )


@app.post("/api/prolog/validate", response_model=PrologValidateResponse)
def validate_prolog_facts(payload: PrologValidateRequest) -> PrologValidateResponse:
    valid, errors, normalized_facts, normalized_text = validate_prolog_facts_text(payload.facts_text)
    return PrologValidateResponse(
        valid=valid,
        errors=errors,
        normalized_facts=normalized_facts,
        normalized_text=normalized_text,
    )


@app.post("/api/prolog/save", response_model=PrologSaveResponse)
def save_prolog_facts(payload: PrologSaveRequest) -> PrologSaveResponse:
    valid, errors, _, normalized_text = validate_prolog_facts_text(payload.facts_text)
    if not valid:
        raise HTTPException(status_code=400, detail={"message": "Prolog facts validation failed.", "errors": errors})

    record = prolog_file_manager.save_facts(
        normalized_facts_text=normalized_text,
        source_version_id=(payload.source_version_id or "").strip(),
    )
    return PrologSaveResponse(message="Prolog facts saved locally.", record=record)


@app.post("/api/vulnerabilities/context", response_model=VulnerabilityContextResponse)
def get_vulnerability_context(payload: VulnerabilityContextRequest) -> VulnerabilityContextResponse:
    vulnerabilities = load_vulnerability_library(vulnerability_csv_path)
    components = sorted({item.component for item in vulnerabilities})
    entities = get_topology_entities(payload.mermaid)
    return VulnerabilityContextResponse(
        components=components,
        vulnerabilities=vulnerabilities,
        entities=entities,
    )


@app.post("/api/vulnerabilities/recommend", response_model=VulnerabilityRecommendResponse)
def recommend_vulnerabilities(payload: VulnerabilityRecommendRequest) -> VulnerabilityRecommendResponse:
    vulnerabilities = load_vulnerability_library(vulnerability_csv_path)
    facts, warnings = infer_vulnerability_recommendations(payload.mermaid, vulnerabilities)
    return VulnerabilityRecommendResponse(facts=facts, warnings=warnings)


@app.post("/api/attackgraph/generate", response_model=AttackGraphGenerateResponse)
def generate_attack_graph(payload: AttackGraphGenerateRequest) -> AttackGraphGenerateResponse:
    try:
        record = attack_graph_service.generate(
            prolog_file_path=payload.prolog_file_path,
            prolog_id=(payload.prolog_id or "").strip(),
        )
    except AttackGraphGenerationError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return AttackGraphGenerateResponse(message="Attack graph generated.", record=record)


@app.post("/api/attackgraph/report", response_model=AttackGraphReportGenerateResponse)
def generate_attack_graph_report(payload: AttackGraphReportGenerateRequest) -> AttackGraphReportGenerateResponse:
    safe_name = Path(payload.raw_dot_file_name).name
    target = workspace_store.resolve_known_file_name(safe_name) or (attackgraph_dir / safe_name).resolve()
    if not target.exists() or not target.is_file():
        raise HTTPException(status_code=404, detail="Attack graph DOT file not found.")

    try:
        record = tara_report_service.generate_from_dot(target, payload.attack_graph_id)
    except TaraReportGenerationError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return AttackGraphReportGenerateResponse(message="TARA report generated.", record=record)


@app.get("/api/history", response_model=HistoryResponse)
def get_history() -> HistoryResponse:
    return HistoryResponse(records=workspace_store.history())


@app.get("/api/attackgraph/files/{file_name}")
def get_attack_graph_file(file_name: str) -> FileResponse:
    safe_name = Path(file_name).name
    target = workspace_store.resolve_known_file_name(safe_name) or (attackgraph_dir / safe_name).resolve()
    if not target.exists() or not target.is_file():
        raise HTTPException(status_code=404, detail="Attack graph file not found.")
    if target.suffix.lower() == ".md":
        return FileResponse(target, filename=safe_name, media_type="text/markdown")
    return FileResponse(target)
