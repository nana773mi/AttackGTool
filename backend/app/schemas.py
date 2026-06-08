from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field


class TemplateItem(BaseModel):
    id: str
    name: str
    description: str
    mermaid: str


class TemplatesResponse(BaseModel):
    templates: list[TemplateItem]


class ModifyRequest(BaseModel):
    mermaid: str = Field(min_length=1)
    prompt: str = Field(default="")


class ModifyResponse(BaseModel):
    original_mermaid: str
    modified_mermaid: str
    used_prompt: str
    engine: str


class SaveRequest(BaseModel):
    template_id: str = Field(default="custom")
    template_name: str = Field(default="Custom Topology")
    mermaid: str = Field(min_length=1)
    mode: Literal["direct", "llm", "manual"] = "manual"
    prompt: Optional[str] = ""


class VersionRecord(BaseModel):
    version_id: str
    file_name: str
    file_path: str
    created_at: datetime
    template_id: str
    template_name: str
    mode: Literal["direct", "llm", "manual"]
    prompt: Optional[str] = ""
    mermaid: str


class SaveResponse(BaseModel):
    message: str
    record: VersionRecord


class PrologCandidatesRequest(BaseModel):
    mermaid: str = Field(min_length=1)


class PrologCandidatesResponse(BaseModel):
    attack_entries: list[str]
    attack_goals: list[str]
    topology_facts: list[str]
    vulnerability_facts: list[str]
    warnings: list[str] = Field(default_factory=list)


class PrologDraftRequest(BaseModel):
    mermaid: str = Field(min_length=1)
    selected_attack_entries: list[str] = Field(default_factory=list)
    selected_attack_goals: list[str] = Field(default_factory=list)
    extra_vulnerability_facts: list[str] = Field(default_factory=list)


class PrologDraftResponse(BaseModel):
    facts: list[str]
    facts_text: str
    topology_fact_count: int
    entry_fact_count: int
    goal_fact_count: int
    vulnerability_fact_count: int


class PrologValidateRequest(BaseModel):
    facts_text: str = Field(min_length=1)


class PrologValidateResponse(BaseModel):
    valid: bool
    errors: list[str] = Field(default_factory=list)
    normalized_facts: list[str] = Field(default_factory=list)
    normalized_text: str = ""


class PrologSaveRequest(BaseModel):
    facts_text: str = Field(min_length=1)
    source_version_id: Optional[str] = ""


class PrologFileRecord(BaseModel):
    prolog_id: str
    file_name: str
    file_path: str
    created_at: datetime
    facts_count: int
    source_version_id: Optional[str] = ""


class PrologSaveResponse(BaseModel):
    message: str
    record: PrologFileRecord


class VulnerabilityItem(BaseModel):
    id: str
    component: str
    vulnerability: str
    description: str


class TopologyEntityItem(BaseModel):
    entity: str
    label: str
    component_guess: str


class VulnerabilityContextRequest(BaseModel):
    mermaid: str = Field(min_length=1)


class VulnerabilityContextResponse(BaseModel):
    components: list[str]
    vulnerabilities: list[VulnerabilityItem]
    entities: list[TopologyEntityItem]


class VulnerabilityRecommendRequest(BaseModel):
    mermaid: str = Field(min_length=1)


class VulnerabilityRecommendResponse(BaseModel):
    facts: list[str]
    warnings: list[str] = Field(default_factory=list)


class AttackGraphGenerateRequest(BaseModel):
    prolog_file_path: str = Field(min_length=1)
    prolog_id: Optional[str] = ""


class AttackGraphReportGenerateRequest(BaseModel):
    attack_graph_id: str = Field(min_length=1)
    raw_dot_file_name: str = Field(min_length=1)


class AttackGraphRecord(BaseModel):
    attack_graph_id: str
    prolog_id: Optional[str] = ""
    raw_dot_file_name: str
    risk_dot_file_name: str
    styled_dot_file_name: str
    png_file_name: str
    report_file_name: Optional[str] = ""
    raw_dot_file_path: str
    risk_dot_file_path: str
    styled_dot_file_path: str
    png_file_path: str
    report_file_path: Optional[str] = ""
    png_url: str
    dot_url: str
    report_url: Optional[str] = ""
    created_at: datetime
    logs: str = ""


class AttackGraphGenerateResponse(BaseModel):
    message: str
    record: AttackGraphRecord


class AttackGraphReportRecord(BaseModel):
    attack_graph_id: str
    report_file_name: str
    report_file_path: str
    report_url: str
    report_created_at: datetime
    report_risk_dot_file_name: str
    report_risk_dot_file_path: str
    report_risk_dot_url: str
    shapley_results: dict = Field(default_factory=dict)
    minimax_results: dict = Field(default_factory=dict)


class HistoryResponse(BaseModel):
    records: list[dict]


class AttackGraphReportGenerateResponse(BaseModel):
    message: str
    record: AttackGraphReportRecord
