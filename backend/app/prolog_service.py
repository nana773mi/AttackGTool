from __future__ import annotations

import csv
import json
import re
import uuid
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Iterable

from .llm_service import call_deepseek_text
from .schemas import PrologFileRecord, TopologyEntityItem, VulnerabilityItem
from .workspace_store import WorkspaceStore

_SCORING_STANDARD: str | None = None
_FEA_PATTERN = re.compile(r"^Fea\d{2}$")
_IMP_PATTERN = re.compile(r"^Imp\d{2}$")

EDGE_CONNECTORS = ["<-->", "-->", "<--", "---", "-.->", "==>", "~~~"]
BUS_HINTS = ("can", "lin", "flexray", "bus", "eth", "ethernet", "most")
BROADCAST_HINTS = ("can", "lin", "flexray", "bus")
GATEWAY_HINTS = ("gateway", "gtw")
EXTERNAL_HINTS = ("cloud", "server", "rsu", "phone", "mobile", "app", "platform")
CHANNEL_HINTS = ("wifi", "wi_fi", "bluetooth", "cellular", "lte", "5g", "4g", "physical", "usb")

ALLOWED_FACT_ARITY = {
    "attackerCanAccess": 3,
    "attackGoal": 1,
    "vulExists": 4,
    "ecuUpdatedByChannel": 2,
    "ecuControlledbyChannel": 2,
    "ecuOnBus": 2,
    "busTypeBroadcast": 1,
    "differentBus": 2,
    "differentGTW": 2,
    "remoteControlEnabled": 3,
    "ecusConnected": 3,
    "telematicsControlCanReach": 1,
    "ecuControlCanReach": 2,
    "ecuControlledbyServer": 1,
    "ecuReceiveControlFrom": 2,
    "ecuConnectedToServer": 2,
}


class MermaidTopology:
    def __init__(self) -> None:
        self.node_labels: dict[str, str] = {}
        self.edges: list[tuple[str, str]] = []


def normalize_atom(name: str) -> str:
    atom = name.strip().strip("'").strip('"')
    atom = re.sub(r"[^A-Za-z0-9_]", "_", atom)
    atom = re.sub(r"_+", "_", atom).strip("_").lower()
    if not atom:
        atom = "node"
    if atom[0].isdigit():
        atom = f"n_{atom}"
    return atom


def _canonical_fact(line: str) -> str:
    value = line.strip()
    if value.endswith("."):
        value = value[:-1].strip()
    return value


def _unique_in_order(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for raw in items:
        key = _canonical_fact(raw)
        if not key or key in seen:
            continue
        seen.add(key)
        result.append(f"{key}.")
    return result


def _extract_label(shape: str) -> str:
    label = shape.strip()
    label = label.split(":::")[0].strip()
    while len(label) >= 2:
        if (label[0], label[-1]) in {("[", "]"), ("(", ")"), ("{", "}")}:
            label = label[1:-1].strip()
            continue
        break
    return label or shape


def _maybe_node_definition(line: str) -> tuple[str, str] | None:
    if any(conn in line for conn in EDGE_CONNECTORS):
        return None
    match = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*([\[\(\{].+)$", line)
    if not match:
        return None
    node_id = match.group(1)
    shape = match.group(2).strip()
    if not shape:
        return None
    return node_id, _extract_label(shape)


def _extract_last_identifier(value: str) -> str | None:
    matches = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", value)
    if not matches:
        return None
    return matches[-1]


def _extract_first_identifier(value: str) -> str | None:
    matches = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", value)
    if not matches:
        return None
    return matches[0]


def _maybe_edge(line: str) -> tuple[str, str] | None:
    cleaned = re.sub(r"%%.*$", "", line).strip()
    if not cleaned:
        return None

    labeled = re.search(
        r"([A-Za-z_][A-Za-z0-9_]*)\s*--[^-]*-->\s*([A-Za-z_][A-Za-z0-9_]*)",
        cleaned,
    )
    if labeled:
        return labeled.group(1), labeled.group(2)

    no_pipe = re.sub(r"\|[^|]*\|", "", cleaned)
    for conn in EDGE_CONNECTORS:
        if conn not in no_pipe:
            continue
        left, right = no_pipe.split(conn, 1)
        src = _extract_last_identifier(left)
        dst = _extract_first_identifier(right)
        if src and dst:
            return src, dst
    return None


def parse_mermaid_topology(mermaid: str) -> MermaidTopology:
    topology = MermaidTopology()
    for raw_line in mermaid.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("%%"):
            continue
        if line.lower().startswith("graph "):
            continue
        if line.lower().startswith("subgraph ") or line.lower() == "end":
            continue

        node_info = _maybe_node_definition(raw_line)
        if node_info:
            node_id, label = node_info
            topology.node_labels[node_id] = label

        edge = _maybe_edge(raw_line)
        if edge:
            topology.edges.append(edge)
            topology.node_labels.setdefault(edge[0], edge[0])
            topology.node_labels.setdefault(edge[1], edge[1])
    return topology


def _is_bus(node_id: str, label: str) -> bool:
    target = f"{node_id} {label}".lower()
    return any(hint in target for hint in BUS_HINTS)


def _is_external(node_id: str, label: str) -> bool:
    target = f"{node_id} {label}".lower()
    return any(hint in target for hint in EXTERNAL_HINTS)


def _is_gateway(node_id: str, label: str) -> bool:
    target = f"{node_id} {label}".lower()
    return any(hint in target for hint in GATEWAY_HINTS)


def _is_channel(node_id: str, label: str) -> bool:
    target = f"{node_id} {label}".lower().replace("-", "_")
    return any(hint in target for hint in CHANNEL_HINTS)


def _is_app(node_id: str, label: str) -> bool:
    target = f"{node_id} {label}".lower()
    return "app" in target or "mobile" in target or "phone" in target


def _is_broadcast_bus(node_id: str, label: str) -> bool:
    target = f"{node_id} {label}".lower()
    return any(hint in target for hint in BROADCAST_HINTS)


def infer_component_type(node_id: str, label: str) -> str:
    if _is_gateway(node_id, label):
        return "GTW"
    if _is_bus(node_id, label):
        return "Bus"
    if _is_channel(node_id, label):
        return "Channel"
    if _is_app(node_id, label):
        return "APP"
    return "ECU"


def _build_atom_map(node_ids: list[str]) -> dict[str, str]:
    atom_map: dict[str, str] = {}
    used: set[str] = set()
    for node_id in node_ids:
        base = normalize_atom(node_id)
        candidate = base
        idx = 2
        while candidate in used:
            candidate = f"{base}_{idx}"
            idx += 1
        used.add(candidate)
        atom_map[node_id] = candidate
    return atom_map


def _sorted_pairwise_facts(predicate: str, atoms: list[str]) -> list[str]:
    values = sorted(atoms)
    facts: list[str] = []
    for left in values:
        for right in values:
            if left == right:
                continue
            facts.append(f"{predicate}({left}, {right}).")
    return facts


def infer_topology_facts(mermaid: str) -> list[str]:
    topology = parse_mermaid_topology(mermaid)
    if not topology.node_labels:
        return []

    atom_map = _build_atom_map(list(topology.node_labels.keys()))
    bus_nodes = {
        node_id
        for node_id, label in topology.node_labels.items()
        if _is_bus(node_id, label)
    }

    ecu_to_buses: dict[str, set[str]] = defaultdict(set)
    for src, dst in topology.edges:
        src_is_bus = src in bus_nodes
        dst_is_bus = dst in bus_nodes
        if src_is_bus and not dst_is_bus and not _is_external(dst, topology.node_labels[dst]):
            ecu_to_buses[dst].add(src)
        elif dst_is_bus and not src_is_bus and not _is_external(src, topology.node_labels[src]):
            ecu_to_buses[src].add(dst)

    ecu_on_bus: list[str] = []
    for ecu_id in sorted(ecu_to_buses.keys()):
        ecu_atom = atom_map[ecu_id]
        for bus_id in sorted(ecu_to_buses[ecu_id]):
            bus_atom = atom_map[bus_id]
            ecu_on_bus.append(f"ecuOnBus({ecu_atom}, {bus_atom}).")

    bus_atoms = sorted(atom_map[bus_id] for bus_id in bus_nodes)
    different_bus = _sorted_pairwise_facts("differentBus", bus_atoms)

    gateway_ids: set[str] = set()
    for ecu_id, buses in ecu_to_buses.items():
        if len(buses) >= 2:
            gateway_ids.add(ecu_id)
        elif _is_gateway(ecu_id, topology.node_labels.get(ecu_id, ecu_id)):
            gateway_ids.add(ecu_id)
    gateway_atoms = sorted(atom_map[gtw] for gtw in gateway_ids)
    different_gtw = _sorted_pairwise_facts("differentGTW", gateway_atoms)

    broadcast_buses = [
        bus_id
        for bus_id in bus_nodes
        if _is_broadcast_bus(bus_id, topology.node_labels.get(bus_id, bus_id))
    ]
    if not broadcast_buses:
        broadcast_buses = list(bus_nodes)
    broadcast_facts = [
        f"busTypeBroadcast({atom_map[bus_id]})." for bus_id in sorted(set(broadcast_buses))
    ]

    return _unique_in_order(ecu_on_bus + different_bus + different_gtw + broadcast_facts)


def infer_vulnerability_facts(_: str) -> list[str]:
    return []


def get_topology_entities(mermaid: str) -> list[TopologyEntityItem]:
    topology = parse_mermaid_topology(mermaid)
    atom_map = _build_atom_map(list(topology.node_labels.keys()))
    entities: list[TopologyEntityItem] = []
    for node_id, label in topology.node_labels.items():
        entities.append(
            TopologyEntityItem(
                entity=atom_map[node_id],
                label=label,
                component_guess=infer_component_type(node_id, label),
            )
        )
    return sorted(entities, key=lambda item: item.entity)


def load_vulnerability_library(csv_path: Path) -> list[VulnerabilityItem]:
    items: list[VulnerabilityItem] = []
    with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            index = (row.get("序号") or "").strip()
            component = (row.get("组件") or "").strip()
            vulnerability = (row.get("漏洞") or "").strip()
            description = (row.get("描述") or "").strip()
            if not component or not vulnerability:
                continue
            items.append(
                VulnerabilityItem(
                    id=index or f"{component}:{vulnerability}:{len(items) + 1}",
                    component=component,
                    vulnerability=vulnerability,
                    description=description,
                )
            )
    return items


def _load_scoring_standard() -> str:
    global _SCORING_STANDARD
    if _SCORING_STANDARD is not None:
        return _SCORING_STANDARD
    path = Path(__file__).resolve().parents[2] / "score_stand.txt"
    if path.exists():
        _SCORING_STANDARD = path.read_text(encoding="utf-8")
    else:
        _SCORING_STANDARD = ""
    return _SCORING_STANDARD


def _build_topology_scoring_context(mermaid: str) -> str:
    topology = parse_mermaid_topology(mermaid)
    atom_map = _build_atom_map(list(topology.node_labels.keys()))

    bus_nodes = {
        node_id for node_id, label in topology.node_labels.items() if _is_bus(node_id, label)
    }

    entities: list[dict] = []
    for node_id, label in topology.node_labels.items():
        entity_type = infer_component_type(node_id, label)
        is_external = _is_external(node_id, label)
        on_buses = []
        for src, dst in topology.edges:
            if src == node_id and dst in bus_nodes:
                on_buses.append(atom_map[dst])
            elif dst == node_id and src in bus_nodes:
                on_buses.append(atom_map[src])
        entities.append({
            "atom": atom_map[node_id],
            "label": label,
            "type": entity_type,
            "external_facing": is_external,
            "on_buses": sorted(set(on_buses)),
        })

    channels: list[str] = []
    for node_id, label in topology.node_labels.items():
        if _is_channel(node_id, label):
            channels.append(label)
        elif _is_external(node_id, label) and not _is_bus(node_id, label):
            channels.append(label)

    gateway_atoms = [
        atom_map[n] for n, lbl in topology.node_labels.items()
        if _is_gateway(n, lbl)
    ]

    return json.dumps({
        "entities": entities,
        "detected_channels": sorted(set(channels)),
        "gateway_atoms": gateway_atoms,
        "bus_atoms": sorted(atom_map[b] for b in bus_nodes),
    }, ensure_ascii=False)


def _strip_feaimp_from_descriptions(library: list[dict]) -> list[dict]:
    result: list[dict] = []
    for item in library:
        cleaned = dict(item)
        desc = cleaned.get("description", "")
        cleaned["description"] = re.sub(r"\s*#?\s*Fea\d{1,2}\s+Imp\d{1,2}", "", desc).strip()
        result.append(cleaned)
    return result


def _validate_fea_imp_format(facts: list[str]) -> tuple[list[str], list[str]]:
    valid: list[str] = []
    warnings: list[str] = []
    for fact in facts:
        text = _canonical_fact(fact)
        if text.startswith("vulExists(") and text.endswith(")"):
            inner = text[len("vulExists("):-1]
            parts = _split_top_level_args(inner)
            if len(parts) >= 4:
                fea = parts[2].strip().strip("'")
                imp = parts[3].strip().strip("'")
                if not _FEA_PATTERN.match(fea) or not _IMP_PATTERN.match(imp):
                    warnings.append(f"vulExists Fea/Imp 格式非法，已跳过: {fact}")
                    continue
        elif text.startswith("attackerCanAccess(") and text.endswith(")"):
            inner = text[len("attackerCanAccess("):-1]
            parts = _split_top_level_args(inner)
            if len(parts) >= 3:
                fea = parts[2].strip().strip("'")
                if not _FEA_PATTERN.match(fea):
                    warnings.append(f"attackerCanAccess Fea 格式非法，已跳过: {fact}")
                    continue
        valid.append(fact)
    return valid, warnings


def _score_fallback_fea(channel: str) -> str:
    ch = channel.lower()
    if any(k in ch for k in ("physical", "obd")):
        return "Fea02"
    if any(k in ch for k in ("bluetooth", "ble")):
        return "Fea06"
    if any(k in ch for k in ("cellular", "lte", "5g", "4g")):
        return "Fea07"
    if any(k in ch for k in ("wifi",)):
        return "Fea08"
    if any(k in ch for k in ("cloud", "api", "internet")):
        return "Fea09"
    return "Fea05"


def _sanitize_vulnerability_facts(items: list[str]) -> list[str]:
    facts: list[str] = []
    for item in items:
        text = _canonical_fact(item)
        if not text.startswith("vulExists(") or not text.endswith(")"):
            continue
        facts.append(f"{text}.")
    return _unique_in_order(facts)


def infer_vulnerability_recommendations(
    mermaid: str,
    vulnerability_library: list[VulnerabilityItem],
) -> tuple[list[str], list[str]]:
    warnings: list[str] = []
    entities = get_topology_entities(mermaid)
    component_types = {item.component_guess for item in entities}
    compact_library: list[dict[str, str]] = []
    seen_library_keys: set[tuple[str, str]] = set()
    for item in vulnerability_library:
        if item.component not in component_types:
            continue
        key = (item.component, item.vulnerability)
        if key in seen_library_keys:
            continue
        seen_library_keys.add(key)
        compact_library.append(
            {
                "component": item.component,
                "vulnerability": item.vulnerability,
                "description": item.description,
            }
        )

    scoring_standard = _load_scoring_standard()
    topology_context = _build_topology_scoring_context(mermaid)
    library_clean = _strip_feaimp_from_descriptions(compact_library)

    system_prompt = (
        "You are a vehicle cyber-security analyst specializing in ISO 21434 / SAE J3061 "
        "threat analysis and risk assessment (TARA). "
        "Return strict compact JSON only, no markdown.\n\n"
        f"{scoring_standard}"
    )

    user_prompt = (
        "Assign Fea (feasibility) and Imp (impact) scores to vulnerability facts "
        "for the given topology. Follow the scoring standard above.\n\n"
        "Topology context (entity roles, connectivity, channels):\n"
        f"{topology_context}\n\n"
        "Candidate vulnerabilities (no pre-defined scores, evaluate from scratch):\n"
        f"{json.dumps(library_clean, ensure_ascii=False)}\n\n"
        "Scoring requirements:\n"
        "1. Fea: use Attack Vector method (section 一.评分方法二) for the primary entity;\n"
        "   refine with Attack Potential factors (elapsed time, expertise, knowledge, window, equipment)\n"
        "2. Imp: evaluate all four dimensions (safety / financial / operational / privacy),\n"
        "   take the HIGHEST dimension; safety is the primary dimension for vehicle systems\n"
        "3. Different entities with the same vulnerability MAY get different scores:\n"
        "   - IVI/T-Box (externally facing) -> higher Fea\n"
        "   - deeply embedded ECU behind gateway -> lower Fea\n"
        "   - Gateway/GTW cross-domain -> higher Imp\n"
        "4. Use 'FeaNN' and 'ImpNN' format strictly (NN = two-digit integer 01-99)\n"
        "5. Quote vulnerability name, Fea value, and Imp value with single quotes\n"
        "6. Return at most 8 facts\n\n"
        "Return JSON object only:\n"
        "{\n"
        '  "facts": ["vulExists(ivi, \'lackCheckOnApk\', \'Fea08\', \'Imp10\')"]\n'
        "}"
    )

    try:
        raw = call_deepseek_text(
            system_prompt,
            user_prompt,
            temperature=0.1,
            timeout_seconds=120,
            reasoning_effort="high",
        )
        parsed = _extract_json_object(raw)
        raw_facts = parsed.get("facts", [])
        facts, fmt_warnings = _validate_fea_imp_format(raw_facts)
        facts = _sanitize_vulnerability_facts(facts)
        warnings.extend(fmt_warnings)
        if not facts:
            warnings.append("LLM 未返回有效漏洞事实。")
    except Exception as exc:  # noqa: BLE001
        facts = []
        warnings.append(f"LLM 漏洞事实推荐超时或失败: {exc}")

    return facts, warnings


def _extract_json_object(text: str) -> dict:
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if not match:
        raise ValueError("No JSON object found in LLM output.")
    return json.loads(match.group(0))


def _sanitize_entry_facts(items: list[str]) -> list[str]:
    facts: list[str] = []
    for item in items:
        text = _canonical_fact(item)
        if not text.startswith("attackerCanAccess("):
            continue
        if not text.endswith(")"):
            continue
        facts.append(f"{text}.")
    return _unique_in_order(facts)


def _sanitize_goal_facts(items: list[str]) -> list[str]:
    facts: list[str] = []
    for item in items:
        text = _canonical_fact(item)
        if text.startswith("attackGoal(") and text.endswith(")"):
            facts.append(f"{text}.")
            continue
        if text:
            facts.append(f"attackGoal({text}).")
    return _unique_in_order(facts)


def _fallback_attack_entries(mermaid: str) -> list[str]:
    topology = parse_mermaid_topology(mermaid)
    atom_map = _build_atom_map(list(topology.node_labels.keys()))
    preferred: list[str] = []
    for node_id in topology.node_labels.keys():
        atom = atom_map[node_id]
        if any(key in atom for key in ("ivi", "tbox", "telematics", "adas", "gateway")):
            preferred.append(atom)
    if not preferred:
        for node_id in topology.node_labels.keys():
            preferred.append(atom_map[node_id])
    preferred = list(dict.fromkeys(preferred))[:5]

    entries: list[str] = []
    for ecu in preferred:
        channel = "wifi" if "ivi" in ecu else "cellular"
        fea = _score_fallback_fea(channel)
        entries.append(f"attackerCanAccess({ecu}, {channel}, '{fea}').")
    return _unique_in_order(entries)


def _fallback_attack_goals(mermaid: str) -> list[str]:
    topology = parse_mermaid_topology(mermaid)
    atom_map = _build_atom_map(list(topology.node_labels.keys()))
    bus_nodes = [
        atom_map[node_id]
        for node_id, label in topology.node_labels.items()
        if _is_bus(node_id, label)
    ]
    bus_nodes = sorted(set(bus_nodes))
    if not bus_nodes:
        return ["attackGoal(attackerInstallMalware(ivi))."]
    goals = [f"attackGoal(attackerBroadcastOnBus({bus}))." for bus in bus_nodes[:3]]
    return _unique_in_order(goals)


def infer_attack_candidates(mermaid: str) -> tuple[list[str], list[str], list[str]]:
    warnings: list[str] = []
    topology = parse_mermaid_topology(mermaid)
    atom_map = _build_atom_map(list(topology.node_labels.keys()))
    ecu_candidates = sorted(
        {
            atom_map[node_id]
            for node_id, label in topology.node_labels.items()
            if not _is_bus(node_id, label) and not _is_external(node_id, label)
        }
    )
    bus_candidates = sorted(
        {
            atom_map[node_id]
            for node_id, label in topology.node_labels.items()
            if _is_bus(node_id, label)
        }
    )

    scoring_standard = _load_scoring_standard()
    topology_context = _build_topology_scoring_context(mermaid)

    system_prompt = (
        "You are a vehicle cyber-security analyst. "
        "Return strict JSON only, no markdown. "
        "The third argument of attackerCanAccess MUST be a single-quoted string "
        "in format 'FeaNN' where NN is two digits (e.g., 'Fea08'). "
        "Do NOT use vulnerability IDs, CVE numbers, or channel names as the third argument."
    )

    user_prompt = (
        "Infer likely attack entry points and attack goals for attack-graph initialization.\n\n"
        f"Mermaid topology:\n{mermaid}\n\n"
        f"Topology context (entity roles, connectivity, channels):\n{topology_context}\n\n"
        f"Known ECU atoms: {ecu_candidates}\n"
        f"Known bus atoms: {bus_candidates}\n\n"
        "For attack entries, assign Fea per the Attack Vector method from the standard below:\n"
        "  Network(cloud/API/public-internet) -> 'Fea09'-'Fea10'\n"
        "  Adjacent(WiFi/BT/near-field)       -> 'Fea07'-'Fea08'\n"
        "  Local(OBD/CAN/internal-bus)        -> 'Fea04'-'Fea06'\n"
        "  Physical(hardware/teardown)         -> 'Fea01'-'Fea03'\n"
        "Identify the channel type used to access each ECU, then assign Fea accordingly.\n"
        "The channel keyword must reflect the actual access method (wifi/cellular/bluetooth/physical/etc).\n\n"
        "Scoring standard reference:\n"
        f"{scoring_standard[:2000]}\n\n"
        "Return JSON object:\n"
        "{\n"
        '  "attack_entries": ["attackerCanAccess(ivi, wifi, \'Fea08\')"],\n'
        '  "attack_goals": ["attackGoal(attackerBroadcastOnBusFrom(ivi, info_can))"]\n'
        "}\n"
        "Use lower-case atoms and existing nodes where possible."
    )

    try:
        raw = call_deepseek_text(system_prompt, user_prompt, temperature=0.1)
        parsed = _extract_json_object(raw)
        entry_facts = _sanitize_entry_facts(parsed.get("attack_entries", []))
        entry_facts, fmt_warnings = _validate_fea_imp_format(entry_facts)
        warnings.extend(fmt_warnings)
        goal_facts = _sanitize_goal_facts(parsed.get("attack_goals", []))
        if not entry_facts:
            warnings.append("LLM 未返回有效攻击入口，已使用规则兜底。")
            entry_facts = _fallback_attack_entries(mermaid)
        if not goal_facts:
            warnings.append("LLM 未返回有效攻击目标，已使用规则兜底。")
            goal_facts = _fallback_attack_goals(mermaid)
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"LLM 候选识别失败，已使用规则兜底: {exc}")
        entry_facts = _fallback_attack_entries(mermaid)
        goal_facts = _fallback_attack_goals(mermaid)

    return entry_facts, goal_facts, warnings


def build_prolog_facts(
    mermaid: str,
    selected_attack_entries: list[str],
    selected_attack_goals: list[str],
    extra_vulnerability_facts: list[str],
) -> tuple[list[str], dict[str, int]]:
    topology_facts = infer_topology_facts(mermaid)
    entry_facts = _sanitize_entry_facts(selected_attack_entries)
    goal_facts = _sanitize_goal_facts(selected_attack_goals)
    vul_facts = _unique_in_order(extra_vulnerability_facts + infer_vulnerability_facts(mermaid))

    facts = _unique_in_order(topology_facts + entry_facts + goal_facts + vul_facts)
    counts = {
        "topology": len(topology_facts),
        "entry": len(entry_facts),
        "goal": len(goal_facts),
        "vulnerability": len(vul_facts),
    }
    return facts, counts


def _split_top_level_args(raw_args: str) -> list[str]:
    args: list[str] = []
    current: list[str] = []
    depth = 0
    in_single_quote = False
    in_double_quote = False

    for char in raw_args:
        if char == "'" and not in_double_quote:
            in_single_quote = not in_single_quote
            current.append(char)
            continue
        if char == '"' and not in_single_quote:
            in_double_quote = not in_double_quote
            current.append(char)
            continue
        if not in_single_quote and not in_double_quote:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            elif char == "," and depth == 0:
                arg = "".join(current).strip()
                if arg:
                    args.append(arg)
                current = []
                continue
        current.append(char)

    tail = "".join(current).strip()
    if tail:
        args.append(tail)
    return args


def validate_prolog_facts_text(facts_text: str) -> tuple[bool, list[str], list[str], str]:
    errors: list[str] = []
    normalized: list[str] = []

    lines = facts_text.splitlines()
    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("%"):
            continue
        if not line.endswith("."):
            errors.append(f"第 {idx} 行缺少句号: {line}")
            continue

        content = line[:-1].strip()
        match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\((.*)\)$", content)
        if not match:
            errors.append(f"第 {idx} 行不是有效事实格式: {line}")
            continue

        predicate = match.group(1)
        raw_args = match.group(2).strip()
        args = _split_top_level_args(raw_args)

        expected_arity = ALLOWED_FACT_ARITY.get(predicate)
        if expected_arity is None:
            errors.append(f"第 {idx} 行谓词未在白名单中: {predicate}")
            continue
        if len(args) != expected_arity:
            errors.append(
                f"第 {idx} 行参数数量错误: {predicate}/{len(args)}，期望 {expected_arity}"
            )
            continue

        normalized.append(f"{predicate}({', '.join(arg.strip() for arg in args)}).")

    normalized = _unique_in_order(normalized)
    normalized_text = "\n".join(normalized)
    return len(errors) == 0, errors, normalized, normalized_text


class PrologFactFileManager:
    def __init__(self, prolog_dir: Path, workspace_store: WorkspaceStore | None = None) -> None:
        self.prolog_dir = prolog_dir
        self.workspace_store = workspace_store
        self.prolog_dir.mkdir(parents=True, exist_ok=True)

    def save_facts(self, normalized_facts_text: str, source_version_id: str = "") -> PrologFileRecord:
        now = datetime.now().astimezone()
        timestamp = now.strftime("%Y%m%d_%H%M%S")
        prolog_id = f"{timestamp}_{uuid.uuid4().hex[:8]}"
        file_name = "facts.P"
        version_record = self.workspace_store.find_record_by_version(source_version_id) if self.workspace_store and source_version_id else None
        if version_record:
            file_path = Path(version_record["topology"]["file_path"]).resolve().parent / "prolog" / file_name
        else:
            file_name = f"{prolog_id}.P"
            file_path = self.prolog_dir / file_name
        file_path.parent.mkdir(parents=True, exist_ok=True)

        content = normalized_facts_text.strip()
        if source_version_id:
            content = f"% source_version_id: {source_version_id}\n{content}"
        file_path.write_text(content + "\n", encoding="utf-8")

        facts_count = len([line for line in normalized_facts_text.splitlines() if line.strip()])
        record = PrologFileRecord(
            prolog_id=prolog_id,
            file_name=file_name,
            file_path=str(file_path),
            created_at=now,
            facts_count=facts_count,
            source_version_id=source_version_id,
        )
        if self.workspace_store and version_record:
            meta = record.model_dump(mode="json")
            (file_path.parent / "meta.json").write_text(
                json.dumps(meta, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            self.workspace_store.upsert_record(source_version_id, {"prolog": meta})
        return record
