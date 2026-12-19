"""YAML-driven forensic knowledge base loader.

Provides lazy-loaded access to artifact definitions, tool knowledge,
discipline rules, playbooks, and investigation frameworks stored as
YAML files in the data/knowledge/ directory.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)

_cache: dict[str, Any] = {}
_data_dir: Path | None = None


def _find_data_dir() -> Path:
    global _data_dir
    if _data_dir is not None:
        return _data_dir

    env_dir = os.environ.get("NEXUS_FK_DATA_DIR")
    if env_dir:
        _data_dir = Path(env_dir)
        if _data_dir.is_dir():
            return _data_dir

    relative = Path(__file__).resolve().parent.parent / "data" / "knowledge"
    if relative.is_dir():
        _data_dir = relative
        return _data_dir

    relative2 = Path(__file__).resolve().parent.parent.parent / "data" / "knowledge"
    if relative2.is_dir():
        _data_dir = relative2
        return _data_dir

    raise FileNotFoundError(
        "Forensic knowledge data directory not found. "
        "Set NEXUS_FK_DATA_DIR or ensure data/knowledge/ is present."
    )


def _load_yaml(rel_path: str) -> Any:
    data_dir = _find_data_dir()
    cache_key = rel_path
    if cache_key in _cache:
        return _cache[cache_key]
    path = data_dir / rel_path
    if not path.exists():
        _cache[cache_key] = None
        return None
    try:
        with open(path, encoding="utf-8") as f:
            data = yaml.safe_load(f)
        _cache[cache_key] = data
        return data
    except Exception as e:
        logger.warning("Failed to load %s: %s", rel_path, e)
        _cache[cache_key] = None
        return None


def _load_all_in_dir(rel_dir: str) -> list[dict]:
    data_dir = _find_data_dir()
    cache_key = f"__dir__/{rel_dir}"
    if cache_key in _cache:
        return _cache[cache_key]
    dir_path = data_dir / rel_dir
    if not dir_path.is_dir():
        _cache[cache_key] = []
        return []
    results: list[dict] = []
    for yaml_file in sorted(dir_path.glob("*.yaml")):
        try:
            with open(yaml_file, encoding="utf-8") as f:
                data = yaml.safe_load(f)
            if isinstance(data, dict):
                results.append(data)
            elif isinstance(data, list):
                results.extend(data)
        except Exception as e:
            logger.warning("Failed to load %s: %s", yaml_file, e)
    _cache[cache_key] = results
    return results


# ── Artifacts ───────────────────────────────────────────────────────────

_ARTIFACT_PLATFORMS = ("windows", "linux", "macos", "cloud", "network")


def get_artifact(name: str, platform: str = "windows") -> dict | None:
    """Get artifact definition by name (case-insensitive)."""
    name_lower = name.lower().replace(" ", "_")
    candidates = [f"artifacts/{platform}/{name_lower}.yaml"]
    for plat in _ARTIFACT_PLATFORMS:
        path = f"artifacts/{plat}/{name_lower}.yaml"
        if path not in candidates:
            candidates.append(path)
    for path in candidates:
        data = _load_yaml(path)
        if data and isinstance(data, dict):
            return data
    return None


def list_artifacts(platform: str | None = None) -> list[dict]:
    """List all artifact definitions, optionally filtered by platform."""
    results = []
    platforms = [platform] if platform else list(_ARTIFACT_PLATFORMS)
    for p in platforms:
        results.extend(_load_all_in_dir(f"artifacts/{p}"))
    return results


def get_artifacts_for_tool(tool_name: str) -> list[dict]:
    """Find artifacts that list this tool as related_tools."""
    tool_lower = tool_name.lower()
    artifacts = list_artifacts()
    related = []
    for art in artifacts:
        related_tools = art.get("related_tools", [])
        if any(t.lower() == tool_lower for t in related_tools):
            related.append(art)
    return related


# ── Tools ───────────────────────────────────────────────────────────────

def _scan_all_tools() -> list[dict]:
    """Scan all tool category subdirectories."""
    data_dir = _find_data_dir()
    tools_dir = data_dir / "tools"
    if not tools_dir.is_dir():
        return []
    cache_key = "__dir__/tools/all"
    if cache_key in _cache:
        return _cache[cache_key]
    results = []
    for cat_dir in sorted(tools_dir.iterdir()):
        if cat_dir.is_dir():
            for yaml_file in sorted(cat_dir.glob("*.yaml")):
                try:
                    with open(yaml_file, encoding="utf-8") as f:
                        data = yaml.safe_load(f)
                    if isinstance(data, dict):
                        data.setdefault("category", cat_dir.name)
                        results.append(data)
                except Exception as e:
                    logger.warning("Failed to load tool %s: %s", yaml_file, e)
    _cache[cache_key] = results
    return results


def get_tool(name: str) -> dict | None:
    """Get tool definition by name (case-insensitive)."""
    name_lower = name.lower()
    for tool in _scan_all_tools():
        if tool.get("name", "").lower() == name_lower:
            return tool
    return None


def list_tools(category: str | None = None, platform: str | None = None) -> list[dict]:
    """List all tool definitions, optionally filtered."""
    tools = _scan_all_tools()
    if category:
        tools = [t for t in tools if t.get("category", "").lower() == category.lower()]
    if platform:
        tools = [t for t in tools if platform in t.get("platform", [])]
    return tools


# ── Discipline ──────────────────────────────────────────────────────────

def get_rules() -> list[dict]:
    data = _load_yaml("discipline/rules.yaml")
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return data.get("rules", [])
    return []


def get_playbook(name: str) -> dict | None:
    name_lower = name.strip().lower().replace(" ", "_")
    return _load_yaml(f"discipline/playbooks/{name_lower}.yaml")


def get_itm_needles() -> dict:
    """ITM hard-artifact needle packs (section -> families/needles/strong).

    File: ``needles/itm_needles.yaml`` — derived from the Apache-2.0 ITM
    registry (``itm/``); hard artifacts only (tool names, exact command
    fragments, service domains — no numbers or generic words).
    """
    data = _load_yaml("needles/itm_needles.yaml")
    return data if isinstance(data, dict) else {}


def get_external_needles() -> dict:
    """External-threat (ATT&CK-grounded) hard-artifact needle packs.

    File: ``needles/external_needles.yaml`` — mirrors the external pattern
    chains; pack = technique -> families + hard artifacts + caveat.
    """
    data = _load_yaml("needles/external_needles.yaml")
    return data if isinstance(data, dict) else {}


def get_attack_needles() -> list[dict]:
    """MITRE ATT&CK needle packs (data-driven search vocabulary).

    File: ``needles/attack_needles.yaml`` — technique id -> needles + caveats.
    """
    data = _load_yaml("needles/attack_needles.yaml")
    if isinstance(data, dict):
        packs = data.get("packs")
        if isinstance(packs, list):
            return [p for p in packs if isinstance(p, dict)]
    return []


def get_det() -> list[dict]:
    """Detection dictionaries (DET) — platform/topic knowledge that feeds
    ``look_for`` + ``caveats`` on hits (WP 9.7).

    Files: ``det/*.yaml`` — each carries an ``entries:`` list of
    ``{id, name, platform, families, keywords, techniques, needles, look_for,
    caveats, source}``.
    """
    out: list[dict] = []
    for doc in _load_all_in_dir("det"):
        if not isinstance(doc, dict):
            continue
        entries = doc.get("entries")
        if not isinstance(entries, list):
            continue
        file_platform = str(doc.get("platform") or "")
        file_source = str(doc.get("source") or "")
        for e in entries:
            if not isinstance(e, dict):
                continue
            entry = dict(e)
            if file_platform and not entry.get("platform"):
                entry["platform"] = file_platform
            if file_source and not entry.get("source"):
                entry["source"] = file_source
            out.append(entry)
    return out


def det_for(
    families: set[str] | list[str] | None = None,
    keywords: set[str] | list[str] | None = None,
    techniques: set[str] | list[str] | None = None,
    limit: int = 3,
) -> list[dict]:
    """DET entries matching a hit's families/keywords/techniques.

    Ranking: technique match +3, keyword +2, family +1. No match → not
    returned (a DET entry only annotates a relevant hit).
    """
    fams = {str(f).lower() for f in (families or []) if str(f).strip()}
    kws = {str(k).lower() for k in (keywords or []) if str(k).strip()}
    techs = {str(t).upper() for t in (techniques or []) if str(t).strip()}
    scored: list[tuple[int, dict]] = []
    for e in get_det():
        score = 0
        if techs:
            score += 3 * len(techs & {str(t).upper() for t in (e.get("techniques") or [])})
        if kws:
            score += 2 * len(kws & {str(k).lower() for k in (e.get("keywords") or [])})
        if fams:
            score += len(fams & {str(f).lower() for f in (e.get("families") or [])})
        if score > 0:
            scored.append((score, e))
    scored.sort(key=lambda t: -t[0])
    return [e for _score, e in scored[: max(1, limit)]]


def get_sigma_needles() -> list[dict]:
    """SigmaHQ-derived needle packs.

    File: ``needles/sigma_needles.yaml`` — family -> detection-field needles
    mined from well-known Sigma rules, with FD-004 caveats.
    """
    data = _load_yaml("needles/sigma_needles.yaml")
    if isinstance(data, dict):
        packs = data.get("packs")
        if isinstance(packs, list):
            return [p for p in packs if isinstance(p, dict)]
    return []


def get_lolbas_needles() -> list[dict]:
    """LOLBAS (Living Off The Land Binaries) needle packs.

    File: ``needles/lolbas.yaml`` — binary name -> abuse patterns,
    expected parents, network indicators, and FD-004 caveats.
    """
    data = _load_yaml("needles/lolbas.yaml")
    if isinstance(data, dict):
        packs = data.get("packs")
        if isinstance(packs, list):
            return [p for p in packs if isinstance(p, dict)]
    return []


def get_atomic_red_team() -> list[dict]:
    """Atomic Red Team test procedures per ATT&CK technique.

    File: ``needles/atomic_red_team.yaml`` — technique ID -> test
    procedures (command, expected artifacts, cleanup).
    """
    data = _load_yaml("needles/atomic_red_team.yaml")
    if isinstance(data, dict):
        packs = data.get("packs")
        if isinstance(packs, list):
            return [p for p in packs if isinstance(p, dict)]
    return []


def get_car_analytics() -> list[dict]:
    """MITRE CAR analytics — detection logic, data model fields,
    pseudocode, and ATT&CK mapping for each technique.

    File: ``needles/car_analytics.yaml`` — analytic ID -> data model
    fields, pseudocode, ATT&CK mapping.
    """
    data = _load_yaml("needles/car_analytics.yaml")
    if isinstance(data, dict):
        packs = data.get("packs")
        if isinstance(packs, list):
            return [p for p in packs if isinstance(p, dict)]
    return []


def get_ossem_events() -> list[dict]:
    """OSSEM event data models — field names, data types, common values,
    and detection guidance per event type.

    File: ``needles/ossem_events.yaml`` — event type -> field names,
    data types, common values, detection guidance.
    """
    data = _load_yaml("needles/ossem_events.yaml")
    if isinstance(data, dict):
        events = data.get("events")
        if isinstance(events, dict):
            return [{"name": k, **v} for k, v in events.items() if isinstance(v, dict)]
    return []


def get_generated_needles() -> list[dict]:
    """Generated free-text needle packs - per-technique terms with provenance.

    ``event_id`` rows are typed facts and are filtered out here even if an
    older on-disk pack still carries them in ``events[].fields``. Consumers
    treat those field values as free-text search terms, so letting a bare
    ``1``/``5``/``10`` through would scan XML/row text instead of EventID.
    """
    data = _load_yaml("needles/generated_needles.yaml")
    if isinstance(data, dict):
        packs = data.get("packs")
        if isinstance(packs, list):
            out: list[dict] = []
            for pack in packs:
                if not isinstance(pack, dict):
                    continue
                events: list[dict] = []
                for event in pack.get("events") or []:
                    if not isinstance(event, dict):
                        continue
                    fields = event.get("fields") or {}
                    if not isinstance(fields, dict):
                        continue
                    if (
                        str(event.get("kind") or "").strip().lower() == "event_id"
                        or str(fields.get("Kind") or fields.get("kind") or "").strip().lower() == "event_id"
                    ):
                        # Legacy packs put the typed marker beside the bare
                        # Term. Drop the whole event, not just the marker.
                        continue
                    clean = {
                        str(k): v for k, v in fields.items()
                        if not (str(k).strip().lower() == "kind"
                                and str(v).strip().lower() == "event_id")
                    }
                    if clean:
                        events.append({**event, "fields": clean})
                out.append({**pack, "events": events})
            return out
    return []


def get_generated_needle_terms(*, free_text_only: bool = False) -> list[dict]:
    """The generated pack's per-term table: term, kind, source, date.

    By default this includes typed ``event_id`` facts. ``free_text_only=True``
    is the guard for any caller that would otherwise feed every term to a
    substring scanner.
    """
    data = _load_yaml("needles/generated_needles.yaml")
    if isinstance(data, dict):
        terms = data.get("terms")
        if isinstance(terms, list):
            return [
                t for t in terms if isinstance(t, dict)
                and (not free_text_only or str(t.get("kind") or "").strip().lower() != "event_id")
            ]
    return []


def get_incident_reports() -> list[dict]:
    """Real-world incident reports — IOCs and TTPs from Mandiant,
    CrowdStrike, Unit42, TheDFIRReport, and other IR sources.

    File: ``needles/incident_reports.yaml`` — group/tool -> IOCs,
    TTPs, ATT&CK mapping.
    """
    data = _load_yaml("needles/incident_reports.yaml")
    if isinstance(data, dict):
        packs = data.get("packs")
        if isinstance(packs, list):
            return [p for p in packs if isinstance(p, dict)]
    return []


def get_threat_feeds() -> list[dict]:
    """Threat intel feeds — known-bad IOCs from MalwareBazaar, URLhaus,
    AbuseIPDB, ThreatFox, and other feeds.

    File: ``needles/threat_feeds.yaml`` — feed name -> IOC types,
    update frequency, needles.
    """
    data = _load_yaml("needles/threat_feeds.yaml")
    if isinstance(data, dict):
        feeds = data.get("feeds")
        if isinstance(feeds, list):
            return [f for f in feeds if isinstance(f, dict)]
    return []


def get_vendor_guides() -> list[dict]:
    """Vendor detection guides — detection logic and field names from
    Microsoft, CrowdStrike, SentinelOne, Palo Alto, FireEye, Elastic,
    Splunk.

    File: ``needles/vendor_guides.yaml`` — vendor -> detection logic,
    field names, needles.
    """
    data = _load_yaml("needles/vendor_guides.yaml")
    if isinstance(data, dict):
        vendors = data.get("vendors")
        if isinstance(vendors, list):
            return [v for v in vendors if isinstance(v, dict)]
    return []


def get_sysmon_configs() -> list[dict]:
    """Sysmon configurations — recommended event coverage and field names
    from SwiftOnSecurity, Olaf Hartong, and other community configs.

    File: ``needles/sysmon_configs.yaml`` — config name -> event IDs,
    field names, detection hints.
    """
    data = _load_yaml("needles/sysmon_configs.yaml")
    if isinstance(data, dict):
        configs = data.get("configs")
        if isinstance(configs, list):
            return [c for c in configs if isinstance(c, dict)]
    return []


def get_yara_rules() -> list[dict]:
    """YARA rules — rule names, strings, and conditions for malware
    family detection.

    File: ``needles/yara_rules.yaml`` — family -> rules with strings,
    conditions, descriptions.
    """
    data = _load_yaml("needles/yara_rules.yaml")
    if isinstance(data, dict):
        rules = data.get("rules")
        if isinstance(rules, list):
            return [r for r in rules if isinstance(r, dict)]
    return []


def get_cisa_kev() -> list[dict]:
    """CISA KEV — actively exploited CVEs with exploit detection needles
    and ATT&CK mapping.

    File: ``needles/cisa_kev.yaml`` — CVE -> exploit detection needles,
    ATT&CK mapping, caveats.
    """
    data = _load_yaml("needles/cisa_kev.yaml")
    if isinstance(data, dict):
        cves = data.get("cves")
        if isinstance(cves, list):
            return [c for c in cves if isinstance(c, dict)]
    return []


def get_misp_opencti() -> list[dict]:
    """MISP / OpenCTI structured threat intel — IOCs, TTPs, campaigns,
    and threat actors from curated feeds.

    File: ``needles/misp_opencti.yaml`` — platform -> feed types,
    needles, IOC types.
    """
    data = _load_yaml("needles/misp_opencti.yaml")
    if isinstance(data, dict):
        platforms = data.get("platforms")
        if isinstance(platforms, list):
            return [p for p in platforms if isinstance(p, dict)]
    return []


# ── Skills (WP 4i.6) — executable investigation procedures ──────────────

def get_query_examples() -> dict:
    """N4 DSL few-shot patterns (WP 9.8).

    File: ``dsl/query_examples.yaml`` — grammar, field schema, and NL→DSL
    examples consumed by Mode 2/3 query prompts (4j.10+).
    """
    data = _load_yaml("dsl/query_examples.yaml")
    return data if isinstance(data, dict) else {}


def dsl_prompt_block(cap: int = 12) -> str:
    """Compact prompt block: grammar + field schema + few-shot examples.

    Empty string when the pack is absent — callers fall back to term queries.
    """
    data = get_query_examples()
    if not data:
        return ""
    lines: list[str] = []
    grammar = str(data.get("grammar") or "").strip()
    if grammar:
        lines.append(grammar)
    schema = data.get("schema")
    if isinstance(schema, list) and schema:
        lines.append("Fields:")
        lines.extend(f"  - {str(s).strip()}" for s in schema[:8])
    examples = data.get("examples") or []
    if examples:
        lines.append("Examples (natural language -> N4 query):")
        for ex in examples[:cap]:
            if isinstance(ex, dict):
                q_text = ex.get("query") or ex.get("dsl")
                if q_text:
                    lines.append(f'  "{ex.get("nl", "")}" -> {q_text}')
    return "\n".join(lines)


def get_synced_source(name: str) -> dict:
    """Machine-synced upstream feed (WP 9.4). File: ``sources/<name>.yaml``."""
    data = _load_yaml(f"sources/{name}.yaml")
    return data if isinstance(data, dict) else {}


def get_synced_entries(name: str) -> list[dict]:
    """``entries`` list from a synced feed (empty when absent)."""
    entries = get_synced_source(name).get("entries")
    return [e for e in entries if isinstance(e, dict)] if isinstance(entries, list) else []


def get_pinned_source_facts() -> dict[str, dict[str, Any]]:
    """Source-keyed facts imported from immutable upstream snapshots."""
    facts = get_synced_source("timestomp").get("facts")
    if not isinstance(facts, list):
        return {}
    return {
        str(fact["id"]): fact
        for fact in facts
        if isinstance(fact, dict) and str(fact.get("id") or "").strip()
    }


def get_atlas_registry() -> dict:
    """MITRE ATLAS registry (AI/ML adversarial TTPs + case studies).

    File: ``atlas/atlas_registry.yaml`` — compiled from the Apache-2.0
    atlas-data (C) 2021-2026 MITRE by ``scripts/build_atlas_registry.py``;
    attribution in ``atlas/NOTICE.txt``.
    """
    data = _load_yaml("atlas/atlas_registry.yaml")
    return data if isinstance(data, dict) else {}


def get_mbc_registry() -> dict:
    """MITRE MBC v3 registry (malware behaviors, methods, families, rules).

    File: ``mbc/mbc_registry.yaml`` — compiled from the Apache-2.0
    ``MBCProject/mbc-stix2.1`` bundle by ``scripts/build_mbc_registry.py``;
    attribution in ``mbc/NOTICE.txt``.
    """
    data = _load_yaml("mbc/mbc_registry.yaml")
    return data if isinstance(data, dict) else {}


def get_attack_registry() -> dict:
    """Deep MITRE ATT&CK registry (techniques + detections + mitigations).

    File: ``attack/attack_registry.yaml`` — compiled from the CC BY 4.0
    attack-stix-data (enterprise/ICS/mobile) by
    ``scripts/build_attack_registry.py``; attribution in ``attack/NOTICE.txt``.
    """
    data = _load_yaml("attack/attack_registry.yaml")
    return data if isinstance(data, dict) else {}


def get_attack_techniques() -> list[dict]:
    """MITRE ATT&CK techniques across matrices (id/name/tactics/platforms).

    Synced from attack-stix-data (WP 9.4). Used for coverage reporting and to
    validate skill `mitre` ids.
    """
    return get_synced_entries("attack_techniques")


def get_itm_registry() -> dict:
    """Insider Threat Matrix registry (articles/sections/detections/crosswalk).

    File: ``itm/itm_registry.yaml`` — compiled from the Apache-2.0 ITM JSON
    (insiderthreatmatrix.org, Forscie Limited) by
    ``scripts/build_itm_registry.py``; NOTICE retained in that directory.
    """
    data = _load_yaml("itm/itm_registry.yaml")
    return data if isinstance(data, dict) else {}


def get_sigma_rules() -> list[dict]:
    """SigmaHQ detection-rule index (id/title/level/logsource/attack)."""
    return get_synced_entries("sigma_rules")


def get_sysmon_events() -> list[dict]:
    """Microsoft Sysmon event-ID reference (event_id/name/description)."""
    return get_synced_entries("sysmon_events")


def get_velociraptor_artifacts() -> list[dict]:
    """Velociraptor artifact metadata (name/description/type/parameters)."""
    return get_synced_entries("velociraptor_artifacts")


def registry_manifest() -> list[dict]:
    """Compiled framework registries with counts (ITM/ATT&CK/ATLAS/MBC)."""
    specs = (
        ("itm", "itm/itm_registry.yaml", "Insider Threat Matrix"),
        ("attack", "attack/attack_registry.yaml", "MITRE ATT&CK (deep)"),
        ("atlas", "atlas/atlas_registry.yaml", "MITRE ATLAS (AI/ML)"),
        ("mbc", "mbc/mbc_registry.yaml", "MITRE MBC (malware)"),
    )
    out: list[dict] = []
    for name, rel_path, label in specs:
        data = _load_yaml(rel_path)
        if not isinstance(data, dict):
            continue
        counts = data.get("counts") or {}
        total = sum(
            int(v) for v in counts.values() if isinstance(v, (int, float))
        )
        out.append({
            "name": name,
            "kind": "compiled_registry",
            "label": label,
            "source": data.get("source"),
            "version": data.get("version"),
            "generated": data.get("generated"),
            "count": total,
            "counts": counts,
        })
    return out


def synced_source_manifest() -> list[dict]:
    """Provenance for every synced feed + compiled registry.

    ``kind`` distinguishes upstream-synced YAML feeds (``synced_source``) from
    the registries compiled from vendored JSON/STIX by ``scripts/build_*
    _registry.py`` (``compiled_registry``).
    """
    data_dir = _find_data_dir() / "sources"
    out: list[dict] = []
    if data_dir.is_dir():
        for f in sorted(data_dir.glob("*.yaml")):
            try:
                d = yaml.safe_load(f.read_text(encoding="utf-8")) or {}
            except Exception:  # noqa: BLE001
                continue
            if not isinstance(d, dict):
                continue
            count = d.get("count")
            if count is None:
                for collection_key in ("entries", "types", "facts", "rules", "items"):
                    if collection_key in d and isinstance(d[collection_key], (list, dict)):
                        count = len(d[collection_key])
                        break
            out.append({
                "name": f.stem,
                "kind": "synced_source",
                "source": d.get("source"),
                "url": d.get("url"),
                "fetched": d.get("fetched"),
                "count": count,
            })
    out.extend(registry_manifest())
    return out


def get_volatility_plugins() -> dict:
    """Volatility 3 plugin catalogue (WP 7.1 knowledge half).

    File: ``plugins/volatility.yaml`` — tiers → plugins with purpose,
    when_to_run, MITRE mapping and FD-004 caveats. The tool lane consumes this
    as data (capability probe + dispatch).
    """
    data = _load_yaml("plugins/volatility.yaml")
    return data if isinstance(data, dict) else {}


def get_field_profiles() -> dict:
    """Per-parser-family field profiles (WP 4j.10).

    File: ``field_profiles/*.yaml`` — family → salient columns our parsers
    emit, with OSSEM crosswalk notes. Grounds the LLM's N4 queries and
    ``n4_aggregate`` field targets; unknown families remain covered by
    schema-on-read (attached per-hit fields + free-text search).
    """
    data = _load_yaml("field_profiles/volatility_windows.yaml")
    return data if isinstance(data, dict) else {}


def get_field_profile(family: str) -> dict:
    """One family's field profile ({} when unknown)."""
    low = (family or "").strip().lower()
    for p in (get_field_profiles().get("profiles") or []):
        if isinstance(p, dict) and str(p.get("family") or "").lower() == low:
            return p
    return {}


def get_skills() -> list[dict]:
    """Agent investigation skills — structured procedures distilled from
    the DFIR knowledge base (13Cubed, Volexity, SANS FOR508) plus
    Sigma/CAR detection logic.

    Directory: ``skills/*.yaml`` — one skill per file:

        skill: lsass_credential_access
        trigger: {families: [...], keywords: [...], techniques: [...]}
        steps: [{name, query, look_for, pivot, corroborate, negative}, ...]
        mitre: [T1003.001]
        confidence_rules: {high: ..., medium: ..., low: ...}
        caveats: [...]
        source: [{chunk_id, rel_path, lines}]   # WP 9.1 citations (optional)
    """
    skills = _load_all_in_dir("skills")
    facts = get_pinned_source_facts()
    for skill in skills:
        for step in (skill.get("steps") or []):
            if not isinstance(step, dict):
                continue
            fact_ids = [str(value) for value in (step.get("source_fact_ids") or [])]
            if not fact_ids:
                continue
            step["pinned_source_facts"] = [facts[ident] for ident in fact_ids if ident in facts]
            missing = [ident for ident in fact_ids if ident not in facts]
            if missing:
                step["pinned_source_fact_errors"] = missing
            else:
                step.pop("pinned_source_fact_errors", None)
    return skills


def get_skill(name: str) -> dict | None:
    """Get a skill by its ``skill`` id (case-insensitive)."""
    name_lower = name.strip().lower()
    for s in get_skills():
        if str(s.get("skill", "")).lower() == name_lower:
            return s
    return None


def validate_skill(skill: dict) -> list[str]:
    """Schema check — returns a list of problems (empty = valid)."""
    problems: list[str] = []
    if not isinstance(skill, dict):
        return ["skill is not a mapping"]
    if not str(skill.get("skill") or "").strip():
        problems.append("missing 'skill' id")
    trig = skill.get("trigger")
    if not isinstance(trig, dict) or not (
        trig.get("families") or trig.get("keywords") or trig.get("techniques")
    ):
        problems.append("trigger needs at least one of families/keywords/techniques")
    steps = skill.get("steps")
    if not isinstance(steps, list) or not steps:
        problems.append("missing 'steps' list")
    else:
        for i, st in enumerate(steps):
            if not isinstance(st, dict) or not str(st.get("query") or "").strip():
                problems.append(f"step {i} missing 'query'")
    source = skill.get("source")
    if source is not None:
        if not isinstance(source, list):
            problems.append("'source' must be a list of citations")
        else:
            for i, s in enumerate(source):
                if isinstance(s, str):
                    if not s.strip():
                        problems.append(f"source {i} is an empty string")
                    continue
                if not isinstance(s, dict) or not str(s.get("chunk_id") or "").strip():
                    problems.append(f"source {i} needs 'chunk_id' (or a citation string)")
    return problems


def skill_sources(skill: dict) -> list[dict]:
    """Normalised citation list for a skill (WP 9.1).

    Accepts both machine-readable ``source: [{chunk_id, rel_path, lines}]``
    entries and plain citation strings, returning dicts with at least
    ``citation`` and, when available, ``chunk_id``. Tolerates a single string
    citation (``source: "d_xxx:c0001"``) instead of iterating its characters.
    """
    out: list[dict] = []
    source = skill.get("source")
    if isinstance(source, str):
        source = [source]
    items: list[Any] = list(source) if isinstance(source, list) else []
    if not items:
        for st in skill.get("steps") or []:
            if not isinstance(st, dict):
                continue
            step_src = st.get("source")
            if isinstance(step_src, str):
                items.append(step_src)
            elif isinstance(step_src, list):
                items.extend(step_src)
    seen: set[str] = set()
    for s in items:
        if isinstance(s, str):
            text = s.strip()
            if text and text not in seen:
                seen.add(text)
                out.append({"citation": text, "chunk_id": text.split(" ")[0].strip()})
        elif isinstance(s, dict):
            cid = str(s.get("chunk_id") or "").strip()
            if cid and cid not in seen:
                seen.add(cid)
                out.append({
                    "chunk_id": cid,
                    "rel_path": str(s.get("rel_path") or ""),
                    "lines": str(s.get("lines") or ""),
                    "citation": str(s.get("citation") or cid),
                })
    return out


def list_skills() -> list[str]:
    """Skill ids available to agents."""
    return [str(s.get("skill")) for s in get_skills() if s.get("skill")]


def list_playbooks() -> list[dict]:
    return _load_all_in_dir("discipline/playbooks")


def list_playbook_slugs() -> list[str]:
    data_dir = _find_data_dir()
    pb_dir = data_dir / "discipline" / "playbooks"
    if not pb_dir.is_dir():
        return []
    return sorted(p.stem for p in pb_dir.glob("*.yaml"))


def get_confidence_definitions() -> dict:
    data = _load_yaml("discipline/confidence.yaml")
    if isinstance(data, dict):
        levels = data.get("levels") or data.get("confidence", data)
        if isinstance(levels, dict):
            return levels
    return {}


def get_anti_patterns() -> list[dict]:
    data = _load_yaml("discipline/anti_patterns.yaml")
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return data.get("anti_patterns", [])
    return []


def get_evidence_standards() -> dict:
    data = _load_yaml("discipline/evidence_standards.yaml")
    if isinstance(data, dict):
        return data.get("standards") or data.get("evidence_standards", data)
    return {}


def get_evidence_template() -> dict | None:
    data = _load_yaml("discipline/evidence_template.yaml")
    if isinstance(data, dict):
        return data.get("template", data)
    return None


def get_checkpoint(action_type: str) -> dict | None:
    data = _load_yaml("discipline/checkpoints.yaml")
    if isinstance(data, dict):
        checkpoints = data.get("checkpoints", [])
        for cp in checkpoints:
            if cp.get("action_type", "").lower() == action_type.lower():
                return cp
    return None


def list_checkpoints() -> list[dict]:
    data = _load_yaml("discipline/checkpoints.yaml")
    if isinstance(data, dict):
        return data.get("checkpoints", [])
    return []


def get_corroboration(finding_type: str) -> list[dict] | None:
    data = _load_yaml("discipline/guidance/corroboration.yaml")
    if isinstance(data, dict):
        wrapper = data.get("corroboration", data)
        if isinstance(wrapper, dict):
            return wrapper.get(finding_type)
    return None


def get_false_positive_context(tool: str, finding_type: str) -> dict | None:
    data = _load_yaml("discipline/guidance/false_positives.yaml")
    if isinstance(data, dict):
        fp = data.get("false_positives", data)
        if isinstance(fp, dict):
            tool_data = fp.get(tool)
            if isinstance(tool_data, dict):
                return tool_data.get(finding_type)
    return None


def get_tool_interpretation(tool_name: str) -> dict | None:
    data = _load_yaml("discipline/guidance/tool_interpretation.yaml")
    if isinstance(data, dict):
        tools = data.get("tools", data)
        if isinstance(tools, dict):
            return tools.get(tool_name)
    return None


def get_collection_checklist(artifact_type: str) -> dict | None:
    name_lower = artifact_type.lower().replace(" ", "_")
    return _load_yaml(f"discipline/checklists/{name_lower}.yaml")


def list_collection_checklists() -> list[str]:
    data_dir = _find_data_dir()
    cl_dir = data_dir / "discipline" / "checklists"
    if not cl_dir.is_dir():
        return []
    return sorted(p.stem for p in cl_dir.glob("*.yaml"))


def get_investigation_framework() -> dict | None:
    return _load_yaml("discipline/framework/investigation_framework.yaml")


def clear_cache() -> None:
    _cache.clear()
    global _data_dir
    _data_dir = None
