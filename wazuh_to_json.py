#!/usr/bin/env python3
"""Export a Wazuh 4.x ruleset snapshot to a single JSON document.

The script only reads local files. It never talks to a Wazuh manager or an
OpenSearch/Elasticsearch index.

Inputs (at least one must contain files):
  --rules-dir     XML rules        (*.xml)
  --decoders-dir  XML decoders     (*.xml)
  --sca-dir       SCA policies     (*.yml, *.yaml)
  --vulns-dir     exported docs    (*.json, *.jsonl, *.ndjson)
  --vulns-index   index name recorded in metadata (no live query is made)

Malformed files are logged, counted, and skipped. Exit code 2 means no input
files were found; exit code 1 means the output could not be written.

A --output path ending in .js is wrapped as `window.WAZUH_DATA = {...};`.

Output schema, consumed by index.html:

  metadata       {generated_at, generator, counts, sources}
  rules[]        id, level, description, groups, mitre, if_sid, match,
                 regex, field, program_name, decoded_as, file, ...
  decoders[]     name, program_name, prematch, regex[{pattern, offset}],
                 order, parent, type, plugin_decoder, use_own_name, file,
                 children
  sca_policies[] id, name, file, checks[{id, title, rationale, remediation,
                 condition, rules, mitre, compliance}]
  vulnerabilities[]
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional

try:
    import yaml
except ImportError:  # handled when SCA files are actually requested
    yaml = None

LOG = logging.getLogger("wazuh_to_json")

XML_DECL_RE = re.compile(r"<\?xml[^>]*\?>", re.IGNORECASE | re.DOTALL)
DOCTYPE_RE = re.compile(r"<!DOCTYPE(?:[^>\[]|\[.*?\])*>", re.IGNORECASE | re.DOTALL)
VAR_RE = re.compile(r"\$([A-Za-z_][A-Za-z0-9_]*)")
INT_RE = re.compile(r"\d+")

# Tags that carry a decoded field condition in classic Wazuh rules.
FIELD_TAGS = {
    "srcip", "dstip", "srcport", "dstport", "srcuser", "dstuser", "user",
    "id", "url", "status", "action", "extra_data", "data", "system_name",
    "hostname", "program_name", "location", "protocol", "name", "command",
    "session",
}

RULE_KNOWN_TAGS = {
    "description", "group", "mitre", "compliance", "if_sid", "if_group",
    "if_level", "if_matched_sid", "if_matched_group", "decoded_as", "category",
    "match", "regex", "field", "program_name", "time", "weekday", "options",
    "if_fts",
} | FIELD_TAGS

DECODER_KNOWN_TAGS = {
    "program_name", "prematch", "regex", "order", "parent", "type",
    "plugin_decoder", "use_own_name",
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _text(el: ET.Element) -> str:
    return (el.text or "").strip()


def _pattern(el: ET.Element) -> str:
    """Pattern text for <match>, <regex>, <field>, <program_name>.

    Leading/trailing spaces are part of Wazuh's patterns, so only multi-line
    values are flattened onto a single line.
    """
    raw = el.text or ""
    if "\n" in raw or "\r" in raw:
        return re.sub(r"\s+", " ", raw).strip()
    return raw


def _split_csv(value: str) -> List[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def _split_ws_csv(value: str) -> List[str]:
    return [part for part in re.split(r"[\s,]+", value.strip()) if part]


def _to_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _to_ints(value: str) -> List[int]:
    return [int(token) for token in INT_RE.findall(value)]


def _listify(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_bool(value: Any) -> bool:
    return str(value or "").strip().lower() in ("yes", "true", "1")


IP_FIELD_RE = re.compile(r"^(?:data\.|fields\.)?([a-z]+)[_-]?ip$", re.IGNORECASE)
SRC_WORDS = {"src", "source", "client", "remote"}
DST_WORDS = {"dst", "destination", "server", "target"}


def _normalized_ip_key(key: str) -> Optional[str]:
    match = IP_FIELD_RE.match(str(key or ""))
    if not match:
        return None
    word = match.group(1).lower()
    if word in SRC_WORDS:
        return "src_ip"
    if word in DST_WORDS:
        return "dst_ip"
    return None


def _is_ip_value(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return True


def _normalize_ip_fields(node: Any) -> Any:
    """Expose IP-bearing fields as src_ip / dst_ip without guessing schemas.

    The frontend must not have to know whether an export uses ``srcip``,
    ``source_ip`` or ``data.srcip``. Every dict that carries such a field also
    gets the normalized name; the original key is kept so nothing is lost.
    No geolocation happens here.
    """
    if isinstance(node, list):
        for item in node:
            _normalize_ip_fields(item)
        return node
    if not isinstance(node, dict):
        return node

    for key in list(node):
        child = node[key]
        normalized = _normalized_ip_key(key)
        if normalized and _is_ip_value(child) and normalized not in node:
            node[normalized] = child.strip()
        if isinstance(child, (dict, list)):
            _normalize_ip_fields(child)

    # Lift normalized values out of nested containers (data.srcip -> src_ip).
    for container_key in ("data", "fields"):
        child = node.get(container_key)
        if isinstance(child, dict):
            for normalized in ("src_ip", "dst_ip"):
                if normalized in child and normalized not in node:
                    node[normalized] = child[normalized]
    return node


def _compliance_map(value: Any) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for key, raw in _dict(value).items():
        if raw is None:
            continue
        values = raw if isinstance(raw, list) else _split_csv(str(raw))
        out[key] = [str(item) for item in values if str(item).strip()]
    return out


# ---------------------------------------------------------------------------
# File discovery / XML parsing
# ---------------------------------------------------------------------------

def _collect_files(dir_arg: Optional[str], suffixes: tuple, errors: List[Dict[str, str]]) -> List[Path]:
    if not dir_arg:
        return []
    root = Path(dir_arg).expanduser()
    if not root.is_dir():
        message = f"input directory not found: {dir_arg}"
        LOG.warning(message)
        errors.append({"file": dir_arg, "error": message})
        return []
    files = sorted(
        path for path in root.rglob("*")
        if path.is_file() and path.suffix.lower() in suffixes
    )
    if not files:
        LOG.warning("no %s files in %s", "/".join(suffixes), dir_arg)
    return files


def _strip_prolog(text: str) -> str:
    text = text.lstrip("\ufeff")
    text = XML_DECL_RE.sub("", text, count=1)
    return DOCTYPE_RE.sub("", text, count=1)


def _apply_vars(root: ET.Element) -> None:
    variables = {
        el.get("name"): _text(el)
        for el in root.iter("var")
        if el.get("name")
    }
    if not variables:
        return

    def replace(value: Optional[str]) -> Optional[str]:
        if not value:
            return value
        return VAR_RE.sub(lambda m: variables.get(m.group(1), m.group(0)), value)

    for el in root.iter():
        if el.tag == "var":
            continue
        el.text = replace(el.text)
        el.tail = replace(el.tail)
        for key, value in list(el.attrib.items()):
            el.set(key, replace(value) or "")


def _parse_xml(path: Path) -> ET.Element:
    text = path.read_text(encoding="utf-8", errors="replace")
    wrapped = "<wazuh_ruleset>" + _strip_prolog(text) + "</wazuh_ruleset>"
    root = ET.fromstring(wrapped)
    _apply_vars(root)
    return root


def _record_failure(path: Path, exc: Exception, errors: List[Dict[str, str]], stats: Dict[str, int]) -> None:
    stats["files_skipped"] += 1
    message = f"{type(exc).__name__}: {exc}"
    errors.append({"file": str(path), "error": message})
    LOG.warning("skipping %s: %s", path, message)


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

def _iter_rules(root: ET.Element) -> Iterator[tuple]:
    """Yield (rule element, inherited group names) for nested <group> wrappers."""
    def walk(parent: ET.Element, inherited: List[str]) -> Iterator[tuple]:
        for child in parent:
            if child.tag == "rule":
                yield child, list(inherited)
            elif child.tag == "group" and child.get("name"):
                yield from walk(child, inherited + _split_csv(child.get("name") or ""))
            else:
                yield from walk(child, inherited)

    yield from walk(root, [])


def _read_rule(el: ET.Element, inherited_groups: List[str], source: str) -> Optional[Dict[str, Any]]:
    raw_id = el.get("id")
    if not raw_id or not raw_id.strip().isdigit():
        return None

    rule: Dict[str, Any] = {
        "id": int(raw_id),
        "level": _to_int(el.get("level")),
        "frequency": _to_int(el.get("frequency")),
        "timeframe": _to_int(el.get("timeframe")),
        "maxsize": _to_int(el.get("maxsize")),
        "ignore": _to_int(el.get("ignore")),
        "noalert": _as_bool(el.get("noalert")),
        "description": "",
        "groups": list(inherited_groups),
        "mitre": [],
        "compliance": {},
        "if_sid": [],
        "if_group": [],
        "if_level": None,
        "if_matched_sid": [],
        "if_matched_group": [],
        "decoded_as": [],
        "category": None,
        "match": [],
        "regex": [],
        "field": [],
        "program_name": [],
        "same_field": [],
        "different_field": [],
        "time": [],
        "weekday": [],
        "options": [],
        "if_fts": False,
        "extra": {},
        "file": source,
    }

    for child in el:
        tag = child.tag
        value = _text(child)
        pattern = _pattern(child)
        negate = _as_bool(child.get("negate"))
        match_type = (child.get("type") or "osmatch").lower()

        if tag == "description":
            rule["description"] = (rule["description"] + " " + value).strip()
        elif tag == "group":
            rule["groups"].extend(_split_csv(value))
        elif tag == "mitre":
            for id_el in child.iter("id"):
                rule["mitre"].extend(_split_ws_csv(_text(id_el)))
        elif tag == "compliance":
            for item in child:
                values = _split_csv(_text(item))
                if values:
                    rule["compliance"][item.tag] = values
        elif tag == "if_sid":
            rule["if_sid"].extend(_to_ints(value))
        elif tag == "if_group":
            rule["if_group"].extend(_split_csv(value))
        elif tag == "if_level":
            rule["if_level"] = value or None
        elif tag == "if_matched_sid":
            rule["if_matched_sid"].extend(_to_ints(value))
        elif tag == "if_matched_group":
            rule["if_matched_group"].extend(_split_csv(value))
        elif tag == "decoded_as":
            rule["decoded_as"].extend(_split_ws_csv(value))
        elif tag == "category":
            rule["category"] = value or None
        elif tag == "match":
            rule["match"].append({"value": pattern, "negate": negate, "type": match_type})
        elif tag == "regex":
            rule["regex"].append({"value": pattern, "negate": negate, "type": match_type})
        elif tag == "field":
            rule["field"].append({
                "name": child.get("name") or "data",
                "value": pattern,
                "negate": negate,
            })
        elif tag == "program_name":
            rule["program_name"].append({"value": pattern, "negate": negate})
        elif tag in FIELD_TAGS:
            rule["field"].append({"name": tag, "value": value, "negate": negate})
        elif tag == "same_field":
            name = child.get("name")
            if name:
                rule["same_field"].append(name)
        elif tag == "different_field":
            name = child.get("name")
            if name:
                rule["different_field"].append(name)
        elif tag.startswith("same_"):
            rule["same_field"].append(tag)
        elif tag.startswith("different_"):
            rule["different_field"].append(tag)
        elif tag == "time":
            rule["time"].append(value)
        elif tag == "weekday":
            rule["weekday"].extend(_split_ws_csv(value))
        elif tag == "options":
            rule["options"].append(value)
        elif tag == "if_fts":
            rule["if_fts"] = True
        elif tag not in RULE_KNOWN_TAGS and value:
            rule["extra"].setdefault(tag, []).append(value)

    # Stable, duplicate-free lists keep the JSON small and diff-friendly.
    for key in ("groups", "mitre", "decoded_as", "if_group", "if_matched_group",
                "same_field", "different_field", "time", "weekday", "options"):
        rule[key] = list(dict.fromkeys(rule[key]))
    for key in ("if_sid", "if_matched_sid"):
        rule[key] = sorted(set(rule[key]))

    return rule


def _link_rules(rules: List[Dict[str, Any]]) -> None:
    by_id = {rule["id"]: rule for rule in rules}
    children: Dict[int, set] = defaultdict(set)
    for rule in rules:
        parents = sorted(set(rule["if_sid"]) | set(rule["if_matched_sid"]))
        rule["parents"] = parents
        for parent_id in parents:
            if parent_id in by_id:
                children[parent_id].add(rule["id"])
    for rule in rules:
        rule["children"] = sorted(children.get(rule["id"], set()))


def parse_rules(files: List[Path], errors: List[Dict[str, str]], stats: Dict[str, int]) -> List[Dict[str, Any]]:
    rules: List[Dict[str, Any]] = []
    for path in files:
        try:
            root = _parse_xml(path)
        except Exception as exc:  # malformed XML must not abort the export
            _record_failure(path, exc, errors, stats)
            continue
        stats["files_parsed"] += 1
        for el, inherited_groups in _iter_rules(root):
            rule = _read_rule(el, inherited_groups, str(path))
            if rule is None:
                stats["items_skipped"] += 1
                LOG.warning("skipping rule without a numeric id in %s", path)
                continue
            rules.append(rule)
    _link_rules(rules)
    return rules


# ---------------------------------------------------------------------------
# Decoders
# ---------------------------------------------------------------------------

def _read_decoder(el: ET.Element, source: str) -> Optional[Dict[str, Any]]:
    name = (el.get("name") or "").strip()
    if not name:
        return None

    decoder: Dict[str, Any] = {
        "name": name,
        "program_name": None,
        "prematch": None,
        "regex": [],
        "order": [],
        "parent": [],
        "type": None,
        "plugin_decoder": None,
        "use_own_name": False,
        "extra": {},
        "file": source,
    }

    for child in el:
        tag = child.tag
        value = _text(child)
        if tag == "program_name":
            decoder["program_name"] = _pattern(child) or None
        elif tag == "prematch":
            decoder["prematch"] = _pattern(child) or None
        elif tag == "regex":
            decoder["regex"].append({"pattern": _pattern(child), "offset": child.get("offset")})
        elif tag == "order":
            decoder["order"] = _split_csv(value)
        elif tag == "parent":
            if value:
                decoder["parent"].append(value)
        elif tag == "type":
            decoder["type"] = value or None
        elif tag == "plugin_decoder":
            decoder["plugin_decoder"] = value or None
        elif tag == "use_own_name":
            decoder["use_own_name"] = _as_bool(value)
        elif tag not in DECODER_KNOWN_TAGS and value:
            decoder["extra"].setdefault(tag, []).append(value)

    decoder["parent"] = list(dict.fromkeys(decoder["parent"]))
    return decoder


def parse_decoders(files: List[Path], errors: List[Dict[str, str]], stats: Dict[str, int]) -> List[Dict[str, Any]]:
    decoders: List[Dict[str, Any]] = []
    for path in files:
        try:
            root = _parse_xml(path)
        except Exception as exc:
            _record_failure(path, exc, errors, stats)
            continue
        stats["files_parsed"] += 1
        for el in root.iter("decoder"):
            decoder = _read_decoder(el, str(path))
            if decoder is None:
                stats["items_skipped"] += 1
                LOG.warning("skipping decoder without a name in %s", path)
                continue
            decoders.append(decoder)

    # Child links by decoder name mirror the <parent> graph.
    by_name: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for decoder in decoders:
        by_name[decoder["name"]].append(decoder)
    for decoder in decoders:
        children = {
            candidate["name"]
            for candidate in decoders
            if candidate is not decoder and decoder["name"] in candidate["parent"]
        }
        decoder["children"] = sorted(children)

    return decoders


# ---------------------------------------------------------------------------
# SCA policies (YAML)
# ---------------------------------------------------------------------------

def _read_check(check: Dict[str, Any]) -> Dict[str, Any]:
    result = check.get("result")
    return {
        "id": check.get("id"),
        "title": check.get("name") or check.get("title") or "",
        "description": check.get("description") or "",
        "rationale": check.get("rationale") or "",
        "remediation": check.get("remediation") or "",
        "impact": check.get("impact") or "",
        "references": _listify(check.get("references") or check.get("reference") or check.get("referencces")),
        "compliance": _compliance_map(check.get("compliance")),
        "mitre": _dict(check.get("mitre")),
        "condition": check.get("condition") or "",
        "rules": _listify(check.get("rules")),
        "result": str(result).strip().lower() if result is not None else None,
    }


def _read_sca_policy(path: Path) -> Dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
    if not isinstance(data, dict):
        raise ValueError("top-level YAML value is not a mapping")

    policy = _dict(data.get("policy"))
    requirements = _dict(data.get("requirements"))
    variables = _dict(data.get("variables"))
    checks = []
    for raw in _listify(data.get("checks")):
        if not isinstance(raw, dict):
            continue
        checks.append(_read_check(raw))

    passed = sum(1 for check in checks if check["result"] in ("passed", "pass", "ok"))
    failed = sum(1 for check in checks if check["result"] in ("failed", "fail"))
    not_applicable = sum(1 for check in checks if check["result"] in ("not applicable", "not_applicable", "na"))
    unknown = len(checks) - passed - failed - not_applicable

    return {
        "id": str(policy.get("id") or path.stem),
        "name": policy.get("name") or "",
        "file": policy.get("file") or path.name,
        "version": policy.get("version"),
        "description": policy.get("description") or "",
        "disclaimer": policy.get("disclaimer") or "",
        "references": _listify(policy.get("references")),
        "requirements": {
            "name": requirements.get("name") or "",
            "description": requirements.get("description") or "",
            "condition": requirements.get("condition") or "",
            "rules": _listify(requirements.get("rules")),
        },
        "variables": variables,
        "checks": checks,
        "counts": {
            "checks": len(checks),
            "passed": passed,
            "failed": failed,
            "not_applicable": not_applicable,
            "unknown": unknown,
        },
        "path": str(path),
    }


def parse_sca(files: List[Path], errors: List[Dict[str, str]], stats: Dict[str, int]) -> List[Dict[str, Any]]:
    policies: List[Dict[str, Any]] = []
    for path in files:
        try:
            policies.append(_read_sca_policy(path))
        except Exception as exc:
            _record_failure(path, exc, errors, stats)
            continue
        stats["files_parsed"] += 1
    return policies


# ---------------------------------------------------------------------------
# Vulnerabilities (exported wazuh-states-vulnerabilities documents)
# ---------------------------------------------------------------------------

def _expand_json(obj: Any) -> Iterator[Dict[str, Any]]:
    if isinstance(obj, list):
        for item in obj:
            yield from _expand_json(item)
    elif isinstance(obj, dict):
        source = obj.get("_source")
        if isinstance(source, dict):
            yield from _expand_json(source)
        elif isinstance(obj.get("hits"), dict) and isinstance(obj["hits"].get("hits"), list):
            for hit in obj["hits"]["hits"]:
                yield from _expand_json(hit)
        else:
            yield obj


def _iter_json_docs(path: Path) -> Iterator[Dict[str, Any]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() in (".jsonl", ".ndjson"):
        for line in text.splitlines():
            line = line.strip()
            if line:
                yield from _expand_json(json.loads(line))
    else:
        yield from _expand_json(json.loads(text))


def _normalize_vulnerability(doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    vulnerability = _dict(doc.get("vulnerability"))
    package = _dict(doc.get("package"))
    if not vulnerability and not package:
        return None

    score = _dict(vulnerability.get("score"))
    try:
        base_score = float(score["base"]) if score.get("base") is not None else None
    except (TypeError, ValueError):
        base_score = None

    state = _dict(doc.get("state"))
    severity = str(vulnerability.get("severity") or "unknown").strip().lower()
    category = vulnerability.get("category") or vulnerability.get("classification") or "unknown"

    return {
        "id": vulnerability.get("id") or doc.get("id"),
        "severity": severity,
        "score": {"base": base_score, "version": score.get("version")},
        "detected_at": vulnerability.get("detected_at") or state.get("modified_at"),
        "published_at": vulnerability.get("published_at"),
        "category": category,
        "classification": vulnerability.get("classification"),
        "title": vulnerability.get("title") or vulnerability.get("id"),
        "description": vulnerability.get("description") or "",
        "reference": vulnerability.get("reference"),
        "under_evaluation": vulnerability.get("under_evaluation"),
        "scanner": _dict(vulnerability.get("scanner")),
        "package": package,
        "host": _dict(doc.get("host")),
        "agent": _dict(doc.get("agent")),
        "wazuh": _dict(doc.get("wazuh")),
        "state": state,
    }


def parse_vulnerabilities(files: List[Path], errors: List[Dict[str, str]], stats: Dict[str, int]) -> List[Dict[str, Any]]:
    vulnerabilities: List[Dict[str, Any]] = []
    for path in files:
        try:
            docs = list(_iter_json_docs(path))
        except Exception as exc:
            _record_failure(path, exc, errors, stats)
            continue
        stats["files_parsed"] += 1
        for doc in docs:
            normalized = _normalize_vulnerability(doc)
            if normalized is None:
                stats["items_skipped"] += 1
                LOG.warning("skipping non-vulnerability document in %s", path)
                continue
            vulnerabilities.append(normalized)
    return vulnerabilities


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Export local Wazuh 4.x rules/decoders/SCA/vulnerability files to one JSON file.",
    )
    parser.add_argument("--rules-dir", help="directory containing XML rule files")
    parser.add_argument("--decoders-dir", help="directory containing XML decoder files")
    parser.add_argument("--sca-dir", help="directory containing YAML SCA policies")
    parser.add_argument("--vulns-dir", help="directory with exported wazuh-states-vulnerabilities JSON documents")
    parser.add_argument("--vulns-index", help="vulnerability index name to record in metadata (no query is made)")
    parser.add_argument("--output", default="wazuh_data.json", help="output JSON path; a .js path is wrapped as window.WAZUH_DATA = {...} (default: wazuh_data.json)")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s", stream=sys.stderr)

    if not any((args.rules_dir, args.decoders_dir, args.sca_dir, args.vulns_dir, args.vulns_index)):
        parser.error("provide at least one of --rules-dir, --decoders-dir, --sca-dir, --vulns-dir, --vulns-index")

    errors: List[Dict[str, str]] = []
    stats = {"files_found": 0, "files_parsed": 0, "files_skipped": 0, "items_skipped": 0}

    rule_files = _collect_files(args.rules_dir, (".xml",), errors)
    decoder_files = _collect_files(args.decoders_dir, (".xml",), errors)
    sca_files = _collect_files(args.sca_dir, (".yml", ".yaml"), errors)
    vuln_files = _collect_files(args.vulns_dir, (".json", ".jsonl", ".ndjson"), errors)

    stats["files_found"] = len(rule_files) + len(decoder_files) + len(sca_files) + len(vuln_files)
    if stats["files_found"] == 0:
        LOG.error("no input files found")
        return 2

    if sca_files and yaml is None:
        LOG.error("PyYAML is required to parse SCA policies (pip install pyyaml)")
        return 1

    rules = parse_rules(rule_files, errors, stats)
    decoders = parse_decoders(decoder_files, errors, stats)
    sca_policies = parse_sca(sca_files, errors, stats)
    vulnerabilities = parse_vulnerabilities(vuln_files, errors, stats)

    sca_checks = sum(len(policy["checks"]) for policy in sca_policies)
    metadata = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "generator": "wazuh_to_json.py",
        "sources": {
            "rules_dir": args.rules_dir,
            "decoders_dir": args.decoders_dir,
            "sca_dir": args.sca_dir,
            "vulns_dir": args.vulns_dir,
            "vulns_index": args.vulns_index,
        },
        "counts": {
            "rules": len(rules),
            "decoders": len(decoders),
            "sca_policies": len(sca_policies),
            "sca_checks": sca_checks,
            "vulnerabilities": len(vulnerabilities),
            "items_parsed": len(rules) + len(decoders) + sca_checks + len(vulnerabilities),
            **stats,
        },
        "errors": errors,
    }

    payload = {
        "metadata": metadata,
        "rules": rules,
        "decoders": decoders,
        "sca_policies": sca_policies,
        "vulnerabilities": vulnerabilities,
    }
    _normalize_ip_fields(payload)

    try:
        body = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        with open(args.output, "w", encoding="utf-8") as handle:
            if args.output.endswith(".js"):
                handle.write("window.WAZUH_DATA = " + body + ";\n")
            else:
                handle.write(body + "\n")
    except (OSError, ValueError) as exc:
        LOG.error("cannot write %s: %s", args.output, exc)
        return 1

    LOG.info(
        "wrote %s: %d rules, %d decoders, %d SCA policies (%d checks), %d vulnerabilities, %d file errors",
        args.output, len(rules), len(decoders), len(sca_policies), sca_checks,
        len(vulnerabilities), len(errors),
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
