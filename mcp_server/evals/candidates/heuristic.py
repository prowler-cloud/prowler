"""Deterministic keyword-routing candidate.

Routes each question to a tool with substring rules and builds arguments by
extracting tokens (UUIDs, check IDs, quoted names, regions, severities) from
the question text. It needs no API keys and no network: it is the offline
baseline the eval suite scores by default, and the bar a real LLM candidate
has to beat. Because it is a pure function of the question, the suite is
deterministic end to end.

Among the rules whose keywords all appear in the question, the one with the
most keywords wins; earlier declaration wins ties. That ordering encodes the
disambiguation between this server's near-neighbour pairs (check details vs
fixer vs code, compliance overview vs framework state, scan list vs trigger).
"""

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from evals.candidates.base import ToolCall

# ------------------------------------------------------------------ extraction

_UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE
)
# Snake_case identifiers are how every Prowler check ID is written
# (e.g. s3_bucket_level_public_access_block).
_SNAKE_ID_RE = re.compile(r"\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b")
# Compliance IDs come in two shapes: the ID form ("cis_4.0_aws") and the
# prose form ("CIS 4.0" plus a provider word elsewhere in the question).
_CIS_ID_RE = re.compile(r"\bcis_[0-9][0-9.]*_[a-z0-9]+\b", re.IGNORECASE)
_CIS_VERSION_RE = re.compile(r"\bcis\s+v?([0-9][0-9.]*)", re.IGNORECASE)
_QUOTED_RE = re.compile(r"'([^']+)'")
_REGION_RE = re.compile(r"\b[a-z]{2,3}-[a-z]+-\d\b", re.IGNORECASE)
_ACCOUNT_RE = re.compile(r"\b\d{12}\b")

# Token vocabularies are matched with word boundaries so "high" does not fire
# inside "highly" and "s3" inside "aws".
_PROVIDER_WORDS = (
    "aws",
    "azure",
    "gcp",
    "kubernetes",
    "github",
    "m365",
    "cloudflare",
    "aliyun",
    "oracle",
    "openstack",
    "stackit",
    "linode",
)
_PROVIDER_ALIASES = {"microsoft": "azure", "amazon": "aws", "google": "gcp"}
_SEVERITIES = ("critical", "high", "medium", "low", "informational")
_SCAN_STATES = (
    "available",
    "scheduled",
    "executing",
    "completed",
    "failed",
    "cancelled",
)
_SERVICES = ("s3", "ec2", "iam", "rds", "lambda", "eks", "dynamodb", "sqs", "sns")
_COMPLIANCE_ACRONYMS = ("hipaa", "pci", "gdpr", "soc2", "nist", "iso27001")


def _word_present(q: str, word: str) -> bool:
    return re.search(rf"\b{re.escape(word)}\b", q.lower()) is not None


def _uuids(q: str) -> list[str]:
    return _UUID_RE.findall(q)


def _snake_ids(q: str) -> list[str]:
    # Match on the lowercased text: rule matching already runs on a lowercased
    # copy, so an uppercase ID in the original question must still extract
    # (IDs are canonical lowercase), or builders indexing ids[0] crash.
    return _SNAKE_ID_RE.findall(q.lower())


def _quoted(q: str) -> str | None:
    if match := _QUOTED_RE.search(q):
        return match.group(1)
    return None


def _after_marker(q: str, marker: str) -> str | None:
    """Text following ``marker``, trimmed of trailing sentence punctuation."""
    lower = q.lower()
    if marker not in lower:
        return None
    tail = q[lower.index(marker) + len(marker) :].strip()
    return tail.rstrip("?.!") or None


def _providers(q: str) -> list[str]:
    """Provider IDs the question names, canonically ordered for determinism."""
    words = set(re.findall(r"[a-z0-9]+", q.lower()))
    found = [word for word in _PROVIDER_WORDS if word in words]
    for alias, canonical in _PROVIDER_ALIASES.items():
        if alias in words and canonical not in found:
            found.append(canonical)
    return sorted(found)


def _severities(q: str) -> list[str]:
    return [s for s in _SEVERITIES if _word_present(q, s)]


def _states(q: str) -> list[str]:
    return [s for s in _SCAN_STATES if _word_present(q, s)]


def _services(q: str) -> list[str]:
    return [s for s in _SERVICES if _word_present(q, s)]


def _cis_compliance_id(q: str) -> str | None:
    if match := _CIS_ID_RE.search(q):
        return match.group(0).lower()
    match = _CIS_VERSION_RE.search(q)
    providers = _providers(q)
    if match and providers:
        return f"cis_{match.group(1)}_{providers[0]}"
    return None


def _clean_term(q: str) -> str:
    """The question minus routing scaffolding, usable as a search term."""
    cleaned = re.sub(r"^how do i\s+", "", q.strip(), flags=re.IGNORECASE)
    return re.sub(r"\s+", " ", cleaned.rstrip("?.!")).strip()


# ------------------------------------------------------------- argument builders


def _findings_search_args(q: str) -> dict[str, Any]:
    args: dict[str, Any] = {}
    if severities := _severities(q):
        args["severity"] = severities
    if providers := _providers(q):
        args["provider_type"] = providers
    if "check" in q.lower() and (ids := _snake_ids(q)):
        args["check_id"] = [ids[0]]
    if "fail" in q.lower():
        args["status"] = ["FAIL"]
    return args


def _failed_check_args(q: str) -> dict[str, Any]:
    ids = _snake_ids(q)
    return {"check_id": [ids[0]], "status": ["FAIL"]}


def _overview_args(q: str) -> dict[str, Any]:
    providers = _providers(q)
    return {"provider_type": providers} if providers else {}


def _list_checks_args(q: str) -> dict[str, Any]:
    args: dict[str, Any] = {}
    if providers := _providers(q):
        args["providers"] = providers
    if compliance_id := _cis_compliance_id(q):
        args["compliances"] = [compliance_id]
    if services := _services(q):
        args["services"] = services
    return args


def _compliance_state_args(q: str) -> dict[str, Any]:
    args: dict[str, Any] = {}
    if compliance_id := _cis_compliance_id(q):
        args["compliance_id"] = compliance_id
    if ids := _uuids(q):
        args["provider_id"] = ids[0]
    return args


def _compliance_overview_args(q: str) -> dict[str, Any]:
    ids = _uuids(q)
    return {"provider_id": ids[0]} if ids else {}


def _hub_compliance_details_args(q: str) -> dict[str, Any]:
    compliance_id = _cis_compliance_id(q)
    return {"compliance_id": compliance_id} if compliance_id else {}


def _list_compliances_args(q: str) -> dict[str, Any]:
    providers = _providers(q)
    return {"provider": providers} if providers else {}


def _semantic_checks_args(q: str) -> dict[str, Any]:
    term = _after_marker(q, "related to") or _clean_term(
        re.sub(r"^(find|search)\s+", "", q, flags=re.IGNORECASE)
    )
    return {"term": term} if term else {}


def _semantic_compliances_args(q: str) -> dict[str, Any]:
    for acronym in _COMPLIANCE_ACRONYMS:
        if _word_present(q, acronym):
            return {"term": acronym.upper()}
    return {}


def _finding_details_args(q: str) -> dict[str, Any]:
    ids = _uuids(q)
    return {"finding_id": ids[0]} if ids else {}


def _scan_id_args(q: str) -> dict[str, Any]:
    ids = _uuids(q)
    return {"scan_id": ids[0]} if ids else {}


def _check_target_args(q: str) -> dict[str, Any]:
    args: dict[str, Any] = {}
    ids = _snake_ids(q)
    if not ids:
        return args
    args["check_id"] = ids[0]
    if providers := _providers(q):
        args["provider_id"] = providers[0]
    return args


def _scan_list_args(q: str) -> dict[str, Any]:
    args: dict[str, Any] = {}
    if states := _states(q):
        args["state"] = states
    if alias := _quoted(q):
        args["provider_alias"] = alias
    return args


def _trigger_scan_args(q: str) -> dict[str, Any]:
    ids = _uuids(q)
    if ids:
        return {"provider_id": ids[0]}
    if alias := _quoted(q):
        return {"provider_id": alias}
    return {}


def _resources_args(q: str) -> dict[str, Any]:
    args: dict[str, Any] = {}
    if accounts := _ACCOUNT_RE.findall(q):
        args["provider_uid"] = accounts[0]
    if providers := _providers(q):
        args["provider_type"] = providers
    if services := _services(q):
        args["service"] = services
    if regions := _REGION_RE.findall(q):
        args["region"] = [region.lower() for region in regions]
    return args


def _mute_rule_args(q: str) -> dict[str, Any]:
    args: dict[str, Any] = {}
    if name := _quoted(q):
        args["name"] = name
    if ids := _uuids(q):
        args["finding_ids"] = ids
    if reason := _after_marker(q, "because"):
        args["reason"] = reason
    return args


def _docs_args(q: str) -> dict[str, Any]:
    return {"term": _clean_term(q)}


# ------------------------------------------------------------------- rule table


@dataclass(frozen=True)
class _Rule:
    """One routing rule: all ``keywords`` must appear; ``guard`` may veto."""

    keywords: tuple[str, ...]
    tool: str
    args: Callable[[str], dict[str, Any]]
    guard: Callable[[str], bool]

    def matches(self, q: str) -> bool:
        return all(keyword in q for keyword in self.keywords) and self.guard(q)


def _rule(
    keywords: tuple[str, ...],
    tool: str,
    args: Callable[[str], dict[str, Any]],
    guard: Callable[[str], bool] | None = None,
) -> _Rule:
    return _Rule(
        keywords=keywords,
        tool=tool,
        args=args,
        guard=guard if guard is not None else (lambda _q: True),
    )


def _has_uuid(q: str) -> bool:
    return bool(_uuids(q))


def _has_snake_id(q: str) -> bool:
    return bool(_snake_ids(q))


def _has_cis_id(q: str) -> bool:
    return _cis_compliance_id(q) is not None


# Declaration order is the tie-break: the near-neighbour tools below are
# disambiguated by declaring the more specific rule first (failing requirements
# vs plain requirements, fixer vs remediation steps, checks-cover vs buckets).
_RULES: tuple[_Rule, ...] = (
    _rule(("mute", "findings"), "prowler_create_mute_rule", _mute_rule_args),
    _rule(
        ("finding", "details"),
        "prowler_get_finding_details",
        _finding_details_args,
        guard=_has_uuid,
    ),
    _rule(
        ("finding",),
        "prowler_get_finding_details",
        _finding_details_args,
        guard=_has_uuid,
    ),
    _rule(
        ("attack path",),
        "prowler_list_attack_paths_queries",
        _scan_id_args,
        guard=_has_uuid,
    ),
    _rule(("trigger", "scan"), "prowler_trigger_scan", _trigger_scan_args),
    _rule(("new scan",), "prowler_trigger_scan", _trigger_scan_args),
    _rule(
        ("requirement", "failing"),
        "prowler_get_compliance_framework_state_details",
        _compliance_state_args,
    ),
    _rule(("posture", "findings"), "prowler_get_findings_overview", _overview_args),
    _rule(("overall", "findings"), "prowler_get_findings_overview", _overview_args),
    # One rule per severity word, so a severity question outranks the generic
    # finding router and the args builder knows which severity to filter by.
    *(
        _rule(
            ("findings", severity),
            "prowler_search_security_findings",
            _findings_search_args,
        )
        for severity in _SEVERITIES
    ),
    _rule(("scans",), "prowler_list_scans", _scan_list_args),
    _rule(
        ("compliance score",),
        "prowler_get_compliance_overview",
        _compliance_overview_args,
    ),
    _rule(
        ("compliance overview",),
        "prowler_get_compliance_overview",
        _compliance_overview_args,
    ),
    _rule(("checks cover",), "prowler_hub_list_checks", _list_checks_args),
    _rule(("checks apply",), "prowler_hub_list_checks", _list_checks_args),
    _rule(("which checks",), "prowler_hub_list_checks", _list_checks_args),
    _rule(("what checks",), "prowler_hub_list_checks", _list_checks_args),
    _rule(
        ("fixer", "auto-remediation"),
        "prowler_hub_get_check_fixer",
        _check_target_args,
    ),
    _rule(("fixer",), "prowler_hub_get_check_fixer", _check_target_args),
    _rule(("auto-remediation",), "prowler_hub_get_check_fixer", _check_target_args),
    _rule(("implementation",), "prowler_hub_get_check_code", _check_target_args),
    _rule(("python code",), "prowler_hub_get_check_code", _check_target_args),
    _rule(("source code",), "prowler_hub_get_check_code", _check_target_args),
    _rule(("remediation steps",), "prowler_hub_get_check_details", _check_target_args),
    _rule(
        ("details for the check",),
        "prowler_hub_get_check_details",
        _check_target_args,
    ),
    _rule(("about the check",), "prowler_hub_get_check_details", _check_target_args),
    _rule(
        ("check", "fail"),
        "prowler_search_security_findings",
        _failed_check_args,
        guard=_has_snake_id,
    ),
    _rule(
        ("frameworks", "mention"),
        "prowler_hub_semantic_search_compliances",
        _semantic_compliances_args,
    ),
    _rule(
        ("list", "frameworks"), "prowler_hub_list_compliances", _list_compliances_args
    ),
    _rule(
        ("requirement",),
        "prowler_hub_get_compliance_details",
        _hub_compliance_details_args,
        guard=_has_cis_id,
    ),
    _rule(
        ("checks", "related to"),
        "prowler_hub_semantic_search_checks",
        _semantic_checks_args,
    ),
    _rule(
        ("find", "checks"),
        "prowler_hub_semantic_search_checks",
        _semantic_checks_args,
    ),
    _rule(("how do i",), "prowler_docs_search", _docs_args),
    _rule(("documentation",), "prowler_docs_search", _docs_args),
    _rule(("buckets",), "prowler_list_resources", _resources_args),
    _rule(("resources",), "prowler_list_resources", _resources_args),
)

FALLBACK_TOOL = "prowler_docs_search"


class HeuristicCandidate:
    """Offline keyword router — the default candidate and the score baseline.

    When no rule matches, the question falls back to ``prowler_docs_search``,
    the safest read-only tool whose schema accepts any non-blank term.
    """

    name = "heuristic"

    def answer(self, question: str) -> ToolCall:
        # Matching runs on a lowercased copy; argument builders get the
        # original text so extracted terms, names and reasons keep their case.
        q = question.lower()
        matches = [
            (index, rule) for index, rule in enumerate(_RULES) if rule.matches(q)
        ]
        if not matches:
            return ToolCall(FALLBACK_TOOL, _docs_args(question))
        _, rule = max(matches, key=lambda m: (len(m[1].keywords), -m[0]))
        return ToolCall(rule.tool, rule.args(question))
