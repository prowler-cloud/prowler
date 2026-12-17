"""Retrieval-quality eval for the hybrid Hub search engine.

The tool-call eval (``evals.runner``) grades *which tool a good agent
picks*; this one grades *what the search itself returns*: given a query,
does the fused ranking surface the checks and compliances the Hub actually
holds. Metrics are the retrieval canon — hit@k, MRR and NDCG@5 — computed
against a golden dataset of queries whose expected document IDs are real
catalog entries (``data/golden_retrieval.json``), scored over an offline
stand-in of the Hub catalog (``data/hub_catalog.json``).

The run is fully offline and deterministic. The keyword channel is local
anyway — BM25 over the offline catalog, reusing the engine's own tokenizer,
scorer, channel cap and reciprocal-rank fusion. The semantic channel would
call the Hub, so offline it is fed from the dataset: a query may carry
``semantic_ranking``, the pre-recorded ordered IDs a Hub semantic search
answered for it, which is fused with the local ranking — RRF is exercised
without a socket. Queries without one fall back to the BM25-only ranking,
mirroring a Hub semantic channel that answered nothing: the
exact-identifier case that motivated the fusion in the first place.

Empty-expected queries keep the metrics honest from both sides: a search
that answers nothing scores clean, while one that answers with documents
that match only token-wise (the adversarial edge: plausible keywords, wrong
topic) shows up in ``context_precision`` as a false positive.
"""

import json
import math
from dataclasses import dataclass
from pathlib import Path

from prowler_mcp_server.prowler_hub.search_engine import (
    _BM25_CHANNEL_LIMIT,
    BM25,
    reciprocal_rank_fusion,
    tokenize,
)

DATASET_PATH = Path(__file__).parent / "data" / "golden_retrieval.json"
CATALOG_PATH = Path(__file__).parent / "data" / "hub_catalog.json"

MIN_QUERIES = 20

# The two Hub search tools the dataset covers, each with the corpus the
# engine's BM25 channel indexes for it (mirrors ``search_checks`` and
# ``search_compliances``).
DOC_TYPES = ("checks", "compliances")
_TEXT_FIELDS = {"checks": ("id", "title"), "compliances": ("id", "name")}

# The k values the graded metrics look at.
NDCG_K = 5
PRECISION_K = 5


# ----------------------------------------------------------------- dataset


@dataclass(frozen=True)
class QueryCase:
    """One retrieval case.

    Attributes:
        id: Stable identifier, used as the report row key.
        query: The search term, as an agent would send it to
            ``prowler_hub_semantic_search_checks`` / ``..._compliances``.
        doc_type: Which Hub search answers it — ``checks`` or ``compliances``.
        expected: Document IDs (in no particular order) a good ranking
            should surface. An empty tuple marks an expected-empty query:
            the correct answer is *no results at all*.
        tags: Free-form labels for slicing (``exact-id``, ``typo``,
            ``semantic``, ``multi-intent``, ``expected-empty``).
        notes: Why this case exists, for the next person editing the dataset.
        semantic_ranking: Pre-recorded Hub semantic answer for this query —
            the IDs in the order the channel ranked them. ``None`` (absent)
            means the case runs BM25-only, the fallback for a semantic
            channel that answered nothing or was not reachable.
    """

    id: str
    query: str
    doc_type: str
    expected: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    notes: str = ""
    semantic_ranking: tuple[str, ...] | None = None

    @property
    def expect_empty(self) -> bool:
        """Whether the correct answer is an empty result list."""
        return not self.expected


def _str_list(
    entry: dict, field: str, prefix: str, errors: list[str]
) -> tuple[str, ...]:
    """A required list-of-strings field, recording a schema error if mal-shaped."""
    value = entry.get(field)
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        errors.append(f"{prefix}: '{field}' must be a list of strings")
        return ()
    return tuple(value)


def _str_field(entry: dict, field: str, prefix: str, errors: list[str]) -> str:
    """A required string field, recording a schema error if absent/mistyped."""
    value = entry.get(field)
    if not isinstance(value, str):
        errors.append(f"{prefix}: '{field}' must be a string")
        return ""
    return value


def load_retrieval_dataset(path: Path | None = None) -> tuple[QueryCase, ...]:
    """Load the golden retrieval dataset in file order.

    Raw JSON field types are checked before any ``QueryCase`` is built, so a
    hand edit like ``"query": 42`` or a string ``semantic_ranking`` fails here
    with a dataset diagnostic instead of crashing ``dataset_errors`` (or
    silently becoming a tuple of characters). ``expected`` must be present —
    an explicit ``[]`` is the valid expected-empty marker, a missing key is an
    error — while an absent or null ``semantic_ranking`` stays valid (BM25-only).

    Raises:
        ValueError: The file is not valid JSON or an entry is schema-invalid.
            The CLI routes this through its dataset-error path (exit 2).
    """
    dataset_path = path or DATASET_PATH
    raw = json.loads(dataset_path.read_text(encoding="utf-8"))
    entries = raw["queries"] if isinstance(raw, dict) and "queries" in raw else raw
    if not isinstance(entries, list):
        raise ValueError("dataset: 'queries' must be a list of cases")

    errors: list[str] = []
    cases: list[QueryCase] = []
    for index, entry in enumerate(entries):
        prefix = (
            f"query[{index}] ({entry.get('id') if isinstance(entry, dict) else '?'})"
        )
        if not isinstance(entry, dict):
            errors.append(f"{prefix}: case must be an object")
            continue
        if "expected" not in entry:
            errors.append(f"{prefix}: missing 'expected' (use [] for expected-empty)")
            expected: tuple[str, ...] = ()
        else:
            expected = _str_list(entry, "expected", prefix, errors)
        semantic_ranking: tuple[str, ...] | None = None
        if entry.get("semantic_ranking") is not None:
            semantic_ranking = _str_list(entry, "semantic_ranking", prefix, errors)
        tags_value = entry.get("tags", [])
        if not isinstance(tags_value, list) or not all(
            isinstance(tag, str) for tag in tags_value
        ):
            errors.append(f"{prefix}: 'tags' must be a list of strings")
            tags_value = []
        notes_value = entry.get("notes", "")
        if not isinstance(notes_value, str):
            errors.append(f"{prefix}: 'notes' must be a string")
            notes_value = ""
        cases.append(
            QueryCase(
                id=_str_field(entry, "id", prefix, errors),
                query=_str_field(entry, "query", prefix, errors),
                doc_type=_str_field(entry, "doc_type", prefix, errors),
                expected=expected,
                tags=tuple(tags_value),
                notes=notes_value,
                semantic_ranking=semantic_ranking,
            )
        )
    if errors:
        raise ValueError("; ".join(errors))
    return tuple(cases)


def load_offline_catalog(path: Path | None = None) -> dict[str, list[dict]]:
    """Load the offline Hub-catalog stand-in, keyed by doc type."""
    raw = json.loads((path or CATALOG_PATH).read_text(encoding="utf-8"))
    return {
        "checks": list(raw.get("checks", [])),
        "compliances": list(raw.get("compliances", [])),
    }


def dataset_errors(
    cases: tuple[QueryCase, ...], catalog: dict[str, list[dict]] | None = None
) -> list[str]:
    """Structural problems that make the dataset unscorable, in case order.

    Deliberately independent of the catalog being present: the ID-existence
    checks only run when one is passed in (the tests pass the offline
    catalog so the dataset can never silently drift from it).
    """
    errors: list[str] = []
    seen_ids: set[str] = set()
    seen_queries: set[str] = set()

    if len(cases) < MIN_QUERIES:
        errors.append(
            f"dataset has {len(cases)} queries, expected at least {MIN_QUERIES}"
        )

    for index, case in enumerate(cases):
        prefix = f"query[{index}] ({case.id})"
        if not case.id:
            errors.append(f"{prefix}: missing id")
        if case.id in seen_ids:
            errors.append(f"{prefix}: duplicate id")
        seen_ids.add(case.id)
        if not isinstance(case.query, str) or not case.query.strip():
            errors.append(f"{prefix}: query must be a non-empty string")
        elif case.query in seen_queries:
            errors.append(f"{prefix}: duplicate query")
        if isinstance(case.query, str):
            seen_queries.add(case.query)
        if case.doc_type not in DOC_TYPES:
            errors.append(f"{prefix}: unknown doc_type '{case.doc_type}'")
        if len(set(case.expected)) != len(case.expected):
            errors.append(f"{prefix}: duplicate expected id")
        if case.semantic_ranking is not None and len(set(case.semantic_ranking)) != len(
            case.semantic_ranking
        ):
            errors.append(f"{prefix}: duplicate id in semantic_ranking")
        if catalog is not None:
            known = {doc["id"] for doc in catalog.get(case.doc_type, [])}
            for name, ranking in (
                ("expected", case.expected),
                ("semantic_ranking", case.semantic_ranking or ()),
            ):
                unknown = [doc_id for doc_id in ranking if doc_id not in known]
                if unknown:
                    errors.append(f"{prefix}: {name} ids not in catalog: {unknown}")
    if not any(case.expect_empty for case in cases):
        errors.append("dataset has no expected-empty query (the false-positive guard)")
    return errors


# ----------------------------------------------------------------- channels


def _document_text(doc: dict, fields: tuple[str, ...]) -> str:
    """Join the given fields of a catalog document into BM25's text."""
    return " ".join(str(doc.get(field, "")) for field in fields)


class _KeywordChannel:
    """The local BM25 channel for one doc type, over the offline catalog.

    Built once per run (the engine rebuilds per search; same math, one
    index), ranked with the engine's own ``BM25`` and capped at the engine's
    keyword-channel limit so the offline fusion sees the same per-channel
    rankings the live search would fuse.
    """

    def __init__(self, corpus: list[dict], text_fields: tuple[str, ...]):
        self._ids = [doc["id"] for doc in corpus]
        self._index = BM25(
            [tokenize(_document_text(doc, text_fields)) for doc in corpus]
        )

    def ranking(self, query: str) -> list[str]:
        """The channel's ranking: matching IDs, best first, capped."""
        scores = self._index.get_scores(tokenize(query))
        scored = sorted(
            (
                (score, doc_id)
                for score, doc_id in zip(scores, self._ids)
                if score > 0.0
            ),
            key=lambda pair: (-pair[0], pair[1]),
        )
        return [doc_id for _, doc_id in scored[:_BM25_CHANNEL_LIMIT]]


# ------------------------------------------------------------------ metrics


def hit_at(
    ranked: tuple[str, ...] | list[str], expected: tuple[str, ...], k: int
) -> bool:
    """Whether an expected document ranks within the top ``k``.

    For an expected-empty query the correct answer is an empty list, so the
    hit is whether the ranking came back clean.
    """
    if not expected:
        return not ranked[:k]
    return bool(set(expected) & set(ranked[:k]))


def reciprocal_rank(
    ranked: tuple[str, ...] | list[str], expected: tuple[str, ...]
) -> float:
    """``1 / rank`` of the first expected document, 0.0 when none rank."""
    for rank, doc_id in enumerate(ranked, start=1):
        if doc_id in expected:
            return 1.0 / rank
    return 0.0


def ndcg_at(
    ranked: tuple[str, ...] | list[str], expected: tuple[str, ...], k: int
) -> float:
    """NDCG@k with binary relevance against the expected IDs.

    An expected-empty query scores 1.0 only when nothing is returned; any
    result it does return is misplaced relevance.
    """
    if not expected:
        return 1.0 if not ranked[:k] else 0.0
    ideal = sum(
        1.0 / math.log2(rank + 1) for rank in range(1, min(len(expected), k) + 1)
    )
    dcg = sum(
        1.0 / math.log2(rank + 1)
        for rank, doc_id in enumerate(ranked[:k], start=1)
        if doc_id in expected
    )
    return dcg / ideal


def precision_at(
    ranked: tuple[str, ...] | list[str], expected: tuple[str, ...], k: int
) -> float:
    """Context relevance: the share of the returned context that is relevant.

    A query with a single expected document cannot score above ``1/k`` here
    by construction — precision measures what the returned context is made
    of, and the Hub search is recall-oriented on purpose. The false-positive
    side (spurious answers to expected-empty queries) is a separate metric,
    ``RetrievalReport.empty_clean_rate``.
    """
    top = ranked[:k]
    if not top:
        return 0.0
    return sum(1 for doc_id in top if doc_id in expected) / len(top)


# -------------------------------------------------------------------- run


@dataclass(frozen=True)
class CaseRanking:
    """One query's fused ranking plus the diagnostics to read it with."""

    case_id: str
    query: str
    doc_type: str
    expected: tuple[str, ...]
    ranked: tuple[str, ...]
    # Per-document per-channel 1-based ranks, as the engine's diagnostics
    # flag exposes them (``{"semantic": 2, "bm25": 1}``).
    channels: dict[str, dict[str, int]]
    channels_used: tuple[str, ...]
    tags: tuple[str, ...] = ()

    @property
    def expect_empty(self) -> bool:
        return not self.expected

    def hit_at(self, k: int) -> bool:
        return hit_at(self.ranked, self.expected, k)

    @property
    def reciprocal_rank(self) -> float:
        return reciprocal_rank(self.ranked, self.expected)

    @property
    def first_relevant_rank(self) -> int | None:
        return next(
            (
                rank
                for rank, doc_id in enumerate(self.ranked, start=1)
                if doc_id in self.expected
            ),
            None,
        )


@dataclass(frozen=True)
class RetrievalReport:
    """Aggregate retrieval metrics over the dataset, in dataset order."""

    results: tuple[CaseRanking, ...]

    @staticmethod
    def _mean(values: list[float]) -> float:
        return sum(values) / len(values) if values else 0.0

    @property
    def scored(self) -> list[CaseRanking]:
        """Rankings with expected documents — where ranking metrics apply."""
        return [result for result in self.results if result.expected]

    @property
    def hit_at_1(self) -> float:
        return self._mean([1.0 if result.hit_at(1) else 0.0 for result in self.scored])

    @property
    def hit_at_3(self) -> float:
        return self._mean([1.0 if result.hit_at(3) else 0.0 for result in self.scored])

    @property
    def hit_at_5(self) -> float:
        return self._mean([1.0 if result.hit_at(5) else 0.0 for result in self.scored])

    @property
    def mrr(self) -> float:
        return self._mean([result.reciprocal_rank for result in self.scored])

    @property
    def ndcg_at_5(self) -> float:
        return self._mean(
            [ndcg_at(result.ranked, result.expected, NDCG_K) for result in self.scored]
        )

    @property
    def context_precision_at_5(self) -> float:
        """Share of returned context that is relevant, over scored queries.

        Expected-empty queries are excluded — their answer is measured by
        ``empty_clean_rate``, not by how much relevant context they returned.
        """
        return self._mean(
            [
                precision_at(result.ranked, result.expected, PRECISION_K)
                for result in self.scored
            ]
        )

    @property
    def empty_clean_rate(self) -> float:
        """Share of expected-empty queries answered with an empty list.

        The false-positive guard the ranking metrics cannot see: a query
        with no relevant documents must not be answered with plausible-looking
        ones. 1.0 when the dataset carries no expected-empty query.
        """
        empties = [result for result in self.results if result.expect_empty]
        if not empties:
            return 1.0
        return self._mean([1.0 if not result.ranked else 0.0 for result in empties])

    def summary(self) -> dict[str, float]:
        return {
            "hit_at_1": self.hit_at_1,
            "hit_at_3": self.hit_at_3,
            "hit_at_5": self.hit_at_5,
            "mrr": self.mrr,
            "ndcg_at_5": self.ndcg_at_5,
            "context_precision_at_5": self.context_precision_at_5,
            "empty_clean_rate": self.empty_clean_rate,
        }

    def format_report(self) -> str:
        """A stable-width report, deterministic down to the float formatting."""
        case_width = max((len(result.case_id) for result in self.results), default=4)
        channel_width = max(
            (len("+".join(result.channels_used)) for result in self.results), default=4
        )
        width = case_width + channel_width + 24
        lines = [
            "Retrieval eval - hybrid Hub search (offline corpus)",
            "-" * width,
            f"{'case':{case_width}} {'chan':{channel_width}} rank  ndcg@5",
            "-" * width,
        ]
        for result in self.results:
            if result.expect_empty:
                clean = not result.ranked[:PRECISION_K]
                lines.append(
                    f"{result.case_id:{case_width}} "
                    f"{'+'.join(result.channels_used) or 'none':{channel_width}}"
                    f"   --   {'clean' if clean else 'DIRTY'}"
                )
                continue
            rank = result.first_relevant_rank
            lines.append(
                f"{result.case_id:{case_width}} "
                f"{'+'.join(result.channels_used):{channel_width}}"
                f" {rank if rank is not None else '--':>4}"
                f"  {ndcg_at(result.ranked, result.expected, NDCG_K):5.2f}"
            )
        lines.append("-" * width)
        for name, value in self.summary().items():
            lines.append(f"{name:24} {value:6.1%}")
        return "\n".join(lines)


def run_retrieval_eval(
    cases: tuple[QueryCase, ...] | None = None,
    catalog: dict[str, list[dict]] | None = None,
) -> RetrievalReport:
    """Rank every query through the engine's fusion, offline, and report it.

    Args:
        cases: Override the dataset (defaults to the golden dataset on disk).
        catalog: Override the offline catalog (defaults to the bundled one).

    Returns:
        The per-query rankings with the aggregate metrics. Pure function of
        its inputs: same inputs, same numbers.
    """
    if cases is None:
        cases = load_retrieval_dataset()
    if catalog is None:
        catalog = load_offline_catalog()

    keyword = {
        doc_type: _KeywordChannel(catalog.get(doc_type, []), text_fields)
        for doc_type, text_fields in _TEXT_FIELDS.items()
    }

    results = []
    for case in cases:
        rankings: dict[str, list[str]] = {}
        if case.semantic_ranking is not None:
            rankings["semantic"] = list(case.semantic_ranking)
        rankings["bm25"] = keyword[case.doc_type].ranking(case.query)
        fused, channel_ranks = reciprocal_rank_fusion(rankings)
        results.append(
            CaseRanking(
                case_id=case.id,
                query=case.query,
                doc_type=case.doc_type,
                expected=case.expected,
                ranked=tuple(fused),
                channels=channel_ranks,
                channels_used=tuple(
                    channel for channel, ids in rankings.items() if ids
                ),
                tags=case.tags,
            )
        )
    return RetrievalReport(results=tuple(results))
