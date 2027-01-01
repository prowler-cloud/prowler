"""Hybrid retrieval over the Prowler Hub catalog.

The Hub's own search endpoint answers with semantic matches, but it misses
queries that name an exact identifier: a term like `cis_7.1_aws` finds no
compliance today, though the Hub lists that compliance. So the semantic
ranking is fused with a second, local channel -- BM25 over the same catalog
the list endpoints serve -- using Reciprocal Rank Fusion (`1 / (60 + rank)`
per channel). The semantic channel carries topical matches, and the keyword
channel carries rare, exact terms such as check and compliance IDs.
"""

import math
import re
import threading
import time
from collections import Counter, OrderedDict

import httpx

from prowler_mcp_server.lib.errors import UpstreamInvalidResponse, parse_json_response
from prowler_mcp_server.lib.urls import url_path

# Reciprocal Rank Fusion constant: rank 1 in one channel contributes 1/61.
_RRF_K = 60

# The keyword channel is capped before fusion. It exists to surface exact
# identifiers; a broad term that matches a fifth of the catalog would
# otherwise bury the semantic channel's answers under keyword-only ones.
_BM25_CHANNEL_LIMIT = 10

# Kept out of both the index and the query. Identifiers survive this set
# because they are also indexed as whole slugs, which a stopword never is.
_STOPWORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "by", "can", "for", "from",
        "in", "is", "it", "must", "not", "of", "on", "or", "should", "that",
        "the", "this", "to", "with",
    }
)

# A token is a run of letters and digits: every other character separates,
# whatever the identifier style happened to be (underscore, hyphen or dot).
_WORD = re.compile(r"[a-z0-9]+")

# Catalog cache: consecutive searches (checks and compliances) must not each
# re-download the catalog and rebuild the BM25 index when only the term
# changed. Keyed by endpoint + field selection (+ index text fields); entries
# expire after the TTL so catalog updates become visible, and the cache is
# bounded (LRU) so it cannot grow past a handful of catalogs. A failed fetch
# is never cached: with no cached catalog the search degrades to
# semantic-only, exactly as an uncached failure does today.
_CATALOG_CACHE_TTL_SECONDS = 300.0
_CATALOG_CACHE_MAX_ENTRIES = 8
_CATALOG_CACHE: OrderedDict[tuple, tuple[float, list[dict], "BM25"]] = OrderedDict()
_CATALOG_CACHE_LOCK = threading.Lock()


def _clear_catalog_cache() -> None:
    """Drop every cached catalog (the test suite calls this between tests)."""
    with _CATALOG_CACHE_LOCK:
        _CATALOG_CACHE.clear()


def _cached_catalog(
    client: httpx.Client,
    catalog_path: str,
    catalog_params: dict[str, str],
    text_fields: tuple[str, ...],
) -> tuple[list[dict], "BM25"]:
    """The catalog documents and their BM25 index, cached between searches.

    Returns:
        ``(catalog, index)``; on a fetch failure with no fresh cached entry,
        ``([], BM25([]))`` so the caller degrades to the semantic channel.
    """
    key = (catalog_path, tuple(sorted(catalog_params.items())), text_fields)
    now = time.monotonic()
    with _CATALOG_CACHE_LOCK:
        entry = _CATALOG_CACHE.get(key)
        if entry is not None:
            expires_at, catalog, index = entry
            if expires_at > now:
                _CATALOG_CACHE.move_to_end(key)
                return catalog, index
            del _CATALOG_CACHE[key]

    try:
        catalog = _fetch_documents(client, catalog_path, catalog_params)
    except (httpx.HTTPError, UpstreamInvalidResponse):
        return [], BM25([])

    index = BM25([tokenize(_document_text(doc, text_fields)) for doc in catalog])
    with _CATALOG_CACHE_LOCK:
        _CATALOG_CACHE[key] = (
            time.monotonic() + _CATALOG_CACHE_TTL_SECONDS,
            catalog,
            index,
        )
        _CATALOG_CACHE.move_to_end(key)
        while len(_CATALOG_CACHE) > _CATALOG_CACHE_MAX_ENTRIES:
            _CATALOG_CACHE.popitem(last=False)
    return catalog, index


def tokenize(text: str) -> list[str]:
    """Split text into search tokens, keeping identifiers intact.

    Every whitespace-separated chunk becomes two kinds of token: its full form
    with each separator normalized to a hyphen (`s3_bucket_public_access` and
    `s3-bucket-public-access` both become the same token), so an ID matches
    however it was written, and -- when the chunk holds several words -- its
    alphanumeric parts (`s3`, `bucket`, ...), so a query of plain words still
    matches an ID that holds them.

    Args:
        text: Free text -- a query term, a title, an identifier.

    Returns:
        The tokens, lowercase, in first-appearance order.
    """
    tokens: list[str] = []
    for chunk in text.lower().split():
        parts = _WORD.findall(chunk)
        slug = "-".join(parts)
        if slug and slug not in _STOPWORDS:
            tokens.append(slug)
        if len(parts) > 1:
            tokens.extend(part for part in parts if part not in _STOPWORDS)
    return tokens


class BM25:
    """Okapi BM25 over a pre-tokenized corpus, with k1=1.5 and b=0.75.

    Hand-rolled rather than pulled in as a dependency: the corpus is at most a
    few thousand short catalog entries, and all that is needed from the
    standard formulation is a term frequency damped by document length and
    weighted by inverse document frequency.
    """

    def __init__(self, corpus: list[list[str]], *, k1: float = 1.5, b: float = 0.75):
        """Index a corpus of token lists, one per document.

        Args:
            corpus: The documents, each already tokenized with `tokenize`.
            k1: Term-frequency damping: higher grows the weight of repeats.
            b: Document-length normalization strength: 0 ignores length,
                1 fully normalizes by the corpus average.
        """
        self._k1 = k1
        self._b = b
        self._doc_term_freqs = [Counter(tokens) for tokens in corpus]
        self._doc_lengths = [len(tokens) for tokens in corpus]
        total_length = sum(self._doc_lengths)
        self._avgdl = total_length / len(corpus) if corpus else 0.0

        document_frequency: Counter[str] = Counter()
        for terms in self._doc_term_freqs:
            document_frequency.update(terms.keys())
        # The `+ 1` inside the log keeps every weight non-negative: without it,
        # a term half the corpus shares would subtract from a match.
        self._idf = {
            term: math.log(1.0 + (len(corpus) - df + 0.5) / (df + 0.5))
            for term, df in document_frequency.items()
        }

    def get_scores(self, query: list[str]) -> list[float]:
        """Score every document against the query.

        Args:
            query: Query tokens, as `tokenize` produced them. A token no
                document holds, and a repeated token, simply count once.

        Returns:
            One BM25 score per corpus document, in corpus order. A document
            that matches nothing scores 0.0.
        """
        scores = []
        for terms, length in zip(self._doc_term_freqs, self._doc_lengths):
            score = 0.0
            length_normalization = (
                self._k1 * (1.0 - self._b + self._b * length / self._avgdl)
                if self._avgdl
                else self._k1
            )
            for term in dict.fromkeys(query):
                tf = terms.get(term)
                if tf is None:
                    continue
                score += (
                    self._idf[term]
                    * tf
                    * (self._k1 + 1.0)
                    / (tf + length_normalization)
                )
            scores.append(score)
        return scores


def reciprocal_rank_fusion(
    rankings: dict[str, list[str]], *, k: int = _RRF_K
) -> tuple[list[str], dict[str, dict[str, int]]]:
    """Fuse ranked lists of identifiers into one ranking.

    Each channel contributes `1 / (k + rank)` to every identifier it ranked,
    so an identifier high in every channel outranks one high in only one, and
    a channel that missed an identifier does not penalize it. Ties break on
    the identifier, which keeps the fusion deterministic.

    Args:
        rankings: One ranked identifier list per channel.
        k: The RRF constant.

    Returns:
        The fused identifiers in relevance order, and per-identifier channel
        ranks -- the per-channel diagnostics a retrieval evaluation reads.
    """
    scores: dict[str, float] = {}
    channel_ranks: dict[str, dict[str, int]] = {}
    for channel, identifiers in rankings.items():
        for rank, identifier in enumerate(identifiers, start=1):
            scores[identifier] = scores.get(identifier, 0.0) + 1.0 / (k + rank)
            channel_ranks.setdefault(identifier, {})[channel] = rank

    fused = sorted(scores, key=lambda identifier: (-scores[identifier], identifier))
    return fused, channel_ranks


def _fetch_documents(
    client: httpx.Client, path: str, params: dict[str, str]
) -> list[dict]:
    """GET a Hub endpoint and return its list of document objects.

    Args:
        client: The Prowler Hub HTTP client the request goes out on.
        path: The endpoint path, as `url_path` built it.
        params: Query parameters for the request.

    Returns:
        The objects that carry an `id`, in the order the Hub answered with.

    Raises:
        httpx.HTTPError: The request failed.
        UpstreamInvalidResponse: The body is not JSON.
    """
    response = client.get(path, params=params)
    response.raise_for_status()
    body = parse_json_response(response)
    if not isinstance(body, list):
        return []
    return [doc for doc in body if isinstance(doc, dict) and doc.get("id")]


def _hybrid_search(
    client: httpx.Client,
    *,
    catalog_path: str,
    catalog_params: dict[str, str],
    search_path: str,
    result_fields: tuple[str, ...],
    text_fields: tuple[str, ...],
    term: str,
    diagnostics: bool = False,
) -> list[dict]:
    """Fuse one Hub search with a local BM25 ranking of the same catalog.

    Args:
        client: The Prowler Hub HTTP client the requests go out on.
        catalog_path: The list endpoint the BM25 corpus is fetched from.
        catalog_params: The fields that catalog request asks for.
        search_path: The Hub's search endpoint, the semantic channel.
        result_fields: The document fields every result carries.
        text_fields: The document fields the BM25 corpus is built from.
        term: The search term.
        diagnostics: When True each result also carries `channels`, mapping
            every channel that ranked it to its 1-based rank there.

    Returns:
        Result dicts, keyed by `result_fields`, in fused-relevance order.

    Raises:
        httpx.HTTPError: The Hub search failed -- the semantic channel keeps
            its old contract, and a failed search is a failed search.
        UpstreamInvalidResponse: The Hub search answered with a body that is
            not JSON.
    """
    # The keyword channel is local, so it degrades rather than fails: when the
    # catalog cannot be fetched (and no fresh cached copy exists), the search
    # still answers with what the Hub found, which is exactly what these tools
    # returned before the fusion. The catalog and its index are cached between
    # searches keyed by endpoint + field selection.
    catalog, index = _cached_catalog(client, catalog_path, catalog_params, text_fields)

    # The semantic channel. Raised failures are described by the shared
    # middleware, as they were before this module existed.
    matches = _fetch_documents(client, search_path, {"term": term})
    keyword_scores = index.get_scores(tokenize(term))
    keyword_ranked = sorted(
        ((score, doc) for score, doc in zip(keyword_scores, catalog) if score > 0.0),
        key=lambda pair: (-pair[0], pair[1]["id"]),
    )
    keyword_ids = [doc["id"] for _, doc in keyword_ranked[:_BM25_CHANNEL_LIMIT]]
    semantic_ids = [doc["id"] for doc in matches]

    fused_ids, channel_ranks = reciprocal_rank_fusion(
        {"semantic": semantic_ids, "bm25": keyword_ids}
    )

    # The catalog answers first and the matches may repeat or extend it.
    fields_by_id = {doc["id"]: doc for doc in catalog}
    for doc in matches:
        fields_by_id.setdefault(doc["id"], doc)

    results = []
    for identifier in fused_ids:
        doc = fields_by_id[identifier]
        result = {field: doc.get(field, "") for field in result_fields}
        if diagnostics:
            result["channels"] = channel_ranks[identifier]
        results.append(result)
    return results


def _document_text(doc: dict, fields: tuple[str, ...]) -> str:
    """Join the given fields of a document into the text BM25 is built on."""
    return " ".join(str(doc.get(field, "")) for field in fields)


def search_checks(
    client: httpx.Client, term: str, *, diagnostics: bool = False
) -> list[dict]:
    """Search checks: Hub semantic matches fused with local keyword matches.

    Args:
        client: The Prowler Hub HTTP client the requests go out on.
        term: The search term.
        diagnostics: When True each result also carries `channels`, the
            per-channel ranks described in `reciprocal_rank_fusion`.

    Returns:
        Check dicts (`id`, `provider`, `title`, `severity`) in fused-relevance
        order.
    """
    return _hybrid_search(
        client,
        catalog_path=url_path("check"),
        catalog_params={"fields": "id,title,severity,provider"},
        search_path=url_path("check", "search"),
        result_fields=("id", "provider", "title", "severity"),
        text_fields=("id", "title"),
        term=term,
        diagnostics=diagnostics,
    )


def search_compliances(
    client: httpx.Client, term: str, *, diagnostics: bool = False
) -> list[dict]:
    """Search compliance frameworks: Hub semantic matches fused with local
    keyword matches.

    Args:
        client: The Prowler Hub HTTP client the requests go out on.
        term: The search term.
        diagnostics: When True each result also carries `channels`, the
            per-channel ranks described in `reciprocal_rank_fusion`.

    Returns:
        Compliance dicts (`id`, `name`, `provider`) in fused-relevance order.
    """
    return _hybrid_search(
        client,
        catalog_path=url_path("compliance"),
        catalog_params={"fields": "id,name,provider"},
        search_path=url_path("compliance", "search"),
        result_fields=("id", "name", "provider"),
        text_fields=("id", "name"),
        term=term,
        diagnostics=diagnostics,
    )
