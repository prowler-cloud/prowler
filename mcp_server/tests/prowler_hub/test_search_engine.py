"""Tests for the hybrid Prowler Hub search engine.

The engine fuses the Hub's semantic search answers with a local BM25 channel
over the same catalog. The behaviors pinned here: an exact identifier ranks
through the keyword channel even when the semantic channel misses it, fused
ordering follows Reciprocal Rank Fusion, and a catalog failure degrades to
semantic-only instead of failing a search the old tools would have answered.
"""

import httpx
import pytest

from prowler_mcp_server.prowler_hub import search_engine
from prowler_mcp_server.prowler_hub.search_engine import (
    BM25,
    reciprocal_rank_fusion,
    search_checks,
    search_compliances,
    tokenize,
)
from tests.helpers.http import MockRouter

CHECKS = "/api/check"
CHECK_SEARCH = "/api/check/search"
COMPLIANCES = "/api/compliance"
COMPLIANCE_SEARCH = "/api/compliance/search"

CATALOG = [
    {
        "id": "s3_bucket_public_access",
        "provider": "aws",
        "title": "S3 buckets should block public access",
        "severity": "high",
    },
    {
        "id": "s3_bucket_versioning",
        "provider": "aws",
        "title": "S3 buckets should have versioning enabled",
        "severity": "medium",
    },
    {
        "id": "ec2_imdsv2_check",
        "provider": "aws",
        "title": "EC2 instances should enforce IMDSv2",
        "severity": "high",
    },
]


def hub_client(mock_router: MockRouter) -> httpx.Client:
    """A Hub client on the mock transport, the same base URL the real one has."""
    return httpx.Client(
        base_url="https://hub.prowler.com/api", transport=mock_router.transport
    )


# ------------------------------------------------------------------ tokenize


def test_an_identifier_is_one_slug_token_and_its_parts():
    """The whole ID matches an ID written the same way, and the parts let plain
    words match into it."""
    assert tokenize("s3_bucket_public_access") == [
        "s3-bucket-public-access",
        "s3",
        "bucket",
        "public",
        "access",
    ]


def test_separator_style_does_not_change_the_words_a_query_matches():
    """`cis-7.1`, `cis_7.1` and `cis 7.1` all contribute the parts `cis`, `7`
    and `1`, so the same documents match whichever was sent; the hyphenated
    form additionally indexes its whole-chunk slug."""
    assert tokenize("cis-7.1") == ["cis-7-1", "cis", "7", "1"]
    assert {"cis", "7", "1"} <= set(tokenize("cis_7.1"))
    assert {"cis", "7", "1"} <= set(tokenize("cis 7.1"))


def test_stopwords_leave_plaintext_queries_with_their_content_words():
    assert tokenize("S3 buckets should block public access") == [
        "s3",
        "buckets",
        "block",
        "public",
        "access",
    ]


def test_text_without_word_characters_tokenizes_to_nothing():
    assert tokenize(" --- !!! ") == []
    assert tokenize("") == []


# ---------------------------------------------------------------------- BM25


def test_a_document_matching_nothing_scores_zero():
    index = BM25([tokenize(doc["id"] + " " + doc["title"]) for doc in CATALOG])
    scores = index.get_scores(tokenize("s3_bucket_public_access"))

    # The exact document wins; `s3_bucket_versioning` still matches on the
    # shared `s3` and `bucket` parts, and the EC2 check matches nothing at all.
    assert scores[0] > scores[1] > 0.0
    assert scores[2] == 0.0


def test_a_rare_term_outweighs_a_term_every_document_shares():
    """BM25 is what surfaces `acmpca`-style identifiers: a term one document
    holds beats a term they all hold, regardless of position."""
    shared = ["encryption", "key"]
    index = BM25([["s3", *shared], ["acmpca", *shared], ["kms", *shared]])

    scores = index.get_scores(["encryption", "acmpca"])

    assert scores[1] > scores[0] == scores[2] > 0.0


def test_an_empty_corpus_and_an_empty_query_answer_with_no_scores_and_zeros():
    assert BM25([]).get_scores(["anything"]) == []
    index = BM25([["s3", "bucket"]])
    assert index.get_scores([]) == [0.0]


# ------------------------------------------------------------------ RRF fuse


def test_a_document_both_channels_ranked_outranks_one_single_channel_did():
    fused, channels = reciprocal_rank_fusion(
        {"semantic": ["x", "a", "b"], "bm25": ["b", "a"]}
    )

    # `b` and `a` rank high in both channels; `x` only ever ranked first in one.
    assert fused == ["b", "a", "x"]
    assert channels["b"] == {"semantic": 3, "bm25": 1}
    assert channels["x"] == {"semantic": 1}


def test_a_channel_that_missed_a_document_does_not_penalize_it():
    """Ranks, not scores, are fused: a first place in one channel is worth as
    much as a first place in the other, whatever the channels scored."""
    fused, _ = reciprocal_rank_fusion({"semantic": ["only"], "bm25": []})

    assert fused == ["only"]


def test_a_fusion_tie_breaks_on_the_identifier():
    fused, _ = reciprocal_rank_fusion({"semantic": ["n", "m"], "bm25": ["m", "n"]})

    assert fused == ["m", "n"]


# ------------------------------------------------------------------- engine


def test_an_exact_compliance_id_ranks_first_through_the_keyword_channel(
    mock_router: MockRouter,
):
    """The Hub's compliance search answers nothing for `cis_7.1_aws`, but the
    ID is in the catalog, so the keyword channel must supply it."""
    mock_router.add(
        "GET",
        COMPLIANCES,
        json=[
            {
                "id": "cis_7.1_aws",
                "name": "CIS 4.0 Amazon Web Services Foundations Benchmark",
                "provider": "aws",
            },
            {
                "id": "aws_foundational_security_best_practices_aws",
                "name": "AWS Foundational Security Best Practices",
                "provider": "AWS",
            },
        ],
    )
    mock_router.add("GET", COMPLIANCE_SEARCH, json=[])

    with hub_client(mock_router) as client:
        results = search_compliances(client, "cis_7.1_aws")

    assert results[0]["id"] == "cis_7.1_aws"
    assert results[0]["name"] == "CIS 4.0 Amazon Web Services Foundations Benchmark"
    # The other compliance matches only on the shared `aws`, so it trails.
    assert [result["id"] for result in results] == [
        "cis_7.1_aws",
        "aws_foundational_security_best_practices_aws",
    ]
    assert mock_router.query_params("GET", COMPLIANCE_SEARCH)["term"] == "cis_7.1_aws"


def test_the_keyword_channel_recovers_a_check_the_semantic_channel_missed(
    mock_router: MockRouter,
):
    mock_router.add("GET", CHECKS, json=CATALOG)
    mock_router.add("GET", CHECK_SEARCH, json=[])

    with hub_client(mock_router) as client:
        results = search_checks(client, "s3 bucket public access", diagnostics=True)

    assert [result["id"] for result in results] == [
        "s3_bucket_public_access",
        "s3_bucket_versioning",
    ]
    assert results[0]["channels"] == {"bm25": 1}


def test_fused_order_and_channel_ranks_carry_both_channels(mock_router: MockRouter):
    """A check the keyword channel ranked second still wins the fusion on the
    strength of its semantic rank, and both ranks are reported."""
    mock_router.add("GET", CHECKS, json=CATALOG)
    mock_router.add(
        "GET",
        CHECK_SEARCH,
        json=[CATALOG[0]],  # semantic found only the public-access check
    )

    with hub_client(mock_router) as client:
        results = search_checks(client, "s3 buckets", diagnostics=True)

    assert [result["id"] for result in results] == [
        "s3_bucket_public_access",
        "s3_bucket_versioning",
    ]
    assert results[0]["channels"] == {"semantic": 1, "bm25": 2}
    assert results[1]["channels"] == {"bm25": 1}


def test_diagnostics_default_to_absent(mock_router: MockRouter):
    mock_router.add("GET", CHECKS, json=CATALOG)
    mock_router.add("GET", CHECK_SEARCH, json=[CATALOG[0]])

    with hub_client(mock_router) as client:
        results = search_checks(client, "s3 buckets")

    assert "channels" not in results[0]


def test_an_unreachable_catalog_degrades_to_semantic_only(mock_router: MockRouter):
    """The keyword channel is an addition, not a dependency: the search must
    still answer with what the Hub found when the catalog request fails."""
    mock_router.add("GET", CHECKS, status=500)
    mock_router.add("GET", CHECK_SEARCH, json=[CATALOG[0]])

    with hub_client(mock_router) as client:
        results = search_checks(client, "anything")

    assert [result["id"] for result in results] == ["s3_bucket_public_access"]
    assert "channels" not in results[0]


def test_consecutive_searches_reuse_the_cached_catalog(mock_router: MockRouter):
    """Only the term changes between calls: the catalog download and index
    build happen once, the semantic search still runs per call."""
    mock_router.add("GET", CHECKS, json=CATALOG)
    mock_router.add("GET", CHECK_SEARCH, json=[])

    with hub_client(mock_router) as client:
        search_checks(client, "s3 bucket public access")
        results = search_checks(client, "ec2 imdsv2")

    assert mock_router.paths().count(f"GET {CHECKS}") == 1
    assert mock_router.paths().count(f"GET {CHECK_SEARCH}") == 2
    assert results[0]["id"] == "ec2_imdsv2_check"


def test_an_expired_catalog_entry_is_refetched(
    mock_router: MockRouter, monkeypatch: pytest.MonkeyPatch
):
    """The TTL is what makes catalog updates visible: an entry stored already
    expired must be fetched again on the next search."""
    monkeypatch.setattr(search_engine, "_CATALOG_CACHE_TTL_SECONDS", -1.0)
    mock_router.add("GET", CHECKS, json=CATALOG)
    mock_router.add("GET", CHECK_SEARCH, json=[])

    with hub_client(mock_router) as client:
        search_checks(client, "s3 bucket")
        search_checks(client, "ec2 imdsv2")

    assert mock_router.paths().count(f"GET {CHECKS}") == 2


def test_a_failed_catalog_fetch_is_not_cached(mock_router: MockRouter):
    """A failure degrades to semantic-only for that call but must not poison
    the cache: the next search fetches the catalog again."""
    mock_router.add("GET", CHECKS, status=500)
    mock_router.add("GET", CHECKS, json=CATALOG)
    mock_router.add("GET", CHECK_SEARCH, json=[CATALOG[0]])

    with hub_client(mock_router) as client:
        first = search_checks(client, "anything")
        second = search_checks(client, "s3 bucket public access")

    assert [result["id"] for result in first] == ["s3_bucket_public_access"]
    assert mock_router.paths().count(f"GET {CHECKS}") == 2
    assert second[0]["id"] == "s3_bucket_public_access"


def test_a_failed_hub_search_is_still_a_failed_search(mock_router: MockRouter):
    """The semantic channel keeps its old contract: a Hub failure raises for
    the middleware to describe rather than coming back as an empty answer."""
    mock_router.add("GET", CHECKS, json=CATALOG)
    mock_router.add("GET", CHECK_SEARCH, status=500)

    with (
        hub_client(mock_router) as client,
        pytest.raises(httpx.HTTPStatusError),
    ):
        search_checks(client, "anything")
