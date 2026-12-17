"""Retrieval-eval integrity: metric math, dataset shape, catalog agreement.

The metric functions are pure and tested on toy rankings; the dataset checks
mirror ``test_dataset.py`` and add the drift guard against the offline
catalog — every expected and recorded-semantic ID must be a real catalog
entry, or the eval would grade against documents that do not exist. Pure
stdlib plus the engine import — runs without fastmcp.
"""

import json
import math

import pytest

from evals.retrieval import (
    CATALOG_PATH,
    DATASET_PATH,
    MIN_QUERIES,
    QueryCase,
    dataset_errors,
    hit_at,
    load_offline_catalog,
    load_retrieval_dataset,
    ndcg_at,
    precision_at,
    reciprocal_rank,
    run_retrieval_eval,
)

CASES = load_retrieval_dataset()
CATALOG = load_offline_catalog()

A, B, C, D, E = "a", "b", "c", "d", "e"


# -------------------------------------------------------------- metric math


def test_hit_at_finds_expected_documents_within_k():
    ranked = (A, B, C)
    expected = (C,)
    assert not hit_at(ranked, expected, 1)
    assert not hit_at(ranked, expected, 2)
    assert hit_at(ranked, expected, 3)


def test_hit_at_sees_any_of_several_expected_documents():
    assert hit_at((A, B), (B, C), 2)
    assert not hit_at((A,), (B, C), 1)


def test_hit_at_scores_an_expected_empty_query_by_its_cleanliness():
    assert hit_at((), (), 5)
    assert not hit_at((A,), (), 5)


def test_reciprocal_rank_is_one_over_the_first_relevant_rank():
    assert reciprocal_rank((A, B, C), (B,)) == 0.5
    assert reciprocal_rank((A, B, C), (C, A)) == 1.0
    assert reciprocal_rank((A, B), (C,)) == 0.0
    assert reciprocal_rank((), (A,)) == 0.0


def test_ndcg_at_is_one_when_the_top_k_holds_all_expected_in_order():
    assert ndcg_at((A, B, C, D), (A, B), 5) == 1.0
    assert ndcg_at((A,), (A,), 5) == 1.0


def test_ndcg_at_compares_against_an_ideal_list_of_the_expected_size():
    # One relevant document ranked first cannot beat the ideal list of the
    # two expected documents: DCG 1 vs IDCG (1 + 1/log2(3)).
    assert ndcg_at((A,), (A, B), 5) == pytest.approx(1.0 / (1.0 + 1.0 / math.log2(3)))


def test_ndcg_at_discounts_late_hits_by_log2():
    # The second relevant document at rank 5 discounts by 1/log2(6).
    assert ndcg_at((A, B, C, D, E), (A, E), 5) == pytest.approx(
        (1.0 + 1.0 / math.log2(6)) / (1.0 + 1.0 / math.log2(3))
    )


def test_ndcg_at_misses_score_zero():
    assert ndcg_at((A, B), (C,), 5) == 0.0


def test_ndcg_at_scores_an_expected_empty_query_only_when_clean():
    assert ndcg_at((), (), 5) == 1.0
    assert ndcg_at((A,), (), 5) == 0.0


def test_precision_at_measures_the_context_not_the_rank():
    assert precision_at((A, B, C, D, E), (E,), 5) == 0.2
    assert precision_at((A, B, C, D, E), (B, C), 5) == 0.4


def test_precision_at_stops_at_k():
    assert precision_at((A, B, C, D, E), (B,), 2) == 0.5


def test_precision_at_scores_no_context_as_no_relevant_context():
    # A scored query that returned nothing has no relevant context at all;
    # expected-empty queries are measured by empty_clean_rate instead.
    assert precision_at((), (A,), 5) == 0.0


# ------------------------------------------------------- dataset integrity


def test_dataset_loads_at_least_the_golden_floor():
    assert len(CASES) >= MIN_QUERIES


def test_dataset_has_no_structural_errors_against_the_catalog():
    assert dataset_errors(CASES, CATALOG) == []


def test_dataset_has_no_structural_errors_without_a_catalog():
    assert dataset_errors(CASES) == []


def test_dataset_file_is_the_source_and_stays_valid_json():
    assert DATASET_PATH.is_file()
    assert CATALOG_PATH.is_file()
    assert json.loads(DATASET_PATH.read_text(encoding="utf-8"))["queries"]
    assert "checks" in json.loads(CATALOG_PATH.read_text(encoding="utf-8"))


def test_query_ids_and_texts_are_unique():
    assert len({case.id for case in CASES}) == len(CASES)
    assert len({case.query for case in CASES}) == len(CASES)


def test_every_doc_type_is_a_real_hub_search():
    for case in CASES:
        assert case.doc_type in ("checks", "compliances"), case.id


def test_expected_empty_queries_exist_and_expect_nothing():
    empties = [case for case in CASES if case.expect_empty]
    assert empties, "the false-positive guard needs expected-empty queries"
    for case in empties:
        assert case.expected == ()
        assert "expected-empty" in case.tags


def test_expected_ids_are_real_catalog_entries_of_their_doc_type():
    for case in CASES:
        known = {doc["id"] for doc in CATALOG[case.doc_type]}
        unknown = [doc_id for doc_id in case.expected if doc_id not in known]
        assert not unknown, f"{case.id}: {unknown}"


def test_semantic_rankings_are_real_catalog_entries():
    recorded = [case for case in CASES if case.semantic_ranking is not None]
    assert recorded, "the offline RRF fusion needs recorded semantic rankings"
    for case in recorded:
        known = {doc["id"] for doc in CATALOG[case.doc_type]}
        unknown = [doc_id for doc_id in case.semantic_ranking if doc_id not in known]
        assert not unknown, f"{case.id}: {unknown}"


def test_dataset_errors_report_drift_from_the_catalog():
    errors = dataset_errors(CASES, {"checks": [], "compliances": []})
    assert errors and all("not in catalog" in error for error in errors)


def _write_dataset(tmp_path, entries) -> object:
    path = tmp_path / "dataset.json"
    path.write_text(json.dumps({"queries": entries}), encoding="utf-8")
    return path


def test_loader_rejects_a_non_string_query(tmp_path):
    path = _write_dataset(
        tmp_path,
        [{"id": "a", "query": 42, "doc_type": "checks", "expected": ["x"]}],
    )
    with pytest.raises(ValueError, match="'query' must be a string"):
        load_retrieval_dataset(path)


def test_loader_rejects_a_non_list_semantic_ranking(tmp_path):
    for bad in (42, "abc"):
        path = tmp_path / f"dataset_{type(bad).__name__}.json"
        path.write_text(
            json.dumps(
                {
                    "queries": [
                        {
                            "id": "a",
                            "query": "q",
                            "doc_type": "checks",
                            "expected": ["x"],
                            "semantic_ranking": bad,
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="'semantic_ranking' must be a list"):
            load_retrieval_dataset(path)


def test_loader_rejects_a_missing_expected_field(tmp_path):
    path = _write_dataset(tmp_path, [{"id": "a", "query": "q", "doc_type": "checks"}])
    with pytest.raises(ValueError, match="missing 'expected'"):
        load_retrieval_dataset(path)


def test_loader_keeps_explicit_empty_expected_and_absent_semantic_ranking(tmp_path):
    path = _write_dataset(
        tmp_path,
        [
            {
                "id": "empty",
                "query": "q1",
                "doc_type": "checks",
                "expected": [],
                "semantic_ranking": None,
            },
            {"id": "plain", "query": "q2", "doc_type": "checks", "expected": ["x"]},
        ],
    )
    cases = load_retrieval_dataset(path)
    assert cases[0].expected == ()
    assert cases[0].expect_empty
    assert cases[0].semantic_ranking is None
    assert cases[1].semantic_ranking is None


def test_empty_clean_rate_is_one_when_no_case_is_expected_empty():
    report = run_retrieval_eval(
        (
            QueryCase(
                id="positive",
                query="widget",
                doc_type="checks",
                expected=("alpha_target",),
            ),
        ),
        {
            "checks": [{"id": "alpha_target", "title": "unique widget"}],
            "compliances": [],
        },
    )
    assert report.empty_clean_rate == 1.0


def test_dataset_errors_flag_a_missing_expected_empty_guard():
    cases = tuple(case for case in CASES if not case.expect_empty)
    assert any("no expected-empty query" in error for error in dataset_errors(cases))


# ------------------------------------------------- offline fusion behaviour


def test_a_document_both_channels_ranked_wins_the_fusion():
    catalog = {
        "checks": [
            {"id": "both", "title": "widget"},
            {"id": "semantic_only", "title": "widget"},
        ],
        "compliances": [],
    }
    result = run_retrieval_eval(
        (
            QueryCase(
                id="agree",
                query="widget",
                doc_type="checks",
                expected=("both",),
                semantic_ranking=("both",),
            ),
        ),
        catalog,
    ).results[0]

    assert result.ranked[0] == "both"
    assert result.channels["both"] == {"semantic": 1, "bm25": 1}
    assert result.first_relevant_rank == 1


def test_the_fusion_carries_per_channel_diagnostics():
    catalog = {
        "checks": [
            {"id": "alpha_target", "title": "unique widget"},
            {"id": "other", "title": "plain thing"},
        ],
        "compliances": [],
    }
    result = run_retrieval_eval(
        (
            QueryCase(
                id="fused",
                query="widget",
                doc_type="checks",
                expected=("other",),
                semantic_ranking=("other",),
            ),
        ),
        catalog,
    ).results[0]

    # `other` is ranked by the semantic channel only, `alpha_target` by the
    # keyword channel only; RRF ranks them level, so the identifier
    # tie-break decides -- and the diagnostics expose both ranks.
    assert result.channels_used == ("semantic", "bm25")
    assert set(result.ranked) == {"alpha_target", "other"}
    assert result.channels == {
        "alpha_target": {"bm25": 1},
        "other": {"semantic": 1},
    }


def test_an_absent_semantic_ranking_falls_back_to_bm25_only():
    result = run_retrieval_eval(
        (
            QueryCase(
                id="fallback",
                query="widget",
                doc_type="checks",
                expected=("alpha_target",),
            ),
        ),
        {
            "checks": [{"id": "alpha_target", "title": "unique widget"}],
            "compliances": [],
        },
    ).results[0]

    assert result.channels_used == ("bm25",)
    assert result.ranked == ("alpha_target",)


def test_an_empty_recorded_semantic_ranking_leaves_the_keyword_channel_alone():
    result = run_retrieval_eval(
        (
            QueryCase(
                id="semantic_missed",
                query="widget",
                doc_type="checks",
                expected=("alpha_target",),
                semantic_ranking=(),
            ),
        ),
        {
            "checks": [{"id": "alpha_target", "title": "unique widget"}],
            "compliances": [],
        },
    ).results[0]

    assert result.channels_used == ("bm25",)
    assert result.ranked == ("alpha_target",)


def test_an_expected_empty_query_over_a_matching_token_is_flagged_dirty():
    result = run_retrieval_eval(
        (
            QueryCase(
                id="adversarial",
                query="encryption",
                doc_type="checks",
                expected=(),
                semantic_ranking=(),
            ),
        ),
        {
            "checks": [
                {"id": "encryption_one", "title": "data encryption"},
                {"id": "encryption_two", "title": "disk encryption"},
            ],
            "compliances": [],
        },
    ).results[0]

    assert result.expect_empty
    assert result.ranked, "the keyword channel answers with plausible junk"
    assert ndcg_at(result.ranked, result.expected, 5) == 0.0


def test_the_run_is_deterministic():
    again = run_retrieval_eval(CASES, CATALOG)
    assert again.summary() == run_retrieval_eval(CASES, CATALOG).summary()
    assert again.results == run_retrieval_eval(CASES, CATALOG).results
