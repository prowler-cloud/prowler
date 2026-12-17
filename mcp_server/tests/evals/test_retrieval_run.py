"""The offline retrieval run over the golden dataset: thresholds + report.

This is the harness's own regression gate, mirroring ``test_runner.py``: the
thresholds sit well under the offline scores so dataset edits degrade the
metrics visibly before they fail the suite — a threshold at 1.0 would turn
every dataset edit into a test edit. The run is deterministic by
construction: the keyword channel is local and the semantic one is fed from
the dataset, so the suite never touches a socket.
"""

from evals.retrieval import (
    CaseRanking,
    RetrievalReport,
    load_retrieval_dataset,
    run_retrieval_eval,
)

REPORT = run_retrieval_eval(load_retrieval_dataset())
SUMMARY = REPORT.summary()


def test_hit_rates_meet_the_floor():
    assert SUMMARY["hit_at_1"] >= 0.85
    assert SUMMARY["hit_at_3"] >= 0.85
    assert SUMMARY["hit_at_5"] >= 0.95


def test_mrr_meets_the_floor():
    assert SUMMARY["mrr"] >= 0.85


def test_ndcg_meets_the_floor():
    assert SUMMARY["ndcg_at_5"] >= 0.85


def test_context_precision_meets_the_floor():
    # Loose on purpose: precision@5 is bounded by 1/k for single-relevant
    # queries and the Hub search is recall-oriented by design.
    assert SUMMARY["context_precision_at_5"] >= 0.25


def test_non_adversarial_expected_empty_queries_are_clean():
    # Only the adversarial case (`empty_check_encryption_junk`, tagged
    # `adversarial`) may answer with plausible junk. Every other
    # expected-empty query must come back with no results at all, and the
    # adversarial case passes whether it is clean or dirty — a second dirty
    # case means the keyword channel started hallucinating answers for
    # queries it cannot understand at all.
    empties = [result for result in REPORT.results if result.expect_empty]
    adversarial = [result for result in empties if "adversarial" in result.tags]
    assert adversarial, "the adversarial exemption needs its case in the dataset"
    for result in empties:
        if "adversarial" in result.tags:
            continue
        assert not result.ranked, result.case_id


def test_exact_identifier_cases_rank_first_through_the_keyword_channel():
    """The engine's motivating behavior: a bare ID must be found with no
    semantic help at all — the recorded answer for those queries is empty."""
    exact = [result for result in REPORT.results if "exact-id" in result.tags]
    assert exact
    for result in exact:
        assert result.hit_at(1), result.case_id
        assert result.channels_used == ("bm25",), result.case_id


def test_semantic_cases_exercise_the_fusion():
    """The recorded semantic rankings must actually take part: both channels
    contribute documents, so reciprocal rank fusion is what produced the
    order."""
    semantic = [result for result in REPORT.results if "semantic" in result.tags]
    assert semantic
    for result in semantic:
        assert "semantic" in result.channels_used, result.case_id
        assert "bm25" in result.channels_used, result.case_id


def test_the_run_is_deterministic():
    again = run_retrieval_eval(load_retrieval_dataset())
    assert again.summary() == SUMMARY


def test_report_renders_every_query_and_the_aggregates():
    text = REPORT.format_report()
    for result in REPORT.results:
        assert result.case_id in text
    for metric in SUMMARY:
        assert metric in text


def test_report_marks_clean_and_dirty_empty_answers_on_their_own_rows():
    # Synthetic rows, so the assertion pins the status to the case row
    # itself: the golden run merely containing the words "clean"/"DIRTY"
    # would still pass if the renderer stopped marking rows, and would
    # break if the golden run happened to get cleaner.
    report = RetrievalReport(
        results=(
            CaseRanking(
                case_id="clean_case",
                query="nothing relevant",
                doc_type="checks",
                expected=(),
                ranked=(),
                channels={},
                channels_used=(),
            ),
            CaseRanking(
                case_id="dirty_case",
                query="plausible junk",
                doc_type="checks",
                expected=(),
                ranked=("some_check",),
                channels={"some_check": {"bm25": 1}},
                channels_used=("bm25",),
            ),
        )
    )

    lines = {
        line.split()[0]: line for line in report.format_report().splitlines() if line
    }
    assert "clean" in lines["clean_case"]
    assert "DIRTY" not in lines["clean_case"]
    assert "DIRTY" in lines["dirty_case"]
