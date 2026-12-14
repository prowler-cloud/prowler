"""The offline retrieval run over the golden dataset: thresholds + report.

This is the harness's own regression gate, mirroring ``test_runner.py``: the
thresholds sit well under the offline scores so dataset edits degrade the
metrics visibly before they fail the suite — a threshold at 1.0 would turn
every dataset edit into a test edit. The run is deterministic by
construction: the keyword channel is local and the semantic one is fed from
the dataset, so the suite never touches a socket.
"""

from evals.retrieval import load_retrieval_dataset, run_retrieval_eval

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


def test_expected_empty_queries_stay_mostly_clean():
    # One adversarial case is allowed to answer with plausible junk; a
    # second one failing means the keyword channel started hallucinating
    # answers for queries it cannot understand at all.
    assert SUMMARY["empty_clean_rate"] >= 0.75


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


def test_report_marks_clean_and_dirty_empty_answers():
    text = REPORT.format_report()
    assert "clean" in text
    assert "DIRTY" in text
