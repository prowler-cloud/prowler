# Eval harness

Custom evals for the Prowler MCP Server — not public benchmarks. Two of them,
sharing one offline, deterministic suite:

- **Tool-call eval** — each case in `data/golden_tool_calls.json` is a security
  question paired with the tool and arguments a good agent **should** invoke
  (e.g. *"Which CIS 4.0 AWS checks cover S3 buckets?"* →
  `prowler_hub_list_checks` with
  `{"providers": ["aws"], "compliances": ["cis_4.0_aws"], "services": ["s3"]}`).
- **Retrieval eval** — each query in `data/golden_retrieval.json` is a Hub
  search term paired with the checks/compliances a good ranking **should**
  surface (see [Retrieval eval](#retrieval-eval)).

Scoring is deterministic and blends, when one is wired in, with a model score:

| Metric | What it measures |
|---|---|
| `tool_accuracy` | right function (namespaced name, exactly as clients see it) |
| `args_valid_rate` | proposed arguments validate against the tool's real input schema (FastMCP-generated from the pydantic `Field()` signature) |
| `args_exact_rate` / `args_match_mean` | arguments exactly / fractionally match the golden ones |
| `json_valid_rate` | mocked tool outputs parse as JSON |
| `composite` | mean of (tool correct, args valid, args match); blended 50/50 with an LLM judge score when provided |

## Run

```bash
cd mcp_server
uv run pytest tests/evals              # CI-style: thresholds asserted per test
uv run pytest                          # the standard suite includes tests/evals
uv run python -m evals                 # human-readable tool-call report
uv run python -m evals --mode retrieval

# from the repo root (same environment, same rootdir):
uv run --project mcp_server pytest mcp_server/tests/evals
uv run --project mcp_server python -m evals --candidate heuristic
```

Everything runs offline and deterministically: the default candidate is a
keyword router (`candidates/heuristic.py`, no API keys), tool schemas come
from the mounted server through an in-memory FastMCP client (no sockets —
blocked by the conftest), and tool outputs are mocks carried by the dataset.

Sample output (`uv run python -m evals`):

```
Tool-call eval — candidate: heuristic
------------------------------------------------------------------------
case                             tool                       ok  args  match
------------------------------------------------------------------------
hub_checks_cis_s3_aws            prowler_hub_list_checks     1   1   1.00
...
tool_accuracy        100.0%
args_valid_rate      100.0%
```

## Plug in a real candidate

Implement the one-method protocol in `candidates/base.py` and register it in
`candidates/__init__.py`:

```python
class MyAgent:
    name = "my_agent"
    def answer(self, question: str) -> ToolCall: ...
```

Then `uv run python -m evals --candidate my_agent`, or in tests:
`run_eval(MyAgent(), load_dataset())`.

## Retrieval eval

Grades the hybrid Hub search itself (`prowler_mcp_server/prowler_hub/
search_engine.py`): given a query, does the fused ranking surface the
documents the catalog holds? `retrieval.py` reuses the engine's own
tokenizer, BM25 scorer, keyword-channel cap and reciprocal rank fusion.

Everything runs offline and deterministically:

- the **keyword channel** is local anyway — BM25 over `data/hub_catalog.json`,
  an offline stand-in for the Hub catalog (772 real doc IDs). Its `description`
  field records the exact rebuild rules: the 12 providers (the top-level
  directories under `prowler/compliance/`), compliances from every
  `prowler/compliance/<provider>/*.json`, and checks from the `Checks`
  references of one designated framework per provider — `cis_2.0_alibabacloud`,
  `cis_4.0_aws`, `cis_2.0_azure`, `cis_2.0_gcp`, `cis_1.0_github`,
  `cis_1.3_googleworkspace`, `cis_1.0_huaweicloud`, `cis_1.10_kubernetes`,
  `cis_4.0_m365`, `iso27001_2022_nhn`, `okta_idaas_stig_v1r2_okta`,
  `cis_3.0_oraclecloud` — enriched from the SDK check metadata. Regenerate
  with exactly those rules; a different designated framework changes BM25
  document frequencies;
- the **semantic channel** would call the Hub, so offline it is fed from the
  dataset: a query may carry `semantic_ranking`, the pre-recorded ordered IDs
  a Hub semantic search answered, which RRF then fuses with the local
  ranking. Queries without one run BM25-only — the fallback for a semantic
  channel that answered nothing, i.e. the exact-identifier case that
  motivated the fusion.

An `expected: []` query must be answered with *no results at all*;
`empty_clean_rate` counts how many of those stayed clean (the adversarial
`empty_check_encryption_junk` case is *allowed* to answer with plausible
junk, which is exactly what it flags).

| Metric | What it measures |
|---|---|
| `hit_at_1` / `hit_at_3` / `hit_at_5` | an expected document within the top k (over queries with expected docs) |
| `mrr` | `1/rank` of the first expected document |
| `ndcg_at_5` | graded quality of the top 5 against the expected set |
| `context_precision_at_5` | share of the returned context that is relevant |
| `empty_clean_rate` | expected-empty queries answered with an empty list |

Sample output (`uv run python -m evals --mode retrieval`):

```
Retrieval eval - hybrid Hub search (offline corpus)
------------------------------------------------------------------------------------
case                                            chan          rank  ndcg@5
------------------------------------------------------------------------------------
exact_check_s3_bucket_level_public_access_block bm25             1   1.00
typo_check_s3_public_access                     semantic+bm25    1   1.00
semantic_check_public_s3                        semantic+bm25    1   1.00
empty_check_gibberish                           none            --   clean
empty_check_encryption_junk                     bm25            --   DIRTY
...
hit_at_1                 100.0%
mrr                      100.0%
ndcg_at_5                 98.9%
context_precision_at_5    36.4%
empty_clean_rate          80.0%
```

`context_precision_at_5` reads low by construction — a query with a single
expected document caps at `1/5` when the search (by design) returns every
match. The floor asserted in CI is correspondingly loose; the ranking floors
(`hit`, `mrr`, `ndcg`) are the regression gate.

To record real semantic answers: run the live search with `diagnostics=True`
per query and paste each channel's semantic ranking into
`semantic_ranking`. The suite stays offline; the recorded rankings only make
the fusion measurable without a socket.

## Layout

```
evals/
├── data/golden_tool_calls.json   # 20 security questions -> expected tool + args (+ output mocks)
├── data/golden_retrieval.json    # 26 Hub search queries -> expected doc IDs (+ recorded semantic rankings)
├── data/hub_catalog.json         # offline Hub-catalog stand-in (real doc IDs from the repo)
├── candidates/
│   ├── base.py                   # ToolCall + Candidate protocol
│   ├── heuristic.py              # offline keyword router (default candidate)
│   └── llm_judge.py              # optional LLM candidate/judge — stub, T=0, key-gated
├── catalog.py                    # live tool catalog (names + input schemas) from the mounted server
├── dataset.py                    # dataset loading + structural validation
├── retrieval.py                  # retrieval eval: metrics + offline hybrid run
├── scoring.py                    # deterministic metrics + judge blend
├── runner.py                     # run_eval(candidate, dataset) -> RunScore
└── __main__.py                   # CLI report (--mode tool_call|retrieval)
```

The pytest suite (thresholds + drift guards) lives in the standard MCP test
tree at `../tests/evals/`, mirroring this package, so `uv run pytest` runs it.

## LLM judge follow-up

`candidates/llm_judge.py` is the seam. It implements both roles — *candidate*
(propose tool calls) and *judge* (grade a proposed call, blended 50/50 with
the deterministic composite) — and refuses to run without
`PROWLER_EVAL_LLM_API_KEY` set, so no test ever calls an API. To finish the
wiring: set the key, implement `LLMJudge._invoke()` with your provider client
(temperature stays at 0.0 — judges must be reproducible), then
`run_eval(HeuristicCandidate(), judge=LLMJudge().score_answer)` produces the
blended scorecard. Judge prompts already ship the deterministic facts, so the
model grades only what the checks cannot see: would this call actually answer
the security question.
