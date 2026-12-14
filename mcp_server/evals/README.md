# Tool-call eval harness

Custom evals for the Prowler MCP Server — not public benchmarks. Each case in
`data/golden_tool_calls.json` is a security question paired with the tool and
arguments a good agent **should** invoke (e.g. *"Which CIS 4.0 AWS checks
cover S3 buckets?"* → `prowler_hub_list_checks` with
`{"providers": ["aws"], "compliances": ["cis_4.0_aws"], "services": ["s3"]}`).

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
uv run pytest evals           # CI-style: thresholds asserted per test
uv run python -m evals        # human-readable report

# from the repo root (same environment, same rootdir):
uv run --project mcp_server pytest mcp_server/evals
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

## Layout

```
evals/
├── data/golden_tool_calls.json   # 20 security questions -> expected tool + args (+ output mocks)
├── candidates/
│   ├── base.py                   # ToolCall + Candidate protocol
│   ├── heuristic.py              # offline keyword router (default candidate)
│   └── llm_judge.py              # optional LLM candidate/judge — stub, T=0, key-gated
├── catalog.py                    # live tool catalog (names + input schemas) from the mounted server
├── dataset.py                    # dataset loading + structural validation
├── scoring.py                    # deterministic metrics + judge blend
├── runner.py                     # run_eval(candidate, dataset) -> RunScore
├── __main__.py                   # CLI report
└── tests/                        # the pytest suite (thresholds + drift guards)
```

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
