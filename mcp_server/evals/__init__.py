"""Tool-call evaluation harness for the Prowler MCP Server.

Custom evals over public benchmarks: every case is a security question paired
with the tool call (name + arguments) a good agent SHOULD make, scored with
deterministic checks only — tool-name accuracy, argument schema validity and
JSON validity of mocked tool outputs. Run it with::

    cd mcp_server
    uv run pytest tests/evals    # in CI-style assertions (part of the standard suite)
    uv run python -m evals       # human-readable report
"""

__all__ = ["catalog", "candidates", "dataset", "retrieval", "runner", "scoring"]
