import ast
import inspect

import pytest
from tasks.jobs.attack_paths import scan

# The Prowler Private Cloud ECS updater decides that an Attack Paths scan has ended
# when the worker logs one of these messages. If one is reworded or no longer logged,
# the updater keeps waiting for a scan that already ended: change both together.
# Each message with the number of logger calls that emit it today (a failed scan is
# logged from two branches: both have to keep the message).
LOG_LINES_THE_UPDATER_MATCHES = [
    ("Attack Paths scan completed", 1),
    ("Attack Paths scan failed", 2),
    ("already in terminal state", 1),
    ("no longer in SCHEDULED state", 1),
    ("not supported for Attack Paths scans", 1),
]


def _text(node: ast.AST) -> str:
    """Return the literal text of a string or f-string node.

    Each placeholder becomes a NUL, so text on either side of it is never joined into
    a substring that the rendered log line would not contain.
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(
            _text(value) if isinstance(value, ast.Constant) else "\0"
            for value in node.values
        )
    return ""


def _logged_messages() -> list[str]:
    """Collect the text that `scan.py` passes to its logger.

    The failure message is built by `utils.stringify_exception` and logged through a
    variable, so its text counts only while that variable still reaches the logger.
    """
    tree = ast.parse(inspect.getsource(scan))
    messages = []
    built = {}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and isinstance(node.value, ast.Call)
            and isinstance(node.value.func, ast.Attribute)
            and node.value.func.attr == "stringify_exception"
            and len(node.value.args) > 1
        ):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    built[target.id] = _text(node.value.args[1])
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "logger"
        ):
            for argument in node.args:
                if isinstance(argument, ast.Name):
                    messages.append(built.get(argument.id, ""))
                else:
                    messages.append(_text(argument))
    return messages


@pytest.mark.parametrize("message, calls", LOG_LINES_THE_UPDATER_MATCHES)
def test_scan_still_logs_the_lines_the_ecs_updater_matches(message, calls):
    logged = [text for text in _logged_messages() if message in text]
    assert len(logged) >= calls, (
        f"{message!r} is logged by {len(logged)} of the {calls} calls in "
        "tasks.jobs.attack_paths.scan that emitted it. "
        "The Private Cloud ECS updater matches it: change both together."
    )


def test_text_does_not_join_literals_across_a_placeholder():
    node = ast.parse('f"Attack Paths scan{label} completed"', mode="eval").body
    assert "Attack Paths scan completed" not in _text(node)
