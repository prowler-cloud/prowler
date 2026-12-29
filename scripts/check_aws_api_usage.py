#!/usr/bin/env python3
"""Fail on new AWS calls that read one page or ARNs tied to one partition.

Existing cases are counted in aws_api_usage_baseline.json. A count above the
baseline fails, and so does a count below it, so that the baseline only shrinks.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from argparse import ArgumentParser
from collections import defaultdict
from functools import lru_cache
from pathlib import Path

import botocore.session
from botocore import xform_name
from botocore.exceptions import DataNotFoundError, UnknownServiceError

AWS_PROVIDER = Path("prowler/providers/aws")
BASELINE = Path("scripts/aws_api_usage_baseline.json")

CLIENT_FACTORIES = {"client", "generate_regional_clients"}
# Used only for the operations that botocore ships without a paginator
TOKEN_NAME = re.compile(
    r"(next_?)?(page_?)?token|(next_?)?marker|continuationtoken", re.IGNORECASE
)
FIXED_PARTITION = re.compile(r"\barn:aws:")

Finding = tuple[str, int]

_session = botocore.session.get_session()


@lru_cache(maxsize=None)
def get_paged_operations(service: str) -> dict[str, frozenset[str]]:
    """Return the token parameters of every paged operation of a service."""
    try:
        model = _session.get_service_model(service)
    except (DataNotFoundError, UnknownServiceError):
        return {}
    try:
        paginators = _session.get_paginator_model(service)._paginator_config
    except (DataNotFoundError, UnknownServiceError):
        paginators = {}

    operations = {}
    for name in model.operation_names:
        operation = model.operation_model(name)
        if name in paginators:
            tokens = paginators[name]["input_token"]
            tokens = [tokens] if isinstance(tokens, str) else tokens
        elif operation.input_shape and operation.output_shape:
            tokens = [m for m in operation.input_shape.members if is_token(m)]
            if not any(is_token(m) for m in operation.output_shape.members):
                continue
        else:
            continue
        if tokens:
            operations[xform_name(name)] = frozenset(tokens)
    return operations


def is_token(member: str) -> bool:
    return TOKEN_NAME.fullmatch(member) is not None


def get_services(tree: ast.AST) -> set[str]:
    """Return the names a file may use to create its boto3 clients."""
    services = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            # AWSService subclasses pass __class__.__name__ as the service
            services.add(node.name.lower())
        elif isinstance(node, ast.Assign) and any(
            getattr(target, "attr", getattr(target, "id", None)) == "service_name"
            for target in node.targets
        ):
            if isinstance(node.value, ast.Constant):
                services.add(str(node.value.value))
        elif (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in CLIENT_FACTORIES | {"__init__"}
        ):
            services.update(
                arg.value
                for arg in node.args[:1]
                if isinstance(arg, ast.Constant) and isinstance(arg.value, str)
            )
    return services


def find_single_page_calls(tree: ast.AST) -> list[Finding]:
    """Return the paged operations that a file never calls with a page token."""
    operations = {}
    for service in get_services(tree):
        operations.update(get_paged_operations(service))

    calls = defaultdict(list)
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in operations
        ):
            calls[node.func.attr].append(node)

    findings = []
    for name, nodes in calls.items():
        arguments = {keyword.arg for node in nodes for keyword in node.keywords}
        # A None argument is a **kwargs call, which may carry the token
        if None in arguments or arguments & operations[name]:
            continue
        findings.extend((name, node.lineno) for node in nodes)
    return findings


def find_fixed_partitions(tree: ast.AST) -> list[Finding]:
    """Return the string literals, docstrings aside, with an `arn:aws:` ARN."""
    docstrings = {
        id(node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
    }
    return [
        ("arn:aws:", node.lineno)
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and id(node) not in docstrings
        and FIXED_PARTITION.search(node.value)
    ]


RULES = {
    "single-page-call": (
        find_single_page_calls,
        "reads only the first page; use get_paginator() or follow the token",
    ),
    "fixed-partition": (
        find_fixed_partitions,
        "misses aws-us-gov, aws-cn and the other partitions",
    ),
}


def scan(root: Path) -> dict[tuple[str, str, str], list[int]]:
    """Return the lines of every finding by (rule, file, subject)."""
    findings = defaultdict(list)
    for path in sorted((root / AWS_PROVIDER).rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        file = path.relative_to(root).as_posix()
        for rule, (find, _) in RULES.items():
            for subject, line in find(tree):
                findings[(rule, file, subject)].append(line)
    return findings


def load_baseline(path: Path) -> dict[tuple[str, str, str], int]:
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {
        (rule, file, subject): count
        for rule, files in data.items()
        for file, subjects in files.items()
        for subject, count in subjects.items()
    }


def write_baseline(path: Path, findings: dict[tuple[str, str, str], list[int]]) -> None:
    data = {}
    for (rule, file, subject), lines in sorted(findings.items()):
        data.setdefault(rule, {}).setdefault(file, {})[subject] = len(lines)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", default=".", help="Repository root.")
    parser.add_argument(
        "--update-baseline", action="store_true", help="Accept the current cases."
    )
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    findings = scan(root)
    if args.update_baseline:
        write_baseline(root / BASELINE, findings)
        return 0

    baseline = load_baseline(root / BASELINE)
    errors = []
    for key in sorted(findings.keys() | baseline.keys()):
        rule, file, subject = key
        lines, allowed = findings.get(key, []), baseline.get(key, 0)
        if len(lines) > allowed:
            where = ", ".join(str(line) for line in sorted(lines))
            errors.append(
                f"{file}:{where}: [{rule}] {subject} {RULES[rule][1]} "
                f"({len(lines)} found, {allowed} in the baseline)"
            )
        elif len(lines) < allowed:
            errors.append(
                f"{file}: [{rule}] {subject} has {len(lines)} cases and the "
                f"baseline allows {allowed}; run with --update-baseline"
            )

    print("\n".join(errors) or "No new cases found.")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
