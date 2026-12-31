"""Helper functions for OCI Events service checks."""

import json
import re
from typing import List, Optional

from prowler.lib.logger import logger


def _filter_matches_all(filter_value, required_values: List[str]) -> bool:
    """
    Check if a filter of an event rule matches all the required values.

    Args:
        filter_value: A value or a list of them, where * is a wildcard
        required_values: Values that the filter must match, in lowercase

    Returns:
        bool: True if every required value is matched
    """
    # OCI accepts a single value as a string
    if isinstance(filter_value, str):
        filter_value = [filter_value]
    if not isinstance(filter_value, list):
        return False
    # Runs of asterisks are collapsed: they backtrack
    patterns = [
        re.compile(re.escape(re.sub(r"\*+", "*", str(value))).replace(r"\*", ".*"))
        for value in filter_value
    ]
    return all(
        any(pattern.fullmatch(value) for pattern in patterns)
        for value in required_values
    )


def _risk_level_filter_matches_all(
    data_filter, required_risk_levels: List[str]
) -> bool:
    """
    Check if a data filter only limits the risk level, and to all the required ones.

    Args:
        data_filter: The data filter of the condition
        required_risk_levels: Risk levels that the filter must match, in lowercase

    Returns:
        bool: True if nothing else is filtered and every risk level is matched
    """
    if not isinstance(data_filter, dict) or set(data_filter) != {"additionaldetails"}:
        return False
    details = data_filter["additionaldetails"]
    return (
        isinstance(details, dict)
        and set(details) == {"risklevel"}
        and _filter_matches_all(details["risklevel"], required_risk_levels)
    )


def check_event_rule_has_event_types(
    rule,
    required_event_types: List[str],
    required_risk_levels: Optional[List[str]] = None,
) -> tuple[bool, Optional[dict]]:
    """
    Check if an event rule matches every event of the required types.

    A rule without event types matches all of them. A rule with any other filter,
    such as the compartment name, only matches part of the events.

    Args:
        rule: The OCI Event Rule object with condition attribute
        required_event_types: List of required event type strings (e.g., ['com.oraclecloud.cloudguard.problemdetected'])
        required_risk_levels: Risk levels, in lowercase. A filter by risk level is accepted if it includes them

    Returns:
        tuple: (has_all_types: bool, condition_dict: dict or None)
            - has_all_types: True if rule matches every event of the required types
            - condition_dict: Parsed condition dictionary, or None if parsing failed

    Example:
        >>> has_types, condition = check_event_rule_has_event_types(
        ...     rule,
        ...     ['com.oraclecloud.identitysignon.interactivelogin']
        ... )
        >>> if has_types:
        ...     print("Rule monitors user authentication")
    """
    try:
        # Parse the event condition JSON (handle single quotes)
        condition_str = rule.condition.lower().replace("'", '"')
        condition_dict = json.loads(condition_str)

        if not isinstance(condition_dict, dict):
            return False, None

        # Check if all required event types are in the condition
        if "eventtype" in condition_dict and not _filter_matches_all(
            condition_dict["eventtype"], required_event_types
        ):
            return False, condition_dict

        filters = {
            key: value for key, value in condition_dict.items() if key != "eventtype"
        }
        if required_risk_levels and _risk_level_filter_matches_all(
            filters.get("data"), required_risk_levels
        ):
            del filters["data"]

        # An empty filter, such as "data": {}, does not narrow the events
        return all(value == {} for value in filters.values()), condition_dict

    except (json.JSONDecodeError, KeyError, AttributeError) as error:
        logger.debug(
            f"Failed to parse event rule condition for rule {getattr(rule, 'id', 'unknown')}: {error}"
        )
        return False, None


def check_event_rule_has_notification_actions(rule) -> bool:
    """
    Check if an event rule has notification actions configured.

    Args:
        rule: The OCI Event Rule object with actions attribute

    Returns:
        bool: True if rule has notification actions configured

    Example:
        >>> if check_event_rule_has_notification_actions(rule):
        ...     print("Rule has notifications configured")
    """
    try:
        return bool(rule.actions) and len(rule.actions) > 0
    except (AttributeError, TypeError):
        return False


def filter_rules_by_event_types(
    rules: List,
    required_event_types: List[str],
    check_active_only: bool = True,
    required_risk_levels: Optional[List[str]] = None,
) -> List[tuple]:
    """
    Filter event rules by required event types.

    Args:
        rules: List of OCI Event Rule objects
        required_event_types: List of required event type strings
        check_active_only: If True, only check ACTIVE and enabled rules (default: True)
        required_risk_levels: Risk levels, in lowercase. A filter by risk level is accepted if it includes them

    Returns:
        List of tuples: [(rule, condition_dict), ...] for rules that match the criteria

    Example:
        >>> matching_rules = filter_rules_by_event_types(
        ...     events_client.rules,
        ...     ['com.oraclecloud.identitysignon.interactivelogin']
        ... )
        >>> for rule, condition in matching_rules:
        ...     print(f"Found matching rule: {rule.name}")
    """
    matching_rules = []

    for rule in rules:
        # Skip non-active or disabled rules if requested
        if check_active_only:
            if not (
                hasattr(rule, "lifecycle_state")
                and rule.lifecycle_state == "ACTIVE"
                and hasattr(rule, "is_enabled")
                and rule.is_enabled
            ):
                continue

        # Check if rule has required event types
        has_types, condition_dict = check_event_rule_has_event_types(
            rule, required_event_types, required_risk_levels
        )
        if has_types:
            matching_rules.append((rule, condition_dict))

    return matching_rules
