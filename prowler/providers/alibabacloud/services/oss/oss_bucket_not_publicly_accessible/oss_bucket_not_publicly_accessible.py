import ipaddress

from prowler.lib.check.models import Check, CheckReportAlibabaCloud
from prowler.providers.alibabacloud.services.oss.oss_client import oss_client

# Conditions that OSS Block Public Access accepts as limiting who can use a statement:
# https://www.alibabacloud.com/help/en/oss/user-guide/block-public-access
RESTRICTIVE_STRING_KEYS = {"acs:sourcevpc", "acs:sourcevpcid", "acs:accessid"}
RESTRICTIVE_STRING_OPERATORS = {
    "stringequals",
    "stringequalsignorecase",
    "stringlike",
}
SOURCE_IP_OPERATORS = {"ipaddress", "ipaddressincludeborder"}
MIN_SOURCE_IP_PREFIX = {4: 8, 6: 32}


def _is_restricted_source_ip(value: str) -> bool:
    """Check if a source IP or CIDR is narrow enough to not be public."""
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return network.prefixlen >= MIN_SOURCE_IP_PREFIX[network.version]


def _is_condition_restrictive(condition: dict) -> bool:
    """
    Check if a statement condition limits access to specific sources or identities.

    Every condition of a statement must be met, so a single restrictive key is
    enough. The values of a key are alternatives, so all of them must be restrictive.

    Args:
        condition: The Condition element of a policy statement.

    Returns:
        bool: True if the condition makes the statement non-public, False otherwise.
    """
    for operator, keys in condition.items():
        for key, values in keys.items():
            if not isinstance(values, list):
                values = [values]
            if not values:
                continue
            if (
                operator.lower() in RESTRICTIVE_STRING_OPERATORS
                and key.lower() in RESTRICTIVE_STRING_KEYS
            ):
                if all("*" not in value for value in values):
                    return True
            elif (
                operator.lower() in SOURCE_IP_OPERATORS
                and key.lower() == "acs:sourceip"
            ):
                if all(_is_restricted_source_ip(value) for value in values):
                    return True

    return False


def _is_policy_public(policy_document: dict) -> bool:
    """
    Check if a bucket policy allows public access.

    A policy is considered public if it has a statement with:
    - Effect: "Allow"
    - Principal: ["*"] (or contains "*")
    - No Condition that limits access to specific VPCs, access keys or source IPs

    Args:
        policy_document: The parsed policy document as a dictionary.

    Returns:
        bool: True if policy allows public access, False otherwise.
    """
    if not policy_document:
        return False

    statements = policy_document.get("Statement", [])
    if not isinstance(statements, list):
        statements = [statements]

    for statement in statements:
        effect = statement.get("Effect", "")
        principal = statement.get("Principal", [])
        condition = statement.get("Condition")

        if condition and _is_condition_restrictive(condition):
            continue

        if effect == "Allow":
            # Check if Principal is "*" or contains "*"
            if isinstance(principal, list):
                if "*" in principal:
                    return True
            elif principal == "*":
                return True

    return False


class oss_bucket_not_publicly_accessible(Check):
    """Check if OSS bucket is not anonymously or publicly accessible."""

    def execute(self) -> list[CheckReportAlibabaCloud]:
        findings = []

        for bucket in oss_client.buckets.values():
            report = CheckReportAlibabaCloud(metadata=self.metadata(), resource=bucket)
            report.region = bucket.region
            report.resource_id = bucket.name
            report.resource_arn = bucket.arn

            # Check bucket ACL
            acl_public = False
            if bucket.acl and bucket.acl != "private":
                if bucket.acl in ["public-read", "public-read-write"]:
                    acl_public = True

            # Check bucket policy
            policy_public = _is_policy_public(bucket.policy)

            # Determine status
            if acl_public or policy_public:
                report.status = "FAIL"
                issues = []
                if acl_public:
                    issues.append(f"Bucket ACL is set to {bucket.acl}")
                if policy_public:
                    issues.append("Bucket policy allows public access (Principal: '*')")
                report.status_extended = (
                    f"OSS bucket {bucket.name} is publicly accessible. "
                    + "; ".join(issues)
                )
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"OSS bucket {bucket.name} is not publicly accessible. "
                    f"ACL is {bucket.acl} and bucket policy does not allow public access."
                )

            findings.append(report)

        return findings
