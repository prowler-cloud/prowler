from contextlib import ExitStack
from json import dumps
from re import search
from unittest import mock

from boto3 import client
from moto import mock_aws

from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

CHECK_MODULE = "prowler.providers.aws.services.iam.iam_policy_sensitive_actions_require_mfa_condition.iam_policy_sensitive_actions_require_mfa_condition"

ROLE_TRUST_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "ecs-tasks.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}


def create_policy(iam, statement, policy_name="policy1"):
    """Create a customer-managed policy with a single statement and return its ARN."""
    policy_document = {"Version": "2012-10-17", "Statement": [statement]}
    return iam.create_policy(
        PolicyName=policy_name, PolicyDocument=dumps(policy_document)
    )["Policy"]["Arn"]


def attach_to_user(iam, policy_arn, user_name="user1"):
    iam.create_user(UserName=user_name)
    iam.attach_user_policy(UserName=user_name, PolicyArn=policy_arn)


def attach_to_group(iam, policy_arn, group_name="group1"):
    iam.create_group(GroupName=group_name)
    iam.attach_group_policy(GroupName=group_name, PolicyArn=policy_arn)


def attach_to_role(iam, policy_arn, role_name="role1"):
    iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=dumps(ROLE_TRUST_POLICY)
    )
    iam.attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)


def run_check(audit_resources=None, documents_unavailable=False, **provider_kwargs):
    """Run the check against the moto account.

    audit_resources mimics --resource-arn, and documents_unavailable mimics
    get_policy_version failing, which leaves policy.document as None.
    """
    aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1], **provider_kwargs)
    if audit_resources:
        aws_provider._audit_resources = audit_resources
    from prowler.providers.aws.services.iam.iam_service import IAM

    with ExitStack() as stack:
        stack.enter_context(
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=aws_provider,
            )
        )
        if documents_unavailable:
            stack.enter_context(mock.patch.object(IAM, "_list_policies_version"))
        stack.enter_context(
            mock.patch(f"{CHECK_MODULE}.iam_client", new=IAM(aws_provider))
        )
        from prowler.providers.aws.services.iam.iam_policy_sensitive_actions_require_mfa_condition.iam_policy_sensitive_actions_require_mfa_condition import (
            iam_policy_sensitive_actions_require_mfa_condition,
        )

        return iam_policy_sensitive_actions_require_mfa_condition().execute()


class Test_iam_policy_sensitive_actions_require_mfa_condition:
    @mock_aws
    def test_pass_no_sensitive_actions(self):
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam,
            {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::example-bucket/*",
            },
        )
        attach_to_user(iam, policy_arn)

        result = run_check()
        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].resource_id == "policy1"
        assert result[0].resource_arn == policy_arn
        assert result[0].region == AWS_REGION_US_EAST_1
        assert (
            result[0].status_extended
            == f"Custom Policy {policy_arn} does not allow sensitive actions without requiring MFA."
        )

    @mock_aws
    def test_fail_passrole_without_mfa(self):
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam,
            {
                "Effect": "Allow",
                "Action": "iam:PassRole",
                "Resource": f"arn:aws:iam::{AWS_ACCOUNT_NUMBER}:role/ecs",
            },
        )
        attach_to_user(iam, policy_arn)

        result = run_check()
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_id == "policy1"
        assert result[0].resource_arn == policy_arn
        assert search(
            f"Custom Policy {policy_arn} allows the following sensitive actions without requiring MFA: ",
            result[0].status_extended,
        )
        assert search("iam:passrole", result[0].status_extended)

    @mock_aws
    def test_pass_passrole_with_mfa_bool_condition(self):
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam,
            {
                "Effect": "Allow",
                "Action": "iam:PassRole",
                "Resource": f"arn:aws:iam::{AWS_ACCOUNT_NUMBER}:role/ecs",
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}},
            },
        )
        attach_to_user(iam, policy_arn)

        result = run_check()
        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].resource_arn == policy_arn

    @mock_aws
    def test_pass_assumerole_with_lowercase_mfa_condition_key(self):
        # AWS condition context key names are not case-sensitive, so a
        # policy author could write aws:multifactorauthpresent in any case.
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam,
            {
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Resource": "*",
                "Condition": {"Bool": {"aws:multifactorauthpresent": "true"}},
            },
        )
        attach_to_user(iam, policy_arn)

        result = run_check()
        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].resource_arn == policy_arn

    @mock_aws
    def test_fail_multiple_sensitive_actions_without_mfa(self):
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam,
            {
                "Effect": "Allow",
                "Action": ["iam:CreateAccessKey", "iam:AttachUserPolicy"],
                "Resource": "*",
            },
        )
        attach_to_user(iam, policy_arn)

        result = run_check()
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_arn == policy_arn
        assert search("iam:createaccesskey", result[0].status_extended)
        assert search("iam:attachuserpolicy", result[0].status_extended)

    @mock_aws
    def test_deny_statement_ignored(self):
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam, {"Effect": "Deny", "Action": "iam:PassRole", "Resource": "*"}
        )
        attach_to_user(iam, policy_arn)

        result = run_check()
        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].resource_arn == policy_arn

    @mock_aws
    def test_unattached_policy_skipped(self):
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        create_policy(
            iam,
            {"Effect": "Allow", "Action": "iam:CreateAccessKey", "Resource": "*"},
            policy_name="unattached_policy",
        )

        assert run_check(scan_unused_services=False) == []
        assert run_check(scan_unused_services=True) == []

    @mock_aws
    def test_policy_attached_only_to_role_skipped(self):
        """MFA is a control for human principals. Role sessions assumed by
        AWS services, OIDC or role chaining never carry MFA context, so a
        policy attached only to roles must not be evaluated."""
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam,
            {
                "Effect": "Allow",
                "Action": ["iam:PassRole", "sts:AssumeRole"],
                "Resource": "*",
            },
        )
        attach_to_role(iam, policy_arn)

        assert run_check() == []

    @mock_aws
    def test_fail_policy_attached_to_group(self):
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam,
            {"Effect": "Allow", "Action": "iam:CreateAccessKey", "Resource": "*"},
        )
        attach_to_group(iam, policy_arn, group_name="admins")

        result = run_check()
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_arn == policy_arn
        assert search("iam:createaccesskey", result[0].status_extended)
        assert result[0].status_extended.endswith("Attached to groups: admins.")

    @mock_aws
    def test_fail_names_users_and_groups_only(self):
        """A policy attached to a user, a group and a role is evaluated, and
        the finding names the users and groups but not the role."""
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam, {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}
        )
        attach_to_user(iam, policy_arn, user_name="alice")
        attach_to_group(iam, policy_arn, group_name="admins")
        attach_to_role(iam, policy_arn, role_name="deploy-role")

        result = run_check()
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended.endswith(
            "Attached to users: alice; groups: admins."
        )
        assert "deploy-role" not in result[0].status_extended

    @mock_aws
    def test_fail_when_scan_is_limited_to_the_policy_arn(self):
        """With --resource-arn pointing at the policy only, the attached user
        is not loaded by the service. The attachment must still be found, or
        the policy would be silently skipped."""
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam, {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}
        )
        attach_to_user(iam, policy_arn, user_name="alice")

        result = run_check(audit_resources=[policy_arn])
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_arn == policy_arn
        assert result[0].status_extended.endswith("Attached to users: alice.")

    @mock_aws
    def test_policy_attached_only_to_role_skipped_when_scan_is_limited_to_the_policy_arn(
        self,
    ):
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam, {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}
        )
        attach_to_role(iam, policy_arn)

        assert run_check(audit_resources=[policy_arn]) == []

    @mock_aws
    def test_policy_with_unavailable_document_not_reported(self):
        """If get_policy_version fails the document is None. Nothing was
        evaluated, so the policy must not get a PASS that claims compliance."""
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam, {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}
        )
        attach_to_user(iam, policy_arn)

        assert run_check(documents_unavailable=True) == []

    @mock_aws
    def test_no_resources(self):
        """No customer-managed policies means no findings, not a spurious FAIL."""
        assert run_check() == []

    @mock_aws
    def test_fail_mfa_condition_explicitly_false(self):
        """A Condition setting aws:MultiFactorAuthPresent to false is not a
        passing MFA requirement; it must still be flagged as unprotected."""
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam,
            {
                "Effect": "Allow",
                "Action": "iam:PassRole",
                "Resource": f"arn:aws:iam::{AWS_ACCOUNT_NUMBER}:role/ecs",
                "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "false"}},
            },
        )
        attach_to_user(iam, policy_arn)

        result = run_check()
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_arn == policy_arn

    @mock_aws
    def test_fail_mfa_condition_wrong_operator(self):
        """StringEquals is not a valid operator for the Boolean
        aws:MultiFactorAuthPresent key; it must not satisfy the check."""
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam,
            {
                "Effect": "Allow",
                "Action": "iam:PassRole",
                "Resource": f"arn:aws:iam::{AWS_ACCOUNT_NUMBER}:role/ecs",
                "Condition": {"StringEquals": {"aws:MultiFactorAuthPresent": "true"}},
            },
        )
        attach_to_user(iam, policy_arn)

        result = run_check()
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_arn == policy_arn

    @mock_aws
    def test_fail_iam_wildcard_without_mfa(self):
        """iam:* covers the sensitive actions and must be expanded, not
        exact-matched, to be caught."""
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam, {"Effect": "Allow", "Action": "iam:*", "Resource": "*"}
        )
        attach_to_user(iam, policy_arn)

        result = run_check()
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_arn == policy_arn
        assert search("iam:passrole", result[0].status_extended)
        assert search("iam:createaccesskey", result[0].status_extended)

    @mock_aws
    def test_fail_notaction_without_mfa(self):
        """A NotAction excluding an unrelated service implicitly grants the
        sensitive actions and must still be caught."""
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam, {"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}
        )
        attach_to_user(iam, policy_arn)

        result = run_check()
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_arn == policy_arn
        assert search("iam:passrole", result[0].status_extended)

    @mock_aws
    def test_fail_mfa_condition_boolifexists_not_accepted(self):
        """BoolIfExists evaluates to true when the context key is absent
        from the request entirely, so it does not fail closed and must not
        be treated as a genuine MFA requirement -- only plain Bool counts."""
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam,
            {
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Resource": "*",
                "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "true"}},
            },
        )
        attach_to_user(iam, policy_arn)

        result = run_check()
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_arn == policy_arn

    @mock_aws
    def test_fail_mfa_condition_mixed_values_not_accepted(self):
        """AWS OR's multiple values under one condition key by default, so
        ["true", "false"] matches either state and enforces nothing -- it
        must not be treated as a genuine MFA requirement."""
        iam = client("iam", region_name=AWS_REGION_US_EAST_1)
        policy_arn = create_policy(
            iam,
            {
                "Effect": "Allow",
                "Action": "sts:AssumeRole",
                "Resource": "*",
                "Condition": {
                    "Bool": {"aws:MultiFactorAuthPresent": ["true", "false"]}
                },
            },
        )
        attach_to_user(iam, policy_arn)

        result = run_check()
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].resource_arn == policy_arn
