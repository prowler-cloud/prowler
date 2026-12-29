import os
import re
from argparse import ArgumentTypeError

from prowler.providers.aws.exceptions.exceptions import (
    AWSIAMRoleARNEmptyResourceError,
    AWSIAMRoleARNInvalidAccountIDError,
    AWSIAMRoleARNInvalidResourceTypeError,
    AWSIAMRoleARNPartitionEmptyError,
    AWSIAMRoleARNRegionNotEmtpyError,
    AWSIAMRoleARNServiceNotIAMnorSTSError,
)
from prowler.providers.aws.lib.arn.models import ARN


def arn_type(arn: str) -> bool:
    """arn_type returns a string ARN if it is valid and raises an argparse.ArgumentError if not."""
    if not is_valid_arn(arn):
        raise ArgumentTypeError(f"Invalid ARN {arn}")
    return arn


def get_arns_without_findings(arns: list[str], findings: list) -> list[str]:
    """Return the ARNs that no finding refers to.

    Args:
        arns: ARNs given as input to the scan.
        findings: Check reports of the scan.

    Returns:
        The ARNs without findings, in the same order.
    """
    arns_with_findings = {
        getattr(finding, "resource_arn", None) for finding in findings
    }
    return [arn for arn in arns if arn not in arns_with_findings]


# TODO: review this function just to parse the ARN not to re-instantiate it
def parse_iam_credentials_arn(arn: str) -> ARN:
    arn_parsed = ARN(arn)
    # First check if region is empty (in IAM ARN's region is always empty)
    if arn_parsed.region:
        raise AWSIAMRoleARNRegionNotEmtpyError(file=os.path.basename(__file__))
    else:
        # check if needed fields are filled:
        # - partition
        # - service
        # - account_id
        # - resource_type
        # - resource
        if arn_parsed.partition is None or arn_parsed.partition == "":
            raise AWSIAMRoleARNPartitionEmptyError(file=os.path.basename(__file__))
        elif arn_parsed.service != "iam" and arn_parsed.service != "sts":
            raise AWSIAMRoleARNServiceNotIAMnorSTSError(file=os.path.basename(__file__))
        elif (
            arn_parsed.account_id is None
            or len(arn_parsed.account_id) != 12
            or not arn_parsed.account_id.isnumeric()
        ):
            raise AWSIAMRoleARNInvalidAccountIDError(file=os.path.basename(__file__))
        elif (
            arn_parsed.resource_type != "role"
            and arn_parsed.resource_type != "user"
            and arn_parsed.resource_type != "assumed-role"
            and arn_parsed.resource_type != "root"
            and arn_parsed.resource_type != "federated-user"
        ):
            raise AWSIAMRoleARNInvalidResourceTypeError(file=os.path.basename(__file__))
        elif arn_parsed.resource == "":
            raise AWSIAMRoleARNEmptyResourceError(file=os.path.basename(__file__))
        else:
            return arn_parsed


def is_valid_arn(arn: str) -> bool:
    """is_valid_arn returns True or False whether the given AWS ARN (Amazon Resource Name) is valid or not."""
    # Each service sets its own rules for resource names, some with spaces or symbols,
    # and the account of the resources managed by AWS is "aws".
    regex = r"^arn:aws(-cn|-eusc|-us-gov|-iso|-iso-b|-iso-e|-iso-f)?:[a-zA-Z0-9\-]+:([a-z]{2,4}(-[a-z]+)+-\d{1})?:(\d{12}|aws)?:.*\S$"
    return re.match(regex, arn) is not None
