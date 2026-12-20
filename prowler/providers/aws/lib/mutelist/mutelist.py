import re

import yaml
from boto3 import Session

from prowler.lib.check.models import Check_Report_AWS
from prowler.lib.logger import logger
from prowler.lib.mutelist.mutelist import Mutelist
from prowler.lib.outputs.utils import unroll_dict, unroll_tags


class AWSMutelist(Mutelist):
    def __init__(
        self,
        mutelist_content: dict = {},
        mutelist_path: str = None,
        session: Session = None,
        aws_account_id: str = "",
    ) -> "AWSMutelist":
        self._session = session
        self._aws_account_id = aws_account_id
        super().__init__(
            mutelist_path=mutelist_path or "",
            mutelist_content=mutelist_content,
        )

    def get_mutelist_from_path(self, mutelist_path: str) -> dict:
        # Mutelist from S3 URI
        if re.search("^s3://([^/]+)/(.*?([^/]+))$", mutelist_path):
            return self.get_mutelist_file_from_s3(self._session)
        # Mutelist from Lambda Function ARN
        if re.search(r"^arn:(\w+):lambda:", mutelist_path):
            return self.get_mutelist_file_from_lambda(self._session)
        # Mutelist from DynamoDB ARN or local file
        return super().get_mutelist_from_path(mutelist_path)

    def get_mutelist_file_from_dynamodb(
        self, aws_session=None, aws_account: str = None
    ) -> dict:
        return super().get_mutelist_file_from_dynamodb(
            aws_session or self._session,
            aws_account or self._aws_account_id,
        )

    def is_finding_muted(
        self,
        finding: Check_Report_AWS,
        aws_account_id: str,
    ) -> bool:
        return self.is_muted(
            aws_account_id,
            finding.check_metadata.CheckID,
            finding.region,
            finding.resource_id,
            unroll_dict(unroll_tags(finding.resource_tags)),
        )

    def get_mutelist_file_from_s3(self, aws_session: Session = None):
        try:
            bucket = self._mutelist_file_path.split("/")[2]
            key = ("/").join(self._mutelist_file_path.split("/")[3:])
            s3_client = aws_session.client("s3")
            mutelist = yaml.safe_load(
                s3_client.get_object(Bucket=bucket, Key=key)["Body"]
            )["Mutelist"]
            return mutelist
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__} -- {error}[{error.__traceback__.tb_lineno}]"
            )
            return {}

    def get_mutelist_file_from_lambda(self, aws_session: Session = None):
        try:
            lambda_region = self._mutelist_file_path.split(":")[3]
            lambda_client = aws_session.client("lambda", region_name=lambda_region)
            lambda_response = lambda_client.invoke(
                FunctionName=self._mutelist_file_path, InvocationType="RequestResponse"
            )
            lambda_payload = lambda_response["Payload"].read()
            mutelist = yaml.safe_load(lambda_payload)["Mutelist"]

            return mutelist
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__} -- {error}[{error.__traceback__.tb_lineno}]"
            )
            return {}
