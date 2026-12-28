from boto3 import resource
from moto import mock_aws

from prowler.lib.mutelist.mutelist import is_dynamodb_table_arn
from prowler.providers.gcp.lib.mutelist.mutelist import GCPMutelist
from tests.providers.aws.utils import AWS_ACCOUNT_NUMBER, AWS_REGION_US_EAST_1

TABLE_NAME = "test-mutelist"
TABLE_ARN = (
    f"arn:aws:dynamodb:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:table/{TABLE_NAME}"
)


def create_mutelist_table(dynamodb_resource):
    return dynamodb_resource.create_table(
        TableName=TABLE_NAME,
        KeySchema=[
            {"AttributeName": "Accounts", "KeyType": "HASH"},
            {"AttributeName": "Checks", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "Accounts", "AttributeType": "S"},
            {"AttributeName": "Checks", "AttributeType": "S"},
        ],
        BillingMode="PAY_PER_REQUEST",
    )


class TestMutelistDynamoDB:
    @mock_aws
    def test_get_mutelist_file_from_dynamodb(self):
        dynamodb_resource = resource("dynamodb", region_name=AWS_REGION_US_EAST_1)
        table = create_mutelist_table(dynamodb_resource)
        table.put_item(
            Item={
                "Accounts": "*",
                "Checks": "check_one",
                "Regions": ["*"],
                "Resources": ["*"],
            }
        )
        table.put_item(
            Item={
                "Accounts": "project_1",
                "Checks": "check_two",
                "Regions": [AWS_REGION_US_EAST_1],
                "Resources": ["resource-1"],
                "Tags": ["environment=dev"],
                "Exceptions": {"Accounts": [AWS_ACCOUNT_NUMBER]},
            }
        )

        # GCPMutelist inherits the base Mutelist implementation: any provider
        # mutelist can resolve a DynamoDB table ARN.
        mutelist = GCPMutelist(mutelist_path=TABLE_ARN)

        assert mutelist.mutelist == {
            "Accounts": {
                "*": {
                    "Checks": {
                        "check_one": {
                            "Regions": ["*"],
                            "Resources": ["*"],
                        }
                    }
                },
                "project_1": {
                    "Checks": {
                        "check_two": {
                            "Regions": [AWS_REGION_US_EAST_1],
                            "Resources": ["resource-1"],
                            "Tags": ["environment=dev"],
                            "Exceptions": {"Accounts": [AWS_ACCOUNT_NUMBER]},
                        }
                    }
                },
            }
        }
        assert mutelist.mutelist_file_path == TABLE_ARN

    @mock_aws
    def test_get_mutelist_file_from_dynamodb_empty_table(self):
        dynamodb_resource = resource("dynamodb", region_name=AWS_REGION_US_EAST_1)
        create_mutelist_table(dynamodb_resource)

        mutelist = GCPMutelist(mutelist_path=TABLE_ARN)

        assert mutelist.mutelist == {}
        assert mutelist.mutelist_file_path == TABLE_ARN

    @mock_aws
    def test_get_mutelist_file_from_dynamodb_table_not_present(self):
        mutelist = GCPMutelist(mutelist_path=TABLE_ARN)

        assert mutelist.mutelist == {}
        assert mutelist.mutelist_file_path == TABLE_ARN

    def test_is_dynamodb_table_arn(self):
        assert is_dynamodb_table_arn(TABLE_ARN)
        assert is_dynamodb_table_arn(
            f"arn:aws-us-gov:dynamodb:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:table/{TABLE_NAME}"
        )
        assert not is_dynamodb_table_arn("mutelist.yaml")
        assert not is_dynamodb_table_arn("")
