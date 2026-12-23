from datetime import datetime
from unittest import mock

import botocore
from boto3 import client
from moto import mock_aws

from prowler.providers.aws.services.cognito.cognito_service import CognitoIDP, UserPool
from prowler.providers.aws.services.wafv2.wafv2_service import WAFv2, WebAclv2
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_US_EAST_1,
    mocked_api_response,
    set_mocked_aws_provider,
)


class Test_cognito_user_pool_waf_acl_attached:
    @mock_aws
    def test_cognito_association_survives_load_balancer_lookup_error(self):
        """Readable Cognito WAF protection survives an independent ALB denial."""
        user_pool = client(
            "cognito-idp", region_name=AWS_REGION_US_EAST_1
        ).create_user_pool(PoolName="protected-pool")["UserPool"]
        web_acl = client("wafv2", region_name=AWS_REGION_US_EAST_1).create_web_acl(
            Scope="REGIONAL",
            Name="pool-web-acl",
            DefaultAction={"Allow": {}},
            VisibilityConfig={
                "SampledRequestsEnabled": False,
                "CloudWatchMetricsEnabled": False,
                "MetricName": "pool-web-acl",
            },
        )["Summary"]
        aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])
        cognito_client = CognitoIDP(aws_provider)
        original_api_call = botocore.client.BaseClient._make_api_call

        def list_associated_resources(api_client, operation_name, api_params):
            if operation_name == "ListResourcesForWebACL":
                if api_params["ResourceType"] == "APPLICATION_LOAD_BALANCER":
                    raise botocore.exceptions.ClientError(
                        {
                            "Error": {
                                "Code": "AccessDeniedException",
                                "Message": "Load balancer association lookup denied",
                            }
                        },
                        operation_name,
                    )
                return mocked_api_response(
                    "wafv2", operation_name, {"ResourceArns": [user_pool["Arn"]]}
                )
            return original_api_call(api_client, operation_name, api_params)

        # Restore singleton modules first imported by this test.
        with (
            mock.patch.dict("sys.modules"),
            mock.patch(
                "botocore.client.BaseClient._make_api_call",
                new=list_associated_resources,
            ),
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=aws_provider,
            ),
        ):
            wafv2_client = WAFv2(aws_provider)
            with (
                mock.patch(
                    "prowler.providers.aws.services.cognito.cognito_user_pool_waf_acl_attached.cognito_user_pool_waf_acl_attached.cognito_idp_client",
                    new=cognito_client,
                ),
                mock.patch(
                    "prowler.providers.aws.services.cognito.cognito_user_pool_waf_acl_attached.cognito_user_pool_waf_acl_attached.wafv2_client",
                    new=wafv2_client,
                ),
            ):
                from prowler.providers.aws.services.cognito.cognito_user_pool_waf_acl_attached.cognito_user_pool_waf_acl_attached import (
                    cognito_user_pool_waf_acl_attached,
                )

                result = cognito_user_pool_waf_acl_attached().execute()

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].resource_id == user_pool["Id"]
        assert result[0].resource_arn == user_pool["Arn"]
        assert result[0].region == AWS_REGION_US_EAST_1
        assert result[0].status_extended == (
            f"Cognito User Pool protected-pool is associated with the WAF Web ACL {web_acl['Name']}."
        )
        assert wafv2_client.web_acls[web_acl["ARN"]].user_pools == [user_pool["Arn"]]

    def test_cognito_no_user_pools(self):
        cognito_client = mock.MagicMock
        cognito_client.user_pools = {}
        cognito_client.audited_account = AWS_ACCOUNT_NUMBER
        wafv2_client = mock.MagicMock
        wafv2_client.web_acls = {}
        with (
            mock.patch(
                "prowler.providers.aws.services.cognito.cognito_service.CognitoIDP",
                new=cognito_client,
            ),
            mock.patch(
                "prowler.providers.aws.services.cognito.cognito_idp_client.cognito_idp_client",
                new=cognito_client,
            ),
            mock.patch(
                "prowler.providers.aws.services.wafv2.wafv2_service.WAFv2",
                new=wafv2_client,
            ),
            mock.patch(
                "prowler.providers.aws.services.wafv2.wafv2_client.wafv2_client",
                new=wafv2_client,
            ),
        ):
            from prowler.providers.aws.services.cognito.cognito_user_pool_waf_acl_attached.cognito_user_pool_waf_acl_attached import (
                cognito_user_pool_waf_acl_attached,
            )

            check = cognito_user_pool_waf_acl_attached()
            result = check.execute()

            assert len(result) == 0

    def test_cognito_no_web_acls(self):
        cognito_client = mock.MagicMock
        user_pool_arn = f"arn:aws:cognito-idp:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:userpool/eu-west-1_123456789"
        user_pool_id = "eu-west-1_123456789"
        user_pool_name = "user_pool_name"
        cognito_client.user_pools = {
            user_pool_arn: UserPool(
                region=AWS_REGION_US_EAST_1,
                id=user_pool_id,
                arn=user_pool_arn,
                name=user_pool_name,
                last_modified=datetime.now(),
                creation_date=datetime.now(),
                status="ACTIVE",
            )
        }
        cognito_client.audited_account = AWS_ACCOUNT_NUMBER
        wafv2_client = mock.MagicMock
        wafv2_client.web_acls = {}

        with (
            mock.patch(
                "prowler.providers.aws.services.cognito.cognito_service.CognitoIDP",
                new=cognito_client,
            ),
            mock.patch(
                "prowler.providers.aws.services.cognito.cognito_idp_client.cognito_idp_client",
                new=cognito_client,
            ),
            mock.patch(
                "prowler.providers.aws.services.wafv2.wafv2_service.WAFv2",
                new=wafv2_client,
            ),
            mock.patch(
                "prowler.providers.aws.services.wafv2.wafv2_client.wafv2_client",
                new=wafv2_client,
            ),
        ):
            from prowler.providers.aws.services.cognito.cognito_user_pool_waf_acl_attached.cognito_user_pool_waf_acl_attached import (
                cognito_user_pool_waf_acl_attached,
            )

            check = cognito_user_pool_waf_acl_attached()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"Cognito User Pool {user_pool_name} is not associated with a WAF Web ACL."
            )
            assert result[0].resource_id == user_pool_id
            assert result[0].resource_arn == user_pool_arn

    def test_cognito_with_web_acls(self):
        cognito_client = mock.MagicMock
        user_pool_arn = f"arn:aws:cognito-idp:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:userpool/eu-west-1_123456789"
        user_pool_id = "eu-west-1_123456789"
        user_pool_name = "user_pool_name"
        cognito_client.user_pools = {
            user_pool_arn: UserPool(
                region=AWS_REGION_US_EAST_1,
                id=user_pool_id,
                arn=user_pool_arn,
                name=user_pool_name,
                last_modified=datetime.now(),
                creation_date=datetime.now(),
                status="ACTIVE",
            )
        }
        cognito_client.audited_account = AWS_ACCOUNT_NUMBER
        wafv2_client = mock.MagicMock
        web_acl_arn = "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/abcd1234"
        web_acl_name = "abcd1234"
        web_acl_id = "abcd1234"
        wafv2_client.web_acls = {
            web_acl_arn: WebAclv2(
                arn=web_acl_arn,
                name=web_acl_name,
                id=web_acl_id,
                albs=[],
                user_pools=[user_pool_arn],
                region="us-east-1",
            )
        }

        with (
            mock.patch(
                "prowler.providers.aws.services.cognito.cognito_service.CognitoIDP",
                new=cognito_client,
            ),
            mock.patch(
                "prowler.providers.aws.services.cognito.cognito_idp_client.cognito_idp_client",
                new=cognito_client,
            ),
            mock.patch(
                "prowler.providers.aws.services.wafv2.wafv2_service.WAFv2",
                new=wafv2_client,
            ),
            mock.patch(
                "prowler.providers.aws.services.wafv2.wafv2_client.wafv2_client",
                new=wafv2_client,
            ),
        ):
            from prowler.providers.aws.services.cognito.cognito_user_pool_waf_acl_attached.cognito_user_pool_waf_acl_attached import (
                cognito_user_pool_waf_acl_attached,
            )

            check = cognito_user_pool_waf_acl_attached()
            result = check.execute()

            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == f"Cognito User Pool {user_pool_name} is associated with the WAF Web ACL {web_acl_name}."
            )
            assert result[0].resource_id == user_pool_id
            assert result[0].resource_arn == user_pool_arn
