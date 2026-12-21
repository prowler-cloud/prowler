from datetime import datetime, timezone
from unittest.mock import MagicMock, patch
from uuid import uuid4

import botocore
import pytest

from prowler.providers.aws.services.sagemaker.sagemaker_service import (
    Model,
    SageMaker,
)
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    mocked_api_response,
    set_mocked_aws_provider,
)

test_model_package_group_name = "test-model-package-group"
test_model_package_group_arn = f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:model-package-group/{test_model_package_group_name}"
test_model_package_name = "test-model-package"
test_model_package_arn = f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:model-package/{test_model_package_name}/1"

test_notebook_instance = "test-notebook-instance"
notebook_instance_arn = f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:notebook-instance/{test_notebook_instance}"
test_model = "test-model"
test_arn_model = (
    f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:model/{test_model}"
)
test_training_job = "test-training-job"
test_arn_training_job = f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:training-job/{test_model}"
subnet_id = "subnet-" + str(uuid4())
kms_key_id = str(uuid4())
lifecycle_config_name = "test-lifecycle-config"
# base64 of "echo OnCreate" / "echo OnStart"
lifecycle_on_create_b64 = "ZWNobyBPbkNyZWF0ZQ=="
lifecycle_on_start_b64 = "ZWNobyBPblN0YXJ0"
endpoint_config_name = "endpoint-config-test"
feature_group_name = "feature-group-test"
feature_group_arn = f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:feature-group/{feature_group_name}"
endpoint_config_arn = f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:endpoint-config/{endpoint_config_name}"
prod_variant_name = "Variant1"
test_domain_name = "test-domain"
test_domain_id = "d-testdomain123"
test_domain_arn = f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:domain/{test_domain_id}"
test_sso_instance_id = "app-test-instance-id"
test_sso_application_arn = (
    f"arn:aws:sso::{AWS_ACCOUNT_NUMBER}:application/sagemaker/apl-test"
)
test_data_quality_job = "test-data-quality-job"
test_arn_data_quality_job = f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:data-quality-job-definition/{test_data_quality_job}"

make_api_call = botocore.client.BaseClient._make_api_call


def mock_make_api_call(self, operation_name, kwarg):
    if operation_name == "ListNotebookInstances":
        return {
            "NotebookInstances": [
                {
                    "NotebookInstanceName": test_notebook_instance,
                    "NotebookInstanceArn": notebook_instance_arn,
                },
            ]
        }
    if operation_name == "ListModels":
        return {
            "Models": [
                {
                    "ModelName": test_model,
                    "ModelArn": test_arn_model,
                },
            ]
        }
    if operation_name == "ListTrainingJobs":
        return {
            "TrainingJobSummaries": [
                {
                    "TrainingJobName": test_training_job,
                    "TrainingJobArn": test_arn_training_job,
                },
            ]
        }
    if operation_name == "ListDataQualityJobDefinitions":
        return {
            "JobDefinitionSummaries": [
                {
                    "MonitoringJobDefinitionName": test_data_quality_job,
                    "MonitoringJobDefinitionArn": test_arn_data_quality_job,
                },
            ]
        }
    if operation_name == "DescribeDataQualityJobDefinition":
        return {
            "JobDefinitionName": test_data_quality_job,
            "JobDefinitionArn": test_arn_data_quality_job,
            "NetworkConfig": {
                "EnableInterContainerTrafficEncryption": True,
            },
        }
    if operation_name == "DescribeNotebookInstance":
        return {
            "SubnetId": subnet_id,
            "KmsKeyId": kms_key_id,
            "DirectInternetAccess": "Enabled",
            "RootAccess": "Enabled",
            "NotebookInstanceLifecycleConfigName": lifecycle_config_name,
        }
    if operation_name == "DescribeNotebookInstanceLifecycleConfig":
        return {
            "OnCreate": [{"Content": lifecycle_on_create_b64}],
            "OnStart": [{"Content": lifecycle_on_start_b64}],
        }
    if operation_name == "DescribeModel":
        return {
            "VpcConfig": {
                "Subnets": [
                    subnet_id,
                ]
            },
            "EnableNetworkIsolation": True,
        }
    if operation_name == "DescribeTrainingJob":
        return {
            "ResourceConfig": {
                "VolumeKmsKeyId": kms_key_id,
            },
            "VpcConfig": {
                "Subnets": [
                    subnet_id,
                ]
            },
            "EnableNetworkIsolation": True,
            "EnableInterContainerTrafficEncryption": True,
        }
    if operation_name == "ListModelPackageGroups":
        return {
            "ModelPackageGroupSummaryList": [
                {
                    "ModelPackageGroupName": test_model_package_group_name,
                    "ModelPackageGroupArn": test_model_package_group_arn,
                },
            ]
        }
    if operation_name == "ListModelPackages":
        return {
            "ModelPackageSummaryList": [
                {
                    "ModelPackageName": test_model_package_name,
                    "ModelPackageArn": test_model_package_arn,
                    "ModelApprovalStatus": "Approved",
                },
            ]
        }
    if operation_name == "ListTags":
        return {
            "Tags": [
                {"Key": "test", "Value": "test"},
            ],
        }
    if operation_name == "ListEndpointConfigs":
        return {
            "EndpointConfigs": [
                {
                    "EndpointConfigName": endpoint_config_name,
                    "EndpointConfigArn": endpoint_config_arn,
                },
            ],
        }
    if operation_name == "DescribeEndpointConfig":
        return {
            "ProductionVariants": [
                {
                    "VariantName": prod_variant_name,
                    "InitialInstanceCount": 5,
                },
                {
                    "VariantName": "Variant2",
                    "InitialInstanceCount": 2,
                },
            ]
        }
    if operation_name == "ListFeatureGroups":
        return {
            "FeatureGroupSummaries": [
                {
                    "FeatureGroupName": feature_group_name,
                    "FeatureGroupArn": feature_group_arn,
                },
            ],
        }
    if operation_name == "DescribeFeatureGroup":
        return {
            "FeatureGroupName": feature_group_name,
            "FeatureGroupArn": feature_group_arn,
            "OfflineStoreConfig": {
                "S3StorageConfig": {
                    "S3Uri": "s3://bucket/prefix",
                    "KmsKeyId": kms_key_id,
                },
            },
        }
    if operation_name == "ListDomains":
        return {
            "Domains": [
                {
                    "DomainId": test_domain_id,
                    "DomainName": test_domain_name,
                    "DomainArn": test_domain_arn,
                },
            ],
        }
    if operation_name == "DescribeDomain":
        return {
            "DomainId": test_domain_id,
            "DomainName": test_domain_name,
            "DomainArn": test_domain_arn,
            "AuthMode": "SSO",
            "SingleSignOnManagedApplicationInstanceId": test_sso_instance_id,
            "SingleSignOnApplicationArn": test_sso_application_arn,
        }

    return make_api_call(self, operation_name, kwarg)


def mock_generate_regional_clients(provider, service):
    regional_client = provider._session.current_session.client(
        service, region_name=AWS_REGION_EU_WEST_1
    )
    regional_client.region = AWS_REGION_EU_WEST_1
    return {AWS_REGION_EU_WEST_1: regional_client}


@patch("botocore.client.BaseClient._make_api_call", new=mock_make_api_call)
@patch(
    "prowler.providers.aws.aws_provider.AwsProvider.generate_regional_clients",
    new=mock_generate_regional_clients,
)
class Test_SageMaker_Service:
    # Test SageMaker Service
    def test_service(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        sagemaker = SageMaker(aws_provider)
        assert sagemaker.service == "sagemaker"

    # Test SageMaker client
    def test_client(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        sagemaker = SageMaker(aws_provider)
        for reg_client in sagemaker.regional_clients.values():
            assert reg_client.__class__.__name__ == "SageMaker"

    # Test SageMaker session
    def test__get_session__(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        sagemaker = SageMaker(aws_provider)
        assert sagemaker.session.__class__.__name__ == "Session"

    # Test SageMaker list notebook instances
    def test_list_notebook_instances(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        sagemaker = SageMaker(aws_provider)
        assert len(sagemaker.sagemaker_notebook_instances) == 1
        assert sagemaker.sagemaker_notebook_instances[0].name == test_notebook_instance
        assert sagemaker.sagemaker_notebook_instances[0].arn == notebook_instance_arn
        assert sagemaker.sagemaker_notebook_instances[0].region == AWS_REGION_EU_WEST_1
        assert sagemaker.sagemaker_notebook_instances[0].tags == [
            {"Key": "test", "Value": "test"},
        ]

    # Test SageMaker list models
    def test_list_models(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        sagemaker = SageMaker(aws_provider)
        assert len(sagemaker.sagemaker_models) == 1
        assert sagemaker.sagemaker_models[0].name == test_model
        assert sagemaker.sagemaker_models[0].arn == test_arn_model
        assert sagemaker.sagemaker_models[0].region == AWS_REGION_EU_WEST_1
        assert sagemaker.sagemaker_models[0].tags == [
            {"Key": "test", "Value": "test"},
        ]

    # Test SageMaker list training jobs
    def test_list_training_jobs(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        sagemaker = SageMaker(aws_provider)
        assert len(sagemaker.sagemaker_training_jobs) == 1
        assert sagemaker.sagemaker_training_jobs[0].name == test_training_job
        assert sagemaker.sagemaker_training_jobs[0].arn == test_arn_training_job
        assert sagemaker.sagemaker_training_jobs[0].region == AWS_REGION_EU_WEST_1
        assert sagemaker.sagemaker_training_jobs[0].tags == [
            {"Key": "test", "Value": "test"},
        ]

    # Test SageMaker describe notebook instance
    def test_describe_notebook_instance(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        sagemaker = SageMaker(aws_provider)
        assert len(sagemaker.sagemaker_notebook_instances) == 1
        assert sagemaker.sagemaker_notebook_instances[0].root_access
        assert sagemaker.sagemaker_notebook_instances[0].subnet_id == subnet_id
        assert sagemaker.sagemaker_notebook_instances[0].direct_internet_access
        assert sagemaker.sagemaker_notebook_instances[0].kms_key_id == kms_key_id
        assert (
            sagemaker.sagemaker_notebook_instances[0].lifecycle_config_name
            == lifecycle_config_name
        )

    def test_describe_notebook_instance_direct_internet_independent_of_root_access(
        self,
    ):
        """DirectInternetAccess and RootAccess are separate settings and must be read separately.

        The shared fixture sets both to "Enabled", so a collector that reads RootAccess while
        testing for the DirectInternetAccess key produces the right answer by coincidence. These
        two cases separate the fields, which is the only way the confusion is visible.
        """

        def only_direct_internet(self, operation_name, kwarg):
            """Serve a notebook instance with internet access on and root access off.

            The combination a collector reading RootAccess records as having NO direct internet
            access, which is the false PASS.
            """
            if operation_name == "DescribeNotebookInstance":
                return {"DirectInternetAccess": "Enabled", "RootAccess": "Disabled"}
            return mock_make_api_call(self, operation_name, kwarg)

        def only_root_access(self, operation_name, kwarg):
            """Serve a notebook instance with internet access off and root access on.

            The mirror case: a collector reading RootAccess records direct internet access on an
            instance that has none, which is the false FAIL.
            """
            if operation_name == "DescribeNotebookInstance":
                return {"DirectInternetAccess": "Disabled", "RootAccess": "Enabled"}
            return mock_make_api_call(self, operation_name, kwarg)

        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])

        with patch(
            "botocore.client.BaseClient._make_api_call", new=only_direct_internet
        ):
            notebook = SageMaker(aws_provider).sagemaker_notebook_instances[0]
            assert notebook.direct_internet_access
            assert not notebook.root_access

        with patch("botocore.client.BaseClient._make_api_call", new=only_root_access):
            notebook = SageMaker(aws_provider).sagemaker_notebook_instances[0]
            assert not notebook.direct_internet_access
            assert notebook.root_access

    # Test SageMaker describe notebook instance lifecycle config
    def test_describe_notebook_instance_lifecycle_config(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        sagemaker = SageMaker(aws_provider)
        notebook_instance = sagemaker.sagemaker_notebook_instances[0]
        assert notebook_instance.lifecycle_scan_failed is False
        assert notebook_instance.lifecycle_scripts == {
            "OnCreate[0]": "echo OnCreate",
            "OnStart[0]": "echo OnStart",
        }

    # Test SageMaker describe model
    def test_describe_model(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        sagemaker = SageMaker(aws_provider)
        assert len(sagemaker.sagemaker_models) == 1
        assert sagemaker.sagemaker_models[0].network_isolation
        assert sagemaker.sagemaker_models[0].vpc_config_subnets == [subnet_id]

    # Test SageMaker describe training jobs
    def test_describe_training_jobs(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        sagemaker = SageMaker(aws_provider)
        assert len(sagemaker.sagemaker_training_jobs) == 1
        assert sagemaker.sagemaker_training_jobs[0].container_traffic_encryption
        assert sagemaker.sagemaker_training_jobs[0].network_isolation
        assert sagemaker.sagemaker_training_jobs[0].volume_kms_key_id == kms_key_id
        assert sagemaker.sagemaker_training_jobs[0].vpc_config_subnets == [subnet_id]

    # Test SageMaker list endpoint configs
    def test_list_endpoint_configs(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        sagemaker = SageMaker(aws_provider)
        assert len(sagemaker.endpoint_configs) == 1
        assert (
            sagemaker.endpoint_configs[endpoint_config_arn].name == endpoint_config_name
        )
        assert (
            sagemaker.endpoint_configs[endpoint_config_arn].arn == endpoint_config_arn
        )
        assert (
            sagemaker.endpoint_configs[endpoint_config_arn].region
            == AWS_REGION_EU_WEST_1
        )
        assert sagemaker.sagemaker_notebook_instances[0].tags == [
            {"Key": "test", "Value": "test"},
        ]

    # Test SageMaker describe training jobs
    def test_describe_endpoint_configs(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        sagemaker = SageMaker(aws_provider)
        assert len(sagemaker.endpoint_configs) == 1
        assert sagemaker.endpoint_configs[endpoint_config_arn].production_variants
        for prod_variant in sagemaker.endpoint_configs[
            endpoint_config_arn
        ].production_variants:
            if prod_variant.name == prod_variant_name:
                assert prod_variant.initial_instance_count == 5
            else:
                assert prod_variant.initial_instance_count == 2

    # Test SageMaker list and describe feature groups
    def test_list_and_describe_feature_groups(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        sagemaker = SageMaker(aws_provider)
        assert len(sagemaker.feature_groups) == 1
        feature_group = sagemaker.feature_groups[feature_group_arn]
        assert feature_group.name == feature_group_name
        assert feature_group.region == AWS_REGION_EU_WEST_1
        assert feature_group.describe_succeeded
        assert feature_group.offline_store_enabled
        assert feature_group.offline_store_kms_key_id == kms_key_id

    def test_describe_feature_group_error_leaves_it_undescribed(self):
        def describe_fails(self, operation_name, kwarg):
            if operation_name == "DescribeFeatureGroup":
                raise botocore.exceptions.ClientError(
                    {"Error": {"Code": "AccessDeniedException", "Message": "denied"}},
                    operation_name,
                )
            return mock_make_api_call(self, operation_name, kwarg)

        with patch("botocore.client.BaseClient._make_api_call", new=describe_fails):
            aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
            sagemaker = SageMaker(aws_provider)
        feature_group = sagemaker.feature_groups[feature_group_arn]
        assert not feature_group.describe_succeeded
        assert not feature_group.offline_store_enabled
        assert feature_group.offline_store_kms_key_id is None

    # Test SageMaker list domains
    def test_list_domains(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        sagemaker = SageMaker(aws_provider)
        assert len(sagemaker.sagemaker_domains) == 1
        assert sagemaker.sagemaker_domains[0].domain_id == test_domain_id
        assert sagemaker.sagemaker_domains[0].name == test_domain_name
        assert sagemaker.sagemaker_domains[0].arn == test_domain_arn
        assert sagemaker.sagemaker_domains[0].region == AWS_REGION_EU_WEST_1

    # Test SageMaker describe domain
    def test_describe_domain(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        sagemaker = SageMaker(aws_provider)
        assert len(sagemaker.sagemaker_domains) == 1
        assert sagemaker.sagemaker_domains[0].auth_mode == "SSO"
        assert (
            sagemaker.sagemaker_domains[
                0
            ].single_sign_on_managed_application_instance_id
            == test_sso_instance_id
        )
        assert (
            sagemaker.sagemaker_domains[0].single_sign_on_application_arn
            == test_sso_application_arn
        )

    # Test SageMaker _list_tags_for_resource
    def test_list_tags_for_resource_calls_client(self):
        """Test that _list_tags_for_resource calls the correct AWS client and updates the resource."""
        # Mock audit info
        audit_info = MagicMock()
        audit_info.audited_partition = "aws"
        audit_info.audited_account = AWS_ACCOUNT_NUMBER
        audit_info.audit_resources = None

        # Mock regional client
        regional_client = MagicMock()
        regional_client.region = AWS_REGION_EU_WEST_1
        regional_client.list_tags.return_value = {
            "Tags": [{"Key": "foo", "Value": "bar"}]
        }

        # Create service instance (mocking init to avoid full setup)
        with patch.object(SageMaker, "__init__", return_value=None):
            sagemaker_service = SageMaker(audit_info)
            sagemaker_service.regional_clients = {AWS_REGION_EU_WEST_1: regional_client}
            sagemaker_service.audit_info = audit_info

        # Create a mock resource
        resource = Model(
            name="test-model",
            region=AWS_REGION_EU_WEST_1,
            arn=f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:model/test-model",
        )

        # Execute method under test
        sagemaker_service._list_tags_for_resource(resource)

        # Verification
        regional_client.list_tags.assert_called_once_with(ResourceArn=resource.arn)
        assert len(resource.tags) == 1
        assert resource.tags[0]["Key"] == "foo"
        assert resource.tags[0]["Value"] == "bar"

    # Test SageMaker parallel tag listing
    def test_init_calls_threading_for_tags(self):
        """Test that __init__ calls __threading_call__ for tag listing for each resource type."""
        audit_info = MagicMock()
        audit_info.audited_partition = "aws"
        audit_info.audited_account = AWS_ACCOUNT_NUMBER

        # We mock __threading_call__ to verify it is called with the right arguments
        with patch(
            "prowler.providers.aws.services.sagemaker.sagemaker_service.SageMaker.__threading_call__"
        ) as mock_threading_call:
            # We also need to mock the other methods called in init to avoid errors
            with (
                patch(
                    "prowler.providers.aws.services.sagemaker.sagemaker_service.SageMaker._list_notebook_instances"
                ),
                patch(
                    "prowler.providers.aws.services.sagemaker.sagemaker_service.SageMaker._list_models"
                ),
                patch(
                    "prowler.providers.aws.services.sagemaker.sagemaker_service.SageMaker._list_training_jobs"
                ),
                patch(
                    "prowler.providers.aws.services.sagemaker.sagemaker_service.SageMaker._list_endpoint_configs"
                ),
                patch(
                    "prowler.providers.aws.services.sagemaker.sagemaker_service.SageMaker._list_domains"
                ),
                patch(
                    "prowler.providers.aws.services.sagemaker.sagemaker_service.SageMaker._list_data_quality_job_definitions"
                ),
            ):
                sagemaker_service = SageMaker(audit_info)

                # Check that __threading_call__ was called for _list_tags_for_resource
                # One call for each of the eight resource collections.
                tag_calls = [
                    c
                    for c in mock_threading_call.call_args_list
                    if c[0][0] == sagemaker_service._list_tags_for_resource
                ]
                assert len(tag_calls) == 8

    # Test SageMaker list model package groups
    def test_list_model_package_groups(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        sagemaker = SageMaker(aws_provider)
        assert len(sagemaker.sagemaker_model_registries) == 1
        registry = sagemaker.sagemaker_model_registries[0]
        assert registry.region == AWS_REGION_EU_WEST_1
        assert registry.has_groups is True
        assert registry.has_approved_packages is True

    def test_list_model_package_groups_access_denied(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])

        def mock_access_denied(self, operation_name, kwarg):
            if operation_name == "ListModelPackageGroups":
                raise botocore.exceptions.ClientError(
                    {
                        "Error": {
                            "Code": "AccessDeniedException",
                            "Message": "User is not authorized to perform sagemaker:ListModelPackageGroups",
                        }
                    },
                    "ListModelPackageGroups",
                )
            return make_api_call(self, operation_name, kwarg)

        with patch("botocore.client.BaseClient._make_api_call", new=mock_access_denied):
            sagemaker = SageMaker(aws_provider)
            assert sagemaker.sagemaker_model_registries == []

    def test_list_data_quality_job_definitions(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        with patch("botocore.client.BaseClient._make_api_call", new=mock_make_api_call):
            sagemaker = SageMaker(aws_provider)
            assert len(sagemaker.data_quality_job_definitions) == 1
            assert (
                sagemaker.data_quality_job_definitions[0].name == test_data_quality_job
            )
            assert (
                sagemaker.data_quality_job_definitions[0].arn
                == test_arn_data_quality_job
            )
            assert (
                sagemaker.data_quality_job_definitions[0].region == AWS_REGION_EU_WEST_1
            )

    def test_describe_data_quality_job_definition_encrypted(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        with patch("botocore.client.BaseClient._make_api_call", new=mock_make_api_call):
            sagemaker = SageMaker(aws_provider)
            assert (
                sagemaker.data_quality_job_definitions[
                    0
                ].enable_inter_container_traffic_encryption
                is True
            )
            assert sagemaker.data_quality_job_definitions[0].detail_retrieved is True

    @pytest.mark.parametrize(
        "config",
        [
            {"NetworkConfig": {"EnableInterContainerTrafficEncryption": False}},
            {"NetworkConfig": {}},
            {},
        ],
        ids=["disabled", "missing-flag", "missing-network-config"],
    )
    def test_describe_data_quality_job_definition_unencrypted(self, config):
        def mock_unencrypted(self, operation_name, kwarg):
            if operation_name == "DescribeDataQualityJobDefinition":
                return {
                    "JobDefinitionName": test_data_quality_job,
                    "JobDefinitionArn": test_arn_data_quality_job,
                    **config,
                }
            return mock_make_api_call(self, operation_name, kwarg)

        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        with patch("botocore.client.BaseClient._make_api_call", new=mock_unencrypted):
            sagemaker = SageMaker(aws_provider)
            assert (
                sagemaker.data_quality_job_definitions[
                    0
                ].enable_inter_container_traffic_encryption
                is False
            )
            assert sagemaker.data_quality_job_definitions[0].detail_retrieved is True

    def test_describe_data_quality_job_definition_error(self):
        def mock_error(self, operation_name, kwarg):
            if operation_name == "DescribeDataQualityJobDefinition":
                raise botocore.exceptions.ClientError(
                    {
                        "Error": {
                            "Code": "AccessDeniedException",
                            "Message": "Access Denied",
                        }
                    },
                    "DescribeDataQualityJobDefinition",
                )
            return mock_make_api_call(self, operation_name, kwarg)

        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        with patch("botocore.client.BaseClient._make_api_call", new=mock_error):
            sagemaker = SageMaker(aws_provider)
            assert (
                sagemaker.data_quality_job_definitions[
                    0
                ].enable_inter_container_traffic_encryption
                is False
            )
            assert sagemaker.data_quality_job_definitions[0].detail_retrieved is False

    def test_list_data_quality_job_definitions_error(self):
        def mock_list_error(self, operation_name, kwarg):
            if operation_name == "ListDataQualityJobDefinitions":
                raise botocore.exceptions.ClientError(
                    {
                        "Error": {
                            "Code": "AccessDeniedException",
                            "Message": "Access Denied",
                        }
                    },
                    "ListDataQualityJobDefinitions",
                )
            return mock_make_api_call(self, operation_name, kwarg)

        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        with patch("botocore.client.BaseClient._make_api_call", new=mock_list_error):
            sagemaker = SageMaker(aws_provider)
            assert sagemaker.data_quality_job_definitions == []
            assert (
                sagemaker.data_quality_job_definitions_scan_errors.get(
                    AWS_REGION_EU_WEST_1
                )
                == "AccessDeniedException"
            )

    def test_list_data_quality_job_definitions_generic_error(self):
        def mock_generic_error(self, operation_name, kwarg):
            if operation_name == "ListDataQualityJobDefinitions":
                raise Exception("Generic error")
            return mock_make_api_call(self, operation_name, kwarg)

        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        with patch("botocore.client.BaseClient._make_api_call", new=mock_generic_error):
            sagemaker = SageMaker(aws_provider)
            assert sagemaker.data_quality_job_definitions == []
            assert (
                sagemaker.data_quality_job_definitions_scan_errors.get(
                    AWS_REGION_EU_WEST_1
                )
                == "Exception"
            )

    def test_list_data_quality_job_definitions_validation_error(self):
        def mock_validation_error(self, operation_name, kwarg):
            if operation_name == "ListDataQualityJobDefinitions":
                raise botocore.exceptions.ClientError(
                    {
                        "Error": {
                            "Code": "ValidationException",
                            "Message": "Validation Error",
                        }
                    },
                    "ListDataQualityJobDefinitions",
                )
            return mock_make_api_call(self, operation_name, kwarg)

        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        with patch(
            "botocore.client.BaseClient._make_api_call", new=mock_validation_error
        ):
            sagemaker = SageMaker(aws_provider)
            assert sagemaker.data_quality_job_definitions == []
            assert (
                sagemaker.data_quality_job_definitions_scan_errors.get(
                    AWS_REGION_EU_WEST_1
                )
                == "ValidationException"
            )

    def test_list_data_quality_job_definitions_multipage_partial_failure(self):
        def mock_multipage(self, operation_name, kwarg):
            if operation_name == "ListDataQualityJobDefinitions":
                if "NextToken" not in kwarg:
                    return {
                        "JobDefinitionSummaries": [
                            {
                                "MonitoringJobDefinitionName": "test-job-1",
                                "MonitoringJobDefinitionArn": (
                                    "arn:aws:sagemaker:eu-west-1:123456789012:"
                                    "data-quality-job-definition/test-job-1"
                                ),
                            }
                        ],
                        "NextToken": "page-2-token",
                    }
                raise botocore.exceptions.ClientError(
                    {
                        "Error": {
                            "Code": "InternalServerError",
                            "Message": "Page 2 failed",
                        }
                    },
                    "ListDataQualityJobDefinitions",
                )
            return mock_make_api_call(self, operation_name, kwarg)

        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        with patch("botocore.client.BaseClient._make_api_call", new=mock_multipage):
            sagemaker = SageMaker(aws_provider)
            assert sagemaker.data_quality_job_definitions == []
            assert (
                sagemaker.data_quality_job_definitions_scan_errors.get(
                    AWS_REGION_EU_WEST_1
                )
                == "InternalServerError"
            )

    def test_list_data_quality_job_definitions_failure_preserves_other_region(self):
        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        sagemaker = SageMaker(aws_provider)
        expected_inventory = [
            (test_data_quality_job, test_arn_data_quality_job, AWS_REGION_EU_WEST_1)
        ]
        assert [
            (job.name, job.arn, job.region)
            for job in sagemaker.data_quality_job_definitions
        ] == expected_inventory
        assert not sagemaker.data_quality_job_definitions_scan_errors

        regional_client = sagemaker.session.client(
            "sagemaker", region_name=AWS_REGION_US_EAST_1
        )
        regional_client.region = AWS_REGION_US_EAST_1
        partial_job_name = "partial-us-job"
        partial_job_arn = (
            f"arn:aws:sagemaker:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:"
            f"data-quality-job-definition/{partial_job_name}"
        )

        def mock_multipage_failure(self, operation_name, kwarg):
            if (
                operation_name == "ListDataQualityJobDefinitions"
                and self.meta.region_name == AWS_REGION_US_EAST_1
            ):
                if "NextToken" not in kwarg:
                    return mocked_api_response(
                        "sagemaker",
                        operation_name,
                        {
                            "JobDefinitionSummaries": [
                                {
                                    "MonitoringJobDefinitionName": partial_job_name,
                                    "MonitoringJobDefinitionArn": partial_job_arn,
                                    "CreationTime": datetime(
                                        2026, 1, 1, tzinfo=timezone.utc
                                    ),
                                    "EndpointName": "test-endpoint",
                                }
                            ],
                            "NextToken": "page-2-token",
                        },
                    )
                assert kwarg["NextToken"] == "page-2-token"
                raise botocore.exceptions.ClientError(
                    {
                        "Error": {
                            "Code": "InternalServerError",
                            "Message": "Page 2 failed",
                        }
                    },
                    operation_name,
                )
            return mock_make_api_call(self, operation_name, kwarg)

        # Collect the failing region after the successful one so a global clear
        # cannot be hidden by thread scheduling.
        with patch(
            "botocore.client.BaseClient._make_api_call", new=mock_multipage_failure
        ):
            sagemaker._list_data_quality_job_definitions(regional_client)

        assert [
            (job.name, job.arn, job.region)
            for job in sagemaker.data_quality_job_definitions
        ] == expected_inventory
        assert sagemaker.data_quality_job_definitions_scan_errors == {
            AWS_REGION_US_EAST_1: "InternalServerError"
        }

    def test_list_data_quality_job_definitions_multipage_success(self):
        job_names = ["test-job-1", "test-job-2"]
        job_arns = [
            f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:"
            f"data-quality-job-definition/{name}"
            for name in job_names
        ]
        tokens = []

        def mock_multipage(self, operation_name, kwarg):
            if operation_name == "ListDataQualityJobDefinitions":
                token = kwarg.get("NextToken")
                tokens.append(token)
                index = 0 if token is None else 1
                response = {
                    "JobDefinitionSummaries": [
                        {
                            "MonitoringJobDefinitionName": job_names[index],
                            "MonitoringJobDefinitionArn": job_arns[index],
                            "CreationTime": datetime(2026, 1, 1, tzinfo=timezone.utc),
                            "EndpointName": "test-endpoint",
                        }
                    ]
                }
                if token is None:
                    response["NextToken"] = "page-2-token"
                else:
                    assert token == "page-2-token"
                return mocked_api_response("sagemaker", operation_name, response)
            return mock_make_api_call(self, operation_name, kwarg)

        aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
        with patch("botocore.client.BaseClient._make_api_call", new=mock_multipage):
            sagemaker = SageMaker(aws_provider)

        assert tokens == [None, "page-2-token"]
        assert not sagemaker.data_quality_job_definitions_scan_errors
        assert len(sagemaker.data_quality_job_definitions) == 2
        assert {
            (job.name, job.arn, job.region)
            for job in sagemaker.data_quality_job_definitions
        } == {
            (name, arn, AWS_REGION_EU_WEST_1) for name, arn in zip(job_names, job_arns)
        }
