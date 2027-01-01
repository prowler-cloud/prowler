import base64
from datetime import datetime
from typing import ClassVar, Optional

from botocore.client import ClientError
from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.lib.scan_filters.scan_filters import is_resource_filtered
from prowler.providers.aws.lib.service.service import AWSService


class SageMaker(AWSService):
    def __init__(self, provider):
        # Call AWSService's __init__
        super().__init__(__class__.__name__, provider)
        self.sagemaker_notebook_instances = []
        self.sagemaker_models = []
        self.sagemaker_training_jobs = []
        self.sagemaker_processing_jobs = []
        self.processing_jobs_scanned_regions = set()
        self.sagemaker_domains = []
        self.endpoint_configs = {}
        self.sagemaker_model_registries = []
        self.sagemaker_monitoring_schedules = []
        self.feature_groups = {}

        # Retrieve resources concurrently
        self.__threading_call__(self._list_notebook_instances)
        self.__threading_call__(self._list_models)
        self.__threading_call__(self._list_training_jobs)
        self.__threading_call__(self._list_processing_jobs)
        self.__threading_call__(self._list_endpoint_configs)
        self.__threading_call__(self._list_domains)
        self.__threading_call__(self._list_model_package_groups)
        self.__threading_call__(self._list_monitoring_schedules)
        self.__threading_call__(self._list_feature_groups)

        # Describe resources concurrently
        self.__threading_call__(self._describe_model, self.sagemaker_models)
        self.__threading_call__(
            self._describe_notebook_instance, self.sagemaker_notebook_instances
        )
        # Runs after _describe_notebook_instance so lifecycle_config_name is set.
        self.__threading_call__(
            self._describe_notebook_instance_lifecycle_config,
            self.sagemaker_notebook_instances,
        )
        self.__threading_call__(
            self._describe_training_job, self.sagemaker_training_jobs
        )
        self.__threading_call__(
            self._describe_processing_job, self.sagemaker_processing_jobs
        )
        self.__threading_call__(
            self._describe_endpoint_config, list(self.endpoint_configs.values())
        )
        self.__threading_call__(self._describe_domain, self.sagemaker_domains)
        self.__threading_call__(
            self._describe_feature_group, list(self.feature_groups.values())
        )

        # List tags concurrently for each resource collection
        # This replaces the previous sequential sequential execution to improve performance
        self.__threading_call__(self._list_tags_for_resource, self.sagemaker_models)
        self.__threading_call__(
            self._list_tags_for_resource, self.sagemaker_notebook_instances
        )
        self.__threading_call__(
            self._list_tags_for_resource, self.sagemaker_training_jobs
        )
        self.__threading_call__(
            self._list_tags_for_resource, self.sagemaker_processing_jobs
        )
        self.__threading_call__(
            self._list_tags_for_resource, list(self.endpoint_configs.values())
        )
        self.__threading_call__(self._list_tags_for_resource, self.sagemaker_domains)
        self.__threading_call__(
            self._list_tags_for_resource, list(self.feature_groups.values())
        )

    def _list_notebook_instances(self, regional_client):
        logger.info("SageMaker - listing notebook instances...")
        try:
            list_notebook_instances_paginator = regional_client.get_paginator(
                "list_notebook_instances"
            )
            for page in list_notebook_instances_paginator.paginate():
                for notebook_instance in page["NotebookInstances"]:
                    if not self.audit_resources or (
                        is_resource_filtered(
                            notebook_instance["NotebookInstanceArn"],
                            self.audit_resources,
                        )
                    ):
                        self.sagemaker_notebook_instances.append(
                            NotebookInstance(
                                name=notebook_instance["NotebookInstanceName"],
                                region=regional_client.region,
                                arn=notebook_instance["NotebookInstanceArn"],
                            )
                        )
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_models(self, regional_client):
        logger.info("SageMaker - listing models...")
        try:
            list_models_paginator = regional_client.get_paginator("list_models")
            for page in list_models_paginator.paginate():
                for model in page["Models"]:
                    if not self.audit_resources or (
                        is_resource_filtered(model["ModelArn"], self.audit_resources)
                    ):
                        self.sagemaker_models.append(
                            Model(
                                name=model["ModelName"],
                                region=regional_client.region,
                                arn=model["ModelArn"],
                            )
                        )
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_training_jobs(self, regional_client):
        logger.info("SageMaker - listing training jobs...")
        try:
            list_training_jobs_paginator = regional_client.get_paginator(
                "list_training_jobs"
            )
            for page in list_training_jobs_paginator.paginate():
                for training_job in page["TrainingJobSummaries"]:
                    if not self.audit_resources or (
                        is_resource_filtered(
                            training_job["TrainingJobArn"], self.audit_resources
                        )
                    ):
                        self.sagemaker_training_jobs.append(
                            TrainingJob(
                                name=training_job["TrainingJobName"],
                                region=regional_client.region,
                                arn=training_job["TrainingJobArn"],
                            )
                        )
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_processing_jobs(self, regional_client):
        """List SageMaker processing jobs in a region.

        Populates ``self.sagemaker_processing_jobs`` with `ProcessingJob`
        entries and adds ``regional_client.region`` to
        ``self.processing_jobs_scanned_regions`` once pagination succeeds, so
        regions where ``ListProcessingJobs`` fails are skipped by checks that
        consume that set.

        Args:
            regional_client: Regional SageMaker boto3 client.
        """
        logger.info("SageMaker - listing processing jobs...")
        try:
            list_processing_jobs_paginator = regional_client.get_paginator(
                "list_processing_jobs"
            )
            for page in list_processing_jobs_paginator.paginate():
                for processing_job in page["ProcessingJobSummaries"]:
                    if not self.audit_resources or (
                        is_resource_filtered(
                            processing_job["ProcessingJobArn"], self.audit_resources
                        )
                    ):
                        self.sagemaker_processing_jobs.append(
                            ProcessingJob(
                                name=processing_job["ProcessingJobName"],
                                region=regional_client.region,
                                arn=processing_job["ProcessingJobArn"],
                            )
                        )
            self.processing_jobs_scanned_regions.add(regional_client.region)
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _describe_processing_job(self, processing_job):
        """Describe a SageMaker processing job and enrich its image metadata.

        Reads ``AppSpecification.ImageUri`` from ``DescribeProcessingJob`` and
        stores it on ``processing_job.image_uri``. Errors are logged and
        swallowed so a failure in one job does not abort the scan.

        Args:
            processing_job: ProcessingJob model to enrich in-place.
        """
        logger.info("SageMaker - describing processing job...")
        try:
            regional_client = self.regional_clients[processing_job.region]
            describe_processing_job = regional_client.describe_processing_job(
                ProcessingJobName=processing_job.name
            )
            app_spec = describe_processing_job.get("AppSpecification", {})
            processing_job.image_uri = app_spec.get("ImageUri")
        except Exception as error:
            logger.error(
                f"{processing_job.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _describe_notebook_instance(self, notebook_instance):
        """Read one notebook instance's settings into the inventory.

        Args:
            notebook_instance: The NotebookInstance to populate, identified by
                name and region.

        DirectInternetAccess and RootAccess are unrelated settings, and this
        method previously guarded on the presence of the first while reading
        the value of the second. Three consequences followed, all of them here
        rather than in the check that consumes this:

        - An instance with DirectInternetAccess Enabled and RootAccess Disabled
          was recorded as having no direct internet access, and reported PASS.
        - An instance with DirectInternetAccess Disabled and RootAccess Enabled
          was recorded as having it, and reported FAIL.
        - With RootAccess absent, subscripting it raised KeyError. The
          enclosing ``except Exception`` swallowed that, so the assignments
          below it never ran and ``kms_key_id`` and ``lifecycle_config_name``
          were left None for an instance that has them -- degrading checks that
          read those fields and never touch this one.

        The third is reachable rather than theoretical:
        DescribeNotebookInstanceOutput declares 23 members and carries no
        ``required`` key at all at the pinned botocore, so both fields are
        optional and a response with one and not the other is legal.

        DirectInternetAccess is therefore assigned in BOTH states. Setting only
        the True case would leave None meaning either Disabled or never-read,
        and the check has to tell those apart: it reports MANUAL for never-read
        rather than defaulting to PASS, which would assert compliance from an
        absent answer. Collapsing the two states here would take that
        distinction away from it.
        """
        logger.info("SageMaker - describing notebook instances...")
        try:
            regional_client = self.regional_clients[notebook_instance.region]
            try:
                describe_notebook_instance = regional_client.describe_notebook_instance(
                    NotebookInstanceName=notebook_instance.name
                )
            except ClientError as error:
                if error.response["Error"]["Code"] == "ValidationException":
                    logger.warning(
                        f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                    )
            if (
                "RootAccess" in describe_notebook_instance
                and describe_notebook_instance["RootAccess"] == "Enabled"
            ):
                notebook_instance.root_access = True
            if "SubnetId" in describe_notebook_instance:
                notebook_instance.subnet_id = describe_notebook_instance["SubnetId"]
            if "DirectInternetAccess" in describe_notebook_instance:
                # Assign both states, not just the enabled one. Left as None, "Disabled"
                # and "the field was never read" are the same value, and the check
                # defaults to PASS -- so an unreadable notebook instance reported clean.
                notebook_instance.direct_internet_access = (
                    describe_notebook_instance["DirectInternetAccess"] == "Enabled"
                )
            if "KmsKeyId" in describe_notebook_instance:
                notebook_instance.kms_key_id = describe_notebook_instance["KmsKeyId"]
            if "NotebookInstanceLifecycleConfigName" in describe_notebook_instance:
                notebook_instance.lifecycle_config_name = describe_notebook_instance[
                    "NotebookInstanceLifecycleConfigName"
                ]
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _describe_notebook_instance_lifecycle_config(self, notebook_instance):
        """Fetch and decode a notebook instance's lifecycle scripts.

        Reads the ``OnCreate`` and ``OnStart`` scripts from
        ``DescribeNotebookInstanceLifecycleConfig`` and stores the base64-decoded
        content on ``notebook_instance.lifecycle_scripts`` keyed by
        ``"<hook>[<index>]"``. Instances without a lifecycle configuration are
        skipped. Any describe or decode failure sets
        ``notebook_instance.lifecycle_scan_failed`` to True so the consuming
        check can report ``MANUAL`` instead of a false ``PASS``.

        Args:
            notebook_instance: NotebookInstance model to enrich in-place.
        """
        if not notebook_instance.lifecycle_config_name:
            return
        logger.info("SageMaker - describing notebook instance lifecycle config...")
        try:
            regional_client = self.regional_clients[notebook_instance.region]
            lifecycle_config = regional_client.describe_notebook_instance_lifecycle_config(
                NotebookInstanceLifecycleConfigName=notebook_instance.lifecycle_config_name
            )
        except Exception as error:
            notebook_instance.lifecycle_scan_failed = True
            logger.error(
                f"{notebook_instance.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            return

        scripts = {}
        for hook_name in ("OnCreate", "OnStart"):
            for script_index, script in enumerate(lifecycle_config.get(hook_name, [])):
                content_b64 = script.get("Content")
                if not content_b64:
                    continue
                try:
                    scripts[f"{hook_name}[{script_index}]"] = base64.b64decode(
                        content_b64
                    ).decode("utf-8", errors="ignore")
                except Exception as error:
                    notebook_instance.lifecycle_scan_failed = True
                    logger.error(
                        f"{notebook_instance.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                    )
        notebook_instance.lifecycle_scripts = scripts

    def _describe_model(self, model):
        logger.info("SageMaker - describing models...")
        try:
            regional_client = self.regional_clients[model.region]
            describe_model = regional_client.describe_model(ModelName=model.name)
            if "EnableNetworkIsolation" in describe_model:
                model.network_isolation = describe_model["EnableNetworkIsolation"]
            if (
                "VpcConfig" in describe_model
                and "Subnets" in describe_model["VpcConfig"]
            ):
                model.vpc_config_subnets = describe_model["VpcConfig"]["Subnets"]
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _describe_training_job(self, training_job):
        logger.info("SageMaker - describing training jobs...")
        try:
            regional_client = self.regional_clients[training_job.region]
            describe_training_job = regional_client.describe_training_job(
                TrainingJobName=training_job.name
            )
            if "EnableInterContainerTrafficEncryption" in describe_training_job:
                training_job.container_traffic_encryption = describe_training_job[
                    "EnableInterContainerTrafficEncryption"
                ]
            if (
                "ResourceConfig" in describe_training_job
                and "VolumeKmsKeyId" in describe_training_job["ResourceConfig"]
            ):
                training_job.volume_kms_key_id = describe_training_job[
                    "ResourceConfig"
                ]["VolumeKmsKeyId"]
            if "EnableNetworkIsolation" in describe_training_job:
                training_job.network_isolation = describe_training_job[
                    "EnableNetworkIsolation"
                ]
            if (
                "VpcConfig" in describe_training_job
                and "Subnets" in describe_training_job["VpcConfig"]
            ):
                training_job.vpc_config_subnets = describe_training_job["VpcConfig"][
                    "Subnets"
                ]
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_model_package_groups(self, regional_client):
        logger.info("SageMaker - listing model package groups...")
        registry_arn = self.get_unknown_arn(
            region=regional_client.region,
            resource_type="model-registry",
        )
        has_groups = False
        has_approved = False
        model_package_groups = []
        try:
            paginator = regional_client.get_paginator("list_model_package_groups")
            for page in paginator.paginate():
                for group in page["ModelPackageGroupSummaryList"]:
                    has_groups = True
                    model_package_group = ModelPackageGroup(
                        name=group["ModelPackageGroupName"],
                        arn=group["ModelPackageGroupArn"],
                        region=regional_client.region,
                    )
                    model_package_groups.append(model_package_group)
                    self._describe_latest_model_package(
                        regional_client, model_package_group
                    )
                    if model_package_group.latest_model_approval_status == "Approved":
                        has_approved = True
                    if not has_approved:
                        try:
                            approved_packages = regional_client.list_model_packages(
                                ModelPackageGroupName=model_package_group.name,
                                ModelApprovalStatus="Approved",
                                MaxResults=1,
                            ).get("ModelPackageSummaryList", [])
                            if approved_packages:
                                has_approved = True
                        except ClientError as pkg_error:
                            if pkg_error.response["Error"]["Code"] in (
                                "AccessDeniedException",
                                "UnrecognizedClientException",
                            ):
                                raise
                            logger.error(
                                f"{regional_client.region} -- {pkg_error.__class__.__name__}[{pkg_error.__traceback__.tb_lineno}]: {pkg_error}"
                            )
                        except Exception as pkg_error:
                            logger.error(
                                f"{regional_client.region} -- {pkg_error.__class__.__name__}[{pkg_error.__traceback__.tb_lineno}]: {pkg_error}"
                            )
        except ClientError as error:
            if error.response["Error"]["Code"] in (
                "AccessDeniedException",
                "UnrecognizedClientException",
            ):
                logger.warning(
                    f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )
                return
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        self.sagemaker_model_registries.append(
            ModelRegistry(
                name="SageMaker Model Registry",
                arn=registry_arn,
                region=regional_client.region,
                has_groups=has_groups,
                has_approved_packages=has_approved,
                model_package_groups=model_package_groups,
            )
        )

    def _describe_latest_model_package(self, regional_client, model_package_group):
        """Read the latest version and approval state of one model package group.

        The newest version is fetched with an explicit CreationTime descending
        sort and a page size of one, so a large group never truncates the
        answer. Approval details come from DescribeModelPackage. Any failure is
        recorded on the group instead of being raised, so the check can report
        MANUAL rather than a false PASS.

        Args:
            regional_client: Regional SageMaker boto3 client.
            model_package_group: ModelPackageGroup model to enrich in-place.
        """
        logger.info("SageMaker - describing latest model package...")
        try:
            latest_packages = regional_client.list_model_packages(
                ModelPackageGroupName=model_package_group.name,
                SortBy="CreationTime",
                SortOrder="Descending",
                MaxResults=1,
            ).get("ModelPackageSummaryList", [])
        except Exception as error:
            model_package_group.list_failed = True
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            return

        if not latest_packages:
            return

        latest = latest_packages[0]
        model_package_group.latest_model_package_name = latest.get("ModelPackageName")
        model_package_group.latest_model_package_arn = latest.get("ModelPackageArn")
        model_package_group.latest_model_package_version = latest.get(
            "ModelPackageVersion"
        )
        model_package_group.latest_model_approval_status = latest.get(
            "ModelApprovalStatus"
        )
        model_package_group.latest_model_creation_time = latest.get("CreationTime")

        package_identifier = latest.get("ModelPackageArn") or latest.get(
            "ModelPackageName"
        )
        if not package_identifier:
            return

        try:
            described_package = regional_client.describe_model_package(
                ModelPackageName=package_identifier
            )
        except Exception as error:
            model_package_group.describe_failed = True
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            return

        model_package_group.latest_model_approval_status = described_package.get(
            "ModelApprovalStatus",
            model_package_group.latest_model_approval_status,
        )
        model_package_group.latest_model_approval_description = described_package.get(
            "ApprovalDescription"
        )
        model_package_group.latest_model_creation_time = described_package.get(
            "CreationTime", model_package_group.latest_model_creation_time
        )
        model_package_group.latest_model_last_modified_time = described_package.get(
            "LastModifiedTime"
        )
        model_package_group.latest_model_created_by = described_package.get("CreatedBy")
        model_package_group.latest_model_last_modified_by = described_package.get(
            "LastModifiedBy"
        )

    def _list_tags_for_resource(self, resource):
        """
        Lists tags for a specific SageMaker resource.
        This method is designed to be called in parallel threads for each resource.
        """
        logger.info("SageMaker - List Tags...")
        try:
            regional_client = self.regional_clients[resource.region]
            response = regional_client.list_tags(ResourceArn=resource.arn)["Tags"]
            resource.tags = response
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_domains(self, regional_client):
        logger.info("SageMaker - listing domains...")
        try:
            list_domains_paginator = regional_client.get_paginator("list_domains")
            for page in list_domains_paginator.paginate():
                for domain in page["Domains"]:
                    if not self.audit_resources or (
                        is_resource_filtered(domain["DomainArn"], self.audit_resources)
                    ):
                        self.sagemaker_domains.append(
                            Domain(
                                domain_id=domain["DomainId"],
                                name=domain["DomainName"],
                                region=regional_client.region,
                                arn=domain["DomainArn"],
                            )
                        )
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _describe_domain(self, domain):
        logger.info("SageMaker - describing domain...")
        try:
            regional_client = self.regional_clients[domain.region]
            describe_domain = regional_client.describe_domain(DomainId=domain.domain_id)
            if "AuthMode" in describe_domain:
                domain.auth_mode = describe_domain["AuthMode"]
            domain.single_sign_on_managed_application_instance_id = describe_domain.get(
                "SingleSignOnManagedApplicationInstanceId"
            )
            domain.single_sign_on_application_arn = describe_domain.get(
                "SingleSignOnApplicationArn"
            )
        except Exception as error:
            logger.error(
                f"{domain.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_endpoint_configs(self, regional_client):
        logger.info("SageMaker - listing endpoint configs...")
        try:
            list_endpoint_config_paginator = regional_client.get_paginator(
                "list_endpoint_configs"
            )
            for page in list_endpoint_config_paginator.paginate():
                for endpoint_config in page["EndpointConfigs"]:
                    if not self.audit_resources or (
                        is_resource_filtered(
                            endpoint_config["EndpointConfigArn"], self.audit_resources
                        )
                    ):
                        self.endpoint_configs[endpoint_config["EndpointConfigArn"]] = (
                            EndpointConfig(
                                name=endpoint_config["EndpointConfigName"],
                                region=regional_client.region,
                                arn=endpoint_config["EndpointConfigArn"],
                            )
                        )
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _describe_endpoint_config(self, endpoint_config):
        logger.info("SageMaker - describing endpoint configs...")
        try:
            regional_client = self.regional_clients[endpoint_config.region]
            describe_endpoint_config = regional_client.describe_endpoint_config(
                EndpointConfigName=endpoint_config.name
            )
            production_variants = []
            for production_variant in describe_endpoint_config["ProductionVariants"]:
                production_variants.append(
                    ProductionVariant(
                        name=production_variant["VariantName"],
                        initial_instance_count=production_variant.get(
                            "InitialInstanceCount", 0
                        ),
                    )
                )
            endpoint_config.production_variants = production_variants
            if "KmsKeyId" in describe_endpoint_config:
                endpoint_config.kms_key_id = describe_endpoint_config["KmsKeyId"]
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_feature_groups(self, regional_client):
        logger.info("SageMaker - listing feature groups...")
        try:
            paginator = regional_client.get_paginator("list_feature_groups")
            for page in paginator.paginate():
                for feature_group in page["FeatureGroupSummaries"]:
                    if not self.audit_resources or (
                        is_resource_filtered(
                            feature_group["FeatureGroupArn"], self.audit_resources
                        )
                    ):
                        self.feature_groups[feature_group["FeatureGroupArn"]] = (
                            FeatureGroup(
                                name=feature_group["FeatureGroupName"],
                                region=regional_client.region,
                                arn=feature_group["FeatureGroupArn"],
                            )
                        )
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _describe_feature_group(self, feature_group):
        logger.info("SageMaker - describing feature groups...")
        try:
            regional_client = self.regional_clients[feature_group.region]
            describe_feature_group = regional_client.describe_feature_group(
                FeatureGroupName=feature_group.name
            )
            offline_store_config = describe_feature_group.get("OfflineStoreConfig")
            if offline_store_config:
                feature_group.offline_store_enabled = True
                feature_group.offline_store_kms_key_id = offline_store_config.get(
                    "S3StorageConfig", {}
                ).get("KmsKeyId")
            feature_group.describe_succeeded = True
        except Exception as error:
            logger.error(
                f"{feature_group.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_monitoring_schedules(self, regional_client):
        logger.info("SageMaker - listing monitoring schedules...")
        name = "SageMaker Monitoring Schedules"
        arn = self.get_unknown_arn(
            region=regional_client.region,
            resource_type="monitoring-schedule",
        )
        has_schedules = False
        is_scheduled = False
        try:
            paginator = regional_client.get_paginator("list_monitoring_schedules")
            for page in paginator.paginate():
                for schedule in page["MonitoringScheduleSummaries"]:
                    if not self.audit_resources or (
                        is_resource_filtered(
                            schedule["MonitoringScheduleArn"], self.audit_resources
                        )
                    ):
                        has_schedules = True
                        if schedule["MonitoringScheduleStatus"] == "Scheduled":
                            is_scheduled = True
                            name = schedule["MonitoringScheduleName"]
                            arn = schedule["MonitoringScheduleArn"]
                            break
                if is_scheduled:
                    break
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        self.sagemaker_monitoring_schedules.append(
            MonitoringSchedule(
                name=name,
                region=regional_client.region,
                arn=arn,
                has_schedules=has_schedules,
                is_scheduled=is_scheduled,
            )
        )


class NotebookInstance(BaseModel):
    name: str
    region: str
    arn: str
    root_access: bool = None
    subnet_id: str = None
    # None when DescribeNotebookInstance did not report the field: unknown, not disabled.
    direct_internet_access: Optional[bool] = None
    kms_key_id: str = None
    lifecycle_config_name: str = None
    # Decoded lifecycle scripts keyed by "<hook>[<index>]" (e.g. "OnStart[0]"),
    # populated by _describe_notebook_instance_lifecycle_config.
    sensitive_fields: ClassVar[tuple[str, ...]] = ("lifecycle_scripts",)
    lifecycle_scripts: dict = {}
    # True if the lifecycle configuration could not be fully described/decoded,
    # so the secrets check reports MANUAL instead of a false PASS.
    lifecycle_scan_failed: bool = False
    tags: Optional[list] = []


class Model(BaseModel):
    name: str
    region: str
    arn: str
    network_isolation: bool = None
    vpc_config_subnets: list[str] = []
    tags: Optional[list] = []


class TrainingJob(BaseModel):
    name: str
    region: str
    arn: str
    container_traffic_encryption: bool = None
    volume_kms_key_id: str = None
    network_isolation: bool = None
    vpc_config_subnets: list[str] = []
    tags: Optional[list] = []


class ProcessingJob(BaseModel):
    """Represents a SageMaker processing job.

    Attributes:
        name: Processing job name.
        region: AWS region where the job lives.
        arn: Processing job ARN.
        image_uri: Container image URI from `AppSpecification.ImageUri`,
            populated by `_describe_processing_job`.
        tags: Resource tags, populated by `_list_tags_for_resource`.
    """

    name: str
    region: str
    arn: str
    image_uri: Optional[str] = None
    tags: Optional[list] = []


class ProductionVariant(BaseModel):
    name: str
    initial_instance_count: int


class Domain(BaseModel):
    domain_id: str
    name: str
    region: str
    arn: str
    auth_mode: Optional[str] = None
    single_sign_on_managed_application_instance_id: Optional[str] = None
    single_sign_on_application_arn: Optional[str] = None
    tags: Optional[list] = []


class EndpointConfig(BaseModel):
    name: str
    region: str
    arn: str
    production_variants: list[ProductionVariant] = []
    kms_key_id: Optional[str] = None
    tags: Optional[list] = []


class FeatureGroup(BaseModel):
    name: str
    region: str
    arn: str
    describe_succeeded: bool = False
    offline_store_enabled: bool = False
    offline_store_kms_key_id: Optional[str] = None
    tags: Optional[list] = []


class ModelPackageGroup(BaseModel):
    """Latest model package version state of one SageMaker Model Package Group.

    Attributes:
        name: Model Package Group name.
        arn: Model Package Group ARN.
        region: AWS region of the group.
        latest_model_package_name: Name of the newest model package version.
        latest_model_package_arn: ARN of the newest model package version.
        latest_model_package_version: Version number of the newest package.
        latest_model_approval_status: Approval status of the newest version
            (Approved, Rejected or PendingManualApproval).
        latest_model_approval_description: Approval note recorded on the
            newest version, when one exists.
        latest_model_creation_time: Creation time of the newest version.
        latest_model_last_modified_time: Last modification time of the newest
            version, read from DescribeModelPackage.
        latest_model_created_by: Principal that registered the newest version.
        latest_model_last_modified_by: Principal that last modified it.
        list_failed: True when the package versions could not be listed.
        describe_failed: True when the newest version could not be described.
    """

    name: str
    arn: str
    region: str
    latest_model_package_name: Optional[str] = None
    latest_model_package_arn: Optional[str] = None
    latest_model_package_version: Optional[int] = None
    latest_model_approval_status: Optional[str] = None
    latest_model_approval_description: Optional[str] = None
    latest_model_creation_time: Optional[datetime] = None
    latest_model_last_modified_time: Optional[datetime] = None
    latest_model_created_by: Optional[str] = None
    latest_model_last_modified_by: Optional[str] = None
    list_failed: bool = False
    describe_failed: bool = False


class ModelRegistry(BaseModel):
    """Represents the SageMaker Model Registry state for a specific region."""

    name: str
    arn: str
    region: str
    has_groups: bool = False
    has_approved_packages: bool = False
    model_package_groups: list[ModelPackageGroup] = []


class MonitoringSchedule(BaseModel):
    name: str
    region: str
    arn: str
    has_schedules: bool = False
    is_scheduled: bool = False
