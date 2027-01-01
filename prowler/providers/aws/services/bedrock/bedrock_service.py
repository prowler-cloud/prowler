from collections import deque
from typing import Optional

from botocore.exceptions import ClientError
from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.lib.scan_filters.scan_filters import is_resource_filtered
from prowler.providers.aws.lib.service.service import AWSService


class Bedrock(AWSService):
    def __init__(self, provider):
        # Call AWSService's __init__
        super().__init__(__class__.__name__, provider)
        self.logging_configurations = {}
        self.guardrails = {}
        self.guardrails_scanned_regions = set()
        self.guardrails_scan_errors = {}
        self.model_invocation_jobs = {}
        self.model_invocation_jobs_scan_errors = {}
        self.custom_models = {}
        self.custom_models_scan_errors = {}
        self.imported_models = {}
        self.__threading_call__(self._get_model_invocation_logging_configuration)
        self.__threading_call__(self._list_guardrails)
        self.__threading_call__(self._get_guardrail, self.guardrails.values())
        self.__threading_call__(
            self._get_guardrail_published_version, self.guardrails.values()
        )
        self.__threading_call__(self._list_tags_for_resource, self.guardrails.values())
        self.__threading_call__(self._list_custom_models)
        self.__threading_call__(self._get_custom_model, self.custom_models.values())
        self.__threading_call__(self._list_imported_models)
        self.__threading_call__(self._get_imported_model, self.imported_models.values())
        self.__threading_call__(self._list_model_invocation_jobs)
        self.__threading_call__(
            self._get_model_invocation_job, self.model_invocation_jobs.values()
        )

    def _get_model_invocation_logging_arn_template(self, region):
        return (
            f"arn:{self.audited_partition}:bedrock:{region}:{self.audited_account}:model-invocation-logging"
            if region
            else f"arn:{self.audited_partition}:bedrock:{self.region}:{self.audited_account}:model-invocation-logging"
        )

    def _get_model_invocation_logging_configuration(self, regional_client):
        """Read the model invocation logging configuration for a region.

        An empty `loggingConfig` is how the API reports logging switched off, so it maps to
        `enabled=False` rather than to an absent entry. The four per-data-type delivery flags are
        stored as reported, including None: the API omits a flag it was never given, and None
        cannot be collapsed to False without asserting an exclusion that was never configured.
        """
        logger.info("Bedrock - Getting Model Invocation Logging Configuration...")
        try:
            logging_config = (
                regional_client.get_model_invocation_logging_configuration().get(
                    "loggingConfig", {}
                )
            )
            if logging_config:
                self.logging_configurations[regional_client.region] = (
                    LoggingConfiguration(
                        cloudwatch_log_group=logging_config.get(
                            "cloudWatchConfig", {}
                        ).get("logGroupName"),
                        s3_bucket=logging_config.get("s3Config", {}).get("bucketName"),
                        enabled=True,
                        text_data_delivery_enabled=logging_config.get(
                            "textDataDeliveryEnabled"
                        ),
                        image_data_delivery_enabled=logging_config.get(
                            "imageDataDeliveryEnabled"
                        ),
                        embedding_data_delivery_enabled=logging_config.get(
                            "embeddingDataDeliveryEnabled"
                        ),
                        video_data_delivery_enabled=logging_config.get(
                            "videoDataDeliveryEnabled"
                        ),
                    )
                )
            else:
                self.logging_configurations[regional_client.region] = (
                    LoggingConfiguration(enabled=False)
                )
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_model_invocation_jobs(self, regional_client):
        """List Bedrock model invocation jobs in a region."""
        logger.info("Bedrock - Listing Model Invocation Jobs...")
        page_listed = False
        try:
            paginator = regional_client.get_paginator("list_model_invocation_jobs")
            for page in paginator.paginate():
                page_listed = True
                for job in page.get("invocationJobSummaries", []):
                    job_arn = job.get("jobArn", "")
                    if job_arn and (
                        not self.audit_resources
                        or is_resource_filtered(job_arn, self.audit_resources)
                    ):
                        self.model_invocation_jobs[job_arn] = ModelInvocationJob(
                            name=job.get("jobName", ""),
                            arn=job_arn,
                            region=regional_client.region,
                        )
        except ClientError as error:
            code = error.response["Error"].get("Code", error.__class__.__name__)
            # ValidationException on the first call means Bedrock is unavailable
            # in the region: a definite "no jobs". Once a page has been listed,
            # the inventory is incomplete and must become a MANUAL finding.
            if code != "ValidationException" or page_listed:
                self.model_invocation_jobs_scan_errors[regional_client.region] = code
            logger.error(
                f"{regional_client.region} -- "
                f"{error.__class__.__name__}"
                f"[{error.__traceback__.tb_lineno}]: {error}"
            )
        except Exception as error:
            self.model_invocation_jobs_scan_errors[regional_client.region] = (
                error.__class__.__name__
            )
            logger.error(
                f"{regional_client.region} -- "
                f"{error.__class__.__name__}"
                f"[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_model_invocation_job(self, job):
        """Fetch S3 output encryption for a model invocation job."""
        logger.info("Bedrock - Getting Model Invocation Job...")
        try:
            job_info = self.regional_clients[job.region].get_model_invocation_job(
                jobIdentifier=job.arn
            )
            job.s3_encryption_key_id = (
                job_info.get("outputDataConfig", {})
                .get("s3OutputDataConfig", {})
                .get("s3EncryptionKeyId")
            )
            job.detail_retrieved = True
        except Exception as error:
            logger.error(
                f"{job.region} -- "
                f"{error.__class__.__name__}"
                f"[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_guardrails(self, regional_client):
        """List the guardrails in a region."""
        logger.info("Bedrock - Listing Guardrails...")
        try:
            paginator = regional_client.get_paginator("list_guardrails")
            for page in paginator.paginate():
                for guardrail in page.get("guardrails", []):
                    if not self.audit_resources or (
                        is_resource_filtered(guardrail["arn"], self.audit_resources)
                    ):
                        self.guardrails[guardrail["arn"]] = Guardrail(
                            id=guardrail["id"],
                            name=guardrail["name"],
                            arn=guardrail["arn"],
                            region=regional_client.region,
                            version=guardrail.get("version"),
                        )
            self.guardrails_scanned_regions.add(regional_client.region)
        except ClientError as error:
            code = error.response["Error"].get("Code", error.__class__.__name__)
            # ValidationException means Bedrock is unavailable in the region:
            # a definite "no guardrails", so it must not become a MANUAL finding.
            if code != "ValidationException":
                self.guardrails_scan_errors[regional_client.region] = code
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        except Exception as error:
            self.guardrails_scan_errors[regional_client.region] = (
                error.__class__.__name__
            )
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_guardrail(self, guardrail):
        """Read one guardrail's policies and flatten its sensitive-information entries.

        `piiEntities` and `regexes` are flattened into a single list because both carry the same
        action/outputAction/outputEnabled triple and both leak the same way; the entry name keeps
        the kind visible in findings. Each field is stored as reported, so an action the API did
        not return stays None instead of becoming a verdict.

        `detail_retrieved` is set only on the success path. A guardrail whose configuration could
        not be read therefore carries no filter claims at all, and `detail_error` names the API
        error code so a check can report the cause rather than a compliant-looking default.
        """
        logger.info("Bedrock - Getting Guardrail...")
        try:
            guardrail_info = self.regional_clients[guardrail.region].get_guardrail(
                guardrailIdentifier=guardrail.id
            )
            guardrail.sensitive_information_filter = (
                "sensitiveInformationPolicy" in guardrail_info
            )
            for filter in guardrail_info.get("contentPolicy", {}).get("filters", []):
                if filter.get("type") == "PROMPT_ATTACK":
                    guardrail.prompt_attack_filter_strength = filter.get(
                        "inputStrength", "NONE"
                    )
            guardrail.content_filters = [
                ContentFilter(
                    type=f.get("type"),
                    input_strength=f.get("inputStrength"),
                    output_strength=f.get("outputStrength"),
                    input_action=f.get("inputAction"),
                    output_action=f.get("outputAction"),
                    input_enabled=f.get("inputEnabled"),
                    output_enabled=f.get("outputEnabled"),
                )
                for f in guardrail_info.get("contentPolicy", {}).get("filters", [])
            ]
            guardrail.version = guardrail_info.get("version")
            blocked_input_messaging = guardrail_info.get("blockedInputMessaging")
            blocked_outputs_messaging = guardrail_info.get("blockedOutputsMessaging")
            guardrail.has_blocked_input_messaging = bool(
                (blocked_input_messaging or "").strip()
            )
            guardrail.has_blocked_outputs_messaging = bool(
                (blocked_outputs_messaging or "").strip()
            )
            # Absent from the response when no grounding policy is configured.
            guardrail.contextual_grounding_filters = [
                ContextualGroundingFilter(
                    type=filter.get("type"),
                    threshold=filter.get("threshold"),
                    action=filter.get("action"),
                    enabled=filter.get("enabled"),
                )
                for filter in guardrail_info.get("contextualGroundingPolicy", {}).get(
                    "filters", []
                )
            ]
            sensitive_information_policy = guardrail_info.get(
                "sensitiveInformationPolicy", {}
            )
            for entity in sensitive_information_policy.get("piiEntities", []):
                guardrail.sensitive_information_entries.append(
                    SensitiveInformationEntry(
                        name=f"PII entity {entity.get('type', 'unknown')}",
                        action=entity.get("action"),
                        output_action=entity.get("outputAction"),
                        output_enabled=entity.get("outputEnabled"),
                    )
                )
            for regex in sensitive_information_policy.get("regexes", []):
                guardrail.sensitive_information_entries.append(
                    SensitiveInformationEntry(
                        name=f"regex {regex.get('name', 'unknown')}",
                        action=regex.get("action"),
                        output_action=regex.get("outputAction"),
                        output_enabled=regex.get("outputEnabled"),
                    )
                )
            guardrail.detail_retrieved = True
        except ClientError as error:
            guardrail.detail_error = error.response["Error"].get(
                "Code", error.__class__.__name__
            )
            logger.error(
                f"{guardrail.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        except Exception as error:
            guardrail.detail_error = error.__class__.__name__
            logger.error(
                f"{guardrail.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_guardrail_published_version(self, guardrail):
        """Fetch the highest published numbered version of a guardrail without altering DRAFT fields.

        Unqualified `ListGuardrails` returns only the working `DRAFT` entry, and `GetGuardrail`
        without `guardrailVersion` returns `DRAFT`. Existing Bedrock checks rely on that shared
        `DRAFT` inventory, so published-version policy data is stored on separate `published_*`
        attributes populated via `ListGuardrails(guardrailIdentifier=<arn>)`.
        """
        logger.info("Bedrock - Getting Guardrail Published Version...")
        client = self.regional_clients[guardrail.region]
        try:
            paginator = client.get_paginator("list_guardrails")
            numbered_versions = []
            for page in paginator.paginate(guardrailIdentifier=guardrail.arn):
                for entry in page.get("guardrails", []):
                    version = entry.get("version")
                    if isinstance(version, str) and version.isdigit():
                        numbered_versions.append(version)

            if not numbered_versions:
                guardrail.published_version = None
                guardrail.published_detail_retrieved = False
                guardrail.published_detail_error = None
                return

            highest_version = max(numbered_versions, key=int)
            guardrail_info = client.get_guardrail(
                guardrailIdentifier=guardrail.arn,
                guardrailVersion=highest_version,
            )
            guardrail.published_version = (
                guardrail_info.get("version") or highest_version
            )
            guardrail.published_content_filters = [
                ContentFilter(
                    type=f.get("type"),
                    input_strength=f.get("inputStrength"),
                    output_strength=f.get("outputStrength"),
                    input_action=f.get("inputAction"),
                    output_action=f.get("outputAction"),
                    input_enabled=f.get("inputEnabled"),
                    output_enabled=f.get("outputEnabled"),
                )
                for f in guardrail_info.get("contentPolicy", {}).get("filters", [])
            ]
            blocked_input_messaging = guardrail_info.get("blockedInputMessaging")
            blocked_outputs_messaging = guardrail_info.get("blockedOutputsMessaging")
            guardrail.published_has_blocked_input_messaging = bool(
                (blocked_input_messaging or "").strip()
            )
            guardrail.published_has_blocked_outputs_messaging = bool(
                (blocked_outputs_messaging or "").strip()
            )
            guardrail.published_detail_retrieved = True
            guardrail.published_detail_error = None
        except ClientError as error:
            guardrail.published_detail_error = error.response["Error"].get(
                "Code", error.__class__.__name__
            )
            guardrail.published_detail_retrieved = False
            logger.error(
                f"{guardrail.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        except Exception as error:
            guardrail.published_detail_error = error.__class__.__name__
            guardrail.published_detail_retrieved = False
            logger.error(
                f"{guardrail.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_tags_for_resource(self, guardrail):
        logger.info("Bedrock - Listing Tags for Resource...")
        try:
            guardrail.tags = (
                self.regional_clients[guardrail.region]
                .list_tags_for_resource(resourceARN=guardrail.arn)
                .get("tags", [])
            )
        except Exception as error:
            logger.error(
                f"{guardrail.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_custom_models(self, regional_client):
        """List the customized models owned by the audited account.

        isOwned=True is required: without it the response also carries models
        shared into this account through Resource Access Manager, whose KMS key
        the audited account does not own and cannot set, so auditing them
        produces a finding nobody here can remediate.
        """
        logger.info("Bedrock - Listing Custom Models...")
        try:
            paginator = regional_client.get_paginator("list_custom_models")
            for page in paginator.paginate(isOwned=True):
                for model in page.get("modelSummaries", []):
                    model_arn = model.get("modelArn", "")
                    if model_arn and (
                        not self.audit_resources
                        or is_resource_filtered(model_arn, self.audit_resources)
                    ):
                        self.custom_models[model_arn] = CustomModel(
                            name=model.get("modelName", ""),
                            arn=model_arn,
                            region=regional_client.region,
                        )
        except ClientError as error:
            code = error.response["Error"].get("Code", error.__class__.__name__)
            # ValidationException means Bedrock is unavailable in the region:
            # a definite "no models", so it must not become a MANUAL finding.
            if code != "ValidationException":
                self.custom_models_scan_errors[regional_client.region] = code
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        except Exception as error:
            self.custom_models_scan_errors[regional_client.region] = (
                error.__class__.__name__
            )
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_custom_model(self, model):
        """Fetch the KMS key a custom model's weights are encrypted with.

        list_custom_models summaries do not carry modelKmsKeyArn, so a
        per-model GetCustomModel call is required.
        """
        logger.info("Bedrock - Getting Custom Model...")
        try:
            model_info = self.regional_clients[model.region].get_custom_model(
                modelIdentifier=model.arn
            )
            model.kms_key_arn = model_info.get("modelKmsKeyArn")
            model.detail_retrieved = True
        except Exception as error:
            logger.error(
                f"{model.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_imported_models(self, regional_client):
        """List models imported into the audited account."""
        logger.info("Bedrock - Listing Imported Models...")
        try:
            paginator = regional_client.get_paginator("list_imported_models")
            for page in paginator.paginate():
                for model in page.get("modelSummaries", []):
                    model_arn = model.get("modelArn", "")
                    if model_arn and (
                        not self.audit_resources
                        or is_resource_filtered(model_arn, self.audit_resources)
                    ):
                        self.imported_models[model_arn] = ImportedModel(
                            name=model.get("modelName", ""),
                            arn=model_arn,
                            region=regional_client.region,
                        )
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_imported_model(self, model):
        """Fetch the KMS key used to encrypt an imported model at rest."""
        logger.info("Bedrock - Getting Imported Model...")
        try:
            model_info = self.regional_clients[model.region].get_imported_model(
                modelIdentifier=model.arn
            )
            model.kms_key_arn = model_info.get("modelKmsKeyArn")
            model.detail_retrieved = True
        except Exception as error:
            logger.error(
                f"{model.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )


class LoggingConfiguration(BaseModel):
    enabled: bool = False
    cloudwatch_log_group: Optional[str] = None
    s3_bucket: Optional[str] = None
    # GetModelInvocationLoggingConfiguration reports which data types are actually delivered.
    # A configuration can name a destination while excluding the prompt and response bodies, so
    # the destination alone does not establish that invocation content is captured. None means
    # the API did not report the flag, which is not the same as False.
    text_data_delivery_enabled: Optional[bool] = None
    image_data_delivery_enabled: Optional[bool] = None
    embedding_data_delivery_enabled: Optional[bool] = None
    video_data_delivery_enabled: Optional[bool] = None


class SensitiveInformationEntry(BaseModel):
    """One entry of a guardrail sensitive-information policy: a PII entity or a custom regex.

    GetGuardrail always reports `action` (the API marks it required) and omits the per-path
    `outputAction` / `outputEnabled` unless they were configured explicitly, in which case
    `action` governs both the input and the output path. None therefore means the API did not
    report the per-path setting, which is not the same as False or NONE.
    """

    name: str
    action: Optional[str] = None
    output_action: Optional[str] = None
    output_enabled: Optional[bool] = None


class ContentFilter(BaseModel):
    """One filter of a guardrail's contentPolicy."""

    type: Optional[str] = None
    input_strength: Optional[str] = None
    output_strength: Optional[str] = None
    input_action: Optional[str] = None
    output_action: Optional[str] = None
    input_enabled: Optional[bool] = None
    output_enabled: Optional[bool] = None


class ContextualGroundingFilter(BaseModel):
    """One filter of a guardrail's contextualGroundingPolicy.

    type and threshold are required by the API; enabled and action are optional
    and have no documented default, so an absent value means unknown.
    """

    type: Optional[str] = None
    threshold: Optional[float] = None
    action: Optional[str] = None
    enabled: Optional[bool] = None


class Guardrail(BaseModel):
    id: str
    name: str
    arn: str
    region: str
    tags: Optional[list] = []
    sensitive_information_filter: bool = False
    prompt_attack_filter_strength: Optional[str] = None
    content_filters: list[ContentFilter] = []
    version: Optional[str] = None
    has_blocked_input_messaging: Optional[bool] = None
    has_blocked_outputs_messaging: Optional[bool] = None
    contextual_grounding_filters: list[ContextualGroundingFilter] = []
    # False when GetGuardrail failed: absent policy is unknown, not unset.
    detail_retrieved: bool = False
    detail_error: Optional[str] = None
    sensitive_information_entries: list[SensitiveInformationEntry] = []
    # Separate snapshot for the highest published numbered version so existing
    # checks reading the shared DRAFT fields keep their original contract.
    published_version: Optional[str] = None
    published_content_filters: list[ContentFilter] = []
    published_has_blocked_input_messaging: Optional[bool] = None
    published_has_blocked_outputs_messaging: Optional[bool] = None
    published_detail_retrieved: bool = False
    published_detail_error: Optional[str] = None


class CustomModel(BaseModel):
    """Model representing a Bedrock customized (fine-tuned) model."""

    name: str
    arn: str
    region: str
    kms_key_arn: Optional[str] = None
    # False when GetCustomModel failed: absent key is unknown, not unset.
    detail_retrieved: bool = False


class ImportedModel(BaseModel):
    """Model representing a model imported into Amazon Bedrock."""

    name: str
    arn: str
    region: str
    kms_key_arn: Optional[str] = None
    # False when GetImportedModel failed: absent key is unknown, so no finding.
    detail_retrieved: bool = False


class ModelInvocationJob(BaseModel):
    """Model representing a Bedrock model invocation job."""

    name: str
    arn: str
    region: str
    s3_encryption_key_id: Optional[str] = None
    detail_retrieved: bool = False


class BedrockAgent(AWSService):
    """Bedrock Agent service class for managing agents and prompts."""

    def __init__(self, provider):
        """Initialize the BedrockAgent service."""
        # Call AWSService's __init__
        super().__init__("bedrock-agent", provider)
        self.agents = {}
        # Every agent in the account, including those --resource-arn excluded. A check whose verdict
        # for one agent depends on another (role sharing) cannot read self.agents: the agent that
        # proves the sharing may be the one the operator filtered out. Same shape as
        # cloudwatch_service's all_log_groups/log_groups pair -- one object, two dicts.
        self.all_agents = {}
        self.prompts = {}
        self.knowledge_bases = {}
        self.data_sources = {}
        self.knowledge_bases_scan_errors = {}
        self.agents_scan_errors = {}
        self.flows = {}
        self.prompt_scanned_regions: set = set()
        self.__threading_call__(self._list_agents)
        # Detail collection runs over the COMPLETE inventory: an out-of-scope agent's role still
        # determines whether an in-scope agent's role is shared.
        self.__threading_call__(self._get_agent, self.all_agents.values())
        self.__threading_call__(self._get_agent_version_roles, self.all_agents.values())
        self.__threading_call__(self._list_prompts)
        self.__threading_call__(self._get_prompt, self.prompts.values())
        self.__threading_call__(self._list_flows)
        self.__threading_call__(self._get_flow, self.flows.values())
        self.__threading_call__(self._list_tags_for_resource, self.agents.values())
        self.__threading_call__(self._list_tags_for_resource, self.flows.values())
        self.__threading_call__(self._list_knowledge_bases)
        self.__threading_call__(self._list_data_sources, self.knowledge_bases.values())
        self.__threading_call__(self._get_data_source, self.data_sources.values())

    def _list_agents(self, regional_client):
        logger.info("Bedrock Agent - Listing Agents...")
        try:
            paginator = regional_client.get_paginator("list_agents")
            for page in paginator.paginate():
                for agent in page.get("agentSummaries", []):
                    agent_arn = f"arn:{self.audited_partition}:bedrock:{regional_client.region}:{self.audited_account}:agent/{agent['agentId']}"
                    agent_object = Agent(
                        id=agent["agentId"],
                        name=agent["agentName"],
                        arn=agent_arn,
                        guardrail_id=agent.get("guardrailConfiguration", {}).get(
                            "guardrailIdentifier"
                        ),
                        region=regional_client.region,
                    )
                    self.all_agents[agent_arn] = agent_object
                    if not self.audit_resources or (
                        is_resource_filtered(agent_arn, self.audit_resources)
                    ):
                        self.agents[agent_arn] = agent_object
        except ClientError as error:
            code = error.response["Error"].get("Code", error.__class__.__name__)
            # ValidationException means Bedrock Agent is unavailable in the
            # region: a definite "no agents", so it must not become MANUAL.
            if code != "ValidationException":
                self.agents_scan_errors[regional_client.region] = code
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        except Exception as error:
            self.agents_scan_errors[regional_client.region] = error.__class__.__name__
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_agent(self, agent):
        """Fetch full agent details to capture the execution role ARN.

        list_agents only returns summaries (no agentResourceRoleArn), so we
        need a per-agent GetAgent call. Stored on the Agent model for use by
        checks like bedrock_agent_role_least_privilege.
        """
        logger.info("Bedrock Agent - Getting Agent...")
        try:
            agent_info = self.regional_clients[agent.region].get_agent(agentId=agent.id)
            agent.role_arn = agent_info.get("agent", {}).get("agentResourceRoleArn")
            agent.detail_retrieved = True
        except Exception as error:
            logger.error(
                f"{agent.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    # PREPARED is the only status AWS documents as ready to invoke. CREATING and
    # UPDATING are in-flight, so their routed versions are unknown rather than
    # definitely active or inactive.
    TRANSITIONAL_ALIAS_STATUSES = {"CREATING", "UPDATING"}

    @staticmethod
    def _is_alias_active(alias: dict) -> bool:
        """Can this alias actually invoke the version it routes to?

        Args:
            alias: One agentAliasSummaries entry from ListAgentAliases.

        Returns:
            True only when the alias is prepared and does not reject invocations.
        """
        if alias.get("aliasInvocationState") == "REJECT_INVOCATIONS":
            return False
        return alias.get("agentAliasStatus") == "PREPARED"

    def _get_agent_version_roles(self, agent):
        """Fetch the execution role of every agent version an ACTIVE alias routes to.

        GetAgent returns only the working draft. An agent version is an
        immutable snapshot that keeps the role it was cut with, and an alias
        routes invocations at a specific version, so a deployed version can
        still hold a role the draft no longer has. Only versions an active alias
        routes to are fetched: a version nothing can invoke is not live
        exposure, so reporting on it would be a false FAIL.
        """
        logger.info("Bedrock Agent - Getting Agent Version Roles...")
        try:
            client = self.regional_clients[agent.region]
            paginator = client.get_paginator("list_agent_aliases")
            routed_versions = set()
            inventory_complete = True
            for page in paginator.paginate(agentId=agent.id):
                for alias in page.get("agentAliasSummaries", []):
                    if (
                        alias.get("agentAliasStatus")
                        in self.TRANSITIONAL_ALIAS_STATUSES
                    ):
                        inventory_complete = False
                        continue
                    if not self._is_alias_active(alias):
                        continue
                    for route in alias.get("routingConfiguration", []):
                        version = route.get("agentVersion")
                        # agentVersion is an optional member of the routing
                        # configuration, and DRAFT routes at the working draft
                        # whose role GetAgent already captured.
                        if version and version != "DRAFT":
                            routed_versions.add(version)

            for version in sorted(routed_versions):
                version_info = client.get_agent_version(
                    agentId=agent.id, agentVersion=version
                )
                agent.version_role_arns[version] = version_info.get(
                    "agentVersion", {}
                ).get("agentResourceRoleArn")
            agent.versions_listed = inventory_complete
        except ClientError as error:
            agent.versions_error = error.response["Error"].get(
                "Code", error.__class__.__name__
            )
            logger.error(
                f"{agent.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        except Exception as error:
            agent.versions_error = error.__class__.__name__
            logger.error(
                f"{agent.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_prompts(self, regional_client):
        """List all prompts in a region."""
        logger.info("Bedrock Agent - Listing Prompts...")
        try:
            paginator = regional_client.get_paginator("list_prompts")
            for page in paginator.paginate():
                for prompt in page.get("promptSummaries", []):
                    prompt_arn = prompt.get("arn", "")
                    if not self.audit_resources or (
                        is_resource_filtered(prompt_arn, self.audit_resources)
                    ):
                        self.prompts[prompt_arn] = Prompt(
                            id=prompt.get("id", ""),
                            name=prompt.get("name", ""),
                            arn=prompt_arn,
                            region=regional_client.region,
                        )
            self.prompt_scanned_regions.add(regional_client.region)
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_prompt(self, prompt):
        """Get detailed prompt information including encryption configuration."""
        logger.info("Bedrock Agent - Getting Prompt...")
        try:
            prompt_info = self.regional_clients[prompt.region].get_prompt(
                promptIdentifier=prompt.id
            )
            prompt.customer_encryption_key_arn = prompt_info.get(
                "customerEncryptionKeyArn"
            )
        except Exception as error:
            logger.error(
                f"{prompt.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_knowledge_bases(self, regional_client):
        """List the knowledge bases in a region."""
        logger.info("Bedrock Agent - Listing Knowledge Bases...")
        try:
            paginator = regional_client.get_paginator("list_knowledge_bases")
            for page in paginator.paginate():
                for knowledge_base in page.get("knowledgeBaseSummaries", []):
                    knowledge_base_id = knowledge_base.get("knowledgeBaseId", "")
                    if not knowledge_base_id:
                        continue
                    knowledge_base_arn = f"arn:{self.audited_partition}:bedrock:{regional_client.region}:{self.audited_account}:knowledge-base/{knowledge_base_id}"
                    if not self.audit_resources or is_resource_filtered(
                        knowledge_base_arn, self.audit_resources
                    ):
                        self.knowledge_bases[knowledge_base_arn] = KnowledgeBase(
                            id=knowledge_base_id,
                            name=knowledge_base.get("name", ""),
                            arn=knowledge_base_arn,
                            region=regional_client.region,
                        )
        except ClientError as error:
            code = error.response["Error"].get("Code", error.__class__.__name__)
            # ValidationException means Bedrock Agent is unavailable in the
            # region: a definite "none", so it must not become a MANUAL finding.
            if code != "ValidationException":
                self.knowledge_bases_scan_errors[regional_client.region] = code
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        except Exception as error:
            self.knowledge_bases_scan_errors[regional_client.region] = (
                error.__class__.__name__
            )
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_data_sources(self, knowledge_base):
        """List the data sources attached to one knowledge base.

        A failure is recorded on the knowledge base itself: findings are per data
        source, so an unlisted knowledge base would otherwise vanish from the report.
        """
        logger.info("Bedrock Agent - Listing Data Sources...")
        try:
            paginator = self.regional_clients[knowledge_base.region].get_paginator(
                "list_data_sources"
            )
            for page in paginator.paginate(knowledgeBaseId=knowledge_base.id):
                for data_source in page.get("dataSourceSummaries", []):
                    data_source_id = data_source.get("dataSourceId", "")
                    if not data_source_id:
                        continue
                    data_source_arn = (
                        f"{knowledge_base.arn}/data-source/{data_source_id}"
                    )
                    # No filter here: the parent knowledge base was already
                    # filtered on its own ARN, and this ARN is synthetic because
                    # AWS exposes none for a data source, so it could never match
                    # a user-supplied --resource-arn and would silently drop every
                    # data source of an in-scope knowledge base.
                    self.data_sources[data_source_arn] = KnowledgeBaseDataSource(
                        id=data_source_id,
                        name=data_source.get("name", ""),
                        arn=data_source_arn,
                        region=knowledge_base.region,
                        knowledge_base_id=knowledge_base.id,
                        knowledge_base_name=knowledge_base.name,
                    )
            knowledge_base.data_sources_listed = True
        except ClientError as error:
            knowledge_base.data_sources_error = error.response["Error"].get(
                "Code", error.__class__.__name__
            )
            logger.error(
                f"{knowledge_base.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        except Exception as error:
            knowledge_base.data_sources_error = error.__class__.__name__
            logger.error(
                f"{knowledge_base.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_flows(self, regional_client):
        """List Bedrock Flows in a region."""
        logger.info("Bedrock Agent - Listing Flows...")
        try:
            paginator = regional_client.get_paginator("list_flows")
            for page in paginator.paginate():
                for flow in page.get("flowSummaries", []):
                    flow_id = flow.get("id")
                    if not flow_id:
                        continue
                    flow_arn = flow.get("arn") or (
                        f"arn:{self.audited_partition}:bedrock:{regional_client.region}:{self.audited_account}:flow/{flow_id}"
                    )
                    if not self.audit_resources or is_resource_filtered(
                        flow_arn, self.audit_resources
                    ):
                        self.flows[flow_arn] = Flow(
                            id=flow_id,
                            name=flow.get("name", ""),
                            arn=flow_arn,
                            region=regional_client.region,
                        )
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_flow(self, flow):
        """Fetch a flow definition and retain node-level guardrail configuration.

        ListFlows summaries do not carry node configuration, so a per-flow
        GetFlow call is required. A missing definition is unknown, not an empty
        (compliant) graph.
        """
        logger.info("Bedrock Agent - Getting Flow...")
        try:
            flow_info = self.regional_clients[flow.region].get_flow(
                flowIdentifier=flow.id
            )
            definition = flow_info.get("definition")
            if definition is None:
                return
            nodes = []
            # Loop nodes carry their own nested definition, so walk those too.
            pending_nodes = deque(definition.get("nodes", []))
            while pending_nodes:
                node = pending_nodes.popleft()
                if node.get("type") == "Loop":
                    loop = (node.get("configuration") or {}).get("loop") or {}
                    loop_definition = loop.get("definition") or {}
                    pending_nodes.extend(loop_definition.get("nodes", []))
                parsed = self._flow_node_from_definition(node)
                if parsed:
                    nodes.append(parsed)
            # Commit only after every node parsed, so a partial read yields no finding.
            flow.nodes = nodes
            flow.definition_available = True
        except Exception as error:
            logger.error(
                f"{flow.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    @staticmethod
    def _flow_node_from_definition(node: dict) -> Optional["FlowNode"]:
        """Return an applicable Prompt or generating KnowledgeBase node, else None.

        Prompt nodes always generate model output. KnowledgeBase nodes can attach
        a guardrail only when they generate responses (RetrieveAndGenerate, which
        requires modelId). Retrieve-only KnowledgeBase nodes are not applicable.
        """
        node_type = node.get("type", "")
        node_name = node.get("name", "")
        config = node.get("configuration") or {}
        if node_type == "Prompt":
            guardrail = (config.get("prompt") or {}).get("guardrailConfiguration") or {}
            return FlowNode(
                name=node_name,
                type=node_type,
                guardrail_id=guardrail.get("guardrailIdentifier") or None,
                applicable=True,
            )
        if node_type == "KnowledgeBase":
            knowledge_base = config.get("knowledgeBase") or {}
            guardrail = knowledge_base.get("guardrailConfiguration") or {}
            guardrail_id = guardrail.get("guardrailIdentifier") or None
            if knowledge_base.get("modelId") or guardrail_id:
                return FlowNode(
                    name=node_name,
                    type=node_type,
                    guardrail_id=guardrail_id,
                    applicable=True,
                )
        return None

    def _get_data_source(self, data_source):
        """Fetch the KMS key a data source's transient storage is encrypted with."""
        logger.info("Bedrock Agent - Getting Data Source...")
        try:
            # GetDataSource nests everything under a top-level dataSource object.
            data_source_info = (
                self.regional_clients[data_source.region]
                .get_data_source(
                    knowledgeBaseId=data_source.knowledge_base_id,
                    dataSourceId=data_source.id,
                )
                .get("dataSource", {})
            )
            data_source.kms_key_arn = data_source_info.get(
                "serverSideEncryptionConfiguration", {}
            ).get("kmsKeyArn")
            data_source.detail_retrieved = True
        except Exception as error:
            logger.error(
                f"{data_source.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_tags_for_resource(self, resource):
        """List tags for a Bedrock Agent resource."""
        logger.info("Bedrock Agent - Listing Tags for Resource...")
        try:
            agent_tags = (
                self.regional_clients[resource.region]
                .list_tags_for_resource(resourceArn=resource.arn)
                .get("tags", {})
            )
            if agent_tags:
                resource.tags = [agent_tags]
        except Exception as error:
            logger.error(
                f"{resource.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )


class Agent(BaseModel):
    """Model for a Bedrock Agent resource."""

    id: str
    name: str
    arn: str
    guardrail_id: Optional[str] = None
    role_arn: Optional[str] = None
    region: str
    tags: Optional[list] = []
    # False when GetAgent failed: absent role is unknown, not unset.
    detail_retrieved: bool = False
    # Execution role of each numbered version an alias routes to, keyed by
    # version. A version is an immutable snapshot, so it keeps the role it was
    # cut with even after the working draft's role changes.
    version_role_arns: dict = {}
    # True once the alias and version inventory was read in full, so an agent
    # with no deployed versions genuinely has none rather than that they could
    # not be listed.
    versions_listed: bool = False
    versions_error: Optional[str] = None


class Prompt(BaseModel):
    """Model representing a Bedrock Prompt Management prompt."""

    id: str
    name: str
    arn: str
    region: str
    customer_encryption_key_arn: Optional[str] = None


class KnowledgeBase(BaseModel):
    """Model representing a Bedrock Agent knowledge base."""

    id: str
    name: str
    arn: str
    region: str
    # False when ListDataSources failed: empty set is unknown, not none.
    data_sources_listed: bool = False
    # The error code from a failed ListDataSources, for the finding message.
    data_sources_error: Optional[str] = None


class KnowledgeBaseDataSource(BaseModel):
    """Model representing a data source attached to a Bedrock knowledge base."""

    id: str
    name: str
    arn: str
    region: str
    knowledge_base_id: str
    knowledge_base_name: Optional[str] = None
    kms_key_arn: Optional[str] = None
    # False when GetDataSource failed: absent key is unknown, not unset.
    detail_retrieved: bool = False


class FlowNode(BaseModel):
    """One applicable node from a Bedrock Flow definition."""

    name: str
    type: str
    guardrail_id: Optional[str] = None
    applicable: bool = False


class Flow(BaseModel):
    """Model representing an Amazon Bedrock Flow."""

    id: str
    name: str
    arn: str
    region: str
    tags: Optional[list] = []
    nodes: list[FlowNode] = []
    # False when GetFlow failed or returned no definition: absent nodes are
    # unknown, not an empty graph.
    definition_available: bool = False
