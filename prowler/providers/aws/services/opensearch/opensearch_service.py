from json import JSONDecodeError, loads
from typing import Optional

from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.lib.scan_filters.scan_filters import is_resource_filtered
from prowler.providers.aws.lib.service.service import AWSService


class OpenSearchService(AWSService):
    def __init__(self, provider):
        super().__init__("opensearch", provider)
        self.opensearch_domains = {}
        self.__threading_call__(self._list_domain_names)
        self.__threading_call__(self._describe_domain, self.opensearch_domains.values())
        self.__threading_call__(self._list_tags, self.opensearch_domains.values())

    def _list_domain_names(self, regional_client):
        logger.info("OpenSearch - listing domain names...")
        try:
            domains = regional_client.list_domain_names()
            for domain in domains["DomainNames"]:
                arn = f"arn:{self.audited_partition}:es:{regional_client.region}:{self.audited_account}:domain/{domain['DomainName']}"
                if not self.audit_resources or (
                    is_resource_filtered(arn, self.audit_resources)
                ):
                    self.opensearch_domains[arn] = OpenSearchDomain(
                        arn=arn,
                        name=domain["DomainName"],
                        region=regional_client.region,
                    )
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _describe_domain(self, domain):
        logger.info("OpenSearch - describing domain configurations...")
        try:
            regional_client = self.regional_clients[domain.region]
            describe_domain = regional_client.describe_domain(DomainName=domain.name)
            domain.arn = describe_domain["DomainStatus"]["ARN"]

            if "vpc" in describe_domain["DomainStatus"].get("Endpoints", {}):
                domain.vpc_endpoints = [
                    vpc for vpc in describe_domain["DomainStatus"]["Endpoints"].values()
                ]
            domain.vpc_id = (
                describe_domain["DomainStatus"].get("VPCOptions", {}).get("VPCId", "")
            )
            domain.cognito_options = describe_domain["DomainStatus"][
                "CognitoOptions"
            ].get("Enabled", False)
            domain.encryption_at_rest = describe_domain["DomainStatus"][
                "EncryptionAtRestOptions"
            ].get("Enabled", False)
            domain.node_to_node_encryption = describe_domain["DomainStatus"][
                "NodeToNodeEncryptionOptions"
            ].get("Enabled", False)
            domain.enforce_https = describe_domain["DomainStatus"][
                "DomainEndpointOptions"
            ].get("EnforceHTTPS", False)
            domain.internal_user_database = describe_domain["DomainStatus"][
                "AdvancedSecurityOptions"
            ].get("InternalUserDatabaseEnabled", False)
            domain.saml_enabled = (
                describe_domain["DomainStatus"]["AdvancedSecurityOptions"]
                .get("SAMLOptions", {})
                .get("Enabled", False)
            )
            domain.update_available = (
                describe_domain["DomainStatus"]
                .get("ServiceSoftwareOptions", {})
                .get("UpdateAvailable", False)
            )
            domain.version = describe_domain["DomainStatus"].get("EngineVersion", None)
            domain.advanced_settings_enabled = describe_domain["DomainStatus"][
                "AdvancedSecurityOptions"
            ].get("Enabled", False)
            cluster_config = describe_domain["DomainStatus"].get("ClusterConfig", {})
            domain.instance_count = cluster_config.get("InstanceCount", 0)
            domain.zone_awareness_enabled = cluster_config.get(
                "ZoneAwarenessEnabled", False
            )
            domain.dedicated_master_enabled = cluster_config.get(
                "DedicatedMasterEnabled", False
            )
            domain.dedicated_master_count = cluster_config.get(
                "DedicatedMasterCount", 0
            )
            for logging_key in [
                "SEARCH_SLOW_LOGS",
                "INDEX_SLOW_LOGS",
                "AUDIT_LOGS",
            ]:
                if logging_key in describe_domain["DomainStatus"].get(
                    "LogPublishingOptions", {}
                ):
                    domain.logging.append(
                        PublishingLoggingOption(
                            name=logging_key,
                            enabled=describe_domain["DomainStatus"][
                                "LogPublishingOptions"
                            ][logging_key]["Enabled"],
                        )
                    )
            try:
                if describe_domain["DomainStatus"].get("AccessPolicies"):
                    domain.access_policy = loads(
                        describe_domain["DomainStatus"]["AccessPolicies"]
                    )
            except JSONDecodeError as error:
                domain.access_policy = None
                logger.warning(
                    f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )

        except Exception as error:
            domain.access_policy = None
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_tags(self, domain):
        logger.info("OpenSearch - List Tags...")
        try:
            regional_client = self.regional_clients[domain.region]
            response = regional_client.list_tags(
                ARN=domain.arn,
            )["TagList"]
            domain.tags = response
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )


class PublishingLoggingOption(BaseModel):
    name: str
    enabled: bool


class OpenSearchDomain(BaseModel):
    name: str
    region: str
    arn: str
    logging: list[PublishingLoggingOption] = []
    vpc_endpoints: list[str] = []
    vpc_id: str = None
    # None when it could not be read
    access_policy: Optional[dict] = {}
    cognito_options: bool = None
    encryption_at_rest: bool = None
    node_to_node_encryption: bool = None
    enforce_https: bool = None
    internal_user_database: bool = None
    saml_enabled: bool = None
    update_available: bool = None
    version: str = None
    instance_count: int = 0
    zone_awareness_enabled: Optional[bool]
    tags: Optional[list] = []
    advanced_settings_enabled: bool = None
    dedicated_master_enabled: Optional[bool]
    dedicated_master_count: int = 0
    tags: Optional[list] = []
