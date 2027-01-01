import re
from typing import Literal, Optional

from pydantic.v1 import BaseModel, Field

from prowler.lib.logger import logger
from prowler.lib.scan_filters.scan_filters import is_resource_filtered
from prowler.providers.aws.aws_provider import AwsProvider
from prowler.providers.aws.lib.service.service import AWSService


class FirewallRuleGroupAssociation(BaseModel):
    """A direct DNS Firewall rule group association, not a Profile association."""

    id: Optional[str] = None
    arn: Optional[str] = None
    firewall_rule_group_id: Optional[str] = None
    status: Optional[str] = None


class VpcFirewallConfig(BaseModel):
    """DNS Firewall settings and collection state for a VPC in one region."""

    id: str
    region: str
    arn: Optional[str] = None
    owner_id: Optional[str] = None
    firewall_fail_open: Optional[str] = None
    associations: list[FirewallRuleGroupAssociation] = Field(default_factory=list)
    association_collection_complete: bool = False
    firewall_config_retrieved: bool = False
    profile_association_state: Literal["UNKNOWN", "PRESENT", "ABSENT"] = "UNKNOWN"

    @property
    def has_active_association(self) -> bool:
        """Whether at least one identifiable direct association is complete."""
        return any(
            association.status == "COMPLETE"
            and association.id
            and association.firewall_rule_group_id
            for association in self.associations
        )


class Route53Resolver(AWSService):
    """Collect DNS Firewall settings for directly associated VPCs.

    The service does not resolve Profile-level configuration precedence. An
    empty successful result is distinct from a failed or incomplete collection.
    """

    def __init__(self, provider: AwsProvider) -> None:
        super().__init__("route53resolver", provider)
        self.vpc_firewall_configs: dict[tuple[str, str], VpcFirewallConfig] = {}
        self.association_collection_complete: dict[str, bool] = {}
        self.profile_collection_complete: dict[str, bool] = {}

        self.__threading_call__(self._list_firewall_rule_group_associations)

        self.__threading_call__(
            self._get_firewall_config,
            [
                config
                for config in self.vpc_firewall_configs.values()
                if config.association_collection_complete
                and config.has_active_association
            ],
        )

        # Apply the exact resource filter using the verified VPC ARN, not the
        # association ARN (which identifies a different AWS resource).
        if self.audit_resources:
            self.vpc_firewall_configs = {
                key: config
                for key, config in self.vpc_firewall_configs.items()
                if config.arn and is_resource_filtered(config.arn, self.audit_resources)
            }

        # Only query Profiles in regions with a VPC that can be evaluated.
        # Cross-account VPCs are not evaluated: AWS lists associations in the
        # calling account, and Prowler findings are scoped to that account.
        profile_regions = {
            config.region
            for config in self.vpc_firewall_configs.values()
            if config.firewall_config_retrieved
            and config.owner_id == self.audited_account
        }
        if profile_regions:
            profile_clients = provider.generate_regional_clients("route53profiles")
            self.profile_collection_complete = dict.fromkeys(profile_regions, False)
            for region in profile_regions - profile_clients.keys():
                logger.warning(
                    f"{region} -- Route 53 Profiles client unavailable; "
                    "DNS Firewall Profile associations are unknown."
                )
            self.__threading_call__(
                self._list_profile_associations,
                [
                    client
                    for region, client in profile_clients.items()
                    if region in profile_regions
                ],
            )

    def _matches_vpc_filter(self, region: str, vpc_id: str) -> bool:
        """Check the VPC ID and region before requesting its verified ARN."""
        return not self.audit_resources or any(
            arn.startswith(f"arn:{self.audited_partition}:ec2:{region}:")
            and arn.endswith(f":vpc/{vpc_id}")
            for arn in self.audit_resources
        )

    def _list_firewall_rule_group_associations(self, regional_client) -> None:
        """Collect all pages and group associations by VPC, preserving errors."""
        region = regional_client.region
        self.association_collection_complete[region] = False
        vpcs: dict[str, VpcFirewallConfig] = {}
        conflicting_vpc_ids: set[str] = set()
        complete = True
        try:
            paginator = regional_client.get_paginator(
                "list_firewall_rule_group_associations"
            )
            for page in paginator.paginate():
                for association in page["FirewallRuleGroupAssociations"]:
                    vpc_id = association.get("VpcId")
                    if not isinstance(vpc_id, str) or not re.fullmatch(
                        r"vpc-[0-9a-f]+", vpc_id
                    ):
                        complete = False
                        logger.error(
                            f"{region} -- DNS Firewall association has no valid VPC ID."
                        )
                        continue
                    if not self._matches_vpc_filter(region, vpc_id):
                        continue
                    resource = vpcs.setdefault(
                        vpc_id, VpcFirewallConfig(id=vpc_id, region=region)
                    )
                    model = FirewallRuleGroupAssociation(
                        id=association.get("Id"),
                        arn=association.get("Arn"),
                        firewall_rule_group_id=association.get("FirewallRuleGroupId"),
                        status=association.get("Status"),
                    )
                    # A conflicting duplicate may indicate a concurrent update;
                    # do not promote an uncertain association to active.
                    if model.id and any(
                        existing.id == model.id and existing != model
                        for existing in resource.associations
                    ):
                        conflicting_vpc_ids.add(vpc_id)
                        logger.warning(
                            f"{region} -- Conflicting DNS Firewall association {model.id}."
                        )
                    if model not in resource.associations:
                        resource.associations.append(model)
        except Exception as error:
            complete = False
            logger.error(
                f"{region} -- Error listing DNS Firewall rule group associations: "
                f"{error.__class__.__name__}: {error}"
            )
        self.association_collection_complete[region] = complete
        for vpc_id, config in vpcs.items():
            config.association_collection_complete = (
                complete and vpc_id not in conflicting_vpc_ids
            )
            self.vpc_firewall_configs[(region, vpc_id)] = config

    def _get_firewall_config(self, config: VpcFirewallConfig) -> None:
        """Retrieve the local failure mode once for an identified VPC."""
        try:
            response = self.regional_clients[config.region].get_firewall_config(
                ResourceId=config.id
            )["FirewallConfig"]
            owner_id = response.get("OwnerId")
            if (
                response.get("ResourceId") != config.id
                or not isinstance(owner_id, str)
                or not re.fullmatch(r"[0-9]{12}", owner_id)
            ):
                logger.warning(
                    f"{config.region} -- Cannot verify DNS Firewall configuration "
                    f"identity for VPC {config.id}."
                )
                return
            config.owner_id = owner_id
            config.arn = (
                f"arn:{self.audited_partition}:ec2:{config.region}:"
                f"{owner_id}:vpc/{config.id}"
            )
            config.firewall_fail_open = response.get("FirewallFailOpen")
            config.firewall_config_retrieved = True
        except Exception as error:
            logger.error(
                f"{config.region} -- Error retrieving DNS Firewall configuration "
                f"for VPC {config.id}: {error.__class__.__name__}: {error}"
            )

    def _profile_vpc_id(self, resource_id: str, region: str) -> str:
        """Normalize the VPC ID or VPC ARN returned by Profile associations."""
        if isinstance(resource_id, str):
            if re.fullmatch(r"vpc-[0-9a-f]+", resource_id):
                return resource_id
            match = re.fullmatch(
                rf"arn:{re.escape(self.audited_partition)}:ec2:"
                rf"{re.escape(region)}:[0-9]{{12}}:vpc/(vpc-[0-9a-f]+)",
                resource_id,
            )
            if match:
                return match.group(1)
        raise ValueError("Profile association has no valid VPC ID for this region")

    def _list_profile_associations(self, regional_client) -> None:
        """List regional Profile associations, including consumer-owned ones.

        The AWS CLI documents unfiltered ListProfileAssociations as listing
        associations in the calling account. Sharing a Profile does not change
        the consumer's ownership of its VPC association. We only establish
        absence for VPCs owned by the audited account after a complete listing.
        """
        region = regional_client.region
        profile_vpc_ids = set()
        complete = False
        try:
            paginator = regional_client.get_paginator("list_profile_associations")
            for page in paginator.paginate():
                for association in page["ProfileAssociations"]:
                    profile_vpc_ids.add(
                        self._profile_vpc_id(association.get("ResourceId"), region)
                    )
            complete = True
        except Exception as error:
            logger.error(
                f"{region} -- Error listing Route 53 Profile associations: "
                f"{error.__class__.__name__}: {error}"
            )
        self.profile_collection_complete[region] = complete
        for config in self.vpc_firewall_configs.values():
            if config.region != region:
                continue
            if config.id in profile_vpc_ids:
                config.profile_association_state = "PRESENT"
            elif complete and config.owner_id == self.audited_account:
                config.profile_association_state = "ABSENT"
