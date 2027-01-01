import json
from typing import Optional

from botocore.client import ClientError
from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.lib.scan_filters.scan_filters import is_resource_filtered
from prowler.providers.aws.lib.service.service import AWSService

AVAILABLE_ORGANIZATIONS_POLICIES = [
    "SERVICE_CONTROL_POLICY",
    "TAG_POLICY",
    "BACKUP_POLICY",
    "AISERVICES_OPT_OUT_POLICY",
]


class Organizations(AWSService):
    def __init__(self, provider):
        # Call AWSService's __init__
        super().__init__(__class__.__name__, provider)
        self.organization = None
        self.policies = {}
        self.delegated_administrators = []
        self._describe_organization()

    def _describe_organization(self):
        logger.info("Organizations - Describe Organization...")

        try:
            try:
                organization_desc = self.client.describe_organization()["Organization"]
                organization_arn = organization_desc.get("Arn")
                organization_id = organization_desc.get("Id")
                organization_master_id = organization_desc.get("MasterAccountId")
                organization_policies = self._list_policies()
                organization_delegated_administrator = (
                    self._list_delegated_administrators()
                )
                organization_enabled_service_principals = (
                    self._list_aws_service_access_for_organization()
                )
                organization_delegated_service_principals = {}
                for delegated_administrator in (
                    organization_delegated_administrator or []
                ):
                    organization_delegated_service_principals[
                        delegated_administrator.id
                    ] = self._list_delegated_services_for_account(
                        delegated_administrator.id
                    )
            except ClientError as error:
                if (
                    error.response["Error"]["Code"]
                    == "AWSOrganizationsNotInUseException"
                ):
                    self.organization = Organization(
                        arn=self.get_unknown_arn(),
                        id="unknown",
                        status="NOT_AVAILABLE",
                        master_id="",
                    )
                else:
                    logger.error(
                        f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                    )
            else:
                if not self.audit_resources or (
                    is_resource_filtered(organization_arn, self.audit_resources)
                ):
                    self.organization = Organization(
                        arn=organization_arn,
                        id=organization_id,
                        status="ACTIVE",
                        master_id=organization_master_id,
                        policies=organization_policies,
                        delegated_administrators=organization_delegated_administrator,
                        enabled_service_principals=organization_enabled_service_principals,
                        delegated_service_principals=organization_delegated_service_principals,
                    )
                else:
                    self.organization = Organization(
                        arn=self.get_unknown_arn(),
                        id="unknown",
                        status="NOT_AVAILABLE",
                        master_id="",
                    )

        except Exception as error:
            logger.error(
                f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_policies(self):
        logger.info("Organizations - List policies...")
        policies = {}
        try:
            list_policies_paginator = self.client.get_paginator("list_policies")
            for policy_type in AVAILABLE_ORGANIZATIONS_POLICIES:
                logger.info(
                    "Organizations - List policies... - Type: %s",
                    policy_type,
                )
                policies[policy_type] = []
                for page in list_policies_paginator.paginate(Filter=policy_type):
                    for policy in page["Policies"]:
                        policy_id = policy.get("Id")
                        policy_content = self._describe_policy(policy_id)
                        (
                            policy_targets,
                            policy_targets_complete,
                        ) = self._list_targets_for_policy(policy_id)
                        policies[policy_type].append(
                            Policy(
                                arn=policy.get("Arn"),
                                id=policy_id,
                                type=policy.get("Type"),
                                aws_managed=policy.get("AwsManaged"),
                                content=policy_content,
                                targets=policy_targets,
                                targets_complete=policy_targets_complete,
                            )
                        )

        except ClientError as error:
            if error.response["Error"]["Code"] == "AccessDeniedException":
                policies = None
                logger.warning(
                    f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )
            else:
                logger.error(
                    f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )

        except Exception as error:
            logger.error(
                f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

        return policies

    def _describe_policy(self, policy_id) -> dict:
        logger.info("Organizations - Describe policy: %s ...", policy_id)
        try:
            policy_content = {}
            if policy_id:
                policy_content = (
                    self.client.describe_policy(PolicyId=policy_id)
                    .get("Policy", {})
                    .get("Content", "")
                )
                if isinstance(policy_content, str):
                    policy_content = json.loads(policy_content)

            return policy_content
        except Exception as error:
            logger.error(
                f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            return {}

    def _list_targets_for_policy(self, policy_id) -> tuple[Optional[list], bool]:
        """List a policy's targets and whether the inventory is complete.

        Returns the targets collected and a completeness flag. A failure
        partway through pagination keeps the targets confirmed by earlier
        pages, because discarding them would report an attached policy as
        attached nowhere, but flags the inventory incomplete so callers do
        not treat a partial list as the full set of attachments. If nothing
        was collected the attachment state is unknown, not empty, so the
        targets are None instead of [].
        """
        logger.info("Organizations - List Targets for policy: %s ...", policy_id)

        targets_for_policy = []
        try:
            if policy_id:
                # ListTargetsForPolicy returns at most 20 targets per page,
                # so follow pagination to collect every attachment.
                list_targets_paginator = self.client.get_paginator(
                    "list_targets_for_policy"
                )
                for page in list_targets_paginator.paginate(PolicyId=policy_id):
                    targets_for_policy.extend(page.get("Targets", []))

            return targets_for_policy, True

        except Exception as error:
            logger.error(
                f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            # Keep targets confirmed by earlier pages: discarding them
            # would report an attached policy as attached nowhere. The
            # incomplete flag stops a partial list reading as complete,
            # and None marks a wholly unreadable list as unknown.
            return targets_for_policy or None, False

    def _list_delegated_administrators(self):
        logger.info("Organizations - List Delegated Administrators...")

        try:
            list_delegated_administrators_paginator = self.client.get_paginator(
                "list_delegated_administrators"
            )
            for page in list_delegated_administrators_paginator.paginate():
                for delegated_administrator in page["DelegatedAdministrators"]:
                    self.delegated_administrators.append(
                        DelegatedAdministrator(
                            arn=delegated_administrator.get("Arn"),
                            id=delegated_administrator.get("Id"),
                            name=delegated_administrator.get("Name"),
                            email=delegated_administrator.get("Email"),
                            status=delegated_administrator.get("Status"),
                            joinedmethod=delegated_administrator.get("JoinedMethod"),
                        )
                    )

        except ClientError as error:
            # None (unknown) for any error: an empty list would read as "no administrators"
            self.delegated_administrators = None
            if error.response["Error"]["Code"] == "AccessDeniedException":
                logger.warning(
                    f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )
            else:
                logger.error(
                    f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )

        except Exception as error:
            self.delegated_administrators = None
            logger.error(
                f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

        return self.delegated_administrators

    def _list_aws_service_access_for_organization(self):
        """Return the service principals with trusted access enabled, or None if unreadable."""
        logger.info("Organizations - List AWS Service Access For Organization...")

        enabled_service_principals = []
        try:
            list_aws_service_access_paginator = self.client.get_paginator(
                "list_aws_service_access_for_organization"
            )
            for page in list_aws_service_access_paginator.paginate():
                for enabled_service_principal in page["EnabledServicePrincipals"]:
                    enabled_service_principals.append(
                        enabled_service_principal["ServicePrincipal"]
                    )

        except ClientError as error:
            enabled_service_principals = None
            if error.response["Error"]["Code"] == "AccessDeniedException":
                logger.warning(
                    f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )
            else:
                logger.error(
                    f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )

        except Exception as error:
            enabled_service_principals = None
            logger.error(
                f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

        return enabled_service_principals

    def _list_delegated_services_for_account(self, account_id):
        """Return the service principals delegated to an account, or None if unreadable."""
        logger.info(
            "Organizations - List Delegated Services For Account: %s ...", account_id
        )

        delegated_service_principals = []
        try:
            list_delegated_services_paginator = self.client.get_paginator(
                "list_delegated_services_for_account"
            )
            for page in list_delegated_services_paginator.paginate(
                AccountId=account_id
            ):
                for delegated_service in page["DelegatedServices"]:
                    delegated_service_principals.append(
                        delegated_service["ServicePrincipal"]
                    )

        except ClientError as error:
            delegated_service_principals = None
            if error.response["Error"]["Code"] == "AccessDeniedException":
                logger.warning(
                    f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )
            else:
                logger.error(
                    f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )

        except Exception as error:
            delegated_service_principals = None
            logger.error(
                f"{self.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

        return delegated_service_principals


class Policy(BaseModel):
    arn: str
    id: str
    type: str
    aws_managed: bool
    content: dict = {}
    targets: Optional[list] = []
    # False when target pagination failed partway: targets holds only
    # the attachments confirmed before the failure (or None when none
    # were confirmed), so absence of a target is not proof it is
    # unattached.
    targets_complete: bool = True


class DelegatedAdministrator(BaseModel):
    arn: str
    id: str
    name: str
    email: str
    status: str
    joinedmethod: str


class Organization(BaseModel):
    arn: str
    id: str
    status: str
    master_id: str
    policies: Optional[dict[str, list[Policy]]] = {}
    delegated_administrators: list[DelegatedAdministrator] = None
    enabled_service_principals: Optional[list[str]] = None
    delegated_service_principals: Optional[dict[str, Optional[list[str]]]] = None
