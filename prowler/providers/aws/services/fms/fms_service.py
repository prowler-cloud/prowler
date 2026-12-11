from botocore.client import ClientError
from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.lib.scan_filters.scan_filters import is_resource_filtered
from prowler.providers.aws.lib.service.service import AWSService


class FMS(AWSService):
    def __init__(self, provider):
        # # Call AWSService's __init__
        super().__init__(__class__.__name__, provider)
        self.policy_arn_template = f"arn:{self.audited_partition}:fms:{self.region}:{self.audited_account}:policy"
        self.fms_admin_account = True
        self.fms_policies = []
        self._regions_without_admin = []
        self._regions_with_admin = []
        self._regions_access_denied = []
        self.__threading_call__(self._list_policies)
        if not self._regions_with_admin:
            # No region confirmed FMS admin access
            if not self.fms_policies and self._regions_without_admin:
                # FMS is not enabled in any audited region
                self.fms_admin_account = False
            elif self._regions_access_denied:
                self.fms_admin_account = None
        self._list_compliance_status()

    def _list_policies(self, regional_client):
        logger.info("FMS - Listing Policies...")
        try:
            list_policies_paginator = regional_client.get_paginator("list_policies")
            try:
                for page in list_policies_paginator.paginate():
                    for fms_policy in page["PolicyList"]:
                        if not self.audit_resources or (
                            is_resource_filtered(
                                fms_policy["PolicyArn"], self.audit_resources
                            )
                        ):
                            self.fms_policies.append(
                                Policy(
                                    arn=fms_policy.get("PolicyArn"),
                                    id=fms_policy.get("PolicyId"),
                                    name=fms_policy.get("PolicyName"),
                                    resource_type=fms_policy.get("ResourceType"),
                                    service_type=fms_policy.get("SecurityServiceType"),
                                    remediation_enabled=fms_policy.get(
                                        "RemediationEnabled"
                                    ),
                                    delete_unused_managed_resources=fms_policy.get(
                                        "DeleteUnusedFMManagedResources"
                                    ),
                                    region=regional_client.region,
                                )
                            )
                # ListPolicies succeeded in this region, so FMS admin
                # access is confirmed here even with an empty policy list
                self._regions_with_admin.append(regional_client.region)
            except ClientError as error:
                if error.response["Error"]["Code"] == "AccessDeniedException":
                    if (
                        "No default admin could be found for account"
                        in error.response["Error"]["Message"]
                        or "Operation ListPolicies is only available to AWS Firewall Manager Administrators"
                        in error.response["Error"]["Message"]
                    ):
                        # FMS is not enabled in this region
                        logger.info(
                            f"FMS - No FMS admin found in region {regional_client.region}."
                        )
                        self._regions_without_admin.append(regional_client.region)
                    else:
                        logger.error(
                            f"{error.__class__.__name__}:{error.__traceback__.tb_lineno} -- {error}"
                        )
                        # Record the denial per region instead of clearing
                        # the shared flag: other regions may hold policies
                        self._regions_access_denied.append(regional_client.region)
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}:{error.__traceback__.tb_lineno} -- {error}"
            )

    def _list_compliance_status(self):
        logger.info("FMS - Listing Policies...")
        for fms_policy in self.fms_policies:
            try:
                regional_client = self.regional_clients[fms_policy.region]
                list_compliance_status_paginator = regional_client.get_paginator(
                    "list_compliance_status"
                )
                for page in list_compliance_status_paginator.paginate(
                    PolicyId=fms_policy.id
                ):
                    for fms_compliance_status in page.get(
                        "PolicyComplianceStatusList", []
                    ):
                        compliance_status = ""
                        if fms_compliance_status.get("EvaluationResults"):
                            compliance_status = fms_compliance_status.get(
                                "EvaluationResults"
                            )[0].get("ComplianceStatus", "")
                        fms_policy.compliance_status.append(
                            PolicyAccountComplianceStatus(
                                account_id=fms_compliance_status.get("MemberAccount"),
                                policy_id=fms_compliance_status.get("PolicyId"),
                                status=compliance_status,
                            )
                        )

            except Exception as error:
                logger.error(
                    f"{error.__class__.__name__}:{error.__traceback__.tb_lineno} -- {error}"
                )


class PolicyAccountComplianceStatus(BaseModel):
    account_id: str
    policy_id: str
    status: str


class Policy(BaseModel):
    arn: str
    id: str
    name: str
    resource_type: str
    service_type: str
    remediation_enabled: bool
    delete_unused_managed_resources: bool
    region: str
    compliance_status: list[PolicyAccountComplianceStatus] = []
