import asyncio
import importlib
import json
from asyncio import gather
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple
from uuid import UUID

from kiota_abstractions.base_request_configuration import RequestConfiguration
from msgraph.generated.groups.groups_request_builder import GroupsRequestBuilder
from msgraph.generated.models.o_data_errors.o_data_error import ODataError
from msgraph.generated.users.users_request_builder import UsersRequestBuilder
from pydantic.v1 import BaseModel, validator

from prowler.lib.logger import logger
from prowler.providers.m365.lib.service.service import M365Service
from prowler.providers.m365.m365_provider import M365Provider

run_hunting_query_body = importlib.import_module(
    "msgraph.generated.security.microsoft_graph_security_run_hunting_query."
    "run_hunting_query_post_request_body"
)
# Sentinel identifiers used in Conditional Access ``conditions.users``
# collections that do not correspond to real directory objects and must not be
# resolved against Graph. Shared by the resolver below and the check that reads
# its result.
CONDITIONAL_ACCESS_SENTINEL_IDS = {"All", "None", "GuestsOrExternalUsers"}


class Entra(M365Service):
    """
    Microsoft Entra ID service class.

    This class provides methods to retrieve and manage Microsoft Entra ID
    security policies and configurations, including authorization policies,
    conditional access policies, admin consent policies, groups, organizations,
    users, and OAuth application data from Defender XDR.

    Attributes:
        tenant_domain (str): The tenant domain.
        authorization_policy (AuthorizationPolicy): The authorization policy.
        conditional_access_policies (dict): Dictionary of conditional access policies.
        admin_consent_policy (AdminConsentPolicy): The admin consent policy.
        groups (list): List of groups.
        organizations (list): List of organizations.
        users (dict): Dictionary of users.
        user_accounts_status (dict): Dictionary of user account statuses.
        oauth_apps (dict): Dictionary of OAuth applications from Defender XDR.
        authentication_method_configurations (dict): Dictionary of authentication method configurations.
        service_principals (dict): Dictionary of service principals with credentials and role assignments.
        cross_tenant_access_default (CrossTenantAccessDefault): The default cross-tenant access policy configuration.
    """

    def __init__(self, provider: M365Provider):
        """
        Initialize the Entra service client.

        Args:
            provider: The M365Provider instance for authentication and configuration.
        """
        super().__init__(provider)

        if self.powershell:
            self.powershell.connect_exchange_online()
            self.user_accounts_status = self.powershell.get_user_account_status()
            self.powershell.close()

        created_loop = False
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            created_loop = True

        if loop.is_closed():
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            created_loop = True

        if loop.is_running():
            raise RuntimeError(
                "Cannot initialize Entra service while event loop is running"
            )

        self.tenant_domain = provider.identity.tenant_domain
        self.tenant_id = getattr(provider.identity, "tenant_id", None)
        self.user_registration_details_error: Optional[str] = None
        # Set when the Microsoft Graph /users request (or its directory role
        # dependencies) fails, so checks can report that users are unavailable
        # instead of silently evaluating an empty directory.
        self.users_error: Optional[str] = None
        # Set when the Microsoft Graph /groups request fails (permissions,
        # throttling, mid-pagination error), so checks can emit a MANUAL
        # finding instead of silently evaluating an empty group list.
        self.groups_error: Optional[str] = None
        self.exchange_mailbox_permission_service_principals_error: Optional[str] = None
        self.entitlement_management_error: Optional[str] = None
        # Set when access package assignment policies could not be read.
        self.assignment_policies_error: Optional[str] = None
        attributes = loop.run_until_complete(
            gather(
                self._get_authorization_policy(),
                self._get_conditional_access_policies(),
                self._get_admin_consent_policy(),
                self._get_groups(),
                self._get_organization(),
                self._get_users(),
                self._get_default_app_management_policy(),
                self._get_oauth_apps(),
                self._get_directory_sync_settings(),
                self._get_authentication_method_configurations(),
                self._get_service_principals(),
                self._get_app_registrations(),
                self._get_exchange_mailbox_permission_service_principals(),
                self._get_device_registration_policy(),
                self._get_directory_settings(),
                self._get_b2b_collaboration_policy(),
                self._get_activity_based_timeout_policies(),
                self._get_named_locations(),
                self._get_authentication_methods_policy_settings(),
                self._get_pim_role_approval_settings(),
                self._get_access_review_definitions(),
                self._get_cross_tenant_access_default(),
                self._get_entitlement_management(),
                self._get_assignment_policies(),
            )
        )

        self.authorization_policy = attributes[0]
        self.conditional_access_policies = attributes[1]
        self.admin_consent_policy = attributes[2]
        self.groups = attributes[3]
        self.organizations = attributes[4]
        self.users = attributes[5]
        self.default_app_management_policy = attributes[6]
        self.oauth_apps: Optional[Dict[str, OAuthApp]] = attributes[7]
        self.directory_sync_settings, self.directory_sync_error = attributes[8]
        self.authentication_method_configurations: Dict[
            str, AuthenticationMethodConfiguration
        ] = attributes[9]
        self.service_principals: Dict[str, "ServicePrincipal"] = attributes[10]
        self.app_registrations: Dict[str, "AppRegistration"] = attributes[11]
        self.exchange_mailbox_permission_service_principals: Dict[
            str, "ServicePrincipal"
        ] = attributes[12]
        self.device_registration_policy: Optional[DeviceRegistrationPolicy] = (
            attributes[13]
        )
        self.directory_settings: Dict[str, Dict[str, str]] = attributes[14]
        self.b2b_collaboration_policy: Optional[B2BCollaborationPolicy] = attributes[15]
        self.activity_based_timeout_policies: List[ActivityBasedTimeoutPolicy] = (
            attributes[16]
        )
        self.named_locations: List[NamedLocation] = attributes[17]
        self.authentication_methods_policy_settings: Optional[
            AuthenticationMethodsPolicySettings
        ] = attributes[18]
        self.pim_role_approval_settings: Dict[str, PimRoleApprovalSetting] = attributes[
            19
        ]
        self.access_review_definitions: List[AccessReviewDefinition] = attributes[20]
        self.cross_tenant_access_default: Optional[CrossTenantAccessDefault] = (
            attributes[21]
        )
        self.access_package_catalogs: Optional[List["AccessPackageCatalog"]] = (
            attributes[22]
        )
        self.assignment_policies: Optional[List["AccessPackageAssignmentPolicy"]] = (
            attributes[23]
        )
        self.user_accounts_status = {}

        # Resolve directory-object identifiers referenced by Conditional Access
        # policies. This runs as a separate phase because it depends on the
        # main gather having populated ``conditional_access_policies`` first.
        # The result is cached on the instance so sync checks can read it
        # without issuing Graph calls of their own. ``unresolved`` holds ids
        # confirmed deleted (HTTP 404); ``errored`` holds ids whose lookup
        # failed for any other reason (5xx, throttling, permission) and could
        # therefore be neither confirmed present nor confirmed deleted.
        self.unresolved_directory_object_references: Set[Tuple[str, str]]
        self.errored_directory_object_references: Set[Tuple[str, str]]
        (
            self.unresolved_directory_object_references,
            self.errored_directory_object_references,
        ) = loop.run_until_complete(
            self._resolve_directory_object_references(self.conditional_access_policies)
        )

        # Resolve groups and service principals referenced by entitlement
        # management catalogs.  Runs as a separate phase because it depends on
        # the main gather having populated ``access_package_catalogs`` first.
        # Results are cached so the check reads them without issuing Graph calls.
        self.catalog_group_exists: Dict[str, bool] = {}
        self.catalog_sp_app_roles: Dict[str, Optional[List[Dict[str, Any]]]] = {}
        self.catalog_errored_ids: Set[str] = set()
        if self.access_package_catalogs is not None:
            (
                self.catalog_group_exists,
                self.catalog_sp_app_roles,
                self.catalog_errored_ids,
            ) = loop.run_until_complete(
                self._resolve_catalog_resource_references(self.access_package_catalogs)
            )

        # Resolve approver users/groups referenced by access package assignment
        # policies. This phase validates singleUser and groupMembers approvers
        # so the check can report deleted, disabled, or empty approvers.
        if self.assignment_policies is not None:
            loop.run_until_complete(
                self._resolve_assignment_policy_approvers(self.assignment_policies)
            )

        if created_loop:
            asyncio.set_event_loop(None)
            loop.close()

    async def _get_assignment_policies(self):
        """Retrieve access package assignment policies from entitlement management.

        Fetches ``identityGovernance/entitlementManagement/assignmentPolicies``
        with ``$expand=accessPackage`` and parses the approval settings for each
        policy that requires approval (``isApprovalRequiredForAdd`` or
        ``isApprovalRequiredForUpdate``).

        Returns:
            Optional[List[AccessPackageAssignmentPolicy]]: The parsed policies
                that require approval, or ``None`` when the listing itself fails
                (missing permission, unlicensed tenant, throttling).
        """
        logger.info("Entra - Getting access package assignment policies...")
        policies: List[AccessPackageAssignmentPolicy] = []
        try:
            url = (
                "https://graph.microsoft.com/v1.0/identityGovernance/"
                "entitlementManagement/assignmentPolicies?$expand=accessPackage"
            )
            raw_policies = await self._paginate_graph_url(url)

            for raw_policy in raw_policies:
                approval_settings = raw_policy.get("requestApprovalSettings", {}) or {}
                is_add = bool(approval_settings.get("isApprovalRequiredForAdd", False))
                is_update = bool(
                    approval_settings.get("isApprovalRequiredForUpdate", False)
                )
                if not is_add and not is_update:
                    # Policy does not require approval — skip.
                    continue

                access_package = raw_policy.get("accessPackage", {}) or {}
                raw_stages = approval_settings.get("stages") or []
                stages: List[ApprovalStage] = []
                for raw_stage in raw_stages:
                    approvers: List[Approver] = []
                    for raw_approver in raw_stage.get("primaryApprovers") or []:
                        odata_type = raw_approver.get("@odata.type", "")
                        approvers.append(
                            Approver(
                                odata_type=odata_type,
                                user_id=raw_approver.get("userId"),
                                group_id=raw_approver.get("groupId"),
                                display_name=raw_approver.get("description"),
                            )
                        )
                    stages.append(ApprovalStage(primary_approvers=approvers))

                policies.append(
                    AccessPackageAssignmentPolicy(
                        id=raw_policy.get("id", ""),
                        display_name=raw_policy.get("displayName", ""),
                        access_package_id=access_package.get("id", ""),
                        access_package_name=access_package.get("displayName", ""),
                        is_approval_required_for_add=is_add,
                        is_approval_required_for_update=is_update,
                        stages=stages,
                    )
                )
        except Exception as error:
            self.assignment_policies_error = f"{error.__class__.__name__}: {error}"
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            return None
        return policies

    async def _resolve_assignment_policy_approvers(
        self,
        policies: List["AccessPackageAssignmentPolicy"],
    ) -> None:
        """Validate singleUser and groupMembers approvers across all policies.

        Deduplicates user and group identifiers, queries Microsoft Graph once
        per identifier, and annotates each ``Approver`` with the validation
        result. HTTP 404 marks an approver as deleted; non-404 errors leave it
        as errored so the check can report MANUAL.

        Args:
            policies: Assignment policies whose approvers need validation.
        """
        logger.info(
            "Entra - Resolving approver references in access package "
            "assignment policies..."
        )

        # Collect unique user and group IDs across all policies.
        user_ids: Set[str] = set()
        group_ids: Set[str] = set()
        for policy in policies:
            for stage in policy.stages:
                for approver in stage.primary_approvers:
                    if (
                        approver.odata_type == "#microsoft.graph.singleUser"
                        and approver.user_id
                    ):
                        user_ids.add(approver.user_id)
                    elif (
                        approver.odata_type == "#microsoft.graph.groupMembers"
                        and approver.group_id
                    ):
                        group_ids.add(approver.group_id)

        # Resolve users: exists? enabled?
        user_results: Dict[str, ApproverResolution] = {}
        for uid in user_ids:
            user_results[uid] = await self._resolve_approver_user(uid)

        # Resolve groups: exists? has members?
        group_results: Dict[str, ApproverResolution] = {}
        for gid in group_ids:
            group_results[gid] = await self._resolve_approver_group(gid)

        # Annotate approver objects with resolution results.
        for policy in policies:
            for stage in policy.stages:
                for approver in stage.primary_approvers:
                    if approver.odata_type == "#microsoft.graph.singleUser":
                        if approver.user_id and approver.user_id in user_results:
                            approver.resolution = user_results[approver.user_id]
                        elif not approver.user_id:
                            approver.resolution = ApproverResolution(
                                status=ApproverStatus.INVALID_ENTRY,
                            )
                    elif approver.odata_type == "#microsoft.graph.groupMembers":
                        if approver.group_id and approver.group_id in group_results:
                            approver.resolution = group_results[approver.group_id]
                        elif not approver.group_id:
                            approver.resolution = ApproverResolution(
                                status=ApproverStatus.INVALID_ENTRY,
                            )

    async def _resolve_approver_user(self, user_id: str) -> "ApproverResolution":
        """Look up a single user by ID and return its approval resolution status.

        Args:
            user_id: The Microsoft Entra ID user identifier.

        Returns:
            ApproverResolution with the appropriate status.
        """
        try:
            config = RequestConfiguration()
            config.query_parameters = (
                UsersRequestBuilder.UsersRequestBuilderGetQueryParameters(
                    select=["id", "displayName", "accountEnabled"],
                )
            )
            user = await self.client.users.by_user_id(user_id).get(
                request_configuration=config
            )
            display_name = getattr(user, "display_name", None)
            enabled = getattr(user, "account_enabled", None)
            if enabled is False:
                return ApproverResolution(
                    status=ApproverStatus.USER_DISABLED,
                    display_name=display_name,
                )
            return ApproverResolution(
                status=ApproverStatus.VALID,
                display_name=display_name,
            )
        except ODataError as error:
            status_code = getattr(error, "response_status_code", None)
            error_code = getattr(error.error, "code", None) if error.error else None
            if status_code == 404 or error_code == "Request_ResourceNotFound":
                return ApproverResolution(status=ApproverStatus.USER_DELETED)
            logger.warning(
                f"Entra - Could not resolve approver user '{user_id}': "
                f"{error.__class__.__name__}: {error}"
            )
            return ApproverResolution(status=ApproverStatus.ERROR)
        except Exception as error:
            logger.warning(
                f"Entra - Unexpected error resolving approver user '{user_id}': "
                f"{error.__class__.__name__}: {error}"
            )
            return ApproverResolution(status=ApproverStatus.ERROR)

    async def _resolve_approver_group(self, group_id: str) -> "ApproverResolution":
        """Look up a group by ID and check if it has at least one member.

        Args:
            group_id: The Microsoft Entra ID group identifier.

        Returns:
            ApproverResolution with the appropriate status.
        """
        try:
            config = RequestConfiguration()
            config.query_parameters = (
                GroupsRequestBuilder.GroupsRequestBuilderGetQueryParameters(
                    select=["id", "displayName"],
                )
            )
            group = await self.client.groups.by_group_id(group_id).get(
                request_configuration=config
            )
            display_name = getattr(group, "display_name", None)
        except ODataError as error:
            status_code = getattr(error, "response_status_code", None)
            error_code = getattr(error.error, "code", None) if error.error else None
            if status_code == 404 or error_code == "Request_ResourceNotFound":
                return ApproverResolution(status=ApproverStatus.GROUP_DELETED)
            logger.warning(
                f"Entra - Could not resolve approver group '{group_id}': "
                f"{error.__class__.__name__}: {error}"
            )
            return ApproverResolution(status=ApproverStatus.ERROR)
        except Exception as error:
            logger.warning(
                f"Entra - Unexpected error resolving approver group '{group_id}': "
                f"{error.__class__.__name__}: {error}"
            )
            return ApproverResolution(status=ApproverStatus.ERROR)

        # Group exists — check membership.
        try:
            members_url = (
                f"https://graph.microsoft.com/v1.0/groups/{group_id}"
                "/members?$top=1&$select=id"
            )
            members_request_info = self.client.groups.with_url(
                members_url
            ).to_get_request_information()
            members_response = await self.client.request_adapter.send_primitive_async(
                members_request_info, "bytes", {}
            )
            if members_response:
                members_data = json.loads(members_response)
                members = members_data.get("value", []) or []
                if not members:
                    return ApproverResolution(
                        status=ApproverStatus.GROUP_EMPTY,
                        display_name=display_name,
                    )
            else:
                return ApproverResolution(
                    status=ApproverStatus.GROUP_EMPTY,
                    display_name=display_name,
                )
            return ApproverResolution(
                status=ApproverStatus.VALID,
                display_name=display_name,
            )
        except Exception as error:
            logger.warning(
                f"Entra - Could not check members for approver group "
                f"'{group_id}': {error.__class__.__name__}: {error}"
            )
            return ApproverResolution(
                status=ApproverStatus.ERROR,
                display_name=display_name,
            )

    async def _get_authorization_policy(self):
        logger.info("Entra - Getting authorization policy...")
        authorization_policy = None
        try:
            auth_policy = await self.client.policies.authorization_policy.get()

            default_user_role_permissions = getattr(
                auth_policy, "default_user_role_permissions", None
            )

            authorization_policy = AuthorizationPolicy(
                id=auth_policy.id,
                name=auth_policy.display_name,
                description=auth_policy.description,
                default_user_role_permissions=DefaultUserRolePermissions(
                    allowed_to_create_apps=getattr(
                        default_user_role_permissions,
                        "allowed_to_create_apps",
                        None,
                    ),
                    allowed_to_create_security_groups=getattr(
                        default_user_role_permissions,
                        "allowed_to_create_security_groups",
                        None,
                    ),
                    allowed_to_create_tenants=getattr(
                        default_user_role_permissions,
                        "allowed_to_create_tenants",
                        None,
                    ),
                    allowed_to_read_bitlocker_keys_for_owned_device=getattr(
                        default_user_role_permissions,
                        "allowed_to_read_bitlocker_keys_for_owned_device",
                        None,
                    ),
                    allowed_to_read_other_users=getattr(
                        default_user_role_permissions,
                        "allowed_to_read_other_users",
                        None,
                    ),
                    odata_type=getattr(
                        default_user_role_permissions, "odata_type", None
                    ),
                    permission_grant_policies_assigned=[
                        policy_assigned
                        for policy_assigned in getattr(
                            default_user_role_permissions,
                            "permission_grant_policies_assigned",
                            [],
                        )
                    ],
                ),
                guest_invite_settings=auth_policy.allow_invites_from,
                guest_user_role_id=auth_policy.guest_user_role_id,
                allowed_to_use_sspr=getattr(
                    auth_policy, "allowed_to_use_s_s_p_r", None
                ),
                block_msol_powershell=getattr(
                    auth_policy, "block_msol_power_shell", None
                ),
            )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return authorization_policy

    async def _get_conditional_access_policies(self):
        logger.info("Entra - Getting conditional access policies...")
        conditional_access_policies = {}
        try:
            conditional_access_policies_list = (
                await self.client.identity.conditional_access.policies.get()
            )

            # TODO: Remove this workaround once microsoft/kiota-python#515 is
            # fixed and a new version of microsoft-kiota-serialization-json is
            # released (see PR microsoft/kiota-python#516). At that point, use
            # the SDK's native deserialization for authentication_flows instead.
            #
            # The SDK deserializer uses get_collection_of_enum_values for
            # transferMethods, but the Graph API returns it as a single string
            # (e.g., "deviceCodeFlow"), causing the SDK to return an empty list.
            # We fetch the raw JSON to correctly parse transferMethods.
            raw_auth_flows_map = await self._get_raw_authentication_flows()

            for policy in conditional_access_policies_list.value:
                conditional_access_policies[policy.id] = ConditionalAccessPolicy(
                    id=policy.id,
                    display_name=policy.display_name,
                    conditions=Conditions(
                        application_conditions=ApplicationsConditions(
                            included_applications=[
                                application
                                for application in getattr(
                                    policy.conditions.applications,
                                    "include_applications",
                                    [],
                                )
                            ],
                            excluded_applications=[
                                application
                                for application in getattr(
                                    policy.conditions.applications,
                                    "exclude_applications",
                                    [],
                                )
                            ],
                            included_user_actions=[
                                UserAction(user_action)
                                for user_action in getattr(
                                    policy.conditions.applications,
                                    "include_user_actions",
                                    [],
                                )
                            ],
                        ),
                        user_conditions=UsersConditions(
                            included_groups=[
                                group
                                for group in getattr(
                                    policy.conditions.users,
                                    "include_groups",
                                    [],
                                )
                            ],
                            excluded_groups=[
                                group
                                for group in getattr(
                                    policy.conditions.users,
                                    "exclude_groups",
                                    [],
                                )
                            ],
                            included_users=[
                                user
                                for user in getattr(
                                    policy.conditions.users,
                                    "include_users",
                                    [],
                                )
                            ],
                            excluded_users=[
                                user
                                for user in getattr(
                                    policy.conditions.users,
                                    "exclude_users",
                                    [],
                                )
                            ],
                            included_roles=[
                                role
                                for role in getattr(
                                    policy.conditions.users,
                                    "include_roles",
                                    [],
                                )
                            ],
                            excluded_roles=[
                                role
                                for role in getattr(
                                    policy.conditions.users,
                                    "exclude_roles",
                                    [],
                                )
                            ],
                            included_guests_or_external_users=self._parse_guests_or_external_users(
                                getattr(
                                    policy.conditions.users,
                                    "include_guests_or_external_users",
                                    None,
                                )
                            ),
                            excluded_guests_or_external_users=self._parse_guests_or_external_users(
                                getattr(
                                    policy.conditions.users,
                                    "exclude_guests_or_external_users",
                                    None,
                                )
                            ),
                        ),
                        client_app_types=[
                            ClientAppType(client_app_type)
                            for client_app_type in getattr(
                                policy.conditions,
                                "client_app_types",
                                [],
                            )
                        ],
                        user_risk_levels=[
                            RiskLevel(risk_level)
                            for risk_level in getattr(
                                policy.conditions,
                                "user_risk_levels",
                                [],
                            )
                        ],
                        sign_in_risk_levels=[
                            RiskLevel(risk_level)
                            for risk_level in getattr(
                                policy.conditions,
                                "sign_in_risk_levels",
                                [],
                            )
                        ],
                        # The MS Graph SDK deserializes insiderRiskLevels
                        # as a list via get_collection_of_enum_values, so
                        # we take the first element when present.
                        insider_risk_levels=(
                            InsiderRiskLevel(raw_insider_risk[0].value)
                            if (
                                raw_insider_risk := getattr(
                                    policy.conditions,
                                    "insider_risk_levels",
                                    None,
                                )
                            )
                            and raw_insider_risk
                            else None
                        ),
                        platform_conditions=PlatformConditions(
                            include_platforms=[
                                platform
                                for platform in (
                                    getattr(
                                        getattr(policy.conditions, "platforms", None),
                                        "include_platforms",
                                        [],
                                    )
                                    or []
                                )
                            ],
                            exclude_platforms=[
                                platform
                                for platform in (
                                    getattr(
                                        getattr(policy.conditions, "platforms", None),
                                        "exclude_platforms",
                                        [],
                                    )
                                    or []
                                )
                            ],
                        ),
                        authentication_flows=self._parse_authentication_flows(
                            raw_auth_flows_map.get(policy.id)
                        ),
                        locations=LocationsCondition(
                            include_locations=list(
                                getattr(
                                    getattr(policy.conditions, "locations", None),
                                    "include_locations",
                                    [],
                                )
                                or []
                            ),
                            exclude_locations=list(
                                getattr(
                                    getattr(policy.conditions, "locations", None),
                                    "exclude_locations",
                                    [],
                                )
                                or []
                            ),
                        ),
                        device_conditions=DeviceConditions(
                            device_filter_mode=(
                                DeviceFilterMode(
                                    getattr(
                                        getattr(
                                            getattr(
                                                policy.conditions,
                                                "devices",
                                                None,
                                            ),
                                            "device_filter",
                                            None,
                                        ),
                                        "mode",
                                        None,
                                    )
                                )
                                if getattr(
                                    getattr(policy.conditions, "devices", None),
                                    "device_filter",
                                    None,
                                )
                                and getattr(
                                    getattr(
                                        getattr(policy.conditions, "devices", None),
                                        "device_filter",
                                        None,
                                    ),
                                    "mode",
                                    None,
                                )
                                else None
                            ),
                            device_filter_rule=(
                                getattr(
                                    getattr(
                                        getattr(policy.conditions, "devices", None),
                                        "device_filter",
                                        None,
                                    ),
                                    "rule",
                                    None,
                                )
                                if getattr(
                                    getattr(policy.conditions, "devices", None),
                                    "device_filter",
                                    None,
                                )
                                else None
                            ),
                        ),
                    ),
                    grant_controls=GrantControls(
                        built_in_controls=(
                            [
                                ConditionalAccessGrantControl(control.value)
                                for control in getattr(
                                    policy.grant_controls, "built_in_controls", {}
                                )
                            ]
                            if policy.grant_controls
                            else []
                        ),
                        operator=(
                            GrantControlOperator(
                                getattr(policy.grant_controls, "operator", "AND")
                            )
                        ),
                        authentication_strength=(
                            policy.grant_controls.authentication_strength.display_name
                            if policy.grant_controls is not None
                            and policy.grant_controls.authentication_strength
                            is not None
                            else None
                        ),
                        authentication_strength_requirements=[
                            requirement.value
                            for requirement in getattr(
                                getattr(
                                    policy.grant_controls,
                                    "authentication_strength",
                                    None,
                                ),
                                "requirements_satisfied",
                                None,
                            )
                            or []
                            if requirement
                        ],
                        other_controls=[
                            *(
                                getattr(policy.grant_controls, "terms_of_use", None)
                                or []
                            ),
                            *(
                                getattr(
                                    policy.grant_controls,
                                    "custom_authentication_factors",
                                    None,
                                )
                                or []
                            ),
                        ],
                    ),
                    session_controls=SessionControls(
                        persistent_browser=PersistentBrowser(
                            is_enabled=(
                                policy.session_controls.persistent_browser.is_enabled
                                if policy.session_controls
                                and policy.session_controls.persistent_browser
                                else False
                            ),
                            mode=(
                                policy.session_controls.persistent_browser.mode
                                if policy.session_controls
                                and policy.session_controls.persistent_browser
                                else "always"
                            ),
                        ),
                        sign_in_frequency=SignInFrequency(
                            is_enabled=(
                                policy.session_controls.sign_in_frequency.is_enabled
                                if policy.session_controls
                                and policy.session_controls.sign_in_frequency
                                else False
                            ),
                            frequency=(
                                policy.session_controls.sign_in_frequency.value
                                if policy.session_controls
                                and policy.session_controls.sign_in_frequency
                                else None
                            ),
                            type=(
                                SignInFrequencyType(
                                    policy.session_controls.sign_in_frequency.type
                                )
                                if policy.session_controls
                                and policy.session_controls.sign_in_frequency
                                and policy.session_controls.sign_in_frequency.type
                                else None
                            ),
                            interval=(
                                SignInFrequencyInterval(
                                    policy.session_controls.sign_in_frequency.frequency_interval
                                )
                                if policy.session_controls
                                and policy.session_controls.sign_in_frequency
                                else None
                            ),
                        ),
                        application_enforced_restrictions=ApplicationEnforcedRestrictions(
                            is_enabled=(
                                policy.session_controls.application_enforced_restrictions.is_enabled
                                if policy.session_controls
                                and policy.session_controls.application_enforced_restrictions
                                else False
                            ),
                        ),
                        secure_sign_in_session_enabled=bool(
                            getattr(
                                getattr(
                                    policy.session_controls,
                                    "secure_sign_in_session",
                                    None,
                                ),
                                "is_enabled",
                                False,
                            )
                            if policy.session_controls
                            else False
                        ),
                    ),
                    state=ConditionalAccessPolicyState(
                        getattr(policy, "state", "disabled")
                    ),
                )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return conditional_access_policies

    async def _get_admin_consent_policy(self):
        """
        Retrieve the admin consent policy settings from Microsoft Entra.

        Returns:
            AdminConsentPolicy: The admin consent policy configuration or None if unavailable.
        """
        logger.info("Entra - Getting admin consent policy...")
        admin_consent_policy = None
        try:
            policy = await self.client.policies.admin_consent_request_policy.get()
            admin_consent_policy = AdminConsentPolicy(
                admin_consent_enabled=policy.is_enabled,
                notify_reviewers=policy.notify_reviewers,
                email_reminders_to_reviewers=policy.reminders_enabled,
                duration_in_days=policy.request_duration_in_days,
            )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return admin_consent_policy

    async def _get_default_app_management_policy(self):
        """
        Retrieve the default app management policy settings from Microsoft Entra.

        This policy enforces credential configurations on applications and service principals,
        including restrictions on password credentials and key credentials.

        Returns:
            DefaultAppManagementPolicy: The default app management policy or None if unavailable.
        """
        logger.info("Entra - Getting default app management policy...")
        default_app_management_policy = None
        try:
            policy = await self.client.policies.default_app_management_policy.get()
            default_app_management_policy = DefaultAppManagementPolicy(
                id=getattr(policy, "id", ""),
                name=getattr(policy, "display_name", "Default app management policy"),
                description=getattr(policy, "description", None),
                is_enabled=getattr(policy, "is_enabled", False),
                application_restrictions=self._parse_app_management_restrictions(
                    getattr(policy, "application_restrictions", None)
                ),
                service_principal_restrictions=self._parse_app_management_restrictions(
                    getattr(policy, "service_principal_restrictions", None)
                ),
            )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return default_app_management_policy

    async def _get_raw_authentication_flows(self) -> dict:
        """Fetch authentication flows from the Graph API using a raw JSON request.

        TODO: Remove this method once microsoft/kiota-python#515 is fixed and
        a new version of microsoft-kiota-serialization-json is released
        (see PR microsoft/kiota-python#516). At that point, revert to using
        the SDK's native deserialization via policy.conditions.authentication_flows.

        The SDK deserializer incorrectly handles the transferMethods field
        (uses get_collection_of_enum_values for a single string value),
        so we fetch the raw JSON to correctly parse it.

        Returns:
            A dict mapping policy ID to the raw authenticationFlows dict.
        """
        auth_flows_map = {}
        try:
            request_info = (
                self.client.identity.conditional_access.policies.to_get_request_information()
            )
            request_info.headers.try_add("Prefer", "include-unknown-enum-members")
            response = await self.client.request_adapter.send_primitive_async(
                request_info, "bytes", {}
            )
            if response:
                data = json.loads(response)
                for policy in data.get("value", []):
                    policy_id = policy.get("id")
                    auth_flows = policy.get("conditions", {}).get("authenticationFlows")
                    if policy_id and auth_flows:
                        auth_flows_map[policy_id] = auth_flows
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return auth_flows_map

    @staticmethod
    def _parse_authentication_flows(auth_flows) -> "AuthenticationFlows | None":
        """Parse authentication flows from a raw JSON dict.

        TODO: Remove this method once microsoft/kiota-python#515 is fixed and
        revert to parsing the SDK's ConditionalAccessAuthenticationFlows object
        directly (see PR microsoft/kiota-python#516).

        Args:
            auth_flows: A dict from the raw JSON response (e.g., {"transferMethods": "deviceCodeFlow"}).

        Returns:
            AuthenticationFlows object or None if not present.
        """
        if not auth_flows:
            return None

        transfer_methods = []
        raw_value = auth_flows.get("transferMethods")
        if raw_value:
            # The API may return a single string or a comma-separated value
            methods = raw_value.split(",") if isinstance(raw_value, str) else raw_value
            for method_str in methods:
                method_str = method_str.strip()
                try:
                    transfer_methods.append(TransferMethod(method_str))
                except ValueError:
                    logger.warning(
                        f"Unknown authentication flow transfer method: {method_str}"
                    )

        return AuthenticationFlows(transfer_methods=transfer_methods)

    @staticmethod
    def _parse_guests_or_external_users(
        sdk_obj,
    ) -> "GuestsOrExternalUsers | None":
        """Parse guest or external user conditions from the MS Graph SDK object.

        The SDK deserializes ``guestOrExternalUserTypes`` via
        ``get_collection_of_enum_values``, returning a list of SDK enum members.

        Args:
            sdk_obj: A ``ConditionalAccessGuestsOrExternalUsers`` SDK object, or ``None``.

        Returns:
            A ``GuestsOrExternalUsers`` model instance, or ``None`` if the input is absent.
        """
        if sdk_obj is None:
            return None

        raw_types = getattr(sdk_obj, "guest_or_external_user_types", None) or []
        raw_membership_kind = getattr(
            getattr(sdk_obj, "external_tenants", None),
            "membership_kind",
            None,
        )
        membership_kind = None
        if raw_membership_kind is not None:
            raw_membership_kind = getattr(
                raw_membership_kind,
                "value",
                raw_membership_kind,
            )
            try:
                membership_kind = ExternalTenantsMembershipKind(raw_membership_kind)
            except ValueError:
                logger.warning(
                    f"Unknown external tenants membership kind: {raw_membership_kind}"
                )

        guest_types: list[GuestOrExternalUserType] = []
        for raw_type in raw_types:
            try:
                guest_types.append(GuestOrExternalUserType(raw_type.value))
            except (ValueError, AttributeError):
                logger.warning(f"Unknown guest or external user type: {raw_type}")

        return GuestsOrExternalUsers(
            guest_or_external_user_types=guest_types,
            external_tenants_membership_kind=membership_kind,
        )

    @staticmethod
    def _parse_app_management_restrictions(restrictions):
        """Parse credential restrictions from the Graph API response into AppManagementRestrictions."""
        if not restrictions:
            return AppManagementRestrictions()

        password_credentials = []
        for cred in getattr(restrictions, "password_credentials", []) or []:
            restriction_type = getattr(cred, "restriction_type", None)
            if restriction_type and hasattr(restriction_type, "value"):
                restriction_type = restriction_type.value
            state = getattr(cred, "state", None)
            if state and hasattr(state, "value"):
                state = state.value
            max_lifetime = getattr(cred, "max_lifetime", None)
            password_credentials.append(
                CredentialRestriction(
                    restriction_type=str(restriction_type) if restriction_type else "",
                    state=str(state) if state else None,
                    max_lifetime=str(max_lifetime) if max_lifetime else None,
                )
            )

        key_credentials = []
        for cred in getattr(restrictions, "key_credentials", []) or []:
            restriction_type = getattr(cred, "restriction_type", None)
            if restriction_type and hasattr(restriction_type, "value"):
                restriction_type = restriction_type.value
            state = getattr(cred, "state", None)
            if state and hasattr(state, "value"):
                state = state.value
            max_lifetime = getattr(cred, "max_lifetime", None)
            key_credentials.append(
                CredentialRestriction(
                    restriction_type=str(restriction_type) if restriction_type else "",
                    state=str(state) if state else None,
                    max_lifetime=str(max_lifetime) if max_lifetime else None,
                )
            )

        return AppManagementRestrictions(
            password_credentials=password_credentials,
            key_credentials=key_credentials,
        )

    async def _get_groups(self):
        """Retrieve all Entra ID groups via Microsoft Graph.

        Fetches groups with their core properties including dynamic membership
        configuration.  On any API error (permissions, throttling,
        mid-pagination failure) the partial result collected so far is returned
        **and** ``self.groups_error`` is set so that checks can emit a MANUAL
        finding instead of silently evaluating an incomplete group list.
        """
        logger.info("Entra - Getting groups...")
        groups = []
        try:
            query_parameters = (
                GroupsRequestBuilder.GroupsRequestBuilderGetQueryParameters(
                    select=[
                        "id",
                        "displayName",
                        "groupTypes",
                        "membershipRule",
                        "membershipRuleProcessingState",
                        "isAssignableToRole",
                        "isManagementRestricted",
                    ],
                )
            )
            request_configuration = RequestConfiguration(
                query_parameters=query_parameters,
            )
            groups_data = await self.client.groups.get(
                request_configuration=request_configuration,
            )

            while groups_data:
                for group in groups_data.value:
                    groups.append(
                        Group(
                            id=group.id,
                            name=group.display_name,
                            groupTypes=group.group_types or [],
                            membershipRule=group.membership_rule,
                            membership_rule_processing_state=getattr(
                                group, "membership_rule_processing_state", None
                            ),
                            is_assignable_to_role=getattr(
                                group, "is_assignable_to_role", False
                            )
                            or False,
                            is_management_restricted=getattr(
                                group, "is_management_restricted", False
                            )
                            or False,
                        )
                    )

                next_link = getattr(groups_data, "odata_next_link", None)
                if not next_link:
                    break
                try:
                    groups_data = await self.client.groups.with_url(next_link).get()
                except Exception as pagination_error:
                    logger.error(
                        f"{pagination_error.__class__.__name__}[{pagination_error.__traceback__.tb_lineno}]: {pagination_error}"
                    )
                    self.groups_error = (
                        f"Groups list may be incomplete due to a pagination error: "
                        f"{pagination_error.__class__.__name__}"
                    )
                    break
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            self.groups_error = (
                f"Unable to retrieve groups from Microsoft Graph "
                f"({error.__class__.__name__})"
            )
        return groups

    async def _get_organization(self):
        logger.info("Entra - Getting organizations...")
        organizations = []
        try:
            org_data = await self.client.organization.get()
            for org in org_data.value:
                sync_enabled = (
                    org.on_premises_sync_enabled
                    if org.on_premises_sync_enabled is not None
                    else False
                )

                organization = Organization(
                    id=org.id,
                    name=org.display_name,
                    on_premises_sync_enabled=sync_enabled,
                )
                organizations.append(organization)
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

        return organizations

    async def _get_directory_sync_settings(self):
        """Retrieve on-premises directory synchronization settings.

        Fetches the directory synchronization configuration from Microsoft Graph API
        to determine the state of synchronization features such as password sync,
        device writeback, and other hybrid identity settings.

        Returns:
            A tuple containing:
            - A list of DirectorySyncSettings objects, or an empty list if retrieval fails.
            - An error message string if there was an access error, None otherwise.
        """
        logger.info("Entra - Getting directory sync settings...")
        directory_sync_settings = []
        error_message = None
        try:
            sync_data = await self.client.directory.on_premises_synchronization.get()
            for sync in getattr(sync_data, "value", []) or []:
                features = getattr(sync, "features", None)
                directory_sync_settings.append(
                    DirectorySyncSettings(
                        id=sync.id,
                        password_sync_enabled=getattr(
                            features, "password_sync_enabled", False
                        )
                        or False,
                        seamless_sso_enabled=getattr(
                            features, "seamless_sso_enabled", False
                        )
                        or False,
                        block_soft_match_enabled=getattr(
                            features, "block_soft_match_enabled", False
                        )
                        or False,
                        block_cloud_object_takeover_through_hard_match_enabled=getattr(
                            features,
                            "block_cloud_object_takeover_through_hard_match_enabled",
                            False,
                        )
                        or False,
                    )
                )
        except ODataError as error:
            error_code = getattr(error.error, "code", None) if error.error else None
            if error_code == "Authorization_RequestDenied":
                error_message = "Insufficient privileges to read directory sync settings. Required permission: OnPremDirectorySynchronization.Read.All or OnPremDirectorySynchronization.ReadWrite.All (Microsoft Graph only supports this as a delegated permission for a Global Administrator; application permissions are not supported)"
                logger.error(
                    f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error_message}"
                )
            else:
                logger.error(
                    f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )
                error_message = str(error)
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            error_message = str(error)
        return directory_sync_settings, error_message

    async def _get_users(self):
        """Retrieve the tenant users with their directory roles and MFA registration.

        Depends on ``GET /users``, ``GET /directoryRoles`` and the members of
        each role. If any of those Graph calls fails, ``self.users_error`` is
        set so checks can report that the directory could not be read instead
        of evaluating an empty user set. Registration details are fetched via
        ``_get_user_registration_details``, which handles its own failures
        through ``self.user_registration_details_error``.

        Returns:
            dict: User id mapped to ``User``. Empty (or partial, on a
            mid-pagination failure) when ``self.users_error`` is set.
        """
        logger.info("Entra - Getting users...")
        users = {}
        try:
            # Microsoft Graph's /users endpoint omits accountEnabled, userType and
            # onPremisesSyncEnabled from the default property set, so we must request
            # them explicitly via $select. Without this, disabled guest users surface
            # as account_enabled=True (Pydantic default) and user_type=None, which
            # bypasses the guest/disabled filters in checks like
            # entra_users_mfa_capable (CIS 5.2.3.4). See issue #10921.
            query_parameters = (
                UsersRequestBuilder.UsersRequestBuilderGetQueryParameters(
                    select=[
                        "id",
                        "displayName",
                        "userType",
                        "accountEnabled",
                        "onPremisesSyncEnabled",
                        "employeeHireDate",
                    ],
                )
            )
            request_configuration = RequestConfiguration(
                query_parameters=query_parameters,
            )
            users_response = await self.client.users.get(
                request_configuration=request_configuration,
            )
            directory_roles = await self.client.directory_roles.get()

            async def fetch_role_members(directory_role):
                members_response = (
                    await self.client.directory_roles.by_directory_role_id(
                        directory_role.id
                    ).members.get()
                )
                return directory_role.role_template_id, members_response.value

            tasks = [fetch_role_members(role) for role in directory_roles.value]
            roles_members_list = await asyncio.gather(*tasks)

            user_roles_map = {}
            for role_template_id, members in roles_members_list:
                for member in members:
                    user_roles_map.setdefault(member.id, []).append(role_template_id)

            registration_details, self.user_registration_details_error = (
                await self._get_user_registration_details()
            )

            while users_response:
                for user in getattr(users_response, "value", []) or []:
                    reg_info = registration_details.get(user.id, {})
                    # Prefer Microsoft Graph as the source of truth for
                    # accountEnabled: it covers every directory user including
                    # guests, whereas EXO's Get-User only returns mail-enabled
                    # accounts and silently drops disabled guests. Fall back to
                    # the EXO PowerShell value only when Graph does not return a
                    # value (e.g. older tenants or permission-restricted reads).
                    graph_account_enabled = getattr(user, "account_enabled", None)
                    if graph_account_enabled is None:
                        account_enabled = not self.user_accounts_status.get(
                            user.id, {}
                        ).get("AccountDisabled", False)
                    else:
                        account_enabled = bool(graph_account_enabled)
                    users[user.id] = User(
                        id=user.id,
                        name=user.display_name,
                        on_premises_sync_enabled=(
                            True if (user.on_premises_sync_enabled) else False
                        ),
                        directory_roles_ids=user_roles_map.get(user.id, []),
                        is_mfa_capable=reg_info.get("is_mfa_capable", False),
                        account_enabled=account_enabled,
                        authentication_methods=reg_info.get(
                            "authentication_methods", []
                        ),
                        user_type=getattr(user, "user_type", None),
                        employee_hire_date=getattr(user, "employee_hire_date", None),
                    )

                next_link = getattr(users_response, "odata_next_link", None)
                if not next_link:
                    break
                users_response = await self.client.users.with_url(next_link).get()
        except ODataError as error:
            error_code = getattr(error.error, "code", None) if error.error else None
            if error_code == "Authorization_RequestDenied":
                self.users_error = "Insufficient privileges to read users and directory roles. Required permissions: User.Read.All, Directory.Read.All or RoleManagement.Read.Directory"
            else:
                self.users_error = f"Unable to retrieve users from Microsoft Graph ({error_code or error.__class__.__name__})"
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        except Exception as error:
            self.users_error = f"Unable to retrieve users from Microsoft Graph ({error.__class__.__name__})"
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return users

    async def _get_user_registration_details(
        self,
    ) -> Tuple[Dict[str, Dict[str, Any]], Optional[str]]:
        """Retrieve user authentication method registration details.

        Fetches registration details from the Microsoft Graph API, including
        MFA capability and the specific authentication methods each user has registered.

        Returns:
            A tuple containing:
            - A dictionary mapping user IDs to their registration details,
              where each value is a dict with 'is_mfa_capable' (bool) and
              'authentication_methods' (list of str), or an empty dict if
              retrieval fails.
            - An error message string if there was an access error, None otherwise.
        """
        registration_details = {}
        error_message = None
        try:
            registration_builder = (
                self.client.reports.authentication_methods.user_registration_details
            )
            registration_response = await registration_builder.get()

            while registration_response:
                for detail in getattr(registration_response, "value", []) or []:
                    registration_details[detail.id] = {
                        "is_mfa_capable": getattr(detail, "is_mfa_capable", False),
                        "authentication_methods": [
                            str(method)
                            for method in getattr(detail, "methods_registered", [])
                            or []
                        ],
                    }

                next_link = getattr(registration_response, "odata_next_link", None)
                if not next_link:
                    break
                registration_response = await registration_builder.with_url(
                    next_link
                ).get()

        except ODataError as error:
            error_code = getattr(error.error, "code", None) if error.error else None
            if error_code == "Authorization_RequestDenied":
                error_message = "Insufficient privileges to read user registration details. Required permission: AuditLog.Read.All"
                logger.error(
                    f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error_message}"
                )
            else:
                logger.error(
                    f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )
                error_message = str(error)
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            error_message = f"Failed to retrieve user registration details: {error}"

        return registration_details, error_message

    async def _get_oauth_apps(self) -> Optional[Dict[str, "OAuthApp"]]:
        """
        Retrieve OAuth applications from Defender XDR using Advanced Hunting.

        This method queries the OAuthAppInfo table to get information about
        OAuth applications registered in the tenant, including their permissions
        and usage status.

        Returns:
            Optional[Dict[str, OAuthApp]]: Dictionary of OAuth applications keyed by app ID,
                or None if the API call failed (missing permissions or App Governance not enabled).
        """
        logger.info("Entra - Getting OAuth apps from Defender XDR...")
        oauth_apps: Optional[Dict[str, OAuthApp]] = {}
        try:
            # Query the OAuthAppInfo table using Advanced Hunting
            # The query gets apps with their permissions including usage status
            query = """
OAuthAppInfo
| project OAuthAppId, AppName, AppStatus, PrivilegeLevel, Permissions,
          ServicePrincipalId, IsAdminConsented, LastUsedTime, AppOrigin
"""
            request_body = run_hunting_query_body.RunHuntingQueryPostRequestBody(
                query=query
            )

            result = await self.client.security.microsoft_graph_security_run_hunting_query.post(
                request_body
            )

            if result is None:
                # A null response object is not a successful empty query:
                # the OAuth app inventory could not be retrieved.
                logger.warning(
                    "Entra - Advanced Hunting returned a null response for OAuthAppInfo."
                )
                return None

            if result.results:
                for row in result.results:
                    row_data = row.additional_data
                    raw_app_id = row_data.get("OAuthAppId", "")
                    # Convert to string in case API returns non-string type
                    app_id = str(raw_app_id) if raw_app_id else ""
                    if not app_id:
                        continue

                    # Parse the permissions array
                    # Permissions can be a list of JSON strings or a list of dicts
                    permissions = []
                    raw_permissions = row_data.get("Permissions", [])
                    if raw_permissions:
                        for perm in raw_permissions:
                            # Parse JSON string if needed
                            if isinstance(perm, str):
                                try:
                                    perm = json.loads(perm)
                                except json.JSONDecodeError:
                                    continue
                            if isinstance(perm, dict):
                                permissions.append(
                                    OAuthAppPermission(
                                        name=str(perm.get("PermissionValue", "")),
                                        target_app_id=str(perm.get("TargetAppId", "")),
                                        target_app_name=str(
                                            perm.get("TargetAppDisplayName", "")
                                        ),
                                        permission_type=str(
                                            perm.get("PermissionType", "")
                                        ),
                                        classification=str(
                                            perm.get(
                                                "Classification",
                                                perm.get(
                                                    "PermissionClassification", ""
                                                ),
                                            )
                                        ),
                                        privilege_level=str(
                                            perm.get("PrivilegeLevel", "")
                                        ),
                                        usage_status=str(perm.get("InUse", "")),
                                    )
                                )

                    # Convert values to strings to handle API returning non-string types
                    raw_service_principal_id = row_data.get("ServicePrincipalId", "")
                    service_principal_id = (
                        str(raw_service_principal_id)
                        if raw_service_principal_id
                        else ""
                    )

                    raw_last_used_time = row_data.get("LastUsedTime")
                    last_used_time = (
                        str(raw_last_used_time)
                        if raw_last_used_time is not None
                        else None
                    )

                    oauth_apps[app_id] = OAuthApp(
                        id=app_id,
                        name=str(row_data.get("AppName", "")),
                        status=str(row_data.get("AppStatus", "")),
                        privilege_level=str(row_data.get("PrivilegeLevel", "")),
                        permissions=permissions,
                        service_principal_id=service_principal_id,
                        is_admin_consented=bool(
                            row_data.get("IsAdminConsented", False)
                        ),
                        last_used_time=last_used_time,
                        app_origin=str(row_data.get("AppOrigin", "")),
                    )

        except Exception as error:
            # Log the error and return None to indicate API failure
            # This API requires ThreatHunting.Read.All permission and App Governance to be enabled
            logger.warning(
                f"Entra - Could not retrieve OAuth apps from Defender XDR. "
                f"This requires ThreatHunting.Read.All permission and App Governance enabled. "
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            return None

        return oauth_apps

    async def _get_authentication_method_configurations(self):
        """Retrieve authentication method configurations from Microsoft Entra.

        Fetches the authentication methods policy and extracts the configuration
        state for each authentication method (e.g., SMS, Voice, FIDO2, etc.).

        Returns:
            Dict[str, AuthenticationMethodConfiguration]: Dictionary of authentication
                method configurations keyed by method ID (e.g., 'sms', 'voice').
        """
        logger.info("Entra - Getting authentication method configurations...")
        authentication_method_configurations = {}
        try:
            policy = await self.client.policies.authentication_methods_policy.get()
            for config in (
                getattr(policy, "authentication_method_configurations", []) or []
            ):
                method_id = getattr(config, "id", "")
                if method_id:
                    authentication_method_configurations[method_id] = (
                        AuthenticationMethodConfiguration(
                            id=method_id,
                            state=(
                                getattr(config, "state", None).value
                                if getattr(config, "state", None)
                                else "disabled"
                            ),
                        )
                    )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return authentication_method_configurations

    async def _get_device_registration_policy(self):
        """Retrieve the tenant device registration policy from Microsoft Entra.

        Fetches the ``policies/deviceRegistrationPolicy`` singleton from the v1.0
        Graph endpoint. The response is parsed from raw JSON because the audited
        settings (``azureADJoin.*`` membership objects) are polymorphic
        ``@odata.type`` values that are simpler to read from the raw payload than
        through the typed SDK model.

        Returns:
            Optional[DeviceRegistrationPolicy]: The parsed policy, or None on error.
        """
        logger.info("Entra - Getting device registration policy...")
        device_registration_policy = None
        try:
            request_info = (
                self.client.policies.device_registration_policy.to_get_request_information()
            )
            response = await self.client.request_adapter.send_primitive_async(
                request_info, "bytes", {}
            )
            if response:
                data = json.loads(response)
                azure_ad_join = data.get("azureADJoin", {}) or {}
                local_admins = azure_ad_join.get("localAdmins", {}) or {}
                allowed_to_join = azure_ad_join.get("allowedToJoin", {}) or {}
                registering_users = local_admins.get("registeringUsers", {}) or {}
                local_admin_password = data.get("localAdminPassword", {}) or {}
                device_registration_policy = DeviceRegistrationPolicy(
                    user_device_quota=data.get("userDeviceQuota"),
                    azure_ad_join_allowed_to_join_type=allowed_to_join.get(
                        "@odata.type"
                    ),
                    azure_ad_join_global_admins_enabled=local_admins.get(
                        "enableGlobalAdmins"
                    ),
                    azure_ad_join_registering_users_type=registering_users.get(
                        "@odata.type"
                    ),
                    local_admin_password_enabled=local_admin_password.get("isEnabled"),
                )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return device_registration_policy

    async def _get_pim_role_approval_settings(self):
        """Retrieve PIM approval-to-activate settings per directory role.

        Fetches ``policies/roleManagementPolicyAssignments`` for directory roles with
        their expanded policy rules, and extracts, per role definition, whether
        approval is required to activate and whether approvers are configured.

        Returns:
            Dict[str, PimRoleApprovalSetting]: Keyed by role definition (template) id.
        """
        logger.info("Entra - Getting PIM role approval settings...")
        settings: Dict[str, PimRoleApprovalSetting] = {}
        try:
            url = (
                f"{self.region_config.base_url}/v1.0/policies/"
                "roleManagementPolicyAssignments?$filter=scopeId%20eq%20'/'%20and%20"
                "scopeType%20eq%20'DirectoryRole'&$expand=policy($expand=rules)"
            )
            request_info = self.client.policies.with_url(
                url
            ).to_get_request_information()
            assignments = []
            while True:
                response = await self.client.request_adapter.send_primitive_async(
                    request_info, "bytes", {}
                )
                if not response:
                    break
                data = json.loads(response)
                page = data.get("value", []) or []
                if not page:
                    break
                assignments.extend(page)
                next_link = data.get("@odata.nextLink") or data.get("nextLink")
                if not next_link:
                    break
                request_info = self.client.policies.with_url(
                    next_link
                ).to_get_request_information()
            for assignment in assignments:
                role_id = assignment.get("roleDefinitionId")
                if not role_id:
                    continue
                rules = (assignment.get("policy", {}) or {}).get("rules", []) or []
                is_approval_required = False
                has_approvers = False
                for rule in rules:
                    if rule.get("id") == "Approval_EndUser_Assignment":
                        setting = rule.get("setting", {}) or {}
                        is_approval_required = bool(
                            setting.get("isApprovalRequired", False)
                        )
                        for stage in setting.get("approvalStages", []) or []:
                            if stage.get("primaryApprovers"):
                                has_approvers = True
                                break
                settings[role_id] = PimRoleApprovalSetting(
                    role_definition_id=role_id,
                    is_approval_required=is_approval_required,
                    has_approvers=has_approvers,
                )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return settings

    async def _get_access_review_definitions(self):
        """Retrieve access review definitions from Microsoft Entra ID Governance.

        Fetches ``identityGovernance/accessReviews/definitions`` and captures the
        status and scope query of each definition for the access-review checks.

        Returns:
            List[AccessReviewDefinition]: The parsed access review definitions.
        """
        logger.info("Entra - Getting access review definitions...")
        definitions = []
        try:
            url = (
                f"{self.region_config.base_url}/v1.0/identityGovernance/"
                "accessReviews/definitions"
            )
            request_info = self.client.identity_governance.with_url(
                url
            ).to_get_request_information()
            raw_definitions = []
            while True:
                response = await self.client.request_adapter.send_primitive_async(
                    request_info, "bytes", {}
                )
                if not response:
                    break
                data = json.loads(response)
                page = data.get("value", []) or []
                if not page:
                    break
                raw_definitions.extend(page)
                next_link = data.get("@odata.nextLink") or data.get("nextLink")
                if not next_link:
                    break
                request_info = self.client.identity_governance.with_url(
                    next_link
                ).to_get_request_information()
            for definition in raw_definitions:
                scope = definition.get("scope", {}) or {}
                settings = definition.get("settings", {}) or {}
                recurrence = settings.get("recurrence", {}) or {}
                recurrence_pattern = recurrence.get("pattern", {}) or {}
                recurrence_range = recurrence.get("range", {}) or {}
                stage_settings = definition.get("stageSettings")
                if stage_settings is not None:
                    has_primary_reviewers = bool(stage_settings) and all(
                        bool(stage.get("reviewers", []) or [])
                        for stage in stage_settings
                    )
                else:
                    has_primary_reviewers = bool(definition.get("reviewers", []) or [])
                definitions.append(
                    AccessReviewDefinition(
                        id=definition.get("id", ""),
                        display_name=definition.get("displayName"),
                        status=definition.get("status"),
                        scope_query=str(scope.get("query", "")),
                        resource_scope_queries=[
                            str(resource_scope.get("query", ""))
                            for resource_scope in (
                                scope.get("resourceScopes", []) or []
                            )
                        ],
                        principal_scope_queries=[
                            str(principal_scope.get("query", ""))
                            for principal_scope in (
                                scope.get("principalScopes", []) or []
                            )
                        ],
                        default_decision=settings.get("defaultDecision"),
                        default_decision_enabled=bool(
                            settings.get("defaultDecisionEnabled", False)
                        ),
                        auto_apply_enabled=bool(
                            settings.get("autoApplyDecisionsEnabled", False)
                        ),
                        mail_notifications_enabled=bool(
                            settings.get("mailNotificationsEnabled", False)
                        ),
                        reminders_enabled=bool(
                            settings.get("reminderNotificationsEnabled", False)
                        ),
                        duration_in_days=settings.get("instanceDurationInDays"),
                        recurrence_pattern_type=recurrence_pattern.get("type"),
                        recurrence_range_type=recurrence_range.get("type"),
                        has_primary_reviewers=has_primary_reviewers,
                    )
                )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return definitions

    async def _get_entitlement_management(
        self,
    ) -> Optional[List["AccessPackageCatalog"]]:
        """Retrieve entitlement management catalogs, resources, and access packages.

        Fetches all access package catalogs from
        ``identityGovernance/entitlementManagement/catalogs``, then for each catalog
        retrieves its resources and access packages (with resourceRoleScopes expanded).

        This data is consumed by checks that validate catalog resource references
        (stale groups, deleted service principals, removed app roles) and by checks
        that look for unused catalog resources.

        Returns:
            Optional[List[AccessPackageCatalog]]: The list of parsed catalogs with
                their resources and access packages, or ``None`` if the catalog list
                could not be read (permission, licence, or API error).
        """
        logger.info("Entra - Getting entitlement management catalogs...")
        try:
            catalogs_url = (
                "https://graph.microsoft.com/v1.0/identityGovernance/"
                "entitlementManagement/catalogs"
            )
            raw_catalogs = await self._paginate_graph_url(catalogs_url)
        except Exception as error:
            self.entitlement_management_error = f"{error.__class__.__name__}: {error}"
            logger.error(
                f"Entra - Could not read entitlement management catalogs: "
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            return None

        catalogs: List[AccessPackageCatalog] = []
        for raw_catalog in raw_catalogs:
            catalog_id = raw_catalog.get("id", "")
            catalog_display_name = raw_catalog.get("displayName", "")
            catalog_type = raw_catalog.get("catalogType", "")
            catalog_state = raw_catalog.get("state", "")

            # Fetch catalog resources
            resources: Optional[List[AccessPackageResource]] = None
            resources_error: Optional[str] = None
            try:
                resources_url = (
                    f"https://graph.microsoft.com/v1.0/identityGovernance/"
                    f"entitlementManagement/catalogs/{catalog_id}/resources"
                )
                raw_resources = await self._paginate_graph_url(resources_url)
                resources = []
                for raw_resource in raw_resources:
                    resources.append(
                        AccessPackageResource(
                            id=raw_resource.get("id", ""),
                            display_name=raw_resource.get("displayName", ""),
                            origin_id=raw_resource.get("originId", ""),
                            origin_system=raw_resource.get("originSystem", ""),
                        )
                    )
            except Exception as error:
                resources_error = f"{error.__class__.__name__}: {error}"
                logger.warning(
                    f"Entra - Could not read resources for catalog "
                    f"'{catalog_display_name}' ({catalog_id}): "
                    f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: "
                    f"{error}"
                )

            # Fetch access packages for this catalog
            access_packages: Optional[List[AccessPackage]] = None
            access_packages_error: Optional[str] = None
            try:
                packages_url = (
                    f"https://graph.microsoft.com/v1.0/identityGovernance/"
                    f"entitlementManagement/catalogs/{catalog_id}/accessPackages"
                )
                raw_packages = await self._paginate_graph_url(packages_url)
                access_packages = []
                for raw_package in raw_packages:
                    pkg_id = raw_package.get("id", "")
                    pkg_display_name = raw_package.get("displayName", "")

                    # Fetch resourceRoleScopes for each access package
                    role_scopes: Optional[List[AccessPackageResourceRoleScope]] = None
                    role_scopes_error: Optional[str] = None
                    try:
                        role_scopes_url = (
                            f"https://graph.microsoft.com/v1.0/identityGovernance/"
                            f"entitlementManagement/accessPackages/{pkg_id}"
                            f"?$expand=resourceRoleScopes($expand=role,scope)"
                        )
                        request_info = self.client.identity_governance.with_url(
                            role_scopes_url
                        ).to_get_request_information()
                        response = (
                            await self.client.request_adapter.send_primitive_async(
                                request_info, "bytes", {}
                            )
                        )
                        role_scopes = []
                        if response:
                            pkg_data = json.loads(response)
                            for rrs in pkg_data.get("resourceRoleScopes", []) or []:
                                role = rrs.get("role", {}) or {}
                                scope = rrs.get("scope", {}) or {}
                                role_scopes.append(
                                    AccessPackageResourceRoleScope(
                                        role_origin_id=role.get("originId", ""),
                                        role_display_name=role.get("displayName", ""),
                                        role_origin_system=role.get("originSystem", ""),
                                        scope_origin_id=scope.get("originId", ""),
                                        scope_origin_system=scope.get(
                                            "originSystem", ""
                                        ),
                                    )
                                )
                    except Exception as error:
                        role_scopes_error = f"{error.__class__.__name__}: {error}"
                        logger.warning(
                            f"Entra - Could not read resourceRoleScopes for "
                            f"access package '{pkg_display_name}' ({pkg_id}): "
                            f"{error.__class__.__name__}"
                            f"[{error.__traceback__.tb_lineno}]: {error}"
                        )

                    access_packages.append(
                        AccessPackage(
                            id=pkg_id,
                            display_name=pkg_display_name,
                            catalog_id=catalog_id,
                            resource_role_scopes=role_scopes,
                            resource_role_scopes_error=role_scopes_error,
                        )
                    )
            except Exception as error:
                access_packages_error = f"{error.__class__.__name__}: {error}"
                logger.warning(
                    f"Entra - Could not read access packages for catalog "
                    f"'{catalog_display_name}' ({catalog_id}): "
                    f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: "
                    f"{error}"
                )

            catalogs.append(
                AccessPackageCatalog(
                    id=catalog_id,
                    display_name=catalog_display_name,
                    catalog_type=catalog_type,
                    state=catalog_state,
                    resources=resources,
                    resources_error=resources_error,
                    access_packages=access_packages,
                    access_packages_error=access_packages_error,
                )
            )

        return catalogs

    async def _paginate_graph_url(self, url: str) -> List[Dict[str, Any]]:
        """Fetch all pages of a Graph API list endpoint.

        Issues GET requests following ``@odata.nextLink`` pagination until all
        pages are consumed.

        Args:
            url: The initial Microsoft Graph API URL to fetch.

        Returns:
            List[Dict[str, Any]]: Aggregated ``value`` items from all pages.
        """
        results: List[Dict[str, Any]] = []
        request_info = self.client.identity_governance.with_url(
            url
        ).to_get_request_information()
        while True:
            response = await self.client.request_adapter.send_primitive_async(
                request_info, "bytes", {}
            )
            if not response:
                break
            data = json.loads(response)
            page = data.get("value", []) or []
            # An empty page can still carry @odata.nextLink: keep following it.
            results.extend(page)
            next_link = data.get("@odata.nextLink") or data.get("nextLink")
            if not next_link:
                break
            request_info = self.client.identity_governance.with_url(
                next_link
            ).to_get_request_information()
        return results

    async def _resolve_catalog_resource_references(
        self,
        catalogs: List["AccessPackageCatalog"],
    ) -> Tuple[
        Dict[str, bool],
        Dict[str, Optional[List[Dict[str, Any]]]],
        Set[str],
    ]:
        """Resolve groups and service principals referenced by catalog resources.

        For each unique ``originId`` with ``originSystem`` of ``AadGroup`` or
        ``AadApplication``, queries Microsoft Graph to determine whether the
        directory object still exists. For service principals, also fetches
        ``appRoles`` to allow downstream checks to verify role references.

        Only HTTP 404 (or ``Request_ResourceNotFound``) is treated as deleted.
        Non-404 errors are tracked separately so checks can report them as
        MANUAL rather than incorrectly flagging them as deleted.

        Args:
            catalogs: The list of access package catalogs whose resources and
                access package role scopes should be resolved.

        Returns:
            Tuple containing:
                - group_exists: Maps group ``originId`` to ``True`` (exists)
                  or ``False`` (confirmed deleted / 404).
                - sp_app_roles: Maps service principal ``originId`` to a list
                  of ``appRoles`` dicts (each with ``id`` and ``isEnabled``)
                  if the SP exists, or ``None`` if confirmed deleted (404).
                - errored_ids: Set of ``originId`` values whose lookup failed
                  with a non-404 error and could not be verified.
        """
        logger.info(
            "Entra - Resolving catalog resource references (groups, "
            "service principals)..."
        )

        group_ids: Set[str] = set()
        sp_ids: Set[str] = set()

        for catalog in catalogs:
            if catalog.resources:
                for resource in catalog.resources:
                    if resource.origin_system == "AadGroup" and resource.origin_id:
                        group_ids.add(resource.origin_id)
                    elif (
                        resource.origin_system == "AadApplication"
                        and resource.origin_id
                    ):
                        sp_ids.add(resource.origin_id)

            if catalog.access_packages:
                for pkg in catalog.access_packages:
                    if not pkg.resource_role_scopes:
                        continue
                    for rrs in pkg.resource_role_scopes:
                        if (
                            rrs.scope_origin_system == "AadGroup"
                            and rrs.scope_origin_id
                        ):
                            group_ids.add(rrs.scope_origin_id)
                        elif (
                            rrs.scope_origin_system == "AadApplication"
                            and rrs.scope_origin_id
                        ):
                            sp_ids.add(rrs.scope_origin_id)

        group_exists: Dict[str, bool] = {}
        sp_app_roles: Dict[str, Optional[List[Dict[str, Any]]]] = {}
        errored_ids: Set[str] = set()

        # Resolve groups serially to limit throttling
        for gid in group_ids:
            try:
                config = RequestConfiguration()
                config.query_parameters = (
                    GroupsRequestBuilder.GroupsRequestBuilderGetQueryParameters(
                        select=["id"],
                    )
                )
                await self.client.groups.by_group_id(gid).get(
                    request_configuration=config
                )
                group_exists[gid] = True
            except ODataError as error:
                status_code = getattr(error, "response_status_code", None)
                error_code = getattr(error.error, "code", None) if error.error else None
                if status_code == 404 or error_code == "Request_ResourceNotFound":
                    group_exists[gid] = False
                else:
                    errored_ids.add(gid)
                    logger.warning(
                        f"Entra - Could not resolve group '{gid}' for catalog "
                        f"resource check: {error.__class__.__name__}: {error}"
                    )
            except Exception as error:
                errored_ids.add(gid)
                logger.warning(
                    f"Entra - Unexpected error resolving group '{gid}' for "
                    f"catalog resource check: "
                    f"{error.__class__.__name__}: {error}"
                )

        # Resolve service principals serially, fetching appRoles
        for spid in sp_ids:
            try:
                sp = await self.client.service_principals.by_service_principal_id(
                    spid
                ).get()
                roles = []
                for role in getattr(sp, "app_roles", []) or []:
                    roles.append(
                        {
                            "id": str(role.id) if role.id else "",
                            "isEnabled": bool(getattr(role, "is_enabled", False)),
                        }
                    )
                sp_app_roles[spid] = roles
            except ODataError as error:
                status_code = getattr(error, "response_status_code", None)
                error_code = getattr(error.error, "code", None) if error.error else None
                if status_code == 404 or error_code == "Request_ResourceNotFound":
                    sp_app_roles[spid] = None
                else:
                    errored_ids.add(spid)
                    logger.warning(
                        f"Entra - Could not resolve service principal '{spid}' "
                        f"for catalog resource check: "
                        f"{error.__class__.__name__}: {error}"
                    )
            except Exception as error:
                errored_ids.add(spid)
                logger.warning(
                    f"Entra - Unexpected error resolving service principal "
                    f"'{spid}' for catalog resource check: "
                    f"{error.__class__.__name__}: {error}"
                )

        return group_exists, sp_app_roles, errored_ids

    async def _get_b2b_collaboration_policy(self):
        """Retrieve the legacy B2B collaboration (invitation domains) policy.

        Fetches the legacy ``B2BManagementPolicy`` to determine whether invitations
        are restricted to an allow-list of domains.

        Returns:
            Optional[B2BCollaborationPolicy]: The parsed policy, or None on error.
        """
        logger.info("Entra - Getting B2B collaboration policy...")
        b2b_policy = None
        try:
            url = f"{self.region_config.base_url}/beta/legacy/policies"
            builder = self.client.policies.with_url(url)
            request_info = builder.to_get_request_information()
            response = await self.client.request_adapter.send_primitive_async(
                request_info, "bytes", {}
            )
            if response:
                data = json.loads(response)
                # The legacy policy object has no string ``type`` discriminator, so
                # match on the ``B2BManagementPolicy`` block inside the definition JSON.
                for policy in data.get("value", []) or []:
                    matched = False
                    allowed_domains = []
                    invitations_restricted = False
                    for definition in policy.get("definition", []) or []:
                        try:
                            parsed = json.loads(definition)
                        except (TypeError, ValueError):
                            continue
                        b2b_block = parsed.get("B2BManagementPolicy")
                        if not b2b_block:
                            continue
                        matched = True
                        invitation_policy = (
                            b2b_block.get(
                                "InvitationsAllowedAndBlockedDomainsPolicy", {}
                            )
                            or {}
                        )
                        # Allow-list mode is active whenever the AllowedDomains key is
                        # present, even when empty (empty = block all external invites,
                        # the most restrictive and CIS-compliant state).
                        if "AllowedDomains" in invitation_policy:
                            invitations_restricted = True
                            allowed_domains = (
                                invitation_policy.get("AllowedDomains") or []
                            )
                    if matched:
                        b2b_policy = B2BCollaborationPolicy(
                            invitations_restricted_to_allowed_domains=invitations_restricted,
                            allowed_domains=allowed_domains,
                        )
                        break
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return b2b_policy

    async def _get_cross_tenant_access_default(self):
        """Retrieve the default cross-tenant access policy configuration.

        Fetches the tenant's default cross-tenant access policy from
        ``policies/crossTenantAccessPolicy/default`` to determine whether
        B2B collaboration outbound and B2B direct connect outbound settings
        are unrestricted (allowed for all users and all applications).

        Returns:
            Optional[CrossTenantAccessDefault]: The parsed default cross-tenant
                access policy, or None on error.
        """
        logger.info("Entra - Getting cross-tenant access default policy...")
        cross_tenant_default = None
        try:
            policy = await self.client.policies.cross_tenant_access_policy.default.get()
            if policy:
                cross_tenant_default = CrossTenantAccessDefault(
                    b2b_collaboration_outbound=self._parse_b2b_setting(
                        policy.b2b_collaboration_outbound
                    ),
                    b2b_direct_connect_outbound=self._parse_b2b_setting(
                        policy.b2b_direct_connect_outbound
                    ),
                )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return cross_tenant_default

    @staticmethod
    def _parse_b2b_setting(setting) -> Optional["CrossTenantB2BSetting"]:
        """Parse a crossTenantAccessPolicyB2BSetting into a model.

        Extracts the ``usersAndGroups`` and ``applications`` target configuration
        from a Graph SDK B2B setting object and converts them into a
        ``CrossTenantB2BSetting`` model.

        Args:
            setting: A Graph SDK ``CrossTenantAccessPolicyB2BSetting`` object,
                or None if the setting is absent.

        Returns:
            Optional[CrossTenantB2BSetting]: The parsed B2B setting, or None
                if the input is None.
        """
        if setting is None:
            return None

        def parse_target_config(config) -> Optional["CrossTenantTargetConfiguration"]:
            """Parse a target configuration (usersAndGroups or applications)."""
            if config is None:
                return None
            access_type = None
            if config.access_type is not None:
                access_type = config.access_type.value
            targets = []
            if config.targets:
                for t in config.targets:
                    target_value = getattr(t, "target", None)
                    target_type = getattr(t, "target_type", None)
                    if target_type is not None:
                        target_type = target_type.value
                    targets.append(
                        CrossTenantTarget(
                            target=target_value,
                            target_type=target_type,
                        )
                    )
            return CrossTenantTargetConfiguration(
                access_type=access_type,
                targets=targets,
            )

        return CrossTenantB2BSetting(
            users_and_groups=parse_target_config(setting.users_and_groups),
            applications=parse_target_config(setting.applications),
        )

    async def _get_named_locations(self):
        """Retrieve Conditional Access named locations from Microsoft Entra.

        Fetches ``identity/conditionalAccess/namedLocations`` as raw JSON to handle
        the polymorphic ipNamedLocation / countryNamedLocation types and extract
        their trust and IP-range attributes.

        Returns:
            List[NamedLocation]: The parsed named locations.
        """
        logger.info("Entra - Getting named locations...")
        named_locations = []
        try:
            request_info = (
                self.client.identity.conditional_access.named_locations.to_get_request_information()
            )
            raw_locations = []
            while True:
                response = await self.client.request_adapter.send_primitive_async(
                    request_info, "bytes", {}
                )
                if not response:
                    break
                data = json.loads(response)
                page = data.get("value", []) or []
                raw_locations.extend(page)
                next_link = data.get("@odata.nextLink") or data.get("nextLink")
                if not next_link:
                    break
                request_info = (
                    self.client.identity.conditional_access.named_locations.with_url(
                        next_link
                    ).to_get_request_information()
                )
            for location in raw_locations:
                odata_type = location.get("@odata.type", "")
                ip_ranges = location.get("ipRanges", []) or []
                named_locations.append(
                    NamedLocation(
                        id=location.get("id", ""),
                        display_name=location.get("displayName"),
                        is_trusted=bool(location.get("isTrusted", False)),
                        is_ip_location="ipNamedLocation" in odata_type,
                        ip_ranges_count=len(ip_ranges),
                    )
                )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return named_locations

    @staticmethod
    def _parse_timespan_to_seconds(value) -> "Optional[int]":
        """Parse a .NET TimeSpan string (``[d.]hh:mm:ss[.fffffff]``) to seconds.

        Args:
            value: The TimeSpan string (e.g. "03:00:00" or "1.00:00:00").

        Returns:
            The total number of seconds, or None if the value cannot be parsed.
        """
        if not value or not isinstance(value, str):
            return None
        try:
            days = 0
            remainder = value.strip()
            if remainder.startswith("-"):
                return None
            head = remainder.split(":", 1)[0]
            # A dot in the hours component denotes the days separator (d.hh).
            if "." in head:
                day_part, remainder = remainder.split(".", 1)
                days = int(day_part)
            hours, minutes, seconds = remainder.split(":")
            # Seconds may carry fractional digits (ss.fffffff); truncate them.
            seconds = seconds.split(".")[0]
            hours = int(hours)
            minutes = int(minutes)
            seconds = int(seconds)
            if days < 0 or not 0 <= hours <= 23:
                return None
            if not 0 <= minutes <= 59 or not 0 <= seconds <= 59:
                return None
            return days * 86400 + hours * 3600 + minutes * 60 + seconds
        except (ValueError, AttributeError):
            return None

    async def _get_activity_based_timeout_policies(self):
        """Retrieve activity-based (idle session) timeout policies from Entra.

        Fetches ``policies/activityBasedTimeoutPolicies`` and parses each policy's
        ``definition`` JSON to extract the ``WebSessionIdleTimeout`` for the idle
        session timeout check.

        Returns:
            List[ActivityBasedTimeoutPolicy]: The parsed timeout policies.
        """
        logger.info("Entra - Getting activity based timeout policies...")
        policies = []
        try:
            policies_builder = self.client.policies.activity_based_timeout_policies
            response = await policies_builder.get()
            while response:
                for policy in getattr(response, "value", []) or []:
                    idle_timeout_seconds = None
                    for definition in getattr(policy, "definition", []) or []:
                        try:
                            parsed = json.loads(definition)
                        except (TypeError, ValueError):
                            continue
                        app_policies = (
                            parsed.get("ActivityBasedTimeoutPolicy", {}).get(
                                "ApplicationPolicies", []
                            )
                            or []
                        )
                        for app_policy in app_policies:
                            if app_policy.get("ApplicationId") != "default":
                                continue
                            seconds = self._parse_timespan_to_seconds(
                                app_policy.get("WebSessionIdleTimeout")
                            )
                            if seconds is not None:
                                idle_timeout_seconds = seconds
                                break
                        if idle_timeout_seconds is not None:
                            break
                    policies.append(
                        ActivityBasedTimeoutPolicy(
                            id=getattr(policy, "id", ""),
                            display_name=getattr(policy, "display_name", None),
                            web_session_idle_timeout_seconds=idle_timeout_seconds,
                        )
                    )
                next_link = getattr(response, "odata_next_link", None)
                if not next_link:
                    break
                response = await policies_builder.with_url(next_link).get()
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return policies

    async def _get_authentication_methods_policy_settings(self):
        """Retrieve Microsoft Authenticator settings from the authentication methods policy.

        Fetches ``policies/authenticationMethodsPolicy`` from the v1.0 Graph endpoint
        and extracts the Microsoft Authenticator state and its ``featureSettings``
        (app-information / location-information states). Parsed from raw JSON because
        ``featureSettings`` lives on the derived Microsoft Authenticator configuration
        type rather than the base configuration model.

        Returns:
            Optional[AuthenticationMethodsPolicySettings]: Parsed settings, or None.
        """
        logger.info("Entra - Getting authentication methods policy settings...")
        settings = None
        try:
            builder = self.client.policies.authentication_methods_policy.with_url(
                f"{self.region_config.base_url}/v1.0/policies/authenticationMethodsPolicy"
            )
            request_info = builder.to_get_request_information()
            response = await self.client.request_adapter.send_primitive_async(
                request_info, "bytes", {}
            )
            if response:
                data = json.loads(response)
                authenticator = {}
                for config in data.get("authenticationMethodConfigurations", []) or []:
                    if config.get("id") == "MicrosoftAuthenticator":
                        authenticator = config
                        break
                feature_settings = authenticator.get("featureSettings", {}) or {}
                settings = AuthenticationMethodsPolicySettings(
                    authenticator_state=authenticator.get("state"),
                    authenticator_display_app_information_state=(
                        feature_settings.get("displayAppInformationRequiredState", {})
                        or {}
                    ).get("state"),
                    authenticator_display_location_information_state=(
                        feature_settings.get(
                            "displayLocationInformationRequiredState", {}
                        )
                        or {}
                    ).get("state"),
                )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return settings

    async def _get_directory_settings(self):
        """Retrieve tenant directory (group) settings from Microsoft Entra.

        Fetches the ``/groupSettings`` collection and returns a mapping of each
        setting's ``templateId`` to a dict of its ``name``/``value`` pairs. This
        exposes the Group.Unified and Password Rule Settings templates used by the
        group-creation and password-protection checks.

        Returns:
            Dict[str, Dict[str, str]]: Mapping of template ID to its name/value pairs.
        """
        logger.info("Entra - Getting directory (group) settings...")
        directory_settings: Dict[str, Dict[str, str]] = {}
        try:
            response = await self.client.group_settings.get()
            for setting in getattr(response, "value", []) or []:
                template_id = getattr(setting, "template_id", None)
                if not template_id:
                    continue
                values = {}
                for value in getattr(setting, "values", []) or []:
                    name = getattr(value, "name", None)
                    if name is not None:
                        values[name] = getattr(value, "value", None)
                directory_settings[template_id] = values
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return directory_settings

    async def _get_service_principals(self):
        """Retrieve service principals owned by the audited tenant.

        Fetches all service principals from Microsoft Graph and keeps only the
        ones whose ``appOwnerOrganizationId`` matches the audited tenant. Skips
        Microsoft first-party service principals and multi-tenant ISV apps
        consented from other publishers: their credentials live in the
        publisher's tenant, not this one, so they are out of scope for any
        check that evaluates secret hygiene or role assignments managed by the
        customer.

        Returns:
            Dict[str, ServicePrincipal]: Customer-owned service principals
                keyed by service principal ID.
        """
        logger.info("Entra - Getting service principals...")
        service_principals = {}
        tenant_id_normalized = str(self.tenant_id).lower() if self.tenant_id else None
        try:
            sp_response = await self.client.service_principals.get()

            # Build a map of service principal IDs to their data
            while sp_response:
                for sp in getattr(sp_response, "value", []) or []:
                    raw_owner = getattr(sp, "app_owner_organization_id", None)
                    app_owner_org_id = str(raw_owner).lower() if raw_owner else None
                    if (
                        tenant_id_normalized
                        and app_owner_org_id != tenant_id_normalized
                    ):
                        # Skip Microsoft first-party SPs and consented
                        # multi-tenant ISV apps; the customer cannot manage
                        # their credentials.
                        continue

                    password_credentials = []
                    for cred in getattr(sp, "password_credentials", []) or []:
                        password_credentials.append(
                            PasswordCredential(
                                key_id=str(getattr(cred, "key_id", "")),
                                display_name=getattr(cred, "display_name", None),
                                end_date_time=getattr(cred, "end_date_time", None),
                            )
                        )

                    key_credentials = []
                    for cred in getattr(sp, "key_credentials", []) or []:
                        key_credentials.append(
                            KeyCredential(
                                key_id=str(getattr(cred, "key_id", "")),
                                display_name=getattr(cred, "display_name", None),
                            )
                        )

                    service_principals[sp.id] = ServicePrincipal(
                        id=sp.id,
                        name=getattr(sp, "display_name", "") or "",
                        app_id=getattr(sp, "app_id", "") or "",
                        app_owner_organization_id=app_owner_org_id,
                        password_credentials=password_credentials,
                        key_credentials=key_credentials,
                    )

                next_link = getattr(sp_response, "odata_next_link", None)
                if not next_link:
                    break
                sp_response = await self.client.service_principals.with_url(
                    next_link
                ).get()

            # Fold in credentials registered on the parent Application objects.
            # Microsoft Graph stores secrets and certificates added through
            # "Certificates & secrets" on /applications, not on the service
            # principal itself, so /servicePrincipals.passwordCredentials is
            # almost always empty for normal app registrations. Joining via
            # appId is required for the check to see those credentials.
            #
            # Index service principals by app_id once so the join below is
            # O(N+M) instead of scanning all SPs for every Application page.
            service_principals_by_app_id = {
                sp.app_id: sp for sp in service_principals.values() if sp.app_id
            }
            # Remember each SP's parent application object ID so the owner
            # lookup below can address it directly without re-walking
            # /applications.
            application_object_id_by_sp_id: Dict[str, str] = {}
            app_response = await self.client.applications.get()
            while app_response:
                for app in getattr(app_response, "value", []) or []:
                    app_id = getattr(app, "app_id", None)
                    if not app_id:
                        continue
                    target_sp = service_principals_by_app_id.get(app_id)
                    if target_sp is None:
                        continue

                    app_object_id = getattr(app, "id", None)
                    if app_object_id:
                        application_object_id_by_sp_id[target_sp.id] = app_object_id

                    for cred in getattr(app, "password_credentials", []) or []:
                        target_sp.password_credentials.append(
                            PasswordCredential(
                                key_id=str(getattr(cred, "key_id", "")),
                                display_name=getattr(cred, "display_name", None),
                                end_date_time=getattr(cred, "end_date_time", None),
                            )
                        )
                    for cred in getattr(app, "key_credentials", []) or []:
                        target_sp.key_credentials.append(
                            KeyCredential(
                                key_id=str(getattr(cred, "key_id", "")),
                                display_name=getattr(cred, "display_name", None),
                            )
                        )

                next_link = getattr(app_response, "odata_next_link", None)
                if not next_link:
                    break
                app_response = await self.client.applications.with_url(next_link).get()

            # Identify permanent Tier 0 directory role assignments via the unified
            # role management endpoint. ``directoryRoles/{id}/members`` mixes
            # permanent direct assignments with PIM-activated temporary ones, so
            # using it would mark just-in-time elevations as "permanent" and emit
            # false positives. ``roleManagement/directory/roleAssignments``
            # exposes only the durable, statically-assigned principals, which is
            # exactly what the Tier 0 check needs.
            role_assignments_response = (
                await self.client.role_management.directory.role_assignments.get()
            )
            while role_assignments_response:
                for assignment in getattr(role_assignments_response, "value", []) or []:
                    principal_id = getattr(assignment, "principal_id", None)
                    role_definition_id = getattr(assignment, "role_definition_id", None)
                    if (
                        principal_id in service_principals
                        and role_definition_id in TIER_0_ROLE_TEMPLATE_IDS
                    ):
                        service_principals[
                            principal_id
                        ].directory_role_template_ids.append(role_definition_id)

                next_link = getattr(role_assignments_response, "odata_next_link", None)
                if not next_link:
                    break
                role_assignments_response = await self.client.role_management.directory.role_assignments.with_url(
                    next_link
                ).get()

            # Resolve owners only for service principals that hold a permanent
            # Tier 0 directory role. Owner ownership of the SP object or its
            # parent app registration is a credential-rotation escalation path
            # outside PIM and Conditional Access; fetching owners for every
            # consented SP would multiply Graph traffic for no benefit.
            for sp in service_principals.values():
                if not sp.directory_role_template_ids:
                    continue
                try:
                    sp_owners_response = (
                        await self.client.service_principals.by_service_principal_id(
                            sp.id
                        ).owners.get()
                    )
                    sp.sp_owner_ids = [
                        getattr(owner, "id", None)
                        for owner in (getattr(sp_owners_response, "value", []) or [])
                        if getattr(owner, "id", None)
                    ]
                except Exception as error:
                    logger.error(
                        f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                    )

                app_object_id = application_object_id_by_sp_id.get(sp.id)
                if not app_object_id:
                    continue
                try:
                    app_owners_response = (
                        await self.client.applications.by_application_id(
                            app_object_id
                        ).owners.get()
                    )
                    sp.app_owner_ids = [
                        getattr(owner, "id", None)
                        for owner in (getattr(app_owners_response, "value", []) or [])
                        if getattr(owner, "id", None)
                    ]
                except Exception as error:
                    logger.error(
                        f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                    )

        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return service_principals

    async def _get_exchange_mailbox_permission_service_principals(self):
        """Retrieve service principals with Exchange mailbox Graph app roles."""
        logger.info(
            "Entra - Getting service principals with Exchange mailbox permissions..."
        )
        self.exchange_mailbox_permission_service_principals_error = None
        service_principals = {}
        graph_service_principal = None
        candidate_service_principals = []

        try:
            sp_response = await self.client.service_principals.get()
            while sp_response:
                for sp in getattr(sp_response, "value", []) or []:
                    app_id = getattr(sp, "app_id", None)
                    if app_id == MICROSOFT_GRAPH_APP_ID:
                        graph_service_principal = sp
                        continue

                    if not getattr(sp, "account_enabled", True):
                        continue

                    raw_owner = getattr(sp, "app_owner_organization_id", None)
                    app_owner_org_id = str(raw_owner).lower() if raw_owner else None
                    if app_owner_org_id in MICROSOFT_FIRST_PARTY_TENANT_IDS:
                        continue

                    candidate_service_principals.append(sp)

                next_link = getattr(sp_response, "odata_next_link", None)
                if not next_link:
                    break
                sp_response = await self.client.service_principals.with_url(
                    next_link
                ).get()

            if graph_service_principal is None:
                return service_principals

            graph_service_principal_id = getattr(graph_service_principal, "id", None)
            exchange_app_roles = {}
            for role in getattr(graph_service_principal, "app_roles", []) or []:
                role_value = getattr(role, "value", "") or ""
                allowed_member_types = getattr(role, "allowed_member_types", []) or []
                if (
                    role_value in EXCHANGE_MAILBOX_GRAPH_PERMISSIONS
                    and "Application" in allowed_member_types
                ):
                    exchange_app_roles[str(getattr(role, "id", ""))] = role_value

            if not graph_service_principal_id or not exchange_app_roles:
                return service_principals

            for sp in candidate_service_principals:
                assignments_response = (
                    await self.client.service_principals.by_service_principal_id(
                        sp.id
                    ).app_role_assignments.get()
                )
                exchange_permissions = set()

                while assignments_response:
                    for assignment in getattr(assignments_response, "value", []) or []:
                        resource_id = str(getattr(assignment, "resource_id", ""))
                        app_role_id = str(getattr(assignment, "app_role_id", ""))
                        if resource_id == graph_service_principal_id:
                            permission = exchange_app_roles.get(app_role_id)
                            if permission:
                                exchange_permissions.add(permission)

                    next_link = getattr(assignments_response, "odata_next_link", None)
                    if not next_link:
                        break
                    assignments_response = (
                        await self.client.service_principals.by_service_principal_id(
                            sp.id
                        )
                        .app_role_assignments.with_url(next_link)
                        .get()
                    )

                if exchange_permissions:
                    raw_owner = getattr(sp, "app_owner_organization_id", None)
                    service_principals[sp.id] = ServicePrincipal(
                        id=sp.id,
                        name=getattr(sp, "display_name", "") or "",
                        app_id=getattr(sp, "app_id", "") or "",
                        app_owner_organization_id=(
                            str(raw_owner).lower() if raw_owner else None
                        ),
                        account_enabled=getattr(sp, "account_enabled", True),
                        service_principal_type=getattr(
                            sp, "service_principal_type", "Application"
                        ),
                        exchange_mailbox_permissions=sorted(exchange_permissions),
                    )
        except Exception as error:
            self.exchange_mailbox_permission_service_principals_error = (
                f"{error.__class__.__name__}: {error}"
            )
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

        return service_principals

    async def _get_app_registrations(self) -> Dict[str, "AppRegistration"]:
        """Retrieve application registrations from Microsoft Entra.

        Fetches every application object and its password credentials (client
        secrets) across all pages. Customer-owned applications should
        authenticate using certificates, federated identity credentials, or
        managed identities, so any entry in ``passwordCredentials`` is reported
        by the related check.

        Returns:
            Dict[str, AppRegistration]: Application registrations keyed by the
                application object ID.
        """
        logger.info("Entra - Getting app registrations...")
        app_registrations: Dict[str, AppRegistration] = {}
        try:
            app_response = await self.client.applications.get()
            while app_response:
                for app in getattr(app_response, "value", []) or []:
                    app_id = getattr(app, "app_id", None)
                    object_id = getattr(app, "id", None)
                    if not app_id or not object_id:
                        continue

                    password_credentials = []
                    for cred in getattr(app, "password_credentials", []) or []:
                        password_credentials.append(
                            PasswordCredential(
                                key_id=str(getattr(cred, "key_id", "")),
                                display_name=getattr(cred, "display_name", None),
                                start_date_time=getattr(cred, "start_date_time", None),
                                end_date_time=getattr(cred, "end_date_time", None),
                            )
                        )

                    # Extract redirect URIs from web, spa and publicClient
                    web_obj = getattr(app, "web", None)
                    web_redirect_uris = (
                        list(getattr(web_obj, "redirect_uris", []) or [])
                        if web_obj
                        else []
                    )
                    spa_obj = getattr(app, "spa", None)
                    spa_redirect_uris = (
                        list(getattr(spa_obj, "redirect_uris", []) or [])
                        if spa_obj
                        else []
                    )
                    public_client_obj = getattr(app, "public_client", None)
                    public_client_redirect_uris = (
                        list(getattr(public_client_obj, "redirect_uris", []) or [])
                        if public_client_obj
                        else []
                    )

                    app_registrations[object_id] = AppRegistration(
                        id=object_id,
                        app_id=app_id,
                        name=getattr(app, "display_name", "") or "",
                        password_credentials=password_credentials,
                        web_redirect_uris=web_redirect_uris,
                        spa_redirect_uris=spa_redirect_uris,
                        public_client_redirect_uris=public_client_redirect_uris,
                    )

                next_link = getattr(app_response, "odata_next_link", None)
                if not next_link:
                    break
                app_response = await self.client.applications.with_url(next_link).get()

        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return app_registrations

    async def _resolve_directory_object_references(
        self,
        policies: Dict[str, "ConditionalAccessPolicy"],
    ) -> Tuple[Set[Tuple[str, str]], Set[Tuple[str, str]]]:
        """Resolve every user/group/role identifier referenced by CA policies.

        Walks the inclusion/exclusion collections of every loaded Conditional
        Access policy, deduplicates the resulting identifiers per type, and
        queries Microsoft Graph for each one. Identifiers that return HTTP 404
        are reported as deleted. Non-404 errors (5xx, throttling, permission,
        transient network failures) are reported as unresolvable: they must not
        be flagged as deletions, but they must also not be silently treated as
        clean resolutions, so the downstream check surfaces them as MANUAL.

        The sentinel values ``All``, ``None``, and ``GuestsOrExternalUsers``
        are not directory identifiers and are excluded before any Graph call.

        Args:
            policies: Conditional Access policies keyed by policy ID.

        Returns:
            Tuple[Set[Tuple[str, str]], Set[Tuple[str, str]]]: A pair of
                ``(type, identifier)`` sets. The first holds identifiers that
                failed to resolve via Graph with HTTP 404 (deleted); the second
                holds identifiers whose lookup failed for any other reason and
                could be neither confirmed present nor confirmed deleted.
        """
        logger.info(
            "Entra - Resolving directory-object references in Conditional "
            "Access policies..."
        )

        ids_by_type: Dict[str, Set[str]] = {
            "user": set(),
            "group": set(),
            "role": set(),
        }

        for policy in policies.values():
            if not getattr(policy, "conditions", None):
                continue
            user_conditions = getattr(policy.conditions, "user_conditions", None)
            if user_conditions is None:
                continue
            for ident in (user_conditions.included_users or []) + (
                user_conditions.excluded_users or []
            ):
                if ident and ident not in CONDITIONAL_ACCESS_SENTINEL_IDS:
                    ids_by_type["user"].add(ident)
            for ident in (user_conditions.included_groups or []) + (
                user_conditions.excluded_groups or []
            ):
                if ident and ident not in CONDITIONAL_ACCESS_SENTINEL_IDS:
                    ids_by_type["group"].add(ident)
            for ident in (user_conditions.included_roles or []) + (
                user_conditions.excluded_roles or []
            ):
                if ident and ident not in CONDITIONAL_ACCESS_SENTINEL_IDS:
                    ids_by_type["role"].add(ident)

        unresolved: Set[Tuple[str, str]] = set()
        errored: Set[Tuple[str, str]] = set()

        # Resolve types in parallel; within a type, walk identifiers serially
        # to keep concurrent Graph calls bounded and avoid throttling.
        await gather(
            self._resolve_identifiers_for_type(
                "user", ids_by_type["user"], unresolved, errored
            ),
            self._resolve_identifiers_for_type(
                "group", ids_by_type["group"], unresolved, errored
            ),
            self._resolve_identifiers_for_type(
                "role", ids_by_type["role"], unresolved, errored
            ),
        )
        return unresolved, errored

    async def _resolve_identifiers_for_type(
        self,
        type_: str,
        identifiers: Set[str],
        unresolved: Set[Tuple[str, str]],
        errored: Set[Tuple[str, str]],
    ) -> None:
        """Resolve a set of identifiers of a given type, mutating the result sets.

        Only HTTP 404 (or ``Request_ResourceNotFound``) responses add to
        ``unresolved``. Every other error (5xx, throttling, permission, or an
        unexpected exception) is logged and added to ``errored`` so the check
        can report it as unverified instead of silently treating it as clean.
        """
        for identifier in identifiers:
            try:
                if type_ == "user":
                    await self.client.users.by_user_id(identifier).get()
                elif type_ == "group":
                    await self.client.groups.by_group_id(identifier).get()
                elif type_ == "role":
                    await self.client.role_management.directory.role_definitions.by_unified_role_definition_id(
                        identifier
                    ).get()
                else:
                    continue
            except ODataError as error:
                status_code = getattr(error, "response_status_code", None)
                error_code = getattr(error.error, "code", None) if error.error else None
                if status_code == 404 or error_code == "Request_ResourceNotFound":
                    unresolved.add((type_, identifier))
                else:
                    errored.add((type_, identifier))
                    logger.warning(
                        f"Entra - Could not resolve {type_} '{identifier}' for "
                        f"Conditional Access reference check: "
                        f"{error.__class__.__name__}: {error}"
                    )
            except Exception as error:
                errored.add((type_, identifier))
                logger.warning(
                    f"Entra - Unexpected error resolving {type_} '{identifier}' "
                    f"for Conditional Access reference check: "
                    f"{error.__class__.__name__}: {error}"
                )


class ConditionalAccessPolicyState(Enum):
    ENABLED = "enabled"
    DISABLED = "disabled"
    ENABLED_FOR_REPORTING = "enabledForReportingButNotEnforced"


class UserAction(Enum):
    REGISTER_SECURITY_INFO = "urn:user:registersecurityinfo"
    REGISTER_DEVICE = "urn:user:registerdevice"


class ApplicationsConditions(BaseModel):
    included_applications: List[str]
    excluded_applications: List[str]
    included_user_actions: List[UserAction]


class GuestOrExternalUserType(Enum):
    """Guest or external user types for Conditional Access policies.

    Reference: https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessguestsorexternalusers
    """

    NONE = "none"
    INTERNAL_GUEST = "internalGuest"
    B2B_COLLABORATION_GUEST = "b2bCollaborationGuest"
    B2B_COLLABORATION_MEMBER = "b2bCollaborationMember"
    B2B_DIRECT_CONNECT_USER = "b2bDirectConnectUser"
    OTHER_EXTERNAL_USER = "otherExternalUser"
    SERVICE_PROVIDER = "serviceProvider"


class ExternalTenantsMembershipKind(Enum):
    """External tenant scope for guest or external user conditions."""

    ALL = "all"
    ENUMERATED = "enumerated"
    UNKNOWN_FUTURE_VALUE = "unknownFutureValue"


# All guest/external user types that represent actual guest or external users.
ALL_GUEST_USER_TYPES = {
    GuestOrExternalUserType.INTERNAL_GUEST,
    GuestOrExternalUserType.B2B_COLLABORATION_GUEST,
    GuestOrExternalUserType.B2B_COLLABORATION_MEMBER,
    GuestOrExternalUserType.B2B_DIRECT_CONNECT_USER,
    GuestOrExternalUserType.OTHER_EXTERNAL_USER,
    GuestOrExternalUserType.SERVICE_PROVIDER,
}


class GuestsOrExternalUsers(BaseModel):
    """Model representing guest or external user conditions in Conditional Access policies."""

    guest_or_external_user_types: List[GuestOrExternalUserType] = []
    external_tenants_membership_kind: Optional[ExternalTenantsMembershipKind] = None


class UsersConditions(BaseModel):
    """Model representing user conditions for Conditional Access policies."""

    included_groups: List[str]
    excluded_groups: List[str]
    included_users: List[str]
    excluded_users: List[str]
    included_roles: List[str]
    excluded_roles: List[str]
    included_guests_or_external_users: Optional[GuestsOrExternalUsers] = None
    excluded_guests_or_external_users: Optional[GuestsOrExternalUsers] = None


class RiskLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    NO_RISK = "none"


class ClientAppType(Enum):
    ALL = "all"
    BROWSER = "browser"
    MOBILE_APPS_AND_DESKTOP_CLIENTS = "mobileAppsAndDesktopClients"
    EXCHANGE_ACTIVE_SYNC = "exchangeActiveSync"
    OTHER_CLIENTS = "other"


class InsiderRiskLevel(Enum):
    """Insider risk levels for Conditional Access policies.

    Reference: https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessconditionset#conditionalaccessinsiderrisklevels-values
    """

    MINOR = "minor"
    MODERATE = "moderate"
    ELEVATED = "elevated"


class DeviceFilterMode(Enum):
    """Mode for device filter in Conditional Access policies."""

    INCLUDE = "include"
    EXCLUDE = "exclude"


class DeviceConditions(BaseModel):
    """Model representing device conditions for Conditional Access policies."""

    device_filter_mode: Optional[DeviceFilterMode] = None
    device_filter_rule: Optional[str] = None


class PlatformConditions(BaseModel):
    """Model representing platform conditions for Conditional Access policies."""

    include_platforms: List[str] = []
    exclude_platforms: List[str] = []

    @validator("include_platforms", "exclude_platforms", pre=True)
    @classmethod
    def normalize_platforms(cls, values):  # noqa: vulture
        if not values:
            return []

        normalized = []
        for platform in values:
            value = getattr(platform, "value", platform)
            if isinstance(value, str) and value:
                normalized.append(value.lower())

        return normalized


class TransferMethod(Enum):
    """Transfer methods for authentication flows in Conditional Access policies."""

    DEVICE_CODE_FLOW = "deviceCodeFlow"
    AUTHENTICATION_TRANSFER = "authenticationTransfer"


class AuthenticationFlows(BaseModel):
    """Model representing authentication flows conditions in Conditional Access policies."""

    transfer_methods: List[TransferMethod] = []


class LocationsCondition(BaseModel):
    """Model representing location conditions for Conditional Access policies."""

    include_locations: List[str] = []
    exclude_locations: List[str] = []


class Conditions(BaseModel):
    """Model representing conditions for Conditional Access policies."""

    application_conditions: Optional[ApplicationsConditions]
    user_conditions: Optional[UsersConditions]
    client_app_types: Optional[List[ClientAppType]]
    user_risk_levels: List[RiskLevel] = []
    sign_in_risk_levels: List[RiskLevel] = []
    insider_risk_levels: Optional[InsiderRiskLevel] = None
    platform_conditions: Optional[PlatformConditions] = None
    authentication_flows: Optional[AuthenticationFlows] = None
    device_conditions: Optional[DeviceConditions] = None
    locations: Optional[LocationsCondition] = None


class PersistentBrowser(BaseModel):
    is_enabled: bool
    mode: str


class SignInFrequencyInterval(Enum):
    TIME_BASED = "timeBased"
    EVERY_TIME = "everyTime"


class SignInFrequencyType(Enum):
    HOURS = "hours"
    DAYS = "days"


class SignInFrequency(BaseModel):
    is_enabled: bool
    frequency: Optional[int]
    type: Optional[SignInFrequencyType]
    interval: Optional[SignInFrequencyInterval]


class ApplicationEnforcedRestrictions(BaseModel):
    """Model representing application enforced restrictions session control."""

    is_enabled: bool = False


class SessionControls(BaseModel):
    """Model representing session controls for Conditional Access policies."""

    persistent_browser: PersistentBrowser
    sign_in_frequency: SignInFrequency
    application_enforced_restrictions: Optional[ApplicationEnforcedRestrictions] = None
    secure_sign_in_session_enabled: bool = False


class ConditionalAccessGrantControl(Enum):
    """
    Built-in grant controls for Conditional Access policies.
    Reference: https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessgrantcontrols
    """

    MFA = "mfa"
    BLOCK = "block"
    DOMAIN_JOINED_DEVICE = "domainJoinedDevice"
    PASSWORD_CHANGE = "passwordChange"
    COMPLIANT_DEVICE = "compliantDevice"
    APPROVED_APPLICATION = "approvedApplication"
    COMPLIANT_APPLICATION = "compliantApplication"
    TERMS_OF_USE = "termsOfUse"


class GrantControlOperator(Enum):
    AND = "AND"
    OR = "OR"


class GrantControls(BaseModel):
    built_in_controls: List[ConditionalAccessGrantControl]
    operator: GrantControlOperator
    authentication_strength: Optional[str]
    # What the authentication strength guarantees, e.g. ["mfa"] or ["none"]
    authentication_strength_requirements: List[str] = []
    # IDs of the terms of use and custom authentication factors
    other_controls: List[str] = []

    @property
    def requires_mfa(self) -> bool:
        """Whether access needs MFA, by itself or through an authentication strength."""
        if ConditionalAccessGrantControl.MFA in self.built_in_controls:
            return True
        # With OR, any other control can grant access instead of the strength
        return "mfa" in self.authentication_strength_requirements and (
            self.operator == GrantControlOperator.AND
            or not (self.built_in_controls or self.other_controls)
        )


class ConditionalAccessPolicy(BaseModel):
    id: str
    display_name: str
    conditions: Conditions
    session_controls: SessionControls
    grant_controls: GrantControls
    state: ConditionalAccessPolicyState


class DefaultUserRolePermissions(BaseModel):
    allowed_to_create_apps: Optional[bool]
    allowed_to_create_security_groups: Optional[bool]
    allowed_to_create_tenants: Optional[bool]
    allowed_to_read_bitlocker_keys_for_owned_device: Optional[bool]
    allowed_to_read_other_users: Optional[bool]
    odata_type: Optional[str]
    permission_grant_policies_assigned: Optional[List[str]] = None


class AuthorizationPolicy(BaseModel):
    """Tenant-wide authorization policy from Microsoft Entra ID."""

    id: str
    name: str
    description: str
    default_user_role_permissions: Optional[DefaultUserRolePermissions]
    guest_invite_settings: Optional[str]
    guest_user_role_id: Optional[UUID]
    allowed_to_use_sspr: Optional[bool] = None
    block_msol_powershell: Optional[bool] = None


# Well-known directory setting template IDs (from /groupSettings).
GROUP_UNIFIED_SETTINGS_TEMPLATE_ID = "62375ab9-6b52-47ed-826b-58e47e0e304b"
PASSWORD_RULE_SETTINGS_TEMPLATE_ID = "5cf42378-d67d-4f36-ba46-e8b86229381d"

# Well-known directory role template IDs.
GLOBAL_ADMINISTRATOR_ROLE_TEMPLATE_ID = "62e90394-69f5-4237-9190-012177145e10"
PRIVILEGED_ROLE_ADMINISTRATOR_ROLE_TEMPLATE_ID = "e8611ab8-c189-46e8-94e1-60213ab1f814"


class DeviceRegistrationMembershipType(str, Enum):
    """OData types for Entra device registration membership settings."""

    ALL = "#microsoft.graph.allDeviceRegistrationMembership"
    ENUMERATED = "#microsoft.graph.enumeratedDeviceRegistrationMembership"
    NONE = "#microsoft.graph.noDeviceRegistrationMembership"


class DeviceRegistrationPolicy(BaseModel):
    """Tenant device registration policy (policies/deviceRegistrationPolicy)."""

    user_device_quota: Optional[int] = None
    azure_ad_join_allowed_to_join_type: Optional[str] = None
    azure_ad_join_global_admins_enabled: Optional[bool] = None
    azure_ad_join_registering_users_type: Optional[str] = None
    local_admin_password_enabled: Optional[bool] = None


class ActivityBasedTimeoutPolicy(BaseModel):
    """Activity-based (idle session) timeout policy."""

    id: str
    display_name: Optional[str] = None
    web_session_idle_timeout_seconds: Optional[int] = None


class NamedLocation(BaseModel):
    """Conditional Access named location."""

    id: str
    display_name: Optional[str] = None
    is_trusted: bool = False
    is_ip_location: bool = False
    ip_ranges_count: int = 0


class PimRoleApprovalSetting(BaseModel):
    """PIM approval-to-activate setting for a directory role."""

    role_definition_id: str
    is_approval_required: bool = False
    has_approvers: bool = False


class AccessReviewDefinition(BaseModel):
    """Access review definition (identityGovernance/accessReviews/definitions)."""

    id: str
    display_name: Optional[str] = None
    status: Optional[str] = None
    scope_query: str = ""
    resource_scope_queries: List[str] = []
    principal_scope_queries: List[str] = []
    default_decision: Optional[str] = None
    default_decision_enabled: bool = False
    auto_apply_enabled: bool = False
    mail_notifications_enabled: bool = False
    reminders_enabled: bool = False
    duration_in_days: Optional[int] = None
    recurrence_pattern_type: Optional[str] = None
    recurrence_range_type: Optional[str] = None
    has_primary_reviewers: bool = False


class B2BCollaborationPolicy(BaseModel):
    """Legacy B2B collaboration (invitation domains) policy."""

    invitations_restricted_to_allowed_domains: bool = False
    allowed_domains: List[str] = []


class AuthenticationMethodsPolicySettings(BaseModel):
    """Microsoft Authenticator settings from the authentication methods policy."""

    authenticator_state: Optional[str] = None
    authenticator_display_app_information_state: Optional[str] = None
    authenticator_display_location_information_state: Optional[str] = None


class Organization(BaseModel):
    id: str
    name: str
    on_premises_sync_enabled: bool


class DirectorySyncSettings(BaseModel):
    """On-premises directory synchronization settings.

    Represents the synchronization configuration for a tenant, including feature
    flags that control hybrid identity behaviors such as password synchronization
    and Seamless SSO.
    """

    id: str
    password_sync_enabled: bool = False
    seamless_sso_enabled: bool = False
    block_soft_match_enabled: bool = False
    block_cloud_object_takeover_through_hard_match_enabled: bool = False


class AuthenticationMethodConfiguration(BaseModel):
    """Authentication method configuration from the authentication methods policy.

    Represents the state of a specific authentication method (e.g., SMS, Voice,
    FIDO2) within the tenant's authentication methods policy.

    Attributes:
        id: The authentication method identifier (e.g., 'sms', 'voice').
        state: The state of the authentication method ('enabled' or 'disabled').
    """

    id: str
    state: str = "disabled"


class Group(BaseModel):
    """Model representing a Microsoft Entra ID group."""

    id: str
    name: str
    groupTypes: List[str]
    membershipRule: Optional[str]
    membership_rule_processing_state: Optional[str] = None
    is_assignable_to_role: bool = False
    is_management_restricted: bool = False


class AdminConsentPolicy(BaseModel):
    admin_consent_enabled: bool
    notify_reviewers: bool
    email_reminders_to_reviewers: bool
    duration_in_days: int


class CredentialRestriction(BaseModel):
    """Model representing a single credential restriction configuration."""

    restriction_type: str
    state: Optional[str] = None
    max_lifetime: Optional[str] = None


class AppManagementRestrictions(BaseModel):
    """Model representing the credential restrictions for applications or service principals."""

    password_credentials: List[CredentialRestriction] = []
    key_credentials: List[CredentialRestriction] = []


class DefaultAppManagementPolicy(BaseModel):
    """Model representing the default app management policy for the tenant."""

    id: str
    name: str
    description: Optional[str]
    is_enabled: bool
    application_restrictions: Optional[AppManagementRestrictions] = None
    service_principal_restrictions: Optional[AppManagementRestrictions] = None


class AdminRoles(Enum):
    APPLICATION_ADMINISTRATOR = "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3"
    AUTHENTICATION_ADMINISTRATOR = "c4e39bd9-1100-46d3-8c65-fb160da0071f"
    BILLING_ADMINISTRATOR = "b0f54661-2d74-4c50-afa3-1ec803f12efe"
    CLOUD_APPLICATION_ADMINISTRATOR = "158c047a-c907-4556-b7ef-446551a6b5f7"
    CONDITIONAL_ACCESS_ADMINISTRATOR = "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9"
    EXCHANGE_ADMINISTRATOR = "29232cdf-9323-42fd-ade2-1d097af3e4de"
    GLOBAL_ADMINISTRATOR = "62e90394-69f5-4237-9190-012177145e10"
    GLOBAL_READER = "f2ef992c-3afb-46b9-b7cf-a126ee74c451"
    HELPDESK_ADMINISTRATOR = "729827e3-9c14-49f7-bb1b-9608f156bbb8"
    PASSWORD_ADMINISTRATOR = "966707d0-3269-4727-9be2-8c3a10f19b9d"
    PRIVILEGED_AUTHENTICATION_ADMINISTRATOR = "7be44c8a-adaf-4e2a-84d6-ab2649e08a13"
    PRIVILEGED_ROLE_ADMINISTRATOR = "e8611ab8-c189-46e8-94e1-60213ab1f814"
    SECURITY_ADMINISTRATOR = "194ae4cb-b126-40b2-bd5b-6091b380977d"
    SHAREPOINT_ADMINISTRATOR = "f28a1f50-f6e7-4571-818b-6a12f2af6b6c"
    USER_ADMINISTRATOR = "fe930be7-5e62-47db-91af-98c3a49a38b1"


class User(BaseModel):
    """Model representing a Microsoft Entra ID user.

    Attributes:
        id: The user's unique identifier.
        name: The user's display name.
        on_premises_sync_enabled: Whether the user is synced from on-premises directory.
        directory_roles_ids: List of directory role template IDs assigned to the user.
        is_mfa_capable: Whether the user has registered a strong authentication method for MFA.
        account_enabled: Whether the user account is enabled.
        authentication_methods: List of authentication method types registered by the user
            (e.g., 'fido2SecurityKey', 'microsoftAuthenticatorPush', 'mobilePhone').
        user_type: The user account type as reported by Microsoft Graph
            (typically 'Member' or 'Guest'). ``None`` when Microsoft Graph does not
            return the property; checks must not assume a default in that case.
        employee_hire_date: The user's hire date as reported by Microsoft Graph.
    """

    id: str
    name: str
    on_premises_sync_enabled: bool
    directory_roles_ids: List[str] = []
    is_mfa_capable: bool = False
    account_enabled: bool = True
    authentication_methods: List[str] = []
    user_type: Optional[str] = None
    employee_hire_date: Optional[datetime] = None


class InvitationsFrom(Enum):
    NONE = "none"
    ADMINS_AND_GUEST_INVITERS = "adminsAndGuestInviters"
    ADMINS_AND_GUEST_INVITERS_AND_MEMBERS = "adminsAndGuestInvitersAndAllMembers"
    EVERYONE = "everyone"


class AuthPolicyRoles(Enum):
    USER = UUID("a0b1b346-4d3e-4e8b-98f8-753987be4970")
    GUEST_USER = UUID("10dae51f-b6af-4016-8d66-8c2a99b929b3")
    GUEST_USER_ACCESS_RESTRICTED = UUID("2af84b1e-32c8-42b7-82bc-daa82404023b")


class OAuthAppPermission(BaseModel):
    """
    Model for OAuth application permission.

    Attributes:
        name: The permission name.
        target_app_id: The target application ID that provides this permission.
        target_app_name: The target application display name.
        permission_type: The type of permission (Application or Delegated).
        classification: Optional plane classification (e.g. Control Plane, Management Plane).
        privilege_level: The privilege level (High, Medium, Low).
        usage_status: The usage status (InUse or NotInUse).
    """

    name: str
    target_app_id: str = ""
    target_app_name: str = ""
    permission_type: str = ""
    classification: str = ""
    privilege_level: str = ""
    usage_status: str = ""


class OAuthApp(BaseModel):
    """
    Model for OAuth application from Defender XDR.

    Attributes:
        id: The application ID.
        name: The application display name.
        status: The application status (Enabled, Disabled, etc.).
        privilege_level: The overall privilege level of the app.
        permissions: List of permissions assigned to the app.
        service_principal_id: The service principal ID.
        is_admin_consented: Whether the app has admin consent.
        last_used_time: When the app was last used.
        app_origin: Whether the app is internal or external.
    """

    id: str
    name: str
    status: str = ""
    privilege_level: str = ""
    permissions: List[OAuthAppPermission] = []
    service_principal_id: str = ""
    is_admin_consented: bool = False
    last_used_time: Optional[str] = None
    app_origin: str = ""


class PasswordCredential(BaseModel):
    """Model representing a password credential (client secret) on a service principal.

    Attributes:
        key_id: The unique identifier of the credential.
        display_name: The optional display name of the credential.
        start_date_time: The time at which the credential becomes valid.
            ``None`` when the API does not report it.
        end_date_time: The expiration time of the credential. ``None`` indicates
            the secret has no recorded expiry and is treated as active.
    """

    key_id: str
    display_name: Optional[str] = None
    start_date_time: Optional[datetime] = None
    end_date_time: Optional[datetime] = None

    def is_active(self, now: Optional[datetime] = None) -> bool:
        """Return ``True`` when the credential has not expired.

        A credential with no ``end_date_time`` is assumed to be active, matching
        the behavior of the Microsoft Graph API when the field is omitted.
        """
        if self.end_date_time is None:
            return True
        reference = now or datetime.now(timezone.utc)
        return self.end_date_time > reference


class KeyCredential(BaseModel):
    """Model representing a key credential (certificate) on a service principal.

    Attributes:
        key_id: The unique identifier of the credential.
        display_name: The optional display name of the credential.
    """

    key_id: str
    display_name: Optional[str] = None


# Control Plane (Tier 0) role template IDs.
#
# Roles included grant tenant-wide control over identity, authentication, or the
# directory itself, so a credential compromise on any of them is equivalent to a
# tenant takeover. References:
#   https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/privileged-roles-permissions
#   https://learn.microsoft.com/en-us/security/privileged-access-workstations/privileged-access-access-model
TIER_0_ROLE_TEMPLATE_IDS = {
    "62e90394-69f5-4237-9190-012177145e10",  # Global Administrator
    "e8611ab8-c189-46e8-94e1-60213ab1f814",  # Privileged Role Administrator
    "7be44c8a-adaf-4e2a-84d6-ab2649e08a13",  # Privileged Authentication Administrator
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3",  # Application Administrator
    "158c047a-c907-4556-b7ef-446551a6b5f7",  # Cloud Application Administrator
    "c4e39bd9-1100-46d3-8c65-fb160da0071f",  # Authentication Administrator
    "0526716b-113d-4c15-b2c8-68e3c22b9f80",  # Authentication Policy Administrator
    "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9",  # Conditional Access Administrator
    "8329153b-31d0-4727-b945-745eb3bc5f31",  # Domain Name Administrator
    "be2f45a1-457d-42af-a067-6ec1fa63bc45",  # External Identity Provider Administrator
    "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2",  # Hybrid Identity Administrator
    "194ae4cb-b126-40b2-bd5b-6091b380977d",  # Security Administrator
    "fe930be7-5e62-47db-91af-98c3a49a38b1",  # User Administrator
    "d29b2b05-8046-44ba-8758-1e26182fcf32",  # Directory Synchronization Accounts
    "e00e864a-17c5-4a4b-9c06-f5b95a8d5bd8",  # Partner Tier2 Support
}

MICROSOFT_GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"

MICROSOFT_FIRST_PARTY_TENANT_IDS = {
    "72f988bf-86f1-41af-91ab-2d7cd011db47",
    "f8cdef31-a31e-4b4a-93e4-5f571e91255a",
}

EXCHANGE_MAILBOX_GRAPH_PERMISSIONS = {
    "Calendars.Read",
    "Calendars.ReadWrite",
    "Contacts.Read",
    "Contacts.ReadWrite",
    "Mail.Read",
    "Mail.ReadBasic",
    "Mail.ReadBasic.All",
    "Mail.ReadWrite",
    "Mail.Send",
    "MailboxSettings.Read",
    "MailboxSettings.ReadWrite",
}


class ServicePrincipal(BaseModel):
    """Model representing a Microsoft Entra ID service principal.

    Attributes:
        id: The service principal's unique identifier.
        name: The service principal's display name.
        app_id: The application ID associated with the service principal.
        app_owner_organization_id: Tenant ID of the application's publisher.
            For customer-owned apps this matches the audited tenant; the
            service-layer fetch uses this to filter out Microsoft first-party
            and third-party multi-tenant service principals that the customer
            cannot manage credentials for.
        password_credentials: List of password credentials (client secrets).
        key_credentials: List of key credentials (certificates).
        directory_role_template_ids: List of directory role template IDs permanently
            assigned to this service principal.
        sp_owner_ids: Principal IDs that own the service principal object.
            Populated only for service principals that hold a permanent Tier 0
            directory role assignment, to keep Graph traffic bounded.
        app_owner_ids: Principal IDs that own the parent app registration.
            Populated only for service principals that hold a permanent Tier 0
            directory role assignment.
    """

    id: str
    name: str
    app_id: str = ""
    app_owner_organization_id: Optional[str] = None
    password_credentials: List[PasswordCredential] = []
    key_credentials: List[KeyCredential] = []
    directory_role_template_ids: List[str] = []
    account_enabled: bool = True
    service_principal_type: str = "Application"
    exchange_mailbox_permissions: List[str] = []
    sp_owner_ids: List[str] = []
    app_owner_ids: List[str] = []


class AppRegistration(BaseModel):
    """Model representing a Microsoft Entra ID application registration.

    Attributes:
        id: The application object's unique identifier.
        app_id: The application (client) ID.
        name: The application's display name.
        password_credentials: List of password credentials (client secrets)
            registered on the application.
        web_redirect_uris: Redirect URIs configured for the web platform.
        spa_redirect_uris: Redirect URIs configured for the SPA platform.
        public_client_redirect_uris: Redirect URIs configured for the
            public client (mobile/desktop) platform.
    """

    id: str
    app_id: str = ""
    name: str = ""
    password_credentials: List[PasswordCredential] = []
    web_redirect_uris: List[str] = []
    spa_redirect_uris: List[str] = []
    public_client_redirect_uris: List[str] = []


class CrossTenantTarget(BaseModel):
    """A single target entry in a cross-tenant access target configuration.

    Attributes:
        target: The target identifier (e.g. ``AllUsers``, ``AllApplications``,
            or a specific group/application ID).
        target_type: The type of the target (e.g. ``user``, ``application``).
    """

    target: Optional[str] = None
    target_type: Optional[str] = None


class CrossTenantTargetConfiguration(BaseModel):
    """Target configuration for users/groups or applications in a B2B setting.

    Attributes:
        access_type: The access type (``allowed``, ``blocked``, or
            ``unknownFutureValue``). None if not set.
        targets: List of targets for this configuration.
    """

    access_type: Optional[str] = None
    targets: List[CrossTenantTarget] = []


class CrossTenantB2BSetting(BaseModel):
    """A B2B setting (collaboration or direct connect) within the cross-tenant policy.

    Attributes:
        users_and_groups: Target configuration for users and groups.
        applications: Target configuration for applications.
    """

    users_and_groups: Optional[CrossTenantTargetConfiguration] = None
    applications: Optional[CrossTenantTargetConfiguration] = None


class CrossTenantAccessDefault(BaseModel):
    """Default cross-tenant access policy configuration.

    Represents the tenant's default cross-tenant access policy, specifically
    the B2B collaboration outbound and B2B direct connect outbound settings.

    Attributes:
        b2b_collaboration_outbound: The outbound B2B collaboration setting.
        b2b_direct_connect_outbound: The outbound B2B direct connect setting.
    """

    b2b_collaboration_outbound: Optional[CrossTenantB2BSetting] = None
    b2b_direct_connect_outbound: Optional[CrossTenantB2BSetting] = None


class AccessPackageResource(BaseModel):
    """A resource registered in an entitlement management catalog.

    Attributes:
        id: The catalog-internal identifier of the resource entry.
        display_name: The display name stored on the catalog resource.
        origin_id: The directory object identifier (group ID or service
            principal ID) of the underlying resource.
        origin_system: The origin system type (e.g. ``AadGroup``,
            ``AadApplication``, ``SharePointOnline``).
    """

    id: str = ""
    display_name: str = ""
    origin_id: str = ""
    origin_system: str = ""


class AccessPackageResourceRoleScope(BaseModel):
    """A role-scope pair granted by an access package.

    Attributes:
        role_origin_id: The origin identifier of the role being granted
            (e.g. an app role ID or ``Member_<groupId>``).
        role_display_name: The display name of the role.
        role_origin_system: The origin system of the role.
        scope_origin_id: The origin identifier of the scope (the resource,
            e.g. a service principal ID or group ID).
        scope_origin_system: The origin system of the scope.
    """

    role_origin_id: str = ""
    role_display_name: str = ""
    role_origin_system: str = ""
    scope_origin_id: str = ""
    scope_origin_system: str = ""


class AccessPackage(BaseModel):
    """An access package within an entitlement management catalog.

    Attributes:
        id: The access package identifier.
        display_name: The display name of the access package.
        catalog_id: The identifier of the parent catalog.
        resource_role_scopes: The list of resource role scopes granted by
            this access package, or ``None`` if they could not be read.
        resource_role_scopes_error: Error message if the role scopes could
            not be read, ``None`` otherwise.
    """

    id: str = ""
    display_name: str = ""
    catalog_id: str = ""
    resource_role_scopes: Optional[List[AccessPackageResourceRoleScope]] = None
    resource_role_scopes_error: Optional[str] = None


class AccessPackageCatalog(BaseModel):
    """An entitlement management access package catalog.

    Attributes:
        id: The catalog identifier.
        display_name: The display name of the catalog.
        catalog_type: The catalog type (e.g. ``userManaged``,
            ``serviceDefault``).
        state: The catalog state (e.g. ``published``, ``unpublished``).
        resources: The list of resources registered in the catalog, or
            ``None`` if they could not be read.
        resources_error: Error message if resources could not be read.
        access_packages: The list of access packages in the catalog, or
            ``None`` if they could not be read.
        access_packages_error: Error message if access packages could not
            be read.
    """

    id: str = ""
    display_name: str = ""
    catalog_type: str = ""
    state: str = ""
    resources: Optional[List[AccessPackageResource]] = None
    resources_error: Optional[str] = None
    access_packages: Optional[List[AccessPackage]] = None
    access_packages_error: Optional[str] = None


class ApproverStatus(str, Enum):
    """Resolution status for an access package assignment policy approver."""

    VALID = "valid"
    USER_DELETED = "user_deleted"
    USER_DISABLED = "user_disabled"
    GROUP_DELETED = "group_deleted"
    GROUP_EMPTY = "group_empty"
    INVALID_ENTRY = "invalid_entry"
    ERROR = "error"


class ApproverResolution(BaseModel):
    """Result of resolving a single approver against Microsoft Graph.

    Attributes:
        status: The resolution status (valid, deleted, disabled, empty, error).
        display_name: The approver's display name when available.
    """

    status: ApproverStatus = ApproverStatus.VALID
    display_name: Optional[str] = None


class Approver(BaseModel):
    """A primary approver in an access package approval stage.

    Attributes:
        odata_type: The OData type discriminator (e.g.
            ``#microsoft.graph.singleUser``).
        user_id: The user ID for ``singleUser`` approvers.
        group_id: The group ID for ``groupMembers`` approvers.
        display_name: Optional display name from the policy payload.
        resolution: The validation result after Graph lookup. ``None`` for
            approver types that cannot be validated statically (manager,
            sponsor).
    """

    odata_type: str = ""
    user_id: Optional[str] = None
    group_id: Optional[str] = None
    display_name: Optional[str] = None
    resolution: Optional[ApproverResolution] = None


class ApprovalStage(BaseModel):
    """An approval stage within an access package assignment policy.

    Attributes:
        primary_approvers: The list of primary approvers for this stage.
    """

    primary_approvers: List[Approver] = []


class AccessPackageAssignmentPolicy(BaseModel):
    """An access package assignment policy that requires approval.

    Attributes:
        id: The policy's unique identifier.
        display_name: The policy's display name.
        access_package_id: The ID of the parent access package.
        access_package_name: The display name of the parent access package.
        is_approval_required_for_add: Whether approval is required for new
            access requests.
        is_approval_required_for_update: Whether approval is required for
            access renewal.
        stages: The approval stages with their primary approvers.
    """

    id: str
    display_name: str = ""
    access_package_id: str = ""
    access_package_name: str = ""
    is_approval_required_for_add: bool = False
    is_approval_required_for_update: bool = False
    stages: List[ApprovalStage] = []
