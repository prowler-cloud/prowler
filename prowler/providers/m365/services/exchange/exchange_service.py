import asyncio
from enum import Enum
from typing import Optional

from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.providers.m365.lib.service.service import M365Service
from prowler.providers.m365.m365_provider import M365Provider

SYSTEM_MAILBOX_TYPES = {
    "DiscoveryMailbox",
    "ArbitrationMailbox",
    "AuditLogMailbox",
    "MonitoringMailbox",
    "AuxAuditLogMailbox",
    "SystemMailbox",
}


class Exchange(M365Service):
    """
    Exchange Online service for Microsoft 365.

    This service provides access to Exchange Online resources and configurations
    including organization settings, mailboxes, transport rules, and policies.
    """

    def __init__(self, provider: M365Provider):
        """
        Initialize the Exchange service.

        Args:
            provider: The M365Provider instance for authentication and configuration.
        """
        super().__init__(provider)
        self.organization_config = None
        self.mailboxes_config = []
        self.external_mail_config = []
        self.transport_rules = []
        self.transport_config = None
        self.mailbox_policies = []
        self.role_assignment_policies = []
        self.mailbox_audit_properties = []
        self.shared_mailboxes = []
        self.application_access_policies = None
        self.mailboxes = None

        if self.powershell:
            if self.powershell.connect_exchange_online():
                self.organization_config = self._get_organization_config()
                self.mailboxes_config = self._get_mailbox_audit_config()
                self.external_mail_config = self._get_external_mail_config()
                self.transport_rules = self._get_transport_rules()
                self.transport_config = self._get_transport_config()
                self.mailbox_policies = self._get_mailbox_policy()
                self.role_assignment_policies = self._get_role_assignment_policies()
                self.mailbox_audit_properties = self._get_mailbox_audit_properties()
                self.shared_mailboxes = self._get_shared_mailboxes()
                self.application_access_policies = (
                    self._get_application_access_policies()
                )
                self.mailboxes = self._get_mailboxes()
            self.powershell.close()

        # Fetch license count via Graph API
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

        if not loop.is_running():
            total_paid_licenses = loop.run_until_complete(
                self._get_total_paid_licenses()
            )

            if created_loop:
                asyncio.set_event_loop(None)
                loop.close()

            if self.organization_config is not None:
                self.organization_config.total_paid_licenses = total_paid_licenses

    async def _get_total_paid_licenses(self) -> Optional[int]:
        """Fetch total paid license count from Microsoft Graph subscribed SKUs."""
        logger.info("Microsoft365 - Getting total paid license count...")
        try:
            subscribed_skus = await self.client.subscribed_skus.get()
            total = 0
            for sku in getattr(subscribed_skus, "value", []) or []:
                prepaid_units = getattr(sku, "prepaid_units", None)
                if prepaid_units:
                    enabled = getattr(prepaid_units, "enabled", 0) or 0
                    total += enabled
            return total
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            return None

    def _get_organization_config(self):
        """Retrieve the Exchange Online organization configuration.

        Reads Get-OrganizationConfig via Exchange Online PowerShell. Boolean
        properties that can come back null (never configured) are normalized to
        their platform defaults, e.g. RejectDirectSend to False.

        Returns:
            Optional[Organization]: The parsed organization configuration, or
            None when unavailable or on error.
        """
        logger.info("Microsoft365 - Getting Exchange Organization configuration...")
        organization_config = None
        try:
            organization_configuration = self.powershell.get_organization_config()
            if organization_configuration:
                organization_config = Organization(
                    name=organization_configuration.get("Name", ""),
                    guid=organization_configuration.get("Guid", ""),
                    audit_disabled=organization_configuration.get(
                        "AuditDisabled", False
                    ),
                    oauth_enabled=organization_configuration.get(
                        "OAuth2ClientProfileEnabled", True
                    ),
                    mailtips_enabled=organization_configuration.get(
                        "MailTipsAllTipsEnabled", True
                    ),
                    mailtips_external_recipient_enabled=organization_configuration.get(
                        "MailTipsExternalRecipientsTipsEnabled", False
                    ),
                    mailtips_group_metrics_enabled=organization_configuration.get(
                        "MailTipsGroupMetricsEnabled", True
                    ),
                    mailtips_large_audience_threshold=organization_configuration.get(
                        "MailTipsLargeAudienceThreshold", 25
                    ),
                    delayed_delicensing_enabled=organization_configuration.get(
                        "DelayedDelicensingEnabled", False
                    ),
                    # Can be null on tenants where the setting was never
                    # configured; null keeps the platform default (disabled).
                    reject_direct_send=organization_configuration.get(
                        "RejectDirectSend"
                    )
                    is True,
                )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return organization_config

    def _get_mailbox_audit_config(self):
        logger.info("Microsoft365 - Getting mailbox audit configuration...")
        mailboxes_config = []
        try:
            mailbox_audit_data = self.powershell.get_mailbox_audit_config()
            for mailbox_audit_config in mailbox_audit_data:
                mailboxes_config.append(
                    MailboxAuditConfig(
                        name=mailbox_audit_config.get("Name", ""),
                        id=mailbox_audit_config.get("Id", ""),
                        audit_bypass_enabled=mailbox_audit_config.get(
                            "AuditBypassEnabled", True
                        ),
                    )
                )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return mailboxes_config

    def _get_external_mail_config(self):
        logger.info("Microsoft365 - Getting external mail configuration...")
        external_mail_config = []
        try:
            external_mail_configuration = self.powershell.get_external_mail_config()
            if not external_mail_configuration:
                return external_mail_config
            if isinstance(external_mail_configuration, dict):
                external_mail_configuration = [external_mail_configuration]
            for external_mail in external_mail_configuration:
                if external_mail:
                    external_mail_config.append(
                        ExternalMailConfig(
                            identity=external_mail.get("Identity", ""),
                            external_mail_tag_enabled=external_mail.get(
                                "Enabled", False
                            ),
                        )
                    )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return external_mail_config

    def _get_transport_rules(self):
        logger.info("Microsoft365 - Getting transport rules configuration...")
        transport_rules = []
        try:
            rules_data = self.powershell.get_transport_rules()
            if not rules_data:
                return transport_rules
            if isinstance(rules_data, dict):
                rules_data = [rules_data]
            for rule in rules_data:
                if rule:
                    sender_domain_is = rule.get("SenderDomainIs", [])
                    if sender_domain_is is None:
                        sender_domain_is = []

                    redirect_message_to = rule.get("RedirectMessageTo", [])
                    if redirect_message_to is None:
                        redirect_message_to = []

                    raw_state = rule.get("State", "Enabled")
                    if isinstance(raw_state, int):
                        state = "Disabled" if raw_state == 1 else "Enabled"
                    else:
                        state = str(raw_state) if raw_state is not None else "Enabled"

                    transport_rules.append(
                        TransportRule(
                            name=rule.get("Name", ""),
                            scl=rule.get("SetSCL", None),
                            sender_domain_is=sender_domain_is,
                            redirect_message_to=redirect_message_to,
                            state=state,
                        )
                    )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return transport_rules

    def _get_transport_config(self):
        logger.info("Microsoft365 - Getting transport configuration...")
        transport_config = []
        try:
            transport_configuration = self.powershell.get_transport_config()
            if transport_configuration:
                transport_config = TransportConfig(
                    smtp_auth_disabled=transport_configuration.get(
                        "SmtpClientAuthenticationDisabled", False
                    ),
                )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return transport_config

    def _get_mailbox_policy(self):
        """Retrieve the OWA mailbox policies.

        Reads Get-OwaMailboxPolicy via Exchange Online PowerShell. The personal
        account properties can come back null (never configured) and are
        normalized to their platform defaults (enabled).

        Returns:
            List[MailboxPolicy]: The parsed OWA mailbox policies, empty on error.
        """
        logger.info("Microsoft365 - Getting mailbox policy configuration...")
        mailbox_policies = []
        try:
            policies_data = self.powershell.get_mailbox_policy()
            if policies_data:
                if isinstance(policies_data, dict):
                    policies_data = [policies_data]
                for policy in policies_data:
                    if policy:
                        mailbox_policies.append(
                            MailboxPolicy(
                                id=policy.get("Id", ""),
                                additional_storage_enabled=policy.get(
                                    "AdditionalStorageProvidersAvailable", True
                                ),
                                # These properties can be null on tenants where the
                                # setting was never configured; null keeps the
                                # platform default.
                                is_default=policy.get("IsDefault") is True,
                                personal_accounts_enabled=policy.get(
                                    "PersonalAccountsEnabled"
                                )
                                is not False,
                                personal_account_calendars_enabled=policy.get(
                                    "PersonalAccountCalendarsEnabled"
                                )
                                is not False,
                            )
                        )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return mailbox_policies

    def _get_role_assignment_policies(self):
        logger.info("Microsoft365 - Getting role assignment policies...")
        role_assignment_policies = []
        try:
            policies_data = self.powershell.get_role_assignment_policies()
            if not policies_data:
                return role_assignment_policies
            if isinstance(policies_data, dict):
                policies_data = [policies_data]
            for policy in policies_data:
                if policy:
                    role_assignment_policies.append(
                        RoleAssignmentPolicy(
                            name=policy.get("Name", ""),
                            id=policy.get("Guid", ""),
                            assigned_roles=policy.get("AssignedRoles", []),
                        )
                    )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return role_assignment_policies

    def _get_mailbox_audit_properties(self):
        """
        Get mailbox audit properties for all mailboxes.

        Returns:
            list[MailboxAuditProperties]: List of mailbox audit property configurations.
        """
        logger.info("Microsoft365 - Getting mailbox audit properties...")
        mailbox_audit_properties = []
        try:
            mailbox_audit_properties_info = (
                self.powershell.get_mailbox_audit_properties()
            )
            if not mailbox_audit_properties_info:
                return mailbox_audit_properties
            if isinstance(mailbox_audit_properties_info, dict):
                mailbox_audit_properties_info = [mailbox_audit_properties_info]
            for mailbox_audit_property in mailbox_audit_properties_info:
                if mailbox_audit_property:
                    mailbox_audit_properties.append(
                        MailboxAuditProperties(
                            name=mailbox_audit_property.get("UserPrincipalName", ""),
                            audit_enabled=mailbox_audit_property.get(
                                "AuditEnabled", False
                            ),
                            audit_admin=mailbox_audit_property.get("AuditAdmin", []),
                            audit_delegate=mailbox_audit_property.get(
                                "AuditDelegate", []
                            ),
                            audit_owner=mailbox_audit_property.get("AuditOwner", []),
                            audit_log_age=int(
                                mailbox_audit_property.get(
                                    "AuditLogAgeLimit", "90.00:00:00"
                                ).split(".")[0]
                            ),
                            identity=mailbox_audit_property.get("Identity", ""),
                        )
                    )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return mailbox_audit_properties

    def _get_shared_mailboxes(self):
        """
        Get all shared mailboxes from Exchange Online.

        Retrieves shared mailboxes with their external directory object IDs
        for cross-referencing with Entra ID user accounts.

        Returns:
            list[SharedMailbox]: List of shared mailbox configurations.
        """
        logger.info("Microsoft365 - Getting shared mailboxes...")
        shared_mailboxes = []
        try:
            shared_mailboxes_data = self.powershell.get_shared_mailboxes()
            if not shared_mailboxes_data:
                return shared_mailboxes
            if isinstance(shared_mailboxes_data, dict):
                shared_mailboxes_data = [shared_mailboxes_data]
            for shared_mailbox in shared_mailboxes_data:
                if shared_mailbox:
                    shared_mailboxes.append(
                        SharedMailbox(
                            name=shared_mailbox.get("DisplayName", ""),
                            user_principal_name=shared_mailbox.get(
                                "UserPrincipalName", ""
                            ),
                            external_directory_object_id=shared_mailbox.get(
                                "ExternalDirectoryObjectId", ""
                            ),
                            identity=shared_mailbox.get("Identity", ""),
                        )
                    )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
        return shared_mailboxes

    def _get_application_access_policies(self):
        """
        Get Exchange Online Application Access Policies.

        Returns:
            Optional[list[ApplicationAccessPolicy]]: List of application access
            policies, or None if the PowerShell command failed.
        """
        logger.info("Microsoft365 - Getting application access policies...")

        application_access_policies = []

        try:
            policies_data = self.powershell.get_application_access_policies()

            if not policies_data:
                return application_access_policies

            if isinstance(policies_data, dict):
                policies_data = [policies_data]

            for policy in policies_data:
                if policy:
                    application_access_policies.append(
                        ApplicationAccessPolicy(
                            identity=policy.get("Identity", ""),
                            app_id=policy.get("AppId", ""),
                            access_right=policy.get(
                                "AccessRight",
                                "",
                            ),
                            description=policy.get(
                                "Description",
                                "",
                            ),
                        )
                    )

        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}"
                f"[{error.__traceback__.tb_lineno}]: {error}"
            )
            return None

        return application_access_policies

    def _get_mailboxes(self) -> Optional[list["Mailbox"]]:
        """
        Get all recipient-facing mailboxes from Exchange Online.

        Retrieves mailboxes of types UserMailbox, SharedMailbox, RoomMailbox
        and EquipmentMailbox. System-managed mailbox types are excluded as
        they are controlled by Microsoft and are not subject to domain policy.

        Returns:
            list[Mailbox]: List of mailboxes with their primary SMTP address
                and recipient type details. Returns ``None`` when the
                underlying PowerShell cmdlet raises, so callers can
                distinguish "PowerShell unavailable" from "empty tenant".
        """
        logger.info("Microsoft365 - Getting mailboxes...")
        mailboxes = []
        try:
            mailboxes_data = self.powershell.get_mailboxes()
            if not mailboxes_data:
                return mailboxes
            # PowerShell can return a single dict instead of a list when only
            # one result is returned; normalize to a list for uniform handling.
            if isinstance(mailboxes_data, dict):
                mailboxes_data = [mailboxes_data]
            for mailbox in mailboxes_data:
                if mailbox:
                    recipient_type = mailbox.get("RecipientTypeDetails", "")
                    if recipient_type in SYSTEM_MAILBOX_TYPES:
                        continue
                    mailboxes.append(
                        Mailbox(
                            identity=mailbox.get("Identity", ""),
                            name=mailbox.get("DisplayName", ""),
                            primary_smtp_address=mailbox.get("PrimarySmtpAddress", ""),
                            recipient_type_details=recipient_type,
                        )
                    )
            return mailboxes
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            return None


class Organization(BaseModel):
    """
    Model for Exchange Online organization configuration.

    Attributes:
        name: Organization display name.
        guid: Organization unique identifier.
        audit_disabled: Whether auditing is disabled for the organization.
        oauth_enabled: Whether OAuth 2.0 (Modern Authentication) is enabled.
        mailtips_enabled: Whether MailTips are enabled.
        mailtips_external_recipient_enabled: Whether MailTips for external recipients are enabled.
        mailtips_group_metrics_enabled: Whether MailTips group metrics are enabled.
        mailtips_large_audience_threshold: Threshold for large audience MailTips.
        delayed_delicensing_enabled: Whether Delicensing Resiliency is enabled.
        total_paid_licenses: Total paid licenses in the tenant, or None if unknown.
    """

    name: str
    guid: str
    audit_disabled: bool
    oauth_enabled: bool
    mailtips_enabled: bool
    mailtips_external_recipient_enabled: bool
    mailtips_group_metrics_enabled: bool
    mailtips_large_audience_threshold: int
    delayed_delicensing_enabled: bool = False
    total_paid_licenses: Optional[int] = None
    reject_direct_send: bool = False


class MailboxAuditConfig(BaseModel):
    name: str
    id: str
    audit_bypass_enabled: bool


class ExternalMailConfig(BaseModel):
    identity: str
    external_mail_tag_enabled: bool


class TransportRule(BaseModel):
    name: str
    scl: Optional[int] = None
    sender_domain_is: Optional[list[str]] = None
    redirect_message_to: Optional[list[str]] = None
    state: str = "Enabled"


class TransportConfig(BaseModel):
    smtp_auth_disabled: bool


class MailboxPolicy(BaseModel):
    id: str
    additional_storage_enabled: bool
    is_default: bool = False
    personal_accounts_enabled: bool = True
    personal_account_calendars_enabled: bool = True


class RoleAssignmentPolicy(BaseModel):
    name: str
    id: str
    assigned_roles: list[str]


class AddinRoles(Enum):
    MY_CUSTOM_APPS = "My Custom Apps"
    MY_MARKETPLACE_APPS = "My Marketplace Apps"
    MY_READWRITE_MAILBOX_APPS = "My ReadWriteMailbox Apps"


class MailboxAuditProperties(BaseModel):
    name: str
    audit_enabled: bool
    audit_admin: list[str]
    audit_delegate: list[str]
    audit_owner: list[str]
    audit_log_age: int
    identity: str


class AuditAdmin(Enum):
    APPLY_RECORD = "ApplyRecord"
    COPY = "Copy"
    CREATE = "Create"
    FOLDER_BIND = "FolderBind"
    HARD_DELETE = "HardDelete"
    MOVE = "Move"
    MOVE_TO_DELETED_ITEMS = "MoveToDeletedItems"
    SEND_AS = "SendAs"
    SEND_ON_BEHALF = "SendOnBehalf"
    SOFT_DELETE = "SoftDelete"
    UPDATE = "Update"
    UPDATE_CALENDAR_DELEGATION = "UpdateCalendarDelegation"
    UPDATE_FOLDER_PERMISSIONS = "UpdateFolderPermissions"
    UPDATE_INBOX_RULES = "UpdateInboxRules"


class AuditDelegate(Enum):
    APPLY_RECORD = "ApplyRecord"
    CREATE = "Create"
    FOLDER_BIND = "FolderBind"
    HARD_DELETE = "HardDelete"
    MOVE = "Move"
    MOVE_TO_DELETED_ITEMS = "MoveToDeletedItems"
    SEND_AS = "SendAs"
    SEND_ON_BEHALF = "SendOnBehalf"
    SOFT_DELETE = "SoftDelete"
    UPDATE = "Update"
    UPDATE_FOLDER_PERMISSIONS = "UpdateFolderPermissions"
    UPDATE_INBOX_RULES = "UpdateInboxRules"


class AuditOwner(Enum):
    """Audit actions for mailbox owner operations."""

    APPLY_RECORD = "ApplyRecord"
    CREATE = "Create"
    HARD_DELETE = "HardDelete"
    MAILBOX_LOGIN = "MailboxLogin"
    MOVE = "Move"
    MOVE_TO_DELETED_ITEMS = "MoveToDeletedItems"
    SOFT_DELETE = "SoftDelete"
    UPDATE = "Update"
    UPDATE_CALENDAR_DELEGATION = "UpdateCalendarDelegation"
    UPDATE_FOLDER_PERMISSIONS = "UpdateFolderPermissions"
    UPDATE_INBOX_RULES = "UpdateInboxRules"


class SharedMailbox(BaseModel):
    """
    Model for Exchange Online shared mailbox.

    Attributes:
        name: Display name of the shared mailbox.
        user_principal_name: User principal name (email) of the shared mailbox.
        external_directory_object_id: The Entra ID object ID for cross-referencing.
        identity: Identity of the shared mailbox in Exchange.
    """

    name: str
    user_principal_name: str
    external_directory_object_id: str
    identity: str


class ApplicationAccessPolicy(BaseModel):
    """
    Model for Exchange Online Application Access Policy.
    """

    identity: str
    app_id: str
    access_right: str
    description: str


class Mailbox(BaseModel):
    """
    Model for an Exchange Online recipient-facing mailbox.

    Attributes:
        identity: The unique identity of the mailbox in Exchange.
        name: Display name of the mailbox.
        primary_smtp_address: The primary SMTP address used for outbound mail
            and the From: header. This is the address the check evaluates.
        recipient_type_details: The mailbox type (e.g., UserMailbox,
            SharedMailbox, RoomMailbox, EquipmentMailbox).
    """

    identity: str
    name: str
    primary_smtp_address: str
    recipient_type_details: str
