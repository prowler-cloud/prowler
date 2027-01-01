import asyncio
import importlib
import json
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, call, patch

import httpx
import pytest
from azure.core.credentials import AccessToken
from kiota_serialization_json.json_parse_node_factory import JsonParseNodeFactory
from msgraph.generated.models.conditional_access_policy import (
    ConditionalAccessPolicy as GraphConditionalAccessPolicy,
)

from prowler.providers.m365.m365_provider import M365Provider
from prowler.providers.m365.models import M365IdentityInfo, M365RegionConfig
from prowler.providers.m365.services.entra import entra_service
from tests.providers.m365.m365_fixtures import DOMAIN, set_mocked_m365_provider

AdminConsentPolicy = entra_service.AdminConsentPolicy
AdminRoles = entra_service.AdminRoles
ApplicationEnforcedRestrictions = entra_service.ApplicationEnforcedRestrictions
ApplicationsConditions = entra_service.ApplicationsConditions
AppManagementRestrictions = entra_service.AppManagementRestrictions
AuthorizationPolicy = entra_service.AuthorizationPolicy
AuthPolicyRoles = entra_service.AuthPolicyRoles
ConditionalAccessGrantControl = entra_service.ConditionalAccessGrantControl
ConditionalAccessPolicy = entra_service.ConditionalAccessPolicy
ConditionalAccessPolicyState = entra_service.ConditionalAccessPolicyState
Conditions = entra_service.Conditions
CredentialRestriction = entra_service.CredentialRestriction
DefaultAppManagementPolicy = entra_service.DefaultAppManagementPolicy
DefaultUserRolePermissions = entra_service.DefaultUserRolePermissions
DeviceRegistrationMembershipType = entra_service.DeviceRegistrationMembershipType
DeviceRegistrationPolicy = entra_service.DeviceRegistrationPolicy
Entra = entra_service.Entra
GrantControlOperator = entra_service.GrantControlOperator
GrantControls = entra_service.GrantControls
InvitationsFrom = entra_service.InvitationsFrom
Organization = entra_service.Organization
PersistentBrowser = entra_service.PersistentBrowser
SessionControls = entra_service.SessionControls
SignInFrequency = entra_service.SignInFrequency
SignInFrequencyInterval = entra_service.SignInFrequencyInterval
SignInFrequencyType = entra_service.SignInFrequencyType
User = entra_service.User
UserAction = entra_service.UserAction
UsersConditions = entra_service.UsersConditions

REGION_CONFIG = M365RegionConfig(base_url="https://graph.microsoft.us")


def _get_access_review_definitions(definition):
    service = Entra.__new__(Entra)
    service.region_config = REGION_CONFIG
    request_information = MagicMock()
    service.client = SimpleNamespace(
        identity_governance=SimpleNamespace(
            with_url=MagicMock(
                return_value=SimpleNamespace(
                    to_get_request_information=MagicMock(
                        return_value=request_information
                    )
                )
            )
        ),
        request_adapter=SimpleNamespace(
            send_primitive_async=AsyncMock(
                return_value=json.dumps({"value": [definition]}).encode()
            )
        ),
    )
    return asyncio.run(service._get_access_review_definitions())


class TestAccessReviewDefinitions:
    @pytest.mark.parametrize(
        ("settings", "expected"),
        [
            ({"defaultDecisionEnabled": True}, True),
            ({"defaultDecisionEnabled": False}, False),
            ({}, False),
        ],
    )
    def test_parses_default_decision_enabled(self, settings, expected):
        definitions = _get_access_review_definitions(
            {"id": "review-1", "settings": settings}
        )

        assert definitions[0].default_decision_enabled is expected

    def test_parses_recurrence_and_top_level_reviewers(self):
        definitions = _get_access_review_definitions(
            {
                "id": "review-1",
                "reviewers": [{"query": "/users/reviewer-1"}],
                "settings": {
                    "recurrence": {
                        "pattern": {"type": "weekly"},
                        "range": {"type": "noEnd"},
                    }
                },
            }
        )

        assert definitions[0].recurrence_pattern_type == "weekly"
        assert definitions[0].recurrence_range_type == "noEnd"
        assert definitions[0].has_primary_reviewers is True

    def test_uses_reviewers_from_every_configured_stage(self):
        definitions = _get_access_review_definitions(
            {
                "id": "review-1",
                "reviewers": [],
                "stageSettings": [
                    {"reviewers": [{"query": "/users/reviewer-1"}]},
                    {"reviewers": [{"query": "/users/reviewer-2"}]},
                ],
            }
        )

        assert definitions[0].has_primary_reviewers is True

    @pytest.mark.parametrize(
        "reviewer_configuration",
        [
            {"fallbackReviewers": [{"query": "/users/fallback-1"}]},
            {
                "reviewers": [{"query": "/users/top-level-reviewer"}],
                "stageSettings": [
                    {"reviewers": [{"query": "/users/stage-reviewer"}]},
                    {"reviewers": []},
                ],
            },
        ],
    )
    def test_fallback_or_incomplete_stage_reviewers_do_not_count(
        self, reviewer_configuration
    ):
        definitions = _get_access_review_definitions(
            {"id": "review-1", **reviewer_configuration}
        )

        assert definitions[0].has_primary_reviewers is False

    @pytest.mark.parametrize(
        "terminal_response",
        [b"", json.dumps({"value": []}).encode()],
    )
    def test_preserves_definitions_when_terminal_page_is_empty(self, terminal_response):
        service = Entra.__new__(Entra)
        service.region_config = REGION_CONFIG
        first_page = json.dumps(
            {
                "value": [{"id": "review-1", "displayName": "Guest Review"}],
                "@odata.nextLink": "next-link",
            }
        ).encode()
        send_mock = AsyncMock(side_effect=[first_page, terminal_response])
        with_url_mock = MagicMock(
            side_effect=[
                SimpleNamespace(
                    to_get_request_information=MagicMock(return_value="request-1")
                ),
                SimpleNamespace(
                    to_get_request_information=MagicMock(return_value="request-2")
                ),
            ]
        )
        service.client = SimpleNamespace(
            identity_governance=SimpleNamespace(with_url=with_url_mock),
            request_adapter=SimpleNamespace(send_primitive_async=send_mock),
        )

        definitions = asyncio.run(service._get_access_review_definitions())

        assert [definition.id for definition in definitions] == ["review-1"]
        assert send_mock.await_count == 2
        assert with_url_mock.call_args_list[-1] == call("next-link")

    def test_error_returns_no_access_review_definitions(self):
        service = Entra.__new__(Entra)
        service.region_config = REGION_CONFIG
        service.client = SimpleNamespace(
            identity_governance=SimpleNamespace(
                with_url=MagicMock(
                    return_value=SimpleNamespace(
                        to_get_request_information=MagicMock(return_value="request-1")
                    )
                )
            ),
            request_adapter=SimpleNamespace(
                send_primitive_async=AsyncMock(side_effect=RuntimeError("Graph error"))
            ),
        )

        assert asyncio.run(service._get_access_review_definitions()) == []


class TestRegionGraphHost:
    def test_hand_built_urls_target_the_region_graph_host(self):
        requested = []

        async def record_request(_, request):
            requested.append((request.url.host, request.url.path))
            return httpx.Response(200, json={"value": []}, request=request)

        credential = MagicMock()
        credential.get_token.return_value = AccessToken("token", 9999999999)
        region_config = M365Provider.setup_region_config("M365USGovernment")
        service = Entra.__new__(Entra)
        service.region_config = region_config
        service.client = M365Provider.build_graph_client(credential, region_config)

        async def call_graph():
            await service._get_access_review_definitions()
            await service._get_pim_role_approval_settings()
            await service._get_authentication_methods_policy_settings()
            await service._get_b2b_collaboration_policy()

        with patch.object(
            httpx.AsyncHTTPTransport, "handle_async_request", record_request
        ):
            asyncio.run(call_graph())

        assert requested == [
            (
                "graph.microsoft.us",
                "/v1.0/identityGovernance/accessReviews/definitions",
            ),
            ("graph.microsoft.us", "/v1.0/policies/roleManagementPolicyAssignments"),
            ("graph.microsoft.us", "/v1.0/policies/authenticationMethodsPolicy"),
            ("graph.microsoft.us", "/beta/legacy/policies"),
        ]


class TestPimRoleApprovalSettings:
    def test_paginates_and_parses_role_approval_settings(self):
        service = Entra.__new__(Entra)
        service.region_config = REGION_CONFIG
        first_page = json.dumps(
            {
                "value": [
                    {"policy": {"rules": []}},
                    {
                        "roleDefinitionId": "role-unrelated",
                        "policy": {"rules": [{"id": "Unrelated_Rule"}]},
                    },
                    {
                        "roleDefinitionId": "role-approval-required",
                        "policy": {
                            "rules": [
                                {
                                    "id": "Approval_EndUser_Assignment",
                                    "setting": {
                                        "isApprovalRequired": True,
                                        "approvalStages": [
                                            {"primaryApprovers": []},
                                            {
                                                "primaryApprovers": [
                                                    {"id": "approver-1"}
                                                ]
                                            },
                                        ],
                                    },
                                }
                            ]
                        },
                    },
                ],
                "@odata.nextLink": "next-link",
            }
        ).encode()
        final_page = json.dumps(
            {
                "value": [
                    {
                        "roleDefinitionId": "role-approval-disabled",
                        "policy": {
                            "rules": [
                                {
                                    "id": "Approval_EndUser_Assignment",
                                    "setting": {
                                        "isApprovalRequired": False,
                                        "approvalStages": [{"primaryApprovers": []}],
                                    },
                                }
                            ]
                        },
                    }
                ]
            }
        ).encode()
        send_mock = AsyncMock(side_effect=[first_page, final_page])
        with_url_mock = MagicMock(
            side_effect=[
                SimpleNamespace(
                    to_get_request_information=MagicMock(return_value="request-1")
                ),
                SimpleNamespace(
                    to_get_request_information=MagicMock(return_value="request-2")
                ),
            ]
        )
        service.client = SimpleNamespace(
            policies=SimpleNamespace(with_url=with_url_mock),
            request_adapter=SimpleNamespace(send_primitive_async=send_mock),
        )

        settings = asyncio.run(service._get_pim_role_approval_settings())

        assert set(settings) == {
            "role-unrelated",
            "role-approval-required",
            "role-approval-disabled",
        }
        assert settings["role-unrelated"].is_approval_required is False
        assert settings["role-unrelated"].has_approvers is False
        assert settings["role-approval-required"].is_approval_required is True
        assert settings["role-approval-required"].has_approvers is True
        assert settings["role-approval-disabled"].is_approval_required is False
        assert settings["role-approval-disabled"].has_approvers is False
        assert send_mock.await_count == 2
        assert with_url_mock.call_args_list[-1] == call("next-link")

    @pytest.mark.parametrize(
        "response",
        [b"", json.dumps({"value": []}).encode()],
    )
    def test_stops_on_falsy_or_empty_response(self, response):
        service = Entra.__new__(Entra)
        service.region_config = REGION_CONFIG
        service.client = SimpleNamespace(
            policies=SimpleNamespace(
                with_url=MagicMock(
                    return_value=SimpleNamespace(
                        to_get_request_information=MagicMock(return_value="request-1")
                    )
                )
            ),
            request_adapter=SimpleNamespace(
                send_primitive_async=AsyncMock(return_value=response)
            ),
        )

        assert asyncio.run(service._get_pim_role_approval_settings()) == {}

    def test_error_returns_no_role_approval_settings(self):
        service = Entra.__new__(Entra)
        service.region_config = REGION_CONFIG
        service.client = SimpleNamespace(
            policies=SimpleNamespace(
                with_url=MagicMock(
                    return_value=SimpleNamespace(
                        to_get_request_information=MagicMock(return_value="request-1")
                    )
                )
            ),
            request_adapter=SimpleNamespace(
                send_primitive_async=AsyncMock(side_effect=RuntimeError("Graph error"))
            ),
        )

        assert asyncio.run(service._get_pim_role_approval_settings()) == {}


class TestAuthenticationMethodsPolicySettings:
    @staticmethod
    def _service(response=None, error=None):
        send_mock = AsyncMock(return_value=response, side_effect=error)
        service = Entra.__new__(Entra)
        service.region_config = REGION_CONFIG
        service.client = SimpleNamespace(
            policies=SimpleNamespace(
                authentication_methods_policy=SimpleNamespace(
                    with_url=MagicMock(
                        return_value=SimpleNamespace(
                            to_get_request_information=MagicMock(
                                return_value="request-1"
                            )
                        )
                    )
                )
            ),
            request_adapter=SimpleNamespace(send_primitive_async=send_mock),
        )
        return service

    def test_parses_microsoft_authenticator_after_unrelated_configuration(self):
        response = json.dumps(
            {
                "authenticationMethodConfigurations": [
                    {"id": "Fido2", "state": "enabled"},
                    {
                        "id": "MicrosoftAuthenticator",
                        "state": "enabled",
                        "featureSettings": {
                            "displayAppInformationRequiredState": {"state": "enabled"},
                            "displayLocationInformationRequiredState": {
                                "state": "disabled"
                            },
                        },
                    },
                ]
            }
        ).encode()

        settings = asyncio.run(
            self._service(
                response=response
            )._get_authentication_methods_policy_settings()
        )

        assert settings.authenticator_state == "enabled"
        assert settings.authenticator_display_app_information_state == "enabled"
        assert settings.authenticator_display_location_information_state == "disabled"

    def test_missing_microsoft_authenticator_returns_unconfigured_model(self):
        response = json.dumps(
            {"authenticationMethodConfigurations": [{"id": "Fido2"}]}
        ).encode()

        settings = asyncio.run(
            self._service(
                response=response
            )._get_authentication_methods_policy_settings()
        )

        assert settings.authenticator_state is None
        assert settings.authenticator_display_app_information_state is None
        assert settings.authenticator_display_location_information_state is None

    def test_falsy_response_returns_none(self):
        assert (
            asyncio.run(
                self._service(
                    response=b""
                )._get_authentication_methods_policy_settings()
            )
            is None
        )

    def test_error_returns_none(self):
        assert (
            asyncio.run(
                self._service(
                    error=RuntimeError("Graph error")
                )._get_authentication_methods_policy_settings()
            )
            is None
        )


async def mock_entra_get_authorization_policy(_):
    return AuthorizationPolicy(
        id="id-1",
        name="Name 1",
        description="Description 1",
        default_user_role_permissions=DefaultUserRolePermissions(
            allowed_to_create_apps=True,
            allowed_to_create_security_groups=True,
            allowed_to_create_tenants=True,
            allowed_to_read_bitlocker_keys_for_owned_device=True,
            allowed_to_read_other_users=True,
        ),
        guest_invite_settings=InvitationsFrom.ADMINS_AND_GUEST_INVITERS.value,
        guest_user_role_id=AuthPolicyRoles.GUEST_USER_ACCESS_RESTRICTED.value,
    )


async def mock_entra_get_conditional_access_policies(_):
    return {
        "id-1": ConditionalAccessPolicy(
            id="id-1",
            display_name="Name 1",
            conditions=Conditions(
                application_conditions=ApplicationsConditions(
                    included_applications=["app-1", "app-2"],
                    excluded_applications=["app-3", "app-4"],
                    included_user_actions=[UserAction.REGISTER_SECURITY_INFO],
                ),
                user_conditions=UsersConditions(
                    included_groups=["group-1", "group-2"],
                    excluded_groups=["group-3", "group-4"],
                    included_users=["user-1", "user-2"],
                    excluded_users=["user-3", "user-4"],
                    included_roles=["role-1", "role-2"],
                    excluded_roles=["role-3", "role-4"],
                ),
            ),
            grant_controls=GrantControls(
                built_in_controls=[
                    ConditionalAccessGrantControl.BLOCK,
                    ConditionalAccessGrantControl.COMPLIANT_DEVICE,
                ],
                operator=GrantControlOperator.OR,
                authentication_strength="Phishing-resistant MFA",
            ),
            session_controls=SessionControls(
                persistent_browser=PersistentBrowser(
                    is_enabled=True,
                    mode="always",
                ),
                sign_in_frequency=SignInFrequency(
                    is_enabled=True,
                    frequency=24,
                    type=SignInFrequencyType.HOURS,
                    interval=SignInFrequencyInterval.TIME_BASED,
                ),
                application_enforced_restrictions=ApplicationEnforcedRestrictions(
                    is_enabled=False
                ),
            ),
            state=ConditionalAccessPolicyState.ENABLED_FOR_REPORTING,
        )
    }


async def mock_entra_get_groups(_):
    group1 = {
        "id": "id-1",
        "name": "group1",
        "groupTypes": ["DynamicMembership"],
        "membershipRule": 'user.userType -eq "Guest"',
    }
    group2 = {
        "id": "id-2",
        "name": "group2",
        "groupTypes": ["Assigned"],
        "membershipRule": "",
    }
    return [group1, group2]


async def mock_entra_get_admin_consent_policy(_):
    return AdminConsentPolicy(
        admin_consent_enabled=True,
        notify_reviewers=True,
        email_reminders_to_reviewers=False,
        duration_in_days=30,
    )


async def mock_entra_get_users(_):
    return {
        "user-1": User(
            id="user-1",
            name="User 1",
            directory_roles_ids=[AdminRoles.GLOBAL_ADMINISTRATOR.value],
            on_premises_sync_enabled=True,
            is_mfa_capable=True,
        ),
        "user-2": User(
            id="user-2",
            name="User 2",
            directory_roles_ids=[AdminRoles.GLOBAL_ADMINISTRATOR.value],
            on_premises_sync_enabled=False,
            is_mfa_capable=False,
        ),
        "user-3": User(
            id="user-3",
            name="User 3",
            directory_roles_ids=[AdminRoles.GLOBAL_ADMINISTRATOR.value],
            on_premises_sync_enabled=True,
            is_mfa_capable=False,
        ),
    }


async def mock_entra_get_organization(_):
    return [
        Organization(
            id="org1",
            name="Organization 1",
            on_premises_sync_enabled=True,
        )
    ]


async def mock_entra_get_default_app_management_policy(_):
    return DefaultAppManagementPolicy(
        id="00000000-0000-0000-0000-000000000000",
        name="Default app management tenant policy",
        description="Default tenant policy that enforces app management restrictions.",
        is_enabled=True,
        application_restrictions=AppManagementRestrictions(
            password_credentials=[
                CredentialRestriction(
                    restriction_type="passwordAddition",
                    state="enabled",
                ),
                CredentialRestriction(
                    restriction_type="passwordLifetime",
                    state="enabled",
                    max_lifetime="P365D",
                ),
                CredentialRestriction(
                    restriction_type="customPasswordAddition",
                    state="enabled",
                ),
            ],
            key_credentials=[
                CredentialRestriction(
                    restriction_type="asymmetricKeyLifetime",
                    state="enabled",
                    max_lifetime="P365D",
                ),
            ],
        ),
    )


class Test_Entra_Service:
    @staticmethod
    def _load_b2b_policy(invitation_policy):
        service = object.__new__(Entra)
        service.region_config = REGION_CONFIG
        service.client = MagicMock()
        service.client.request_adapter.send_primitive_async = AsyncMock(
            return_value=json.dumps(
                {
                    "value": [
                        {
                            "definition": [
                                json.dumps(
                                    {
                                        "B2BManagementPolicy": {
                                            "InvitationsAllowedAndBlockedDomainsPolicy": invitation_policy
                                        }
                                    }
                                )
                            ]
                        }
                    ]
                }
            ).encode()
        )
        return asyncio.run(service._get_b2b_collaboration_policy())

    def test_get_b2b_policy_empty_allowed_domains_is_restricted(self):
        policy = self._load_b2b_policy({"AllowedDomains": []})

        assert policy.invitations_restricted_to_allowed_domains is True
        assert policy.allowed_domains == []

    def test_get_b2b_policy_without_allowed_domains_is_unrestricted(self):
        policy = self._load_b2b_policy({})

        assert policy.invitations_restricted_to_allowed_domains is False
        assert policy.allowed_domains == []

    def test_get_client(self):
        with patch("prowler.providers.m365.lib.service.service.M365PowerShell"):
            admincenter_client = Entra(
                set_mocked_m365_provider(
                    identity=M365IdentityInfo(tenant_domain=DOMAIN)
                )
            )
            assert admincenter_client.client.__class__.__name__ == "GraphServiceClient"

    @patch(
        "prowler.providers.m365.services.entra.entra_service.Entra._get_authorization_policy",
        new=mock_entra_get_authorization_policy,
    )
    def test_get_authorization_policy(self):
        with patch("prowler.providers.m365.lib.service.service.M365PowerShell"):
            entra_client = Entra(set_mocked_m365_provider())
        assert entra_client.authorization_policy.id == "id-1"
        assert entra_client.authorization_policy.name == "Name 1"
        assert entra_client.authorization_policy.description == "Description 1"
        assert (
            entra_client.authorization_policy.default_user_role_permissions
            == DefaultUserRolePermissions(
                allowed_to_create_apps=True,
                allowed_to_create_security_groups=True,
                allowed_to_create_tenants=True,
                allowed_to_read_bitlocker_keys_for_owned_device=True,
                allowed_to_read_other_users=True,
            )
        )
        assert (
            entra_client.authorization_policy.guest_invite_settings
            == InvitationsFrom.ADMINS_AND_GUEST_INVITERS.value
        )
        assert (
            entra_client.authorization_policy.guest_user_role_id
            == AuthPolicyRoles.GUEST_USER_ACCESS_RESTRICTED.value
        )

    @pytest.mark.parametrize(
        "value",
        ["-00:00:01", "-1.00:00:00", "24:00:00", "00:60:00", "00:00:60"],
    )
    def test_parse_timespan_rejects_invalid_component_ranges(self, value):
        assert Entra._parse_timespan_to_seconds(value) is None

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("00:00:00", 0),
            ("23:59:59", 86399),
            ("1.00:00:00", 86400),
            ("00:00:01.9999999", 1),
        ],
    )
    def test_parse_timespan_accepts_valid_component_boundaries(self, value, expected):
        assert Entra._parse_timespan_to_seconds(value) == expected

    @patch(
        "prowler.providers.m365.services.entra.entra_service.Entra._get_conditional_access_policies",
        new=mock_entra_get_conditional_access_policies,
    )
    def test_get_conditional_access_policies(self):
        with patch("prowler.providers.m365.lib.service.service.M365PowerShell"):
            entra_client = Entra(set_mocked_m365_provider())
        assert entra_client.conditional_access_policies == {
            "id-1": ConditionalAccessPolicy(
                id="id-1",
                display_name="Name 1",
                conditions=Conditions(
                    application_conditions=ApplicationsConditions(
                        included_applications=["app-1", "app-2"],
                        excluded_applications=["app-3", "app-4"],
                        included_user_actions=[UserAction.REGISTER_SECURITY_INFO],
                    ),
                    user_conditions=UsersConditions(
                        included_groups=["group-1", "group-2"],
                        excluded_groups=["group-3", "group-4"],
                        included_users=["user-1", "user-2"],
                        excluded_users=["user-3", "user-4"],
                        included_roles=["role-1", "role-2"],
                        excluded_roles=["role-3", "role-4"],
                    ),
                ),
                grant_controls=GrantControls(
                    built_in_controls=[
                        ConditionalAccessGrantControl.BLOCK,
                        ConditionalAccessGrantControl.COMPLIANT_DEVICE,
                    ],
                    operator=GrantControlOperator.OR,
                    authentication_strength="Phishing-resistant MFA",
                ),
                session_controls=SessionControls(
                    persistent_browser=PersistentBrowser(
                        is_enabled=True,
                        mode="always",
                    ),
                    sign_in_frequency=SignInFrequency(
                        is_enabled=True,
                        frequency=24,
                        type=SignInFrequencyType.HOURS,
                        interval=SignInFrequencyInterval.TIME_BASED,
                    ),
                    application_enforced_restrictions=ApplicationEnforcedRestrictions(
                        is_enabled=False
                    ),
                ),
                state=ConditionalAccessPolicyState.ENABLED_FOR_REPORTING,
            )
        }

    @pytest.mark.parametrize(
        "operator, built_in_controls, requires_mfa",
        [
            ("OR", [], True),
            ("AND", [], True),
            ("AND", ["compliantDevice"], True),
            ("OR", ["compliantDevice"], False),
        ],
    )
    def test_grant_controls_requires_mfa_with_authentication_strength(
        self, operator, built_in_controls, requires_mfa
    ):
        grant_controls = GrantControls(
            built_in_controls=built_in_controls,
            operator=operator,
            authentication_strength="Multifactor authentication",
            authentication_strength_requirements=["mfa"],
        )

        assert grant_controls.requires_mfa is requires_mfa

    @pytest.mark.parametrize(
        "authentication_strength, other_controls, requirements, requires_mfa",
        [
            ({"requirementsSatisfied": "mfa"}, {}, ["mfa"], True),
            ({"requirementsSatisfied": "none"}, {}, ["none"], False),
            ({"id": "strength-id"}, {}, [], False),
            (None, {}, [], False),
            (
                {"requirementsSatisfied": "mfa"},
                {"termsOfUse": ["terms-id"]},
                ["mfa"],
                False,
            ),
            (
                {"requirementsSatisfied": "mfa"},
                {"customAuthenticationFactors": ["factor-id"]},
                ["mfa"],
                False,
            ),
            (
                {"requirementsSatisfied": "mfa"},
                {"operator": "AND", "termsOfUse": ["terms-id"]},
                ["mfa"],
                True,
            ),
        ],
    )
    def test_conditional_access_policy_authentication_strength_requirements(
        self, authentication_strength, other_controls, requirements, requires_mfa
    ):
        payload = {
            "id": "id-1",
            "displayName": "Name 1",
            "state": "enabled",
            "conditions": {
                "clientAppTypes": ["all"],
                "userRiskLevels": [],
                "signInRiskLevels": [],
                "applications": {
                    "includeApplications": ["All"],
                    "excludeApplications": [],
                    "includeUserActions": [],
                },
                "users": {
                    "includeUsers": ["All"],
                    "excludeUsers": [],
                    "includeGroups": [],
                    "excludeGroups": [],
                    "includeRoles": [],
                    "excludeRoles": [],
                },
            },
            "grantControls": {
                "operator": "OR",
                "builtInControls": [],
                "authenticationStrength": authentication_strength
                and {"displayName": "Strength", **authentication_strength},
                **other_controls,
            },
        }
        sdk_policy = (
            JsonParseNodeFactory()
            .get_root_parse_node("application/json", json.dumps(payload).encode())
            .get_object_value(GraphConditionalAccessPolicy)
        )
        entra_client = Entra.__new__(Entra)
        entra_client.client = MagicMock()
        entra_client.client.identity.conditional_access.policies.get = AsyncMock(
            return_value=SimpleNamespace(value=[sdk_policy])
        )
        entra_client._get_raw_authentication_flows = AsyncMock(return_value={})

        policies = asyncio.run(entra_client._get_conditional_access_policies())

        grant_controls = policies["id-1"].grant_controls
        assert grant_controls.authentication_strength_requirements == requirements
        assert grant_controls.requires_mfa is requires_mfa

    @patch(
        "prowler.providers.m365.services.entra.entra_service.Entra._get_groups",
        new=mock_entra_get_groups,
    )
    def test_get_groups(self):
        with patch("prowler.providers.m365.lib.service.service.M365PowerShell"):
            entra_client = Entra(set_mocked_m365_provider())
        assert len(entra_client.groups) == 2
        assert entra_client.groups[0]["id"] == "id-1"
        assert entra_client.groups[0]["name"] == "group1"
        assert entra_client.groups[0]["groupTypes"] == ["DynamicMembership"]
        assert entra_client.groups[0]["membershipRule"] == 'user.userType -eq "Guest"'
        assert entra_client.groups[1]["id"] == "id-2"
        assert entra_client.groups[1]["name"] == "group2"
        assert entra_client.groups[1]["groupTypes"] == ["Assigned"]
        assert entra_client.groups[1]["membershipRule"] == ""

    @patch(
        "prowler.providers.m365.services.entra.entra_service.Entra._get_admin_consent_policy",
        new=mock_entra_get_admin_consent_policy,
    )
    def test_get_admin_consent_policy(self):
        with patch("prowler.providers.m365.lib.service.service.M365PowerShell"):
            entra_client = Entra(set_mocked_m365_provider())
        assert entra_client.admin_consent_policy.admin_consent_enabled
        assert entra_client.admin_consent_policy.notify_reviewers
        assert entra_client.admin_consent_policy.email_reminders_to_reviewers is False
        assert entra_client.admin_consent_policy.duration_in_days == 30

    @patch(
        "prowler.providers.m365.services.entra.entra_service.Entra._get_organization",
        new=mock_entra_get_organization,
    )
    def test_get_organization(self):
        with patch("prowler.providers.m365.lib.service.service.M365PowerShell"):
            entra_client = Entra(set_mocked_m365_provider())
        assert len(entra_client.organizations) == 1
        assert entra_client.organizations[0].id == "org1"
        assert entra_client.organizations[0].name == "Organization 1"
        assert entra_client.organizations[0].on_premises_sync_enabled

    @patch(
        "prowler.providers.m365.services.entra.entra_service.Entra._get_default_app_management_policy",
        new=mock_entra_get_default_app_management_policy,
    )
    def test_get_default_app_management_policy(self):
        with patch("prowler.providers.m365.lib.service.service.M365PowerShell"):
            entra_client = Entra(set_mocked_m365_provider())
        assert (
            entra_client.default_app_management_policy.id
            == "00000000-0000-0000-0000-000000000000"
        )
        assert (
            entra_client.default_app_management_policy.name
            == "Default app management tenant policy"
        )
        assert (
            entra_client.default_app_management_policy.description
            == "Default tenant policy that enforces app management restrictions."
        )
        assert entra_client.default_app_management_policy.is_enabled is True
        app_restrictions = (
            entra_client.default_app_management_policy.application_restrictions
        )
        assert len(app_restrictions.password_credentials) == 3
        assert (
            app_restrictions.password_credentials[0].restriction_type
            == "passwordAddition"
        )
        assert (
            app_restrictions.password_credentials[1].restriction_type
            == "passwordLifetime"
        )
        assert app_restrictions.password_credentials[1].max_lifetime == "P365D"
        assert (
            app_restrictions.password_credentials[2].restriction_type
            == "customPasswordAddition"
        )
        assert len(app_restrictions.key_credentials) == 1
        assert (
            app_restrictions.key_credentials[0].restriction_type
            == "asymmetricKeyLifetime"
        )
        assert app_restrictions.key_credentials[0].max_lifetime == "P365D"

    @patch(
        "prowler.providers.m365.services.entra.entra_service.Entra._get_users",
        new=mock_entra_get_users,
    )
    def test_get_users(self):
        with patch("prowler.providers.m365.lib.service.service.M365PowerShell"):
            entra_client = Entra(set_mocked_m365_provider())
        assert len(entra_client.users) == 3
        assert entra_client.users["user-1"].id == "user-1"
        assert entra_client.users["user-1"].name == "User 1"
        assert entra_client.users["user-1"].directory_roles_ids == [
            AdminRoles.GLOBAL_ADMINISTRATOR.value
        ]
        assert entra_client.users["user-1"].is_mfa_capable
        assert entra_client.users["user-1"].on_premises_sync_enabled
        assert entra_client.users["user-2"].id == "user-2"
        assert entra_client.users["user-2"].name == "User 2"
        assert entra_client.users["user-2"].directory_roles_ids == [
            AdminRoles.GLOBAL_ADMINISTRATOR.value
        ]
        assert not entra_client.users["user-2"].is_mfa_capable
        assert not entra_client.users["user-2"].on_premises_sync_enabled
        assert entra_client.users["user-3"].id == "user-3"
        assert entra_client.users["user-3"].name == "User 3"
        assert entra_client.users["user-3"].directory_roles_ids == [
            AdminRoles.GLOBAL_ADMINISTRATOR.value
        ]
        assert entra_client.users["user-3"].on_premises_sync_enabled
        assert not entra_client.users["user-3"].is_mfa_capable

    def test__get_users_paginates_through_next_links(self):
        entra_service = Entra.__new__(Entra)
        entra_service.user_accounts_status = {"user-6": {"AccountDisabled": True}}

        users_page_one = [
            SimpleNamespace(
                id="user-1",
                display_name="User 1",
                on_premises_sync_enabled=True,
                employee_hire_date=datetime(2026, 6, 10, tzinfo=timezone.utc),
            ),
            SimpleNamespace(
                id="user-2",
                display_name="User 2",
                on_premises_sync_enabled=False,
            ),
            SimpleNamespace(
                id="user-3",
                display_name="User 3",
                on_premises_sync_enabled=None,
            ),
            SimpleNamespace(
                id="user-4",
                display_name="User 4",
                on_premises_sync_enabled=True,
            ),
            SimpleNamespace(
                id="user-5",
                display_name="User 5",
                on_premises_sync_enabled=False,
            ),
        ]
        users_page_two = [
            SimpleNamespace(
                id="user-6",
                display_name="User 6",
                on_premises_sync_enabled=True,
            )
        ]

        users_response_page_one = SimpleNamespace(
            value=users_page_one,
            odata_next_link="next-link",
        )
        users_response_page_two = SimpleNamespace(
            value=users_page_two,
            odata_next_link=None,
        )

        users_with_url_builder = SimpleNamespace(
            get=AsyncMock(return_value=users_response_page_two)
        )
        with_url_mock = MagicMock(return_value=users_with_url_builder)

        users_builder = SimpleNamespace(
            get=AsyncMock(return_value=users_response_page_one),
            with_url=with_url_mock,
        )

        role_members_response = SimpleNamespace(
            value=[
                SimpleNamespace(id="user-1"),
                SimpleNamespace(id="user-6"),
            ]
        )
        members_builder = SimpleNamespace(
            get=AsyncMock(return_value=role_members_response)
        )
        directory_roles_builder = SimpleNamespace(
            get=AsyncMock(
                return_value=SimpleNamespace(
                    value=[
                        SimpleNamespace(
                            id="role-1",
                            role_template_id="role-template-1",
                        )
                    ]
                )
            ),
            by_directory_role_id=MagicMock(
                return_value=SimpleNamespace(members=members_builder)
            ),
        )

        registration_details_response = SimpleNamespace(
            value=[
                SimpleNamespace(
                    id="user-1",
                    is_mfa_capable=True,
                    methods_registered=["fido2SecurityKey"],
                ),
                SimpleNamespace(
                    id="user-6",
                    is_mfa_capable=True,
                    methods_registered=["mobilePhone"],
                ),
            ],
            odata_next_link=None,
        )
        registration_details_builder = SimpleNamespace(
            get=AsyncMock(return_value=registration_details_response),
            with_url=MagicMock(
                return_value=SimpleNamespace(get=AsyncMock(return_value=None))
            ),
        )
        reports_builder = SimpleNamespace(
            authentication_methods=SimpleNamespace(
                user_registration_details=registration_details_builder
            )
        )

        entra_service.client = SimpleNamespace(
            users=users_builder,
            directory_roles=directory_roles_builder,
            reports=reports_builder,
        )

        users = asyncio.run(entra_service._get_users())

        assert len(users) == 6
        assert users_builder.get.await_count == 1
        # The Graph users.get() call must request accountEnabled, userType and
        # onPremisesSyncEnabled via $select. They are not part of the default
        # property set, and omitting them causes disabled guest users to leak
        # into checks like entra_users_mfa_capable (issue #10921).
        request_configuration = users_builder.get.await_args.kwargs[
            "request_configuration"
        ]
        assert set(request_configuration.query_parameters.select) == {
            "id",
            "displayName",
            "userType",
            "accountEnabled",
            "onPremisesSyncEnabled",
            "employeeHireDate",
        }
        with_url_mock.assert_called_once_with("next-link")
        assert users["user-1"].directory_roles_ids == ["role-template-1"]
        assert users["user-6"].directory_roles_ids == ["role-template-1"]
        # When Graph does not return accountEnabled (legacy SimpleNamespace
        # fixtures) we still honour the EXO PowerShell fallback for backwards
        # compatibility.
        assert users["user-6"].account_enabled is False
        assert users["user-1"].is_mfa_capable is True
        assert users["user-2"].is_mfa_capable is False
        assert users["user-1"].authentication_methods == ["fido2SecurityKey"]
        assert users["user-6"].authentication_methods == ["mobilePhone"]
        assert users["user-2"].authentication_methods == []
        assert users["user-1"].employee_hire_date == datetime(
            2026, 6, 10, tzinfo=timezone.utc
        )

    def test__get_users_uses_graph_account_enabled_for_disabled_guests(self):
        """Regression test for https://github.com/prowler-cloud/prowler/issues/10921.

        Disabled guest users do not appear in EXO's ``Get-User`` output, so the
        previous code resolved their ``account_enabled`` from the EXO map,
        defaulted it to ``True`` and surfaced them as failing findings in
        ``entra_users_mfa_capable``. The Graph ``accountEnabled`` value must be
        used as the source of truth so disabled guests are excluded.
        """
        entra_service = Entra.__new__(Entra)
        # Empty EXO map mirrors the production scenario where the disabled guest
        # is absent from Get-User results.
        entra_service.user_accounts_status = {}

        graph_users = [
            SimpleNamespace(
                id="member-1",
                display_name="Member User",
                on_premises_sync_enabled=False,
                account_enabled=True,
                user_type="Member",
            ),
            SimpleNamespace(
                id="guest-1",
                display_name="Disabled Guest",
                on_premises_sync_enabled=False,
                account_enabled=False,
                user_type="Guest",
            ),
            SimpleNamespace(
                id="guest-2",
                display_name="Enabled Guest",
                on_premises_sync_enabled=False,
                account_enabled=True,
                user_type="Guest",
            ),
        ]
        users_response = SimpleNamespace(
            value=graph_users,
            odata_next_link=None,
        )
        users_builder = SimpleNamespace(
            get=AsyncMock(return_value=users_response),
            with_url=MagicMock(),
        )
        directory_roles_builder = SimpleNamespace(
            get=AsyncMock(return_value=SimpleNamespace(value=[])),
            by_directory_role_id=MagicMock(),
        )
        registration_details_builder = SimpleNamespace(
            get=AsyncMock(return_value=SimpleNamespace(value=[], odata_next_link=None)),
            with_url=MagicMock(),
        )
        reports_builder = SimpleNamespace(
            authentication_methods=SimpleNamespace(
                user_registration_details=registration_details_builder
            )
        )

        entra_service.client = SimpleNamespace(
            users=users_builder,
            directory_roles=directory_roles_builder,
            reports=reports_builder,
        )

        users = asyncio.run(entra_service._get_users())

        assert len(users) == 3
        assert users["member-1"].account_enabled is True
        assert users["member-1"].user_type == "Member"
        assert users["guest-1"].account_enabled is False
        assert users["guest-1"].user_type == "Guest"
        assert users["guest-2"].account_enabled is True
        assert users["guest-2"].user_type == "Guest"

    def test__get_user_registration_details_handles_pagination(self):
        entra_service = Entra.__new__(Entra)

        registration_response_page_one = SimpleNamespace(
            value=[
                SimpleNamespace(
                    id="user-1",
                    is_mfa_capable=True,
                    methods_registered=[
                        "fido2SecurityKey",
                        "microsoftAuthenticatorPush",
                    ],
                ),
            ],
            odata_next_link="next-link",
        )
        registration_response_page_two = SimpleNamespace(
            value=[
                SimpleNamespace(
                    id="user-2", is_mfa_capable=False, methods_registered=[]
                ),
            ],
            odata_next_link=None,
        )

        registration_builder_next = SimpleNamespace(
            get=AsyncMock(return_value=registration_response_page_two)
        )
        registration_builder = SimpleNamespace(
            get=AsyncMock(return_value=registration_response_page_one),
            with_url=MagicMock(return_value=registration_builder_next),
        )

        entra_service.client = SimpleNamespace(
            reports=SimpleNamespace(
                authentication_methods=SimpleNamespace(
                    user_registration_details=registration_builder
                )
            )
        )

        registration_details, error_message = asyncio.run(
            entra_service._get_user_registration_details()
        )

        assert error_message is None
        assert registration_details == {
            "user-1": {
                "is_mfa_capable": True,
                "authentication_methods": [
                    "fido2SecurityKey",
                    "microsoftAuthenticatorPush",
                ],
            },
            "user-2": {
                "is_mfa_capable": False,
                "authentication_methods": [],
            },
        }
        registration_builder.get.assert_awaited()
        registration_builder.with_url.assert_called_once_with("next-link")
        registration_builder_next.get.assert_awaited()

    def test__get_user_registration_details_returns_error_on_permission_denied(self):
        """Test that 403 Authorization_RequestDenied returns an empty dict and
        a descriptive error message naming the missing AuditLog.Read.All permission.
        """
        from msgraph.generated.models.o_data_errors.main_error import MainError

        o_data_error = importlib.import_module(
            "msgraph.generated.models.o_data_errors.o_data_error"
        )

        odata_error = o_data_error.ODataError()
        odata_error.error = MainError()
        odata_error.error.code = "Authorization_RequestDenied"

        registration_builder = SimpleNamespace(get=AsyncMock(side_effect=odata_error))

        entra_service = Entra.__new__(Entra)
        entra_service.client = SimpleNamespace(
            reports=SimpleNamespace(
                authentication_methods=SimpleNamespace(
                    user_registration_details=registration_builder
                )
            )
        )

        registration_details, error_message = asyncio.run(
            entra_service._get_user_registration_details()
        )

        assert registration_details == {}
        assert error_message is not None
        assert "AuditLog.Read.All" in error_message
        assert "user registration details" in error_message

    def _mocked_device_registration_entra(self, send_primitive):
        entra_service = Entra.__new__(Entra)
        entra_service.client = SimpleNamespace(
            policies=SimpleNamespace(
                device_registration_policy=SimpleNamespace(
                    to_get_request_information=MagicMock(return_value="request-info")
                )
            ),
            request_adapter=SimpleNamespace(send_primitive_async=send_primitive),
        )
        return entra_service

    def test__get_device_registration_policy(self):
        payload = b"""
        {
            "id": "deviceRegistrationPolicy",
            "userDeviceQuota": 50,
            "azureADJoin": {
                "allowedToJoin": {
                    "@odata.type": "#microsoft.graph.allDeviceRegistrationMembership"
                },
                "localAdmins": {
                    "enableGlobalAdmins": true,
                    "registeringUsers": {
                        "@odata.type": "#microsoft.graph.enumeratedDeviceRegistrationMembership"
                    }
                }
            },
            "localAdminPassword": {"isEnabled": false}
        }
        """
        send_primitive = AsyncMock(return_value=payload)
        entra_service = self._mocked_device_registration_entra(send_primitive)

        policy = asyncio.run(entra_service._get_device_registration_policy())

        assert policy == DeviceRegistrationPolicy(
            user_device_quota=50,
            azure_ad_join_allowed_to_join_type=DeviceRegistrationMembershipType.ALL.value,
            azure_ad_join_global_admins_enabled=True,
            azure_ad_join_registering_users_type=DeviceRegistrationMembershipType.ENUMERATED.value,
            local_admin_password_enabled=False,
        )
        send_primitive.assert_awaited_once_with("request-info", "bytes", {})

    def test__get_device_registration_policy_missing_fields(self):
        send_primitive = AsyncMock(return_value=b'{"id": "deviceRegistrationPolicy"}')
        entra_service = self._mocked_device_registration_entra(send_primitive)

        policy = asyncio.run(entra_service._get_device_registration_policy())

        assert policy == DeviceRegistrationPolicy(
            user_device_quota=None,
            azure_ad_join_allowed_to_join_type=None,
            azure_ad_join_global_admins_enabled=None,
            azure_ad_join_registering_users_type=None,
            local_admin_password_enabled=None,
        )

    def test__get_device_registration_policy_returns_none_on_error(self):
        send_primitive = AsyncMock(side_effect=Exception("Graph error"))
        entra_service = self._mocked_device_registration_entra(send_primitive)

        assert asyncio.run(entra_service._get_device_registration_policy()) is None

    def test__get_service_principals_filters_third_party_owners(self):
        """Service principals owned by another tenant must not be returned."""
        # Mixed-case input to verify the service normalizes both sides before
        # comparison, so a Graph response that returns the owner id in upper
        # case still matches the lower-case identity in the provider.
        tenant_id_in = "AAAAAAAA-1111-1111-1111-111111111111"
        tenant_id_lower = tenant_id_in.lower()
        microsoft_tenant_id = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"

        owned_sp = SimpleNamespace(
            id="sp-owned",
            display_name="Customer App",
            app_id="app-owned",
            app_owner_organization_id=tenant_id_in,
            password_credentials=[
                SimpleNamespace(
                    key_id="cred-1",
                    display_name="secret",
                    end_date_time=None,
                )
            ],
            key_credentials=[],
        )
        first_party_sp = SimpleNamespace(
            id="sp-first-party",
            display_name="Microsoft Graph",
            app_id="app-graph",
            app_owner_organization_id=microsoft_tenant_id,
            password_credentials=[
                SimpleNamespace(
                    key_id="cred-2",
                    display_name="secret",
                    end_date_time=None,
                )
            ],
            key_credentials=[],
        )
        third_party_sp = SimpleNamespace(
            id="sp-third-party",
            display_name="Some Vendor App",
            app_id="app-vendor",
            app_owner_organization_id="22222222-2222-2222-2222-222222222222",
            password_credentials=[],
            key_credentials=[],
        )

        sp_response = SimpleNamespace(
            value=[owned_sp, first_party_sp, third_party_sp],
            odata_next_link=None,
        )

        empty_assignments_response = SimpleNamespace(value=[], odata_next_link=None)

        role_assignments_builder = SimpleNamespace(
            get=AsyncMock(return_value=empty_assignments_response)
        )
        role_management_builder = SimpleNamespace(
            directory=SimpleNamespace(
                role_assignments=role_assignments_builder,
            )
        )

        service_principals_builder = SimpleNamespace(
            get=AsyncMock(return_value=sp_response),
            with_url=MagicMock(),
        )

        # The /applications endpoint returns no entries for this case, so the
        # service-level test just exercises the customer-owned filter, not the
        # secret join.
        applications_response = SimpleNamespace(value=[], odata_next_link=None)
        applications_builder = SimpleNamespace(
            get=AsyncMock(return_value=applications_response),
            with_url=MagicMock(),
        )

        entra_service = Entra.__new__(Entra)
        entra_service.tenant_id = tenant_id_lower
        entra_service.client = SimpleNamespace(
            service_principals=service_principals_builder,
            role_management=role_management_builder,
            applications=applications_builder,
        )

        result = asyncio.run(entra_service._get_service_principals())

        assert set(result.keys()) == {"sp-owned"}
        assert result["sp-owned"].app_owner_organization_id == tenant_id_lower

    def test__get_service_principals_merges_application_credentials(self):
        """Secrets registered on the parent Application must be attributed to the SP."""
        tenant_id = "11111111-1111-1111-1111-111111111111"

        # SP returned by Graph with NO password_credentials of its own (the
        # common case in production when the secret was added through "App
        # registrations > Certificates & secrets").
        sp_without_sp_level_secret = SimpleNamespace(
            id="sp-owned",
            display_name="m365-dev",
            app_id="app-owned",
            app_owner_organization_id=tenant_id,
            password_credentials=[],
            key_credentials=[],
        )
        sp_response = SimpleNamespace(
            value=[sp_without_sp_level_secret], odata_next_link=None
        )

        # The corresponding Application carries the actual secret.
        future = datetime(2099, 1, 1, tzinfo=timezone.utc)
        application = SimpleNamespace(
            id="app-object",
            app_id="app-owned",
            password_credentials=[
                SimpleNamespace(
                    key_id="cred-app",
                    display_name="app-level-secret",
                    end_date_time=future,
                ),
            ],
            key_credentials=[],
        )
        applications_response = SimpleNamespace(
            value=[application], odata_next_link=None
        )

        empty_assignments_response = SimpleNamespace(value=[], odata_next_link=None)

        entra_service = Entra.__new__(Entra)
        entra_service.tenant_id = tenant_id
        entra_service.client = SimpleNamespace(
            service_principals=SimpleNamespace(
                get=AsyncMock(return_value=sp_response),
                with_url=MagicMock(),
            ),
            applications=SimpleNamespace(
                get=AsyncMock(return_value=applications_response),
                with_url=MagicMock(),
            ),
            role_management=SimpleNamespace(
                directory=SimpleNamespace(
                    role_assignments=SimpleNamespace(
                        get=AsyncMock(return_value=empty_assignments_response),
                    ),
                )
            ),
        )

        result = asyncio.run(entra_service._get_service_principals())

        merged = result["sp-owned"]
        assert len(merged.password_credentials) == 1
        assert merged.password_credentials[0].key_id == "cred-app"
        assert merged.password_credentials[0].display_name == "app-level-secret"
        assert merged.password_credentials[0].is_active()

    def test__get_app_registrations_reads_federated_identity_credentials(self):
        """Federated identity credentials are read per application object."""
        application = SimpleNamespace(
            id="app-object",
            app_id="app-client-id",
            display_name="Deploy App",
            password_credentials=[],
        )
        applications_response = SimpleNamespace(
            value=[application], odata_next_link=None
        )

        fic = SimpleNamespace(
            name="github-actions",
            issuer="https://token.actions.githubusercontent.com",
            subject="repo:acme/deploy:ref:refs/heads/main",
            audiences=["api://AzureADTokenExchange"],
        )
        fic_response = SimpleNamespace(value=[fic])
        federated_builder = SimpleNamespace(get=AsyncMock(return_value=fic_response))
        item_builder = SimpleNamespace(federated_identity_credentials=federated_builder)

        applications_builder = SimpleNamespace(
            get=AsyncMock(return_value=applications_response),
            with_url=MagicMock(),
            by_application_id=MagicMock(return_value=item_builder),
        )

        entra_service_instance = Entra.__new__(Entra)
        entra_service_instance.client = SimpleNamespace(
            applications=applications_builder,
        )

        result = asyncio.run(entra_service_instance._get_app_registrations())

        applications_builder.by_application_id.assert_called_once_with("app-object")
        app = result["app-object"]
        assert app.app_id == "app-client-id"
        assert len(app.federated_identity_credentials) == 1
        credential = app.federated_identity_credentials[0]
        assert credential.name == "github-actions"
        assert credential.issuer == "https://token.actions.githubusercontent.com"
        assert credential.subject == "repo:acme/deploy:ref:refs/heads/main"
        assert credential.audiences == ["api://AzureADTokenExchange"]

    def test__get_app_registrations_handles_federated_credentials_error(self):
        """A failure reading one application's federated credentials is isolated."""
        application = SimpleNamespace(
            id="app-object",
            app_id="app-client-id",
            display_name="Deploy App",
            password_credentials=[],
        )
        applications_response = SimpleNamespace(
            value=[application], odata_next_link=None
        )

        federated_builder = SimpleNamespace(
            get=AsyncMock(side_effect=Exception("Graph error"))
        )
        item_builder = SimpleNamespace(federated_identity_credentials=federated_builder)

        applications_builder = SimpleNamespace(
            get=AsyncMock(return_value=applications_response),
            with_url=MagicMock(),
            by_application_id=MagicMock(return_value=item_builder),
        )

        entra_service_instance = Entra.__new__(Entra)
        entra_service_instance.client = SimpleNamespace(
            applications=applications_builder,
        )

        result = asyncio.run(entra_service_instance._get_app_registrations())

        app = result["app-object"]
        assert app.federated_identity_credentials == []
        assert app.federated_identity_credentials_error is not None
        assert (
            "Unable to retrieve federated identity credentials"
            in app.federated_identity_credentials_error
        )

    def test__get_app_registrations_bounds_federated_credential_concurrency(self):
        """Federated credential reads run concurrently, but never unbounded."""
        app_count = entra_service.FEDERATED_CREDENTIAL_FETCH_CONCURRENCY * 3
        applications = [
            SimpleNamespace(
                id=f"app-object-{index}",
                app_id=f"app-client-{index}",
                display_name=f"App {index}",
                password_credentials=[],
            )
            for index in range(app_count)
        ]
        applications_response = SimpleNamespace(
            value=applications, odata_next_link=None
        )

        in_flight = 0
        peak_in_flight = 0

        async def get_federated_identity_credentials():
            nonlocal in_flight, peak_in_flight
            in_flight += 1
            peak_in_flight = max(peak_in_flight, in_flight)
            try:
                # Yield control so every permitted read overlaps: a serial
                # implementation would never show more than one in flight.
                await asyncio.sleep(0)
                await asyncio.sleep(0)
                return SimpleNamespace(
                    value=[
                        SimpleNamespace(
                            name="github-actions",
                            issuer="https://token.actions.githubusercontent.com",
                            subject="repo:acme/deploy:ref:refs/heads/main",
                            audiences=["api://AzureADTokenExchange"],
                        )
                    ]
                )
            finally:
                in_flight -= 1

        def by_application_id(object_id):
            return SimpleNamespace(
                federated_identity_credentials=SimpleNamespace(
                    get=get_federated_identity_credentials
                )
            )

        applications_builder = SimpleNamespace(
            get=AsyncMock(return_value=applications_response),
            with_url=MagicMock(),
            by_application_id=MagicMock(side_effect=by_application_id),
        )

        entra_service_instance = Entra.__new__(Entra)
        entra_service_instance.client = SimpleNamespace(
            applications=applications_builder,
        )

        result = asyncio.run(entra_service_instance._get_app_registrations())

        assert len(result) == app_count
        assert applications_builder.by_application_id.call_count == app_count
        # Concurrent: more than one read overlapped.
        assert peak_in_flight > 1
        # Bounded: never more in flight than the configured pool size.
        assert peak_in_flight <= entra_service.FEDERATED_CREDENTIAL_FETCH_CONCURRENCY
        for index in range(app_count):
            app = result[f"app-object-{index}"]
            assert len(app.federated_identity_credentials) == 1
            assert app.federated_identity_credentials_error is None

    def test__get_app_registrations_isolates_federated_credential_failures(self):
        """One application's failed read leaves the other applications intact."""
        applications = [
            SimpleNamespace(
                id=f"app-object-{index}",
                app_id=f"app-client-{index}",
                display_name=f"App {index}",
                password_credentials=[],
            )
            for index in range(3)
        ]
        applications_response = SimpleNamespace(
            value=applications, odata_next_link=None
        )

        def by_application_id(object_id):
            if object_id == "app-object-1":
                get = AsyncMock(side_effect=Exception("Graph error"))
            else:
                get = AsyncMock(
                    return_value=SimpleNamespace(
                        value=[
                            SimpleNamespace(
                                name=f"cred-{object_id}",
                                issuer="https://token.actions.githubusercontent.com",
                                subject="repo:acme/deploy:ref:refs/heads/main",
                                audiences=["api://AzureADTokenExchange"],
                            )
                        ]
                    )
                )
            return SimpleNamespace(
                federated_identity_credentials=SimpleNamespace(get=get)
            )

        applications_builder = SimpleNamespace(
            get=AsyncMock(return_value=applications_response),
            with_url=MagicMock(),
            by_application_id=MagicMock(side_effect=by_application_id),
        )

        entra_service_instance = Entra.__new__(Entra)
        entra_service_instance.client = SimpleNamespace(
            applications=applications_builder,
        )

        result = asyncio.run(entra_service_instance._get_app_registrations())

        failed = result["app-object-1"]
        assert failed.federated_identity_credentials == []
        assert (
            "Unable to retrieve federated identity credentials"
            in failed.federated_identity_credentials_error
        )
        for object_id in ("app-object-0", "app-object-2"):
            app = result[object_id]
            assert app.federated_identity_credentials_error is None
            assert len(app.federated_identity_credentials) == 1
            assert app.federated_identity_credentials[0].name == f"cred-{object_id}"

    def test__get_app_registrations_reads_credentials_when_pagination_fails(self):
        """Applications from the pages already read still get their credentials.

        A later page failing must not leave the earlier applications with an
        empty collection and no error, which a check cannot tell apart from an
        application that genuinely has no federated identity credentials.
        """
        first_page_app = SimpleNamespace(
            id="app-object-0",
            app_id="app-client-0",
            display_name="App 0",
            password_credentials=[],
        )
        first_page = SimpleNamespace(
            value=[first_page_app],
            odata_next_link="https://graph.microsoft.com/v1.0/applications?$skiptoken=x",
        )

        fic_builder = SimpleNamespace(
            get=AsyncMock(
                return_value=SimpleNamespace(
                    value=[
                        SimpleNamespace(
                            name="github-actions",
                            issuer="https://token.actions.githubusercontent.com",
                            subject="repo:acme/deploy:ref:refs/heads/main",
                            audiences=["api://AzureADTokenExchange"],
                        )
                    ]
                )
            )
        )

        applications_builder = SimpleNamespace(
            get=AsyncMock(return_value=first_page),
            # The second page request fails.
            with_url=MagicMock(
                return_value=SimpleNamespace(
                    get=AsyncMock(side_effect=Exception("Graph error"))
                )
            ),
            by_application_id=MagicMock(
                return_value=SimpleNamespace(federated_identity_credentials=fic_builder)
            ),
        )

        entra_service_instance = Entra.__new__(Entra)
        entra_service_instance.client = SimpleNamespace(
            applications=applications_builder,
        )

        result = asyncio.run(entra_service_instance._get_app_registrations())

        app = result["app-object-0"]
        assert len(app.federated_identity_credentials) == 1
        assert app.federated_identity_credentials[0].name == "github-actions"
        assert app.federated_identity_credentials_error is None

    def test__get_app_registrations_records_error_when_pagination_and_read_fail(self):
        """A partial inventory whose credential reads also fail records the error."""
        first_page_app = SimpleNamespace(
            id="app-object-0",
            app_id="app-client-0",
            display_name="App 0",
            password_credentials=[],
        )
        first_page = SimpleNamespace(
            value=[first_page_app],
            odata_next_link="https://graph.microsoft.com/v1.0/applications?$skiptoken=x",
        )

        applications_builder = SimpleNamespace(
            get=AsyncMock(return_value=first_page),
            with_url=MagicMock(
                return_value=SimpleNamespace(
                    get=AsyncMock(side_effect=Exception("Graph error"))
                )
            ),
            by_application_id=MagicMock(
                return_value=SimpleNamespace(
                    federated_identity_credentials=SimpleNamespace(
                        get=AsyncMock(side_effect=Exception("Graph error"))
                    )
                )
            ),
        )

        entra_service_instance = Entra.__new__(Entra)
        entra_service_instance.client = SimpleNamespace(
            applications=applications_builder,
        )

        result = asyncio.run(entra_service_instance._get_app_registrations())

        app = result["app-object-0"]
        assert app.federated_identity_credentials == []
        assert (
            "Unable to retrieve federated identity credentials"
            in app.federated_identity_credentials_error
        )

    def test__get_app_registrations_cancellation_skips_credential_reads(self):
        """Cancelling during pagination does not wait for one read per application.

        asyncio.CancelledError derives from BaseException, so the broad
        ``except Exception`` does not catch it. The credential reads must
        therefore be skipped on cancellation rather than awaited, or cancelling
        a scan would block for as long as the application inventory is large.
        """
        applications = [
            SimpleNamespace(
                id=f"app-object-{index}",
                app_id=f"app-client-{index}",
                display_name=f"App {index}",
                password_credentials=[],
            )
            for index in range(5)
        ]
        first_page = SimpleNamespace(
            value=applications,
            odata_next_link="https://graph.microsoft.com/v1.0/applications?$skiptoken=x",
        )

        second_page_started = asyncio.Event()

        async def never_returns():
            second_page_started.set()
            await asyncio.Event().wait()  # pending until cancelled

        by_application_id = MagicMock()

        applications_builder = SimpleNamespace(
            get=AsyncMock(return_value=first_page),
            with_url=MagicMock(
                return_value=SimpleNamespace(get=never_returns),
            ),
            by_application_id=by_application_id,
        )

        entra_service_instance = Entra.__new__(Entra)
        entra_service_instance.client = SimpleNamespace(
            applications=applications_builder,
        )

        async def run_and_cancel():
            task = asyncio.ensure_future(
                entra_service_instance._get_app_registrations()
            )
            await second_page_started.wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

        asyncio.run(run_and_cancel())

        # No credential read was issued, so cancellation did not have to wait
        # for one request per application.
        by_application_id.assert_not_called()

    def test__get_exchange_mailbox_permission_service_principals(self):
        """Service principals with Exchange Graph application roles are returned."""
        graph_sp_id = "graph-sp-id"
        mail_read_role_id = "11111111-1111-1111-1111-111111111111"
        user_read_role_id = "22222222-2222-2222-2222-222222222222"

        graph_sp = SimpleNamespace(
            id=graph_sp_id,
            display_name="Microsoft Graph",
            app_id="00000003-0000-0000-c000-000000000000",
            app_owner_organization_id="f8cdef31-a31e-4b4a-93e4-5f571e91255a",
            app_roles=[
                SimpleNamespace(
                    id=mail_read_role_id,
                    value="Mail.Read",
                    allowed_member_types=["Application"],
                ),
                SimpleNamespace(
                    id=user_read_role_id,
                    value="User.Read.All",
                    allowed_member_types=["Application"],
                ),
            ],
            account_enabled=True,
            service_principal_type="Application",
        )
        mailbox_app = SimpleNamespace(
            id="sp-mailbox",
            display_name="Mailbox App",
            app_id="app-mailbox",
            app_owner_organization_id="33333333-3333-3333-3333-333333333333",
            app_roles=[],
            account_enabled=True,
            service_principal_type="Application",
        )
        disabled_app = SimpleNamespace(
            id="sp-disabled",
            display_name="Disabled App",
            app_id="app-disabled",
            app_owner_organization_id="33333333-3333-3333-3333-333333333333",
            app_roles=[],
            account_enabled=False,
            service_principal_type="Application",
        )
        first_party_app = SimpleNamespace(
            id="sp-first-party",
            display_name="Microsoft App",
            app_id="app-first-party",
            app_owner_organization_id="f8cdef31-a31e-4b4a-93e4-5f571e91255a",
            app_roles=[],
            account_enabled=True,
            service_principal_type="Application",
        )

        app_role_assignments = {
            "sp-mailbox": SimpleNamespace(
                value=[
                    SimpleNamespace(
                        resource_id=graph_sp_id,
                        app_role_id=mail_read_role_id,
                    ),
                    SimpleNamespace(
                        resource_id=graph_sp_id,
                        app_role_id=user_read_role_id,
                    ),
                ],
                odata_next_link=None,
            )
        }

        def by_service_principal_id(service_principal_id):
            return SimpleNamespace(
                app_role_assignments=SimpleNamespace(
                    get=AsyncMock(
                        return_value=app_role_assignments.get(
                            service_principal_id,
                            SimpleNamespace(value=[], odata_next_link=None),
                        )
                    ),
                    with_url=MagicMock(),
                )
            )

        entra_service = Entra.__new__(Entra)
        entra_service.client = SimpleNamespace(
            service_principals=SimpleNamespace(
                get=AsyncMock(
                    return_value=SimpleNamespace(
                        value=[graph_sp, mailbox_app, disabled_app, first_party_app],
                        odata_next_link=None,
                    )
                ),
                with_url=MagicMock(),
                by_service_principal_id=MagicMock(side_effect=by_service_principal_id),
            )
        )

        result = asyncio.run(
            entra_service._get_exchange_mailbox_permission_service_principals()
        )

        assert set(result.keys()) == {"sp-mailbox"}
        assert result["sp-mailbox"].app_id == "app-mailbox"
        assert result["sp-mailbox"].exchange_mailbox_permissions == ["Mail.Read"]

    def test__get_exchange_mailbox_permission_service_principals_records_error(self):
        """
        Graph collection failures preserve unavailable state separately from empty results.
        """
        entra_service = Entra.__new__(Entra)
        entra_service.client = SimpleNamespace(
            service_principals=SimpleNamespace(
                get=AsyncMock(side_effect=RuntimeError("Graph unavailable"))
            )
        )

        result = asyncio.run(
            entra_service._get_exchange_mailbox_permission_service_principals()
        )

        assert result == {}
        assert "RuntimeError" in (
            entra_service.exchange_mailbox_permission_service_principals_error
        )
        assert "Graph unavailable" in (
            entra_service.exchange_mailbox_permission_service_principals_error
        )

    def test__resolve_identifiers_for_type_flags_only_404(self):
        """Only HTTP 404 / Request_ResourceNotFound mark an id as deleted.

        Transient errors (5xx, throttling) and successful resolutions must
        never be added to the unresolved set — that is the contract the check
        relies on to avoid false positives during Graph outages.
        """
        from msgraph.generated.models.o_data_errors.main_error import MainError
        from msgraph.generated.models.o_data_errors.o_data_error import ODataError

        deleted_by_status = "deleted-status-404"
        deleted_by_code = "deleted-code-rnf"
        transient = "transient-503"
        live = "live-user"

        error_404 = ODataError()
        error_404.response_status_code = 404
        error_404.error = None  # status code alone is enough

        error_rnf = ODataError()
        error_rnf.response_status_code = None
        error_rnf.error = MainError()
        error_rnf.error.code = "Request_ResourceNotFound"

        error_503 = ODataError()
        error_503.response_status_code = 503
        error_503.error = MainError()
        error_503.error.code = "ServiceUnavailable"

        user_builders = {
            deleted_by_status: SimpleNamespace(get=AsyncMock(side_effect=error_404)),
            deleted_by_code: SimpleNamespace(get=AsyncMock(side_effect=error_rnf)),
            transient: SimpleNamespace(get=AsyncMock(side_effect=error_503)),
            live: SimpleNamespace(get=AsyncMock(return_value=SimpleNamespace(id=live))),
        }

        entra_service = Entra.__new__(Entra)
        entra_service.client = SimpleNamespace(
            users=SimpleNamespace(
                by_user_id=MagicMock(side_effect=lambda uid: user_builders[uid])
            )
        )

        unresolved = set()
        errored = set()
        asyncio.run(
            entra_service._resolve_identifiers_for_type(
                "user", set(user_builders), unresolved, errored
            )
        )

        assert unresolved == {
            ("user", deleted_by_status),
            ("user", deleted_by_code),
        }
        # The transient 503 must be recorded as errored (unverified), never as
        # deleted and never silently dropped.
        assert errored == {("user", transient)}

    def test__resolve_identifiers_for_type_role_uses_role_definitions_endpoint(self):
        """A deleted role is resolved against the roleDefinitions endpoint."""
        from msgraph.generated.models.o_data_errors.o_data_error import ODataError

        deleted_role = "deleted-role-id"

        error_404 = ODataError()
        error_404.response_status_code = 404
        error_404.error = None

        by_role_id = MagicMock(
            return_value=SimpleNamespace(get=AsyncMock(side_effect=error_404))
        )

        entra_service = Entra.__new__(Entra)
        entra_service.client = SimpleNamespace(
            role_management=SimpleNamespace(
                directory=SimpleNamespace(
                    role_definitions=SimpleNamespace(
                        by_unified_role_definition_id=by_role_id
                    )
                )
            )
        )

        unresolved = set()
        errored = set()
        asyncio.run(
            entra_service._resolve_identifiers_for_type(
                "role", {deleted_role}, unresolved, errored
            )
        )

        assert unresolved == {("role", deleted_role)}
        assert errored == set()
        by_role_id.assert_called_once_with(deleted_role)

    def test__resolve_directory_object_references_skips_sentinels_and_dedups(self):
        """End-to-end resolver: sentinels are never queried, ids are deduped
        across policies, and only deleted ids land in the unresolved set."""
        from msgraph.generated.models.o_data_errors.o_data_error import ODataError

        deleted_user = "deleted-user-id"
        live_user = "live-user-id"
        deleted_group = "deleted-group-id"
        errored_group = "errored-group-id"

        def _user_conditions(**kwargs):
            base = {
                "included_users": [],
                "excluded_users": [],
                "included_groups": [],
                "excluded_groups": [],
                "included_roles": [],
                "excluded_roles": [],
            }
            base.update(kwargs)
            return SimpleNamespace(**base)

        def _policy(user_conditions):
            return SimpleNamespace(
                conditions=SimpleNamespace(user_conditions=user_conditions)
            )

        policies = {
            "policy-a": _policy(
                _user_conditions(
                    included_users=["All", deleted_user, live_user],
                    excluded_groups=[deleted_group, errored_group],
                )
            ),
            # Same deleted_user referenced again — must be resolved only once.
            "policy-b": _policy(
                _user_conditions(
                    included_users=[deleted_user],
                    excluded_users=["GuestsOrExternalUsers"],
                )
            ),
            # Policy without user conditions must be skipped without error.
            "policy-c": SimpleNamespace(
                conditions=SimpleNamespace(user_conditions=None)
            ),
        }

        error_404 = ODataError()
        error_404.response_status_code = 404
        error_404.error = None

        error_503 = ODataError()
        error_503.response_status_code = 503
        error_503.error = None

        user_builders = {
            deleted_user: SimpleNamespace(get=AsyncMock(side_effect=error_404)),
            live_user: SimpleNamespace(
                get=AsyncMock(return_value=SimpleNamespace(id=live_user))
            ),
        }
        group_builders = {
            deleted_group: SimpleNamespace(get=AsyncMock(side_effect=error_404)),
            errored_group: SimpleNamespace(get=AsyncMock(side_effect=error_503)),
        }
        by_user_id = MagicMock(side_effect=lambda uid: user_builders[uid])
        by_group_id = MagicMock(side_effect=lambda gid: group_builders[gid])

        entra_service = Entra.__new__(Entra)
        entra_service.client = SimpleNamespace(
            users=SimpleNamespace(by_user_id=by_user_id),
            groups=SimpleNamespace(by_group_id=by_group_id),
        )

        unresolved, errored = asyncio.run(
            entra_service._resolve_directory_object_references(policies)
        )

        assert unresolved == {
            ("user", deleted_user),
            ("group", deleted_group),
        }
        # The 503 group is unverified, not deleted — it lands in errored.
        assert errored == {("group", errored_group)}
        # Sentinels are filtered before any Graph call; only the two real user
        # ids are queried, and the deduped deleted_user is queried exactly once.
        queried_users = {call.args[0] for call in by_user_id.call_args_list}
        assert queried_users == {deleted_user, live_user}
        assert user_builders[deleted_user].get.await_count == 1

    def test__get_named_locations_paginates_through_next_links(self):
        entra_service = Entra.__new__(Entra)

        page_one = json.dumps(
            {
                "value": [
                    {
                        "@odata.type": "#microsoft.graph.ipNamedLocation",
                        "id": "loc-1",
                        "displayName": "Trusted IPs",
                        "isTrusted": True,
                        "ipRanges": [{"cidrAddress": "10.0.0.0/8"}],
                    }
                ],
                "@odata.nextLink": "next-link",
            }
        )
        page_two = json.dumps(
            {
                "value": [
                    {
                        "@odata.type": "#microsoft.graph.countryNamedLocation",
                        "id": "loc-2",
                        "displayName": "Countries",
                        "isTrusted": False,
                    }
                ]
            }
        )

        send_mock = AsyncMock(side_effect=[page_one, page_two])
        next_link_builder = SimpleNamespace(
            to_get_request_information=MagicMock(return_value="req-info-page-two")
        )
        with_url_mock = MagicMock(return_value=next_link_builder)
        named_locations_builder = SimpleNamespace(
            to_get_request_information=MagicMock(return_value="req-info-page-one"),
            with_url=with_url_mock,
        )
        entra_service.client = SimpleNamespace(
            identity=SimpleNamespace(
                conditional_access=SimpleNamespace(
                    named_locations=named_locations_builder
                )
            ),
            request_adapter=SimpleNamespace(send_primitive_async=send_mock),
        )

        named_locations = asyncio.run(entra_service._get_named_locations())

        # Both pages are requested and every entry is accumulated before parsing.
        assert send_mock.await_count == 2
        with_url_mock.assert_called_once_with("next-link")
        assert [loc.id for loc in named_locations] == ["loc-1", "loc-2"]
        assert named_locations[0].is_ip_location is True
        assert named_locations[0].ip_ranges_count == 1
        assert named_locations[1].is_ip_location is False
        assert named_locations[1].is_trusted is False

    def test__get_named_locations_continues_after_empty_page(self):
        entra_service = Entra.__new__(Entra)
        page_one = json.dumps({"value": [], "@odata.nextLink": "next-link"})
        page_two = json.dumps(
            {
                "value": [
                    {
                        "@odata.type": "#microsoft.graph.ipNamedLocation",
                        "id": "loc-2",
                        "displayName": "Trusted IPs",
                        "isTrusted": True,
                        "ipRanges": [{"cidrAddress": "10.0.0.0/8"}],
                    }
                ]
            }
        )
        send_mock = AsyncMock(side_effect=[page_one, page_two])
        next_link_builder = SimpleNamespace(
            to_get_request_information=MagicMock(return_value="req-info-page-two")
        )
        with_url_mock = MagicMock(return_value=next_link_builder)
        entra_service.client = SimpleNamespace(
            identity=SimpleNamespace(
                conditional_access=SimpleNamespace(
                    named_locations=SimpleNamespace(
                        to_get_request_information=MagicMock(
                            return_value="req-info-page-one"
                        ),
                        with_url=with_url_mock,
                    )
                )
            ),
            request_adapter=SimpleNamespace(send_primitive_async=send_mock),
        )

        named_locations = asyncio.run(entra_service._get_named_locations())

        assert send_mock.await_count == 2
        with_url_mock.assert_called_once_with("next-link")
        assert [location.id for location in named_locations] == ["loc-2"]

    def test__get_activity_based_timeout_policies_uses_default_application(self):
        entra_service = Entra.__new__(Entra)
        policy = SimpleNamespace(
            id="policy-1",
            display_name="Idle timeout",
            definition=[
                json.dumps(
                    {
                        "ActivityBasedTimeoutPolicy": {
                            "ApplicationPolicies": [
                                {
                                    "ApplicationId": "default",
                                    "WebSessionIdleTimeout": "05:00:00",
                                },
                                {
                                    "ApplicationId": "00000000-0000-0000-0000-000000000001",
                                    "WebSessionIdleTimeout": "01:00:00",
                                },
                            ]
                        }
                    }
                )
            ],
        )
        entra_service.client = SimpleNamespace(
            policies=SimpleNamespace(
                activity_based_timeout_policies=SimpleNamespace(
                    get=AsyncMock(
                        return_value=SimpleNamespace(
                            value=[policy], odata_next_link=None
                        )
                    ),
                    with_url=MagicMock(),
                )
            )
        )

        policies = asyncio.run(entra_service._get_activity_based_timeout_policies())

        assert len(policies) == 1
        assert policies[0].web_session_idle_timeout_seconds == 5 * 60 * 60

    def test__get_activity_based_timeout_policies_without_default_is_unconfigured(self):
        entra_service = Entra.__new__(Entra)
        policy = SimpleNamespace(
            id="policy-1",
            display_name="App-specific timeout",
            definition=[
                json.dumps(
                    {
                        "ActivityBasedTimeoutPolicy": {
                            "ApplicationPolicies": [
                                {
                                    "ApplicationId": "00000000-0000-0000-0000-000000000001",
                                    "WebSessionIdleTimeout": "01:00:00",
                                }
                            ]
                        }
                    }
                )
            ],
        )
        entra_service.client = SimpleNamespace(
            policies=SimpleNamespace(
                activity_based_timeout_policies=SimpleNamespace(
                    get=AsyncMock(
                        return_value=SimpleNamespace(
                            value=[policy], odata_next_link=None
                        )
                    ),
                    with_url=MagicMock(),
                )
            )
        )

        policies = asyncio.run(entra_service._get_activity_based_timeout_policies())

        assert len(policies) == 1
        assert policies[0].web_session_idle_timeout_seconds is None

    def test__get_activity_based_timeout_policies_uses_first_valid_default(self):
        entra_service = Entra.__new__(Entra)

        def definition(timeout):
            return json.dumps(
                {
                    "ActivityBasedTimeoutPolicy": {
                        "ApplicationPolicies": [
                            {
                                "ApplicationId": "default",
                                "WebSessionIdleTimeout": timeout,
                            }
                        ]
                    }
                }
            )

        policy = SimpleNamespace(
            id="policy-1",
            display_name="Idle timeout",
            definition=[
                "invalid-json",
                definition("invalid-timeout"),
                definition("01:00:00"),
                definition("02:00:00"),
            ],
        )
        entra_service.client = SimpleNamespace(
            policies=SimpleNamespace(
                activity_based_timeout_policies=SimpleNamespace(
                    get=AsyncMock(
                        return_value=SimpleNamespace(
                            value=[policy], odata_next_link=None
                        )
                    ),
                    with_url=MagicMock(),
                )
            )
        )

        policies = asyncio.run(entra_service._get_activity_based_timeout_policies())

        assert len(policies) == 1
        assert policies[0].web_session_idle_timeout_seconds == 60 * 60

    def test__get_activity_based_timeout_policies_paginates_through_next_links(self):
        entra_service = Entra.__new__(Entra)

        def policy(policy_id, timeout):
            return SimpleNamespace(
                id=policy_id,
                display_name=policy_id,
                definition=[
                    json.dumps(
                        {
                            "ActivityBasedTimeoutPolicy": {
                                "ApplicationPolicies": [
                                    {
                                        "ApplicationId": "default",
                                        "WebSessionIdleTimeout": timeout,
                                    }
                                ]
                            }
                        }
                    )
                ],
            )

        page_one = SimpleNamespace(
            value=[policy("policy-1", "01:00:00")],
            odata_next_link="next-link",
        )
        page_two = SimpleNamespace(
            value=[policy("policy-2", "02:00:00")],
            odata_next_link=None,
        )
        next_page_builder = SimpleNamespace(get=AsyncMock(return_value=page_two))
        with_url_mock = MagicMock(return_value=next_page_builder)
        policies_builder = SimpleNamespace(
            get=AsyncMock(return_value=page_one),
            with_url=with_url_mock,
        )
        entra_service.client = SimpleNamespace(
            policies=SimpleNamespace(activity_based_timeout_policies=policies_builder)
        )

        policies = asyncio.run(entra_service._get_activity_based_timeout_policies())

        assert [policy.id for policy in policies] == ["policy-1", "policy-2"]
        with_url_mock.assert_called_once_with("next-link")
        next_page_builder.get.assert_awaited_once()


class TestGetOAuthApps:
    @staticmethod
    def _entra_with_hunting_response(response):
        service = entra_service.Entra.__new__(entra_service.Entra)
        post = AsyncMock(return_value=response)
        service.client = MagicMock()
        service.client.security.microsoft_graph_security_run_hunting_query.post = post
        return service

    def test_null_response_returns_none_not_empty(self):
        """A null hunting response must propagate as None (MANUAL), not {} (PASS)."""
        service = self._entra_with_hunting_response(None)
        assert asyncio.run(service._get_oauth_apps()) is None

    def test_empty_results_is_confirmed_empty(self):
        response = MagicMock()
        response.results = []
        service = self._entra_with_hunting_response(response)
        assert asyncio.run(service._get_oauth_apps()) == {}


class TestGetUsersError:
    def test_users_error_set_on_graph_failure(self):
        """A failing /users request must set users_error and return no users."""
        service = entra_service.Entra.__new__(entra_service.Entra)
        service.users_error = None
        # SimpleNamespace: check tests assign attributes on the MagicMock
        # class, which would shadow instance child mocks here.
        service.client = SimpleNamespace(
            users=SimpleNamespace(get=AsyncMock(side_effect=Exception("boom")))
        )

        users = asyncio.run(service._get_users())

        assert users == {}
        assert service.users_error is not None
        assert "Unable to retrieve users from Microsoft Graph" in service.users_error


class TestAuthorizationPolicyMsolMapping:
    """``blockMsolPowerShell`` from the Graph SDK model reaches ``AuthorizationPolicy``."""

    @pytest.mark.parametrize("value", [True, False, None])
    def test_block_msol_powershell_is_mapped(self, value):
        from msgraph.generated.models.authorization_policy import (
            AuthorizationPolicy as GraphAuthorizationPolicy,
        )

        graph_policy = GraphAuthorizationPolicy(
            id="authorizationPolicy",
            display_name="Authorization Policy",
            description="Used to manage authorization related settings across the company.",
            block_msol_power_shell=value,
        )
        service = Entra.__new__(Entra)
        service.client = SimpleNamespace(
            policies=SimpleNamespace(
                authorization_policy=SimpleNamespace(
                    get=AsyncMock(return_value=graph_policy)
                )
            )
        )

        policy = asyncio.run(service._get_authorization_policy())

        assert policy.block_msol_powershell is value


class TestAppRegistrationRedirectUris:
    def test_redirect_uris_are_read_for_every_platform(self):
        app = SimpleNamespace(
            id="obj-1",
            app_id="app-1",
            display_name="Portal",
            password_credentials=[],
            key_credentials=[],
            web=SimpleNamespace(redirect_uris=["https://portal.contoso.com/signin"]),
            spa=SimpleNamespace(redirect_uris=["http://localhost:3000"]),
            public_client=SimpleNamespace(redirect_uris=["msalapp-1://auth"]),
        )
        service = Entra.__new__(Entra)
        service.client = SimpleNamespace(
            applications=SimpleNamespace(
                get=AsyncMock(
                    return_value=SimpleNamespace(value=[app], odata_next_link=None)
                )
            )
        )

        apps = asyncio.run(service._get_app_registrations())

        assert apps["obj-1"].web_redirect_uris == ["https://portal.contoso.com/signin"]
        assert apps["obj-1"].spa_redirect_uris == ["http://localhost:3000"]
        assert apps["obj-1"].public_client_redirect_uris == ["msalapp-1://auth"]

    def test_missing_platforms_give_empty_lists(self):
        app = SimpleNamespace(
            id="obj-2",
            app_id="app-2",
            display_name="Daemon",
            password_credentials=[],
            key_credentials=[],
            web=None,
            spa=None,
            public_client=None,
        )
        service = Entra.__new__(Entra)
        service.client = SimpleNamespace(
            applications=SimpleNamespace(
                get=AsyncMock(
                    return_value=SimpleNamespace(value=[app], odata_next_link=None)
                )
            )
        )

        apps = asyncio.run(service._get_app_registrations())

        assert apps["obj-2"].web_redirect_uris == []
        assert apps["obj-2"].spa_redirect_uris == []
        assert apps["obj-2"].public_client_redirect_uris == []


class TestGetGroups:
    @staticmethod
    def _graph_group(group_id, rule=None, processing_state=None):
        return SimpleNamespace(
            id=group_id,
            display_name=f"Group {group_id}",
            group_types=["DynamicMembership"] if rule else None,
            membership_rule=rule,
            membership_rule_processing_state=processing_state,
            is_assignable_to_role=None,
            is_management_restricted=None,
        )

    def test_maps_dynamic_rule_fields_across_pages(self):
        entra_service = Entra.__new__(Entra)
        entra_service.groups_error = None
        page_one = SimpleNamespace(
            value=[
                self._graph_group(
                    "g-1",
                    rule="user.memberof -any (group.objectId -in ['x'])",
                    processing_state="Paused",
                )
            ],
            odata_next_link="next-link",
        )
        page_two = SimpleNamespace(
            value=[self._graph_group("g-2")], odata_next_link=None
        )
        next_page_builder = SimpleNamespace(get=AsyncMock(return_value=page_two))
        with_url_mock = MagicMock(return_value=next_page_builder)
        entra_service.client = SimpleNamespace(
            groups=SimpleNamespace(
                get=AsyncMock(return_value=page_one), with_url=with_url_mock
            )
        )

        groups = asyncio.run(entra_service._get_groups())

        with_url_mock.assert_called_once_with("next-link")
        assert entra_service.groups_error is None
        assert [group.id for group in groups] == ["g-1", "g-2"]
        assert groups[0].groupTypes == ["DynamicMembership"]
        assert groups[0].membershipRule.startswith("user.memberof")
        assert groups[0].membership_rule_processing_state == "Paused"
        assert groups[1].groupTypes == []
        assert groups[1].membershipRule is None
        assert groups[1].membership_rule_processing_state is None
        assert groups[1].is_assignable_to_role is False

    def test_pagination_error_keeps_partial_groups_and_sets_error(self):
        entra_service = Entra.__new__(Entra)
        entra_service.groups_error = None
        page_one = SimpleNamespace(
            value=[self._graph_group("g-1")], odata_next_link="next-link"
        )
        failing_builder = SimpleNamespace(
            get=AsyncMock(side_effect=RuntimeError("throttled"))
        )
        entra_service.client = SimpleNamespace(
            groups=SimpleNamespace(
                get=AsyncMock(return_value=page_one),
                with_url=MagicMock(return_value=failing_builder),
            )
        )

        groups = asyncio.run(entra_service._get_groups())

        assert [group.id for group in groups] == ["g-1"]
        assert "pagination error: RuntimeError" in entra_service.groups_error

    def test_initial_error_returns_no_groups_and_sets_error(self):
        entra_service = Entra.__new__(Entra)
        entra_service.groups_error = None
        entra_service.client = SimpleNamespace(
            groups=SimpleNamespace(
                get=AsyncMock(side_effect=PermissionError("forbidden"))
            )
        )

        groups = asyncio.run(entra_service._get_groups())

        assert groups == []
        assert entra_service.groups_error == (
            "Unable to retrieve groups from Microsoft Graph (PermissionError)"
        )


class TestCrossTenantAccessDefault:
    """The Graph SDK default policy is mapped to ``CrossTenantAccessDefault``."""

    def test_maps_outbound_settings_from_the_sdk_model(self):
        from msgraph.generated.models.cross_tenant_access_policy_b2_b_setting import (
            CrossTenantAccessPolicyB2BSetting,
        )
        from msgraph.generated.models.cross_tenant_access_policy_configuration_default import (
            CrossTenantAccessPolicyConfigurationDefault,
        )
        from msgraph.generated.models.cross_tenant_access_policy_target import (
            CrossTenantAccessPolicyTarget,
        )
        from msgraph.generated.models.cross_tenant_access_policy_target_configuration import (
            CrossTenantAccessPolicyTargetConfiguration,
        )
        from msgraph.generated.models.cross_tenant_access_policy_target_configuration_access_type import (
            CrossTenantAccessPolicyTargetConfigurationAccessType as AccessType,
        )
        from msgraph.generated.models.cross_tenant_access_policy_target_type import (
            CrossTenantAccessPolicyTargetType as TargetType,
        )

        def config(access, target, target_type):
            return CrossTenantAccessPolicyTargetConfiguration(
                access_type=access,
                targets=[
                    CrossTenantAccessPolicyTarget(
                        target=target, target_type=target_type
                    )
                ],
            )

        graph_policy = CrossTenantAccessPolicyConfigurationDefault(
            b2b_collaboration_outbound=CrossTenantAccessPolicyB2BSetting(
                users_and_groups=config(
                    AccessType.Blocked, "group-1", TargetType.Group
                ),
                applications=config(
                    AccessType.Allowed, "AllApplications", TargetType.Application
                ),
            ),
            b2b_direct_connect_outbound=None,
        )
        service = Entra.__new__(Entra)
        service.client = SimpleNamespace(
            policies=SimpleNamespace(
                cross_tenant_access_policy=SimpleNamespace(
                    default=SimpleNamespace(get=AsyncMock(return_value=graph_policy))
                )
            )
        )

        policy = asyncio.run(service._get_cross_tenant_access_default())

        users = policy.b2b_collaboration_outbound.users_and_groups
        apps = policy.b2b_collaboration_outbound.applications
        assert users.access_type == "blocked"
        assert users.targets[0].target == "group-1"
        assert users.targets[0].target_type == "group"
        assert apps.access_type == "allowed"
        assert apps.targets[0].target == "AllApplications"
        assert policy.b2b_direct_connect_outbound is None

    def test_read_error_returns_none(self):
        service = Entra.__new__(Entra)
        service.client = SimpleNamespace(
            policies=SimpleNamespace(
                cross_tenant_access_policy=SimpleNamespace(
                    default=SimpleNamespace(
                        get=AsyncMock(side_effect=RuntimeError("403"))
                    )
                )
            )
        )

        assert asyncio.run(service._get_cross_tenant_access_default()) is None
