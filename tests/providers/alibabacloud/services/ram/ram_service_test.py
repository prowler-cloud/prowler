from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from alibabacloud_ram20150501 import models

from tests.providers.alibabacloud.alibabacloud_fixtures import (
    set_mocked_alibabacloud_provider,
)


class TestRAMService:
    def test_service(self):
        alibabacloud_provider = set_mocked_alibabacloud_provider()

        with patch(
            "prowler.providers.alibabacloud.services.ram.ram_service.RAM.__init__",
            return_value=None,
        ):
            from prowler.providers.alibabacloud.services.ram.ram_service import RAM

            ram_client = RAM(alibabacloud_provider)
            ram_client.service = "ram"
            ram_client.provider = alibabacloud_provider
            ram_client.regional_clients = {}

            assert ram_client.service == "ram"
            assert ram_client.provider == alibabacloud_provider

    @staticmethod
    def _ram_client():
        from prowler.providers.alibabacloud.services.ram.ram_service import RAM

        ram_client = RAM.__new__(RAM)
        ram_client.audit_resources = []
        ram_client.client = MagicMock()
        return ram_client

    @staticmethod
    def _paged(pages, seen_markers):
        """Answer each marker with its page, noting the markers requested."""

        def call(request):
            seen_markers.append(request.marker)
            page = pages[request.marker]
            if isinstance(page, Exception):
                raise page
            return SimpleNamespace(body=page)

        return call

    def test_list_users_reads_every_page(self):
        def page(name, marker=None):
            return models.ListUsersResponseBody(
                is_truncated=marker is not None,
                marker=marker,
                users=models.ListUsersResponseBodyUsers(
                    user=[
                        models.ListUsersResponseBodyUsersUser(
                            user_name=name, user_id=name, display_name=""
                        )
                    ]
                ),
            )

        ram_client = self._ram_client()
        markers = []
        ram_client.client.list_users.side_effect = self._paged(
            {None: page("user1", "m2"), "m2": page("user2", "m3"), "m3": page("user3")},
            markers,
        )

        users = ram_client._list_users()

        assert [user.name for user in users] == ["user1", "user2", "user3"]
        assert markers == [None, "m2", "m3"]

    def test_list_users_keeps_the_pages_read_before_a_failure(self):
        ram_client = self._ram_client()
        ram_client.client.list_users.side_effect = self._paged(
            {
                None: models.ListUsersResponseBody(
                    is_truncated=True,
                    marker="m2",
                    users=models.ListUsersResponseBodyUsers(
                        user=[
                            models.ListUsersResponseBodyUsersUser(
                                user_name="user1", user_id="u1", display_name=""
                            )
                        ]
                    ),
                ),
                "m2": Exception("Throttling"),
            },
            [],
        )

        assert [user.name for user in ram_client._list_users()] == ["user1"]

    def test_list_groups_reads_every_page(self):
        def page(name, marker=None):
            return models.ListGroupsResponseBody(
                is_truncated=marker is not None,
                marker=marker,
                groups=models.ListGroupsResponseBodyGroups(
                    group=[
                        models.ListGroupsResponseBodyGroupsGroup(
                            group_name=name, group_id=name
                        )
                    ]
                ),
            )

        ram_client = self._ram_client()
        ram_client.client.list_groups.side_effect = self._paged(
            {None: page("group1", "m2"), "m2": page("group2")}, []
        )

        assert [g.name for g in ram_client._list_groups()] == ["group1", "group2"]

    def test_list_policies_reads_every_page(self):
        def page(name, marker=None):
            return models.ListPoliciesResponseBody(
                is_truncated=marker is not None,
                marker=marker,
                policies=models.ListPoliciesResponseBodyPolicies(
                    policy=[
                        models.ListPoliciesResponseBodyPoliciesPolicy(
                            policy_name=name, description="", attachment_count=1
                        )
                    ]
                ),
            )

        ram_client = self._ram_client()
        ram_client.client.list_policies.side_effect = self._paged(
            {None: page("policy1", "m2"), "m2": page("policy2")}, []
        )

        assert set(ram_client._list_policies()) == {"policy1", "policy2"}

    def test_unreadable_policies_and_root_keys_are_none(self):
        from prowler.providers.alibabacloud.services.ram.ram_service import User

        ram_client = self._ram_client()
        ram_client.provider = set_mocked_alibabacloud_provider()
        ram_client.provider.identity.is_root = True
        ram_client.users = [User(name="user", user_id="1")]
        ram_client.client.list_policies_for_user.side_effect = Exception("NoPermission")
        ram_client.client.list_access_keys.side_effect = Exception("NoPermission")

        ram_client._list_policies_for_user()

        assert ram_client.users[0].attached_policies is None
        assert ram_client._get_root_access_keys() is None
