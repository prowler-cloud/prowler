from unittest import mock

from prowler.providers.cloudflare.services.zone.zone_service import CloudflareZone
from tests.providers.cloudflare.cloudflare_fixtures import (
    ZONE_ID,
    ZONE_NAME,
    set_mocked_cloudflare_provider,
)


class Test_zone_not_paused:
    def _execute_check(self, zones: dict):
        zone_client = mock.MagicMock()
        zone_client.zones = zones

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_cloudflare_provider(),
            ),
            mock.patch(
                "prowler.providers.cloudflare.services.zone.zone_not_paused.zone_not_paused.zone_client",
                new=zone_client,
            ),
        ):
            from prowler.providers.cloudflare.services.zone.zone_not_paused.zone_not_paused import (
                zone_not_paused,
            )

            return zone_not_paused().execute()

    def test_no_zones(self):
        result = self._execute_check({})
        assert len(result) == 0

    def test_zone_not_paused(self):
        result = self._execute_check(
            {
                ZONE_ID: CloudflareZone(
                    id=ZONE_ID,
                    name=ZONE_NAME,
                    status="active",
                    paused=False,
                )
            }
        )
        assert len(result) == 1
        assert result[0].resource_id == ZONE_ID
        assert result[0].resource_name == ZONE_NAME
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended == f"Cloudflare zone {ZONE_NAME} is not paused."
        )
        assert result[0].check_metadata.CheckID == "zone_not_paused"

    def test_zone_paused(self):
        result = self._execute_check(
            {
                ZONE_ID: CloudflareZone(
                    id=ZONE_ID,
                    name=ZONE_NAME,
                    status="active",
                    paused=True,
                )
            }
        )
        assert len(result) == 1
        assert result[0].resource_id == ZONE_ID
        assert result[0].resource_name == ZONE_NAME
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"Cloudflare zone {ZONE_NAME} is paused, bypassing edge security features."
        )
        assert result[0].check_metadata.CheckID == "zone_not_paused"

    def test_multiple_zones_mixed(self):
        paused_zone_id = "paused-zone-id"
        paused_zone_name = "paused.example.com"
        result = self._execute_check(
            {
                ZONE_ID: CloudflareZone(
                    id=ZONE_ID,
                    name=ZONE_NAME,
                    status="active",
                    paused=False,
                ),
                paused_zone_id: CloudflareZone(
                    id=paused_zone_id,
                    name=paused_zone_name,
                    status="active",
                    paused=True,
                ),
            }
        )
        assert len(result) == 2
        by_id = {r.resource_id: r for r in result}
        assert by_id[ZONE_ID].status == "PASS"
        assert by_id[ZONE_ID].resource_name == ZONE_NAME
        assert (
            by_id[ZONE_ID].status_extended
            == f"Cloudflare zone {ZONE_NAME} is not paused."
        )
        assert by_id[paused_zone_id].status == "FAIL"
        assert by_id[paused_zone_id].resource_name == paused_zone_name
        assert (
            by_id[paused_zone_id].status_extended
            == f"Cloudflare zone {paused_zone_name} is paused, bypassing edge security features."
        )
