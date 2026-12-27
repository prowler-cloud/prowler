from unittest import mock

from prowler.providers.m365.services.entra.entra_service import NamedLocation
from tests.providers.m365.m365_fixtures import set_mocked_m365_provider

CHECK_MODULE_PATH = "prowler.providers.m365.services.entra.entra_conditional_access_trusted_named_location_exists.entra_conditional_access_trusted_named_location_exists"

NO_TRUSTED_LOCATION = (
    "No trusted IP-range named location with at least one IP range is defined."
)


class Test_entra_conditional_access_trusted_named_location_exists:
    def _run(self, named_locations, named_locations_error=None):
        entra_client = mock.MagicMock
        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_m365_provider(),
            ),
            mock.patch(f"{CHECK_MODULE_PATH}.entra_client", new=entra_client),
        ):
            from prowler.providers.m365.services.entra.entra_conditional_access_trusted_named_location_exists.entra_conditional_access_trusted_named_location_exists import (
                entra_conditional_access_trusted_named_location_exists,
            )

            entra_client.named_locations = named_locations
            entra_client.named_locations_error = named_locations_error
            return entra_conditional_access_trusted_named_location_exists().execute()

    def test_no_named_locations(self):
        # Named locations are not configured by default, and CIS 5.2.2.14 asks
        # for at least one trusted IP-range location.
        result = self._run([])
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == NO_TRUSTED_LOCATION
        assert result[0].resource_name == "Named Locations"
        assert result[0].resource_id == "namedLocations"

    def test_named_locations_not_retrieved(self):
        result = self._run(
            [],
            "Unable to retrieve named locations from Microsoft Graph (ODataError)",
        )
        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert (
            result[0].status_extended
            == "Cannot verify trusted named locations: Unable to retrieve named locations from Microsoft Graph (ODataError)."
        )
        assert result[0].resource_id == "namedLocations"

    def test_trusted_ip_location(self):
        result = self._run(
            [
                NamedLocation(
                    id="loc1",
                    display_name="Corp",
                    is_trusted=True,
                    is_ip_location=True,
                    ip_ranges_count=2,
                )
            ]
        )
        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == "Trusted IP-range named location 'Corp' is defined with 2 IP range(s)."
        )
        assert result[0].resource_name == "Corp"
        assert result[0].resource_id == "loc1"

    def test_trusted_ip_location_passes_alongside_other_locations(self):
        # One qualifying location meets the requirement. A blocked IP range or a
        # country location is a different use of named locations, not a failure.
        result = self._run(
            [
                NamedLocation(
                    id="blocked-ranges",
                    display_name="Blocked Ranges",
                    is_trusted=False,
                    is_ip_location=True,
                    ip_ranges_count=1,
                ),
                NamedLocation(
                    id="trusted-location",
                    display_name="Trusted Location",
                    is_trusted=True,
                    is_ip_location=True,
                    ip_ranges_count=1,
                ),
                NamedLocation(
                    id="blocked-countries",
                    display_name="Blocked Countries",
                    is_ip_location=False,
                ),
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].resource_id == "trusted-location"

    def test_every_trusted_ip_location_is_reported(self):
        result = self._run(
            [
                NamedLocation(
                    id="office",
                    display_name="Office",
                    is_trusted=True,
                    is_ip_location=True,
                    ip_ranges_count=1,
                ),
                NamedLocation(
                    id="vpn",
                    display_name="VPN",
                    is_trusted=True,
                    is_ip_location=True,
                    ip_ranges_count=3,
                ),
            ]
        )

        assert [report.resource_id for report in result] == ["office", "vpn"]
        assert [report.status for report in result] == ["PASS", "PASS"]

    def test_untrusted_ip_location(self):
        result = self._run(
            [
                NamedLocation(
                    id="loc1",
                    is_trusted=False,
                    is_ip_location=True,
                    ip_ranges_count=2,
                )
            ]
        )
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == NO_TRUSTED_LOCATION
        assert result[0].resource_id == "namedLocations"

    def test_trusted_but_no_ranges(self):
        result = self._run(
            [
                NamedLocation(
                    id="loc1",
                    is_trusted=True,
                    is_ip_location=True,
                    ip_ranges_count=0,
                )
            ]
        )
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == NO_TRUSTED_LOCATION
        assert result[0].resource_id == "namedLocations"

    def test_country_location_only(self):
        result = self._run(
            [
                NamedLocation(
                    id="countries",
                    display_name="Allowed Countries",
                    is_ip_location=False,
                )
            ]
        )
        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == NO_TRUSTED_LOCATION
        assert result[0].resource_id == "namedLocations"
