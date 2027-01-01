from unittest import mock

from prowler.providers.kubernetes.services.core.core_service import ConfigMap
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)

MODULE = "prowler.providers.kubernetes.services.kubelet.kubelet_event_record_qps.kubelet_event_record_qps"


def make_kubelet_config_map(kubelet_args):
    config_map = ConfigMap(
        name="kubelet-config",
        namespace="kube-system",
        uid="kubelet-config-uid",
        data={},
        labels=None,
        annotations=None,
    )
    config_map.kubelet_args = kubelet_args
    return config_map


def run_check(config_maps):
    kubelet_client = mock.MagicMock()
    kubelet_client.kubelet_config_maps = config_maps
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_kubernetes_provider(),
        ),
        mock.patch(f"{MODULE}.kubelet_client", new=kubelet_client),
    ):
        from prowler.providers.kubernetes.services.kubelet.kubelet_event_record_qps.kubelet_event_record_qps import (
            kubelet_event_record_qps,
        )

        return kubelet_event_record_qps().execute()


class Test_kubelet_event_record_qps:
    def test_no_config_maps(self):
        assert run_check([]) == []

    def test_event_record_qps_missing(self):
        result = run_check([make_kubelet_config_map({})])

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert (
            result[0].status_extended
            == "Kubelet does not have the argument `eventRecordQPS` in config file kubelet-config, verify it in the node's arguments."
        )

    def test_event_record_qps_positive(self):
        result = run_check([make_kubelet_config_map({"eventRecordQPS": 5})])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == "Kubelet has an appropriate eventRecordQPS setting in config file kubelet-config."
        )
        assert result[0].resource_name == "kubelet-config"
        assert result[0].namespace == "kube-system"

    def test_event_record_qps_zero(self):
        result = run_check([make_kubelet_config_map({"eventRecordQPS": 0})])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == "Kubelet has eventRecordQPS set to 0 that may lead to DoS conditions in config file kubelet-config."
        )

    def test_event_record_qps_zero_with_streaming_timeout_set(self):
        # streamingConnectionIdleTimeout must not influence the result.
        result = run_check(
            [
                make_kubelet_config_map(
                    {"eventRecordQPS": 0, "streamingConnectionIdleTimeout": 5}
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_event_record_qps_positive_with_duration_streaming_timeout(self):
        # Kubelet serializes streamingConnectionIdleTimeout as a duration
        # string, which must not be compared against eventRecordQPS.
        result = run_check(
            [
                make_kubelet_config_map(
                    {
                        "eventRecordQPS": 50,
                        "streamingConnectionIdleTimeout": "4h0m0s",
                    }
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
