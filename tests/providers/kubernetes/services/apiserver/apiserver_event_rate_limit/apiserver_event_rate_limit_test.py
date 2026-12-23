from unittest import mock

from prowler.providers.kubernetes.services.core.core_service import Container, Pod
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)

MODULE = "prowler.providers.kubernetes.services.apiserver.apiserver_event_rate_limit.apiserver_event_rate_limit"
POD_NAME = "kube-apiserver-control-plane"


def make_apiserver_pod(command):
    return Pod(
        name=POD_NAME,
        uid=f"{POD_NAME}-uid",
        namespace="kube-system",
        labels=None,
        annotations=None,
        node_name="control-plane",
        service_account=None,
        status_phase="Running",
        pod_ip="10.0.0.1",
        host_ip="192.168.1.1",
        host_pid=False,
        host_ipc=False,
        host_network=False,
        security_context={},
        containers={
            "kube-apiserver": Container(
                name="kube-apiserver",
                image="registry.k8s.io/kube-apiserver:v1.30.0",
                command=["kube-apiserver", *command],
                ports=None,
                env=None,
                security_context={},
                resources=None,
                liveness_probe=None,
                readiness_probe=None,
            )
        },
        init_containers={},
        ephemeral_containers={},
        volumes=None,
    )


def run_check(pods):
    apiserver_client = mock.MagicMock()
    apiserver_client.apiserver_pods = pods
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_kubernetes_provider(),
        ),
        mock.patch(f"{MODULE}.apiserver_client", new=apiserver_client),
    ):
        from prowler.providers.kubernetes.services.apiserver.apiserver_event_rate_limit.apiserver_event_rate_limit import (
            apiserver_event_rate_limit,
        )

        return apiserver_event_rate_limit().execute()


class Test_apiserver_event_rate_limit:
    def test_no_apiserver_pods(self):
        assert run_check([]) == []

    def test_plugin_enabled(self):
        result = run_check(
            [
                make_apiserver_pod(
                    ["--enable-admission-plugins=NodeRestriction,EventRateLimit"]
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == "EventRateLimit admission control plugin is set in pod kube-apiserver-control-plane."
        )
        assert result[0].resource_name == POD_NAME
        assert result[0].namespace == "kube-system"

    def test_other_plugins_enabled(self):
        result = run_check(
            [make_apiserver_pod(["--enable-admission-plugins=NodeRestriction"])]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == "EventRateLimit admission control plugin is not set in pod kube-apiserver-control-plane."
        )

    def test_admission_plugins_flag_missing(self):
        result = run_check([make_apiserver_pod([])])

        assert len(result) == 1
        assert result[0].status == "FAIL"
