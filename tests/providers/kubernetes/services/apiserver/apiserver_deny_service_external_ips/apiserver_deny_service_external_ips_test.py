from unittest import mock

from prowler.providers.kubernetes.services.core.core_service import Container, Pod
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)

MODULE = "prowler.providers.kubernetes.services.apiserver.apiserver_deny_service_external_ips.apiserver_deny_service_external_ips"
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
        from prowler.providers.kubernetes.services.apiserver.apiserver_deny_service_external_ips.apiserver_deny_service_external_ips import (
            apiserver_deny_service_external_ips,
        )

        return apiserver_deny_service_external_ips().execute()


class Test_apiserver_deny_service_external_ips:
    def test_no_apiserver_pods(self):
        assert run_check([]) == []

    def test_plugin_enabled(self):
        result = run_check(
            [
                make_apiserver_pod(
                    [
                        "--enable-admission-plugins=NodeRestriction,DenyServiceExternalIPs"
                    ]
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == "API Server has DenyServiceExternalIPs admission controller enabled in pod kube-apiserver-control-plane."
        )
        assert result[0].resource_name == POD_NAME
        assert result[0].namespace == "kube-system"

    def test_plugin_enabled_separate_value_token(self):
        result = run_check(
            [
                make_apiserver_pod(
                    [
                        "--enable-admission-plugins",
                        "NodeRestriction,DenyServiceExternalIPs",
                    ]
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_enable_flag_without_value(self):
        result = run_check([make_apiserver_pod(["--enable-admission-plugins"])])

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_plugin_disabled(self):
        result = run_check(
            [make_apiserver_pod(["--disable-admission-plugins=DenyServiceExternalIPs"])]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == "API Server does not have DenyServiceExternalIPs enabled in pod kube-apiserver-control-plane."
        )

    def test_other_plugins_enabled(self):
        result = run_check(
            [make_apiserver_pod(["--enable-admission-plugins=NodeRestriction"])]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_admission_plugins_flags_missing(self):
        result = run_check([make_apiserver_pod([])])

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_container_without_command(self):
        pod = make_apiserver_pod(["--enable-admission-plugins=DenyServiceExternalIPs"])
        sidecar = pod.containers["kube-apiserver"].copy(
            update={"name": "sidecar", "command": None}
        )
        pod.containers["sidecar"] = sidecar

        result = run_check([pod])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == "API Server does not have DenyServiceExternalIPs enabled in pod kube-apiserver-control-plane."
        )
