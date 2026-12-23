from unittest import mock

from prowler.providers.kubernetes.services.core.core_service import Container, Pod
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)

MODULE = "prowler.providers.kubernetes.services.apiserver.apiserver_etcd_tls_config.apiserver_etcd_tls_config"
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
        from prowler.providers.kubernetes.services.apiserver.apiserver_etcd_tls_config.apiserver_etcd_tls_config import (
            apiserver_etcd_tls_config,
        )

        return apiserver_etcd_tls_config().execute()


class Test_apiserver_etcd_tls_config:
    def test_no_apiserver_pods(self):
        assert run_check([]) == []

    def test_cert_and_key_set(self):
        result = run_check(
            [
                make_apiserver_pod(
                    [
                        "--etcd-certfile=/etc/kubernetes/pki/apiserver-etcd-client.crt",
                        "--etcd-keyfile=/etc/kubernetes/pki/apiserver-etcd-client.key",
                    ]
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == "TLS configuration for etcd is set appropriately in pod kube-apiserver-control-plane."
        )
        assert result[0].resource_name == POD_NAME
        assert result[0].namespace == "kube-system"

    def test_only_cert_set(self):
        result = run_check(
            [
                make_apiserver_pod(
                    ["--etcd-certfile=/etc/kubernetes/pki/apiserver-etcd-client.crt"]
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == "TLS configuration for etcd is not set in pod kube-apiserver-control-plane."
        )

    def test_only_key_set(self):
        result = run_check(
            [
                make_apiserver_pod(
                    ["--etcd-keyfile=/etc/kubernetes/pki/apiserver-etcd-client.key"]
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == "TLS configuration for etcd is not set in pod kube-apiserver-control-plane."
        )

    def test_neither_set(self):
        result = run_check([make_apiserver_pod([])])

        assert len(result) == 1
        assert result[0].status == "FAIL"
