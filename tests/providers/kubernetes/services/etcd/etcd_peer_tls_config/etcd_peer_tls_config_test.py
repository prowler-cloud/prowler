from unittest import mock

from prowler.providers.kubernetes.services.core.core_service import Container, Pod
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)

MODULE = "prowler.providers.kubernetes.services.etcd.etcd_peer_tls_config.etcd_peer_tls_config"
POD_NAME = "etcd-control-plane"


def make_etcd_pod(command):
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
            "etcd": Container(
                name="etcd",
                image="registry.k8s.io/etcd:3.5.12-0",
                command=["etcd", *command],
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
    etcd_client = mock.MagicMock()
    etcd_client.etcd_pods = pods
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_kubernetes_provider(),
        ),
        mock.patch(f"{MODULE}.etcd_client", new=etcd_client),
    ):
        from prowler.providers.kubernetes.services.etcd.etcd_peer_tls_config.etcd_peer_tls_config import (
            etcd_peer_tls_config,
        )

        return etcd_peer_tls_config().execute()


class Test_etcd_peer_tls_config:
    def test_no_etcd_pods(self):
        assert run_check([]) == []

    def test_cert_and_key_set(self):
        result = run_check(
            [
                make_etcd_pod(
                    [
                        "--peer-cert-file=/etc/kubernetes/pki/etcd/peer.crt",
                        "--peer-key-file=/etc/kubernetes/pki/etcd/peer.key",
                    ]
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == "Etcd is configured with TLS for peer connections in pod etcd-control-plane."
        )
        assert result[0].resource_name == POD_NAME
        assert result[0].namespace == "kube-system"

    def test_only_cert_set(self):
        result = run_check(
            [make_etcd_pod(["--peer-cert-file=/etc/kubernetes/pki/etcd/peer.crt"])]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == "Etcd does not have TLS configured for peer connections in pod etcd-control-plane."
        )

    def test_only_key_set(self):
        result = run_check(
            [make_etcd_pod(["--peer-key-file=/etc/kubernetes/pki/etcd/peer.key"])]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == "Etcd does not have TLS configured for peer connections in pod etcd-control-plane."
        )

    def test_neither_set(self):
        result = run_check([make_etcd_pod([])])

        assert len(result) == 1
        assert result[0].status == "FAIL"
