from unittest import mock

from prowler.providers.kubernetes.services.core.core_service import Container, Pod
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)

MODULE = "prowler.providers.kubernetes.services.etcd.etcd_peer_client_cert_auth.etcd_peer_client_cert_auth"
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
        from prowler.providers.kubernetes.services.etcd.etcd_peer_client_cert_auth.etcd_peer_client_cert_auth import (
            etcd_peer_client_cert_auth,
        )

        return etcd_peer_client_cert_auth().execute()


PASS_MESSAGE = "Etcd is configured for peer client certificate authentication in pod etcd-control-plane."
FAIL_MESSAGE = "Etcd does not have peer client certificate authentication configured in pod etcd-control-plane."


class Test_etcd_peer_client_cert_auth:
    def test_no_etcd_pods(self):
        assert run_check([]) == []

    def test_flag_set_to_true(self):
        result = run_check([make_etcd_pod(["--peer-client-cert-auth=true"])])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].status_extended == PASS_MESSAGE
        assert result[0].resource_name == POD_NAME
        assert result[0].namespace == "kube-system"

    def test_flag_without_value(self):
        result = run_check([make_etcd_pod(["--peer-client-cert-auth"])])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].status_extended == PASS_MESSAGE
        assert result[0].resource_name == POD_NAME
        assert result[0].namespace == "kube-system"

    def test_flag_set_to_false(self):
        result = run_check([make_etcd_pod(["--peer-client-cert-auth=false"])])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == FAIL_MESSAGE
        assert result[0].resource_name == POD_NAME
        assert result[0].namespace == "kube-system"

    def test_flag_missing(self):
        result = run_check(
            [make_etcd_pod(["--peer-cert-file=/etc/kubernetes/pki/etcd/peer.crt"])]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == FAIL_MESSAGE
        assert result[0].resource_name == POD_NAME
        assert result[0].namespace == "kube-system"

    def test_only_client_flag_set(self):
        result = run_check([make_etcd_pod(["--client-cert-auth=true"])])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == FAIL_MESSAGE
        assert result[0].resource_name == POD_NAME
        assert result[0].namespace == "kube-system"
