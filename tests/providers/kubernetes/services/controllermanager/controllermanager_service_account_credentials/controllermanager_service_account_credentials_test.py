from unittest import mock

from prowler.providers.kubernetes.services.core.core_service import Container, Pod
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)

MODULE = "prowler.providers.kubernetes.services.controllermanager.controllermanager_service_account_credentials.controllermanager_service_account_credentials"
POD_NAME = "kube-controller-manager-control-plane"


def make_controllermanager_pod(command):
    return Pod(
        name=POD_NAME,
        uid=f"{POD_NAME}-uid",
        namespace="kube-system",
        labels=None,
        annotations=None,
        node_name="control-plane",
        service_account=None,
        status_phase="Running",
        pod_ip="192.168.1.1",
        host_ip="192.168.1.1",
        host_pid=False,
        host_ipc=False,
        host_network=True,
        security_context={},
        containers={
            "kube-controller-manager": Container(
                name="kube-controller-manager",
                image="registry.k8s.io/kube-controller-manager:v1.30.0",
                command=["kube-controller-manager", *command],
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
    controllermanager_client = mock.MagicMock()
    controllermanager_client.controllermanager_pods = pods
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_kubernetes_provider(),
        ),
        mock.patch(f"{MODULE}.controllermanager_client", new=controllermanager_client),
    ):
        from prowler.providers.kubernetes.services.controllermanager.controllermanager_service_account_credentials.controllermanager_service_account_credentials import (
            controllermanager_service_account_credentials,
        )

        return controllermanager_service_account_credentials().execute()


class Test_controllermanager_service_account_credentials:
    def test_no_controllermanager_pods(self):
        assert run_check([]) == []

    def test_flag_set(self):
        result = run_check(
            [make_controllermanager_pod(["--use-service-account-credentials=true"])]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"Controller Manager is using service account credentials in pod {POD_NAME}."
        )
        assert result[0].resource_name == POD_NAME
        assert result[0].namespace == "kube-system"

    def test_flag_missing(self):
        result = run_check([make_controllermanager_pod(["--profiling=false"])])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"Controller Manager is not using service account credentials in pod {POD_NAME}."
        )
        assert result[0].resource_name == POD_NAME
        assert result[0].namespace == "kube-system"

    def test_flag_set_to_false(self):
        result = run_check(
            [make_controllermanager_pod(["--use-service-account-credentials=false"])]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"Controller Manager is not using service account credentials in pod {POD_NAME}."
        )
