from unittest import mock

from prowler.providers.kubernetes.services.core.core_service import Container, Pod
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)

MODULE = "prowler.providers.kubernetes.services.controllermanager.controllermanager_rotate_kubelet_server_cert.controllermanager_rotate_kubelet_server_cert"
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
        from prowler.providers.kubernetes.services.controllermanager.controllermanager_rotate_kubelet_server_cert.controllermanager_rotate_kubelet_server_cert import (
            controllermanager_rotate_kubelet_server_cert,
        )

        return controllermanager_rotate_kubelet_server_cert().execute()


PASS_MESSAGE = f"Controller Manager has RotateKubeletServerCertificate set to true in pod {POD_NAME}."
FAIL_MESSAGE = f"Controller Manager does not have RotateKubeletServerCertificate set to true in pod {POD_NAME}."


class Test_controllermanager_rotate_kubelet_server_cert:
    def test_no_controllermanager_pods(self):
        assert run_check([]) == []

    def test_feature_gates_not_set(self):
        result = run_check([make_controllermanager_pod(["--profiling=false"])])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].status_extended == PASS_MESSAGE
        assert result[0].resource_name == POD_NAME
        assert result[0].namespace == "kube-system"

    def test_feature_gate_set_to_true(self):
        result = run_check(
            [
                make_controllermanager_pod(
                    ["--feature-gates=RotateKubeletServerCertificate=true"]
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].status_extended == PASS_MESSAGE

    def test_feature_gate_set_to_true_among_other_gates(self):
        result = run_check(
            [
                make_controllermanager_pod(
                    [
                        "--feature-gates=SomeOtherGate=false,RotateKubeletServerCertificate=true"
                    ]
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].status_extended == PASS_MESSAGE

    def test_other_feature_gates_only(self):
        result = run_check(
            [make_controllermanager_pod(["--feature-gates=SomeOtherGate=true"])]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].status_extended == PASS_MESSAGE

    def test_feature_gate_set_to_false(self):
        result = run_check(
            [
                make_controllermanager_pod(
                    ["--feature-gates=RotateKubeletServerCertificate=false"]
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == FAIL_MESSAGE

    def test_feature_gate_set_to_false_among_other_gates(self):
        result = run_check(
            [
                make_controllermanager_pod(
                    [
                        "--feature-gates=SomeOtherGate=true,RotateKubeletServerCertificate=false"
                    ]
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == FAIL_MESSAGE

    def test_feature_gate_with_kube_prefix_set_to_false(self):
        result = run_check(
            [
                make_controllermanager_pod(
                    ["--feature-gates=kube:RotateKubeletServerCertificate=false"]
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == FAIL_MESSAGE

    def test_feature_gate_value_in_next_argument(self):
        result = run_check(
            [
                make_controllermanager_pod(
                    ["--feature-gates", "RotateKubeletServerCertificate=true"]
                ),
                make_controllermanager_pod(
                    ["--feature-gates", "RotateKubeletServerCertificate=false"]
                ),
            ]
        )

        assert len(result) == 2
        assert result[0].status == "PASS"
        assert result[0].status_extended == PASS_MESSAGE
        assert result[1].status == "FAIL"
        assert result[1].status_extended == FAIL_MESSAGE

    def test_feature_gates_without_value(self):
        result = run_check([make_controllermanager_pod(["--feature-gates"])])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].status_extended == PASS_MESSAGE

    def test_feature_gate_last_value_wins(self):
        result = run_check(
            [
                make_controllermanager_pod(
                    [
                        "--feature-gates=RotateKubeletServerCertificate=false",
                        "--feature-gates=RotateKubeletServerCertificate=true",
                    ]
                ),
                make_controllermanager_pod(
                    [
                        "--feature-gates=RotateKubeletServerCertificate=true",
                        "--feature-gates=RotateKubeletServerCertificate=0",
                    ]
                ),
            ]
        )

        assert len(result) == 2
        assert result[0].status == "PASS"
        assert result[0].status_extended == PASS_MESSAGE
        assert result[1].status == "FAIL"
        assert result[1].status_extended == FAIL_MESSAGE
