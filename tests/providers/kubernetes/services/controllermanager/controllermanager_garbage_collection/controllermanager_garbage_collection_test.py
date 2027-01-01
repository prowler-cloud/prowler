from unittest import mock

import pytest

from prowler.providers.kubernetes.services.core.core_service import Container, Pod
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)

MODULE = "prowler.providers.kubernetes.services.controllermanager.controllermanager_garbage_collection.controllermanager_garbage_collection"
POD_NAME = "kube-controller-manager-control-plane"
FLAG = "--terminated-pod-gc-threshold"


def make_container(name, command):
    return Container(
        name=name,
        image=f"registry.k8s.io/{name}:v1.30.0",
        command=command,
        ports=None,
        env=None,
        security_context={},
        resources=None,
        liveness_probe=None,
        readiness_probe=None,
    )


def make_controllermanager_pod(command, sidecar_command=None):
    containers = {
        "kube-controller-manager": make_container("kube-controller-manager", command)
    }
    if sidecar_command:
        containers["sidecar"] = make_container("sidecar", sidecar_command)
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
        containers=containers,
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
        from prowler.providers.kubernetes.services.controllermanager.controllermanager_garbage_collection.controllermanager_garbage_collection import (
            controllermanager_garbage_collection,
        )

        return controllermanager_garbage_collection().execute()


def assert_pass(result):
    assert len(result) == 1
    assert result[0].status == "PASS"
    assert (
        result[0].status_extended
        == f"Controller Manager has an appropriate garbage collection threshold in pod {POD_NAME}."
    )
    assert result[0].resource_name == POD_NAME
    assert result[0].namespace == "kube-system"


def assert_fail(result):
    assert len(result) == 1
    assert result[0].status == "FAIL"
    assert (
        result[0].status_extended
        == f"Controller Manager has the default garbage collection threshold in pod {POD_NAME}."
    )
    assert result[0].resource_name == POD_NAME
    assert result[0].namespace == "kube-system"


class Test_controllermanager_garbage_collection:
    def test_no_controllermanager_pods(self):
        assert run_check([]) == []

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param(None, id="command_none"),
            pytest.param(
                ["kube-controller-manager", "--profiling=false"], id="flag_missing"
            ),
            pytest.param(["kube-controller-manager", f"{FLAG}=12500"], id="default"),
            pytest.param(
                ["kube-controller-manager", FLAG, "12500"], id="default_separate_items"
            ),
            pytest.param(
                ["kube-controller-manager", f"{FLAG}=10", f"{FLAG}=12500"],
                id="repeated_last_is_default",
            ),
            pytest.param(
                ["/bin/sh", "-c", f"kube-controller-manager {FLAG}=12500 --v=2"],
                id="default_in_shell_command",
            ),
        ],
    )
    def test_default_threshold(self, command):
        assert_fail(run_check([make_controllermanager_pod(command)]))

    @pytest.mark.parametrize(
        "command",
        [
            pytest.param(["kube-controller-manager", f"{FLAG}=10"], id="lower"),
            pytest.param(
                ["kube-controller-manager", f"{FLAG}=125000"], id="starts_with_default"
            ),
            pytest.param(
                ["kube-controller-manager", FLAG, "10"], id="lower_separate_items"
            ),
            pytest.param(
                ["kube-controller-manager", f"{FLAG}=12500", f"{FLAG}=10"],
                id="repeated_last_is_not_default",
            ),
            pytest.param(
                ["/bin/sh", "-c", f"kube-controller-manager {FLAG}=10 --v=2"],
                id="lower_in_shell_command",
            ),
            pytest.param(["kube-controller-manager", f"{FLAG}=0"], id="zero"),
            pytest.param(["kube-controller-manager", f"{FLAG}=-1"], id="negative"),
            pytest.param(
                ["kube-controller-manager", f"{FLAG}=$(GC_THRESHOLD)"],
                id="not_a_number",
            ),
        ],
    )
    def test_non_default_threshold(self, command):
        assert_pass(run_check([make_controllermanager_pod(command)]))

    def test_sidecar_without_flag_and_lower_threshold(self):
        pod = make_controllermanager_pod(
            ["kube-controller-manager", f"{FLAG}=10"], sidecar_command=["log-agent"]
        )

        assert_pass(run_check([pod]))

    def test_sidecar_without_flag_and_default_threshold(self):
        pod = make_controllermanager_pod(
            ["kube-controller-manager", f"{FLAG}=12500"], sidecar_command=["log-agent"]
        )

        assert_fail(run_check([pod]))

    def test_sidecar_and_flag_missing_everywhere(self):
        pod = make_controllermanager_pod(
            ["kube-controller-manager"], sidecar_command=["log-agent"]
        )

        assert_fail(run_check([pod]))
