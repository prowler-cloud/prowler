import pytest

from kubernetes import client
from prowler.providers.kubernetes.services.core.core_service import Core
from tests.providers.kubernetes.services.core.conftest import (
    make_container,
    make_core_client,
    make_pod,
    run_check,
)

MODULE = "prowler.providers.kubernetes.services.core.core_minimize_containers_capabilities_assigned.core_minimize_containers_capabilities_assigned"
CLASS = "core_minimize_containers_capabilities_assigned"


def build_container(container_type, name, add=None, drop=None):
    return Core._build_containers(
        [
            container_type(
                name=name,
                image="busybox:1.36",
                security_context=client.V1SecurityContext(
                    capabilities=client.V1Capabilities(add=add, drop=drop)
                ),
            )
        ]
    )


class TestCoreMinimizeContainersCapabilitiesAssigned:
    def test_no_resources(self):
        assert run_check(MODULE, CLASS, make_core_client({})) == []

    @pytest.mark.parametrize(
        ("container_group", "container_type"),
        [
            pytest.param("containers", client.V1Container, id="regular"),
            pytest.param("init_containers", client.V1Container, id="init"),
            pytest.param(
                "ephemeral_containers", client.V1EphemeralContainer, id="ephemeral"
            ),
        ],
    )
    @pytest.mark.parametrize(
        ("add", "drop"),
        [
            pytest.param(["NET_ADMIN"], ["ALL"], id="added"),
            pytest.param(None, None, id="not-dropped"),
        ],
    )
    def test_capability_issue_fails(self, container_group, container_type, add, drop):
        pod = make_pod(containers={"app": make_container()})
        container_name = "caps"
        getattr(pod, container_group).update(
            build_container(container_type, container_name, add=add, drop=drop)
        )

        result = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            f"Pod {pod.name} has capabilities assigned or not all dropped in container {container_name}."
        )

    def test_all_dropped_pass(self):
        pod = make_pod(
            containers=build_container(client.V1Container, "app", drop=["ALL"]),
            init_containers=build_container(client.V1Container, "init", drop=["ALL"]),
            ephemeral_containers={"debug": make_container(name="debug")},
        )

        result = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_absent_optional_container_groups_pass(self):
        pod = make_pod(containers={"app": make_container()})
        pod.init_containers = None
        pod.ephemeral_containers = None

        result = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        assert len(result) == 1
        assert result[0].status == "PASS"
