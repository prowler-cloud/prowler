import pytest

from kubernetes import client
from prowler.providers.kubernetes.services.core.core_service import Core
from tests.providers.kubernetes.services.core.conftest import (
    make_container,
    make_core_client,
    make_pod,
    run_check,
)

MODULE = "prowler.providers.kubernetes.services.core.core_minimize_containers_added_capabilities.core_minimize_containers_added_capabilities"
CLASS = "core_minimize_containers_added_capabilities"


class TestCoreMinimizeContainersAddedCapabilities:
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
    def test_added_capabilities_fail(self, container_group, container_type):
        pod = make_pod(containers={"app": make_container()})
        container_name = "net-admin"
        containers = Core._build_containers(
            [
                container_type(
                    name=container_name,
                    image="busybox:1.36",
                    security_context=client.V1SecurityContext(
                        capabilities=client.V1Capabilities(add=["NET_ADMIN"])
                    ),
                )
            ]
        )
        getattr(pod, container_group).update(containers)

        result = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            f"Pod {pod.name} has added capabilities in container {container_name}."
        )

    def test_dropped_capabilities_pass(self):
        containers = Core._build_containers(
            [
                client.V1Container(
                    name="app",
                    image="busybox:1.36",
                    security_context=client.V1SecurityContext(
                        capabilities=client.V1Capabilities(drop=["ALL"])
                    ),
                )
            ]
        )
        pod = make_pod(
            containers=containers,
            init_containers={"init": make_container(name="init")},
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
