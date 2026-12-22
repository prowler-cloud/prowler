import pytest

from kubernetes import client
from prowler.providers.kubernetes.services.core.core_service import Core
from tests.providers.kubernetes.services.core.conftest import (
    make_container,
    make_core_client,
    make_pod,
    run_check,
)

MODULE = "prowler.providers.kubernetes.services.core.core_minimize_net_raw_capability_admission.core_minimize_net_raw_capability_admission"
CLASS = "core_minimize_net_raw_capability_admission"


class TestCoreMinimizeNetRawCapabilityAdmission:
    def test_no_resources(self):
        assert run_check(MODULE, CLASS, make_core_client({})) == []

    @pytest.mark.parametrize(
        ("add", "expected_status"),
        [
            pytest.param(["NET_RAW"], "FAIL", id="net-raw"),
            pytest.param(["NET_ADMIN"], "PASS", id="other-capability"),
            pytest.param(
                ["NET_ADMIN", "NET_RAW"],
                "FAIL",
                id="multiple-capabilities",
            ),
            pytest.param(None, "PASS", id="add-unset"),
        ],
    )
    def test_container_capabilities(self, add, expected_status):
        containers = Core._build_containers(
            [
                client.V1Container(
                    name="app",
                    image="busybox:1.36",
                    security_context=client.V1SecurityContext(
                        capabilities=client.V1Capabilities(add=add)
                    ),
                )
            ]
        )

        pod = make_pod(containers=containers)

        result = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        assert len(result) == 1
        assert result[0].status == expected_status

    def test_no_capabilities(self):
        pod = make_pod(
            containers={"app": make_container(security_context={"privileged": False})}
        )

        result = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_empty_security_context(self):
        pod = make_pod(containers={"app": make_container(security_context={})})

        result = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_multiple_containers_with_net_raw(self):
        containers = Core._build_containers(
            [
                client.V1Container(
                    name="safe-container",
                    image="busybox:1.36",
                    security_context=client.V1SecurityContext(
                        capabilities=client.V1Capabilities(add=["NET_ADMIN"])
                    ),
                ),
                client.V1Container(
                    name="unsafe-container",
                    image="busybox:1.36",
                    security_context=client.V1SecurityContext(
                        capabilities=client.V1Capabilities(add=["NET_RAW"])
                    ),
                ),
            ]
        )

        pod = make_pod(containers=containers)

        result = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            f"Pod {pod.name} has NET_RAW capability in container unsafe-container."
        )
