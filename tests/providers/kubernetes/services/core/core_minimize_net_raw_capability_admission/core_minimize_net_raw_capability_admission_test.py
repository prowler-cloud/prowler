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


def _assert_finding(result, pod, expected_status, expected_message):
    assert len(result) == 1
    finding = result[0]
    assert finding.status == expected_status
    assert finding.status_extended == expected_message
    assert finding.resource_id == pod.uid
    assert finding.resource_name == pod.name
    assert finding.namespace == pod.namespace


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

        expected_message = (
            f"Pod {pod.name} has NET_RAW capability in container app."
            if expected_status == "FAIL"
            else f"Pod {pod.name} does not have NET_RAW capability."
        )
        _assert_finding(result, pod, expected_status, expected_message)

    def test_no_capabilities(self):
        pod = make_pod(
            containers={"app": make_container(security_context={"privileged": False})}
        )

        result = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        _assert_finding(
            result, pod, "PASS", f"Pod {pod.name} does not have NET_RAW capability."
        )

    def test_empty_security_context(self):
        pod = make_pod(containers={"app": make_container(security_context={})})

        result = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        _assert_finding(
            result, pod, "PASS", f"Pod {pod.name} does not have NET_RAW capability."
        )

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

        _assert_finding(
            result,
            pod,
            "FAIL",
            f"Pod {pod.name} has NET_RAW capability in container unsafe-container.",
        )

    @pytest.mark.parametrize("add", [["NET_RAW"], ["ALL"]], ids=["net-raw", "all"])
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
    def test_container_groups(self, container_group, container_type, add):
        pod = make_pod(containers={"app": make_container()})
        containers = Core._build_containers(
            [
                container_type(
                    name="unsafe-container",
                    image="busybox:1.36",
                    security_context=client.V1SecurityContext(
                        capabilities=client.V1Capabilities(add=add)
                    ),
                )
            ]
        )
        getattr(pod, container_group).update(containers)

        result = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        _assert_finding(
            result,
            pod,
            "FAIL",
            f"Pod {pod.name} has NET_RAW capability in container unsafe-container.",
        )

    @pytest.mark.parametrize(
        ("drop", "expected_status"),
        [
            pytest.param(["NET_RAW"], "PASS", id="drop-net-raw"),
            pytest.param(["ALL"], "PASS", id="drop-all"),
            pytest.param(["NET_ADMIN"], "FAIL", id="drop-other-capability"),
        ],
    )
    def test_add_all_with_dropped_capabilities(self, drop, expected_status):
        pod = make_pod(
            containers=Core._build_containers(
                [
                    client.V1Container(
                        name="app",
                        image="busybox:1.36",
                        security_context=client.V1SecurityContext(
                            capabilities=client.V1Capabilities(add=["ALL"], drop=drop)
                        ),
                    )
                ]
            )
        )

        result = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        expected_message = (
            f"Pod {pod.name} has NET_RAW capability in container app."
            if expected_status == "FAIL"
            else f"Pod {pod.name} does not have NET_RAW capability."
        )
        _assert_finding(result, pod, expected_status, expected_message)

    def test_absent_optional_container_groups(self):
        pod = make_pod(containers={"app": make_container()})
        pod.init_containers = None
        pod.ephemeral_containers = None

        result = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        _assert_finding(
            result, pod, "PASS", f"Pod {pod.name} does not have NET_RAW capability."
        )
