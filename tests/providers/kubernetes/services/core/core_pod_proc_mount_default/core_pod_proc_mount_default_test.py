import pytest

from kubernetes import client
from prowler.providers.kubernetes.services.core.core_service import Core
from tests.providers.kubernetes.services.core.conftest import (
    make_container,
    make_core_client,
    make_pod,
    run_check,
)

CLASS = "core_pod_proc_mount_default"
MODULE = f"prowler.providers.kubernetes.services.core.{CLASS}.{CLASS}"


class TestCorePodProcMountDefault:
    @pytest.mark.parametrize(
        ("group", "kind", "container_type"),
        [
            ("containers", "regular", client.V1Container),
            ("init_containers", "init", client.V1Container),
            ("ephemeral_containers", "ephemeral", client.V1EphemeralContainer),
        ],
    )
    def test_unmasked_container_fails(self, group, kind, container_type):
        pod = make_pod(containers={"app": make_container()})
        containers = Core._build_containers(
            [
                container_type(
                    name="worker",
                    image="example:1",
                    security_context=client.V1SecurityContext(proc_mount="Unmasked"),
                )
            ]
        )
        getattr(pod, group).update(containers)

        findings = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        assert len(findings) == 1
        finding = findings[0]
        assert finding.status == "FAIL"
        assert finding.resource_id == pod.uid
        assert finding.resource_name == pod.name
        assert finding.namespace == pod.namespace
        assert finding.status_extended == (
            f"Pod {pod.name} requests an unmasked /proc mount in {kind}/worker."
        )

    @pytest.mark.parametrize("pods", [{}, None], ids=["empty", "unavailable"])
    def test_no_inventory(self, pods):
        assert run_check(MODULE, CLASS, make_core_client(pods)) == []

    def test_default_and_omitted_settings_pass(self):
        pod = make_pod(
            containers={"app": make_container()},
            init_containers={
                "setup": make_container(
                    name="setup", security_context={"proc_mount": "Default"}
                )
            },
            ephemeral_containers={
                "debug": make_container(
                    name="debug", security_context={"proc_mount": None}
                )
            },
        )

        findings = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        assert len(findings) == 1
        assert findings[0].status == "PASS"
        assert findings[0].status_extended == (
            f"Pod {pod.name} uses the default procMount setting for all containers."
        )

    def test_one_finding_per_applicable_pod(self):
        windows = make_pod(
            name="windows", uid="win", containers={"app": make_container()}
        )
        windows.os_name = "windows"
        linux = make_pod(
            name="linux", uid="linux", containers={"app": make_container()}
        )
        linux.os_name = "linux"
        linux.init_containers = None
        linux.ephemeral_containers = None
        unmasked = {"proc_mount": "Unmasked"}
        mixed = make_pod(
            containers={"app": make_container(security_context=unmasked)},
            init_containers={
                "setup": make_container(name="setup", security_context=unmasked)
            },
            ephemeral_containers={
                "debug": make_container(name="debug", security_context=unmasked)
            },
        )
        pods = {pod.uid: pod for pod in (windows, mixed, linux)}

        findings = run_check(MODULE, CLASS, make_core_client(pods))

        assert len(findings) == 2
        by_uid = {finding.resource_id: finding for finding in findings}
        assert by_uid[linux.uid].status == "PASS"
        assert by_uid[mixed.uid].status == "FAIL"
        assert by_uid[mixed.uid].status_extended == (
            f"Pod {mixed.name} requests an unmasked /proc mount in regular/app, init/setup, ephemeral/debug."
        )

    def test_incomplete_pod_is_not_reported(self):
        pod = make_pod()
        assert run_check(MODULE, CLASS, make_core_client({pod.uid: pod})) == []

    @pytest.mark.parametrize("has_unmasked", [False, True])
    def test_unknown_setting_never_causes_a_false_pass(self, has_unmasked):
        pod = make_pod(
            containers={
                "app": make_container(security_context={"proc_mount": "Unknown"})
            }
        )
        if has_unmasked:
            pod.init_containers["setup"] = make_container(
                name="setup", security_context={"proc_mount": "Unmasked"}
            )

        findings = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        assert [finding.status for finding in findings] == (
            ["FAIL"] if has_unmasked else []
        )
