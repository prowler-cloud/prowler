import pytest

from tests.providers.kubernetes.services.core.conftest import (
    make_container,
    make_core_client,
    make_pod,
    run_check,
)

CHECK_ID = "core_minimize_admission_windows_hostprocess_containers"
MODULE = f"prowler.providers.kubernetes.services.core.{CHECK_ID}.{CHECK_ID}"


def test_no_resources():
    assert run_check(MODULE, CHECK_ID, make_core_client({})) == []


def test_hostprocess_enabled_at_pod_level_fails():
    pod = make_pod(containers={"app": make_container()})
    pod.security_context = {"windows_options": {"host_process": True}}

    findings = run_check(MODULE, CHECK_ID, make_core_client({pod.uid: pod}))

    assert len(findings) == 1
    finding = findings[0]
    assert finding.status == "FAIL"
    assert (
        finding.status_extended
        == "Pod test-pod has Windows HostProcess enabled in pod security context."
    )
    assert finding.resource_id == pod.uid
    assert finding.resource_name == pod.name
    assert finding.namespace == pod.namespace


@pytest.mark.parametrize(
    "container_group, expected_message",
    [
        (
            "containers",
            "Pod test-pod has Windows HostProcess enabled in container app.",
        ),
        (
            "init_containers",
            "Pod test-pod has Windows HostProcess enabled in init container app.",
        ),
        (
            "ephemeral_containers",
            "Pod test-pod has Windows HostProcess enabled in ephemeral container app.",
        ),
    ],
)
def test_hostprocess_enabled_in_container_fails(container_group, expected_message):
    container = make_container(
        security_context={"windows_options": {"host_process": True}}
    )
    pod = make_pod(**{container_group: {"app": container}})

    findings = run_check(MODULE, CHECK_ID, make_core_client({pod.uid: pod}))

    assert len(findings) == 1
    finding = findings[0]
    assert finding.status == "FAIL"
    assert finding.status_extended == expected_message
    assert finding.resource_id == pod.uid
    assert finding.resource_name == pod.name
    assert finding.namespace == pod.namespace


@pytest.mark.parametrize(
    "security_context",
    [
        {},
        {"windows_options": None},
        {"windows_options": {}},
        {"windows_options": {"host_process": False}},
    ],
)
def test_hostprocess_disabled_or_unset_passes(security_context):
    pod = make_pod(
        containers={"app": make_container(security_context=security_context)}
    )

    findings = run_check(MODULE, CHECK_ID, make_core_client({pod.uid: pod}))

    assert len(findings) == 1
    finding = findings[0]
    assert finding.status == "PASS"
    assert (
        finding.status_extended
        == "Pod test-pod does not have the ability to run a Windows HostProcess."
    )
    assert finding.resource_id == pod.uid
    assert finding.resource_name == pod.name
    assert finding.namespace == pod.namespace
