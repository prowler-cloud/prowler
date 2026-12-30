import pytest

from tests.providers.kubernetes.services.core.conftest import (
    make_container,
    make_core_client,
    make_pod,
    run_check,
)

MODULE = "prowler.providers.kubernetes.services.core.core_minimize_root_containers_admission.core_minimize_root_containers_admission"
CLASS = "core_minimize_root_containers_admission"


def run_with_users(pod_user, container_user, group="containers"):
    container = make_container(security_context={"run_as_user": container_user})
    pod = make_pod(**{group: {"app": container}})
    pod.security_context = {"run_as_user": pod_user}
    return run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))


class TestCoreMinimizeRootContainersAdmission:
    def test_no_resources(self):
        assert run_check(MODULE, CLASS, make_core_client({})) == []

    @pytest.mark.parametrize(
        "group", ["containers", "init_containers", "ephemeral_containers"]
    )
    @pytest.mark.parametrize(
        ("pod_user", "container_user"),
        [
            pytest.param(None, 0, id="container-root"),
            pytest.param(0, None, id="inherited-from-pod"),
            pytest.param(1000, 0, id="container-overrides-pod"),
        ],
    )
    def test_root_user_fails(self, pod_user, container_user, group):
        result = run_with_users(pod_user, container_user, group)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            "Pod test-pod is running as root user in container app."
        )

    @pytest.mark.parametrize(
        ("pod_user", "container_user"),
        [
            pytest.param(None, None, id="unset"),
            pytest.param(1000, None, id="inherited-from-pod"),
            pytest.param(0, 1000, id="container-overrides-pod"),
        ],
    )
    def test_non_root_user_passes(self, pod_user, container_user):
        result = run_with_users(pod_user, container_user)

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].status_extended == (
            "Pod test-pod is not running as root user."
        )

    def test_empty_security_context_passes(self):
        pod = make_pod(containers={"app": make_container()})

        result = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        assert len(result) == 1
        assert result[0].status == "PASS"
