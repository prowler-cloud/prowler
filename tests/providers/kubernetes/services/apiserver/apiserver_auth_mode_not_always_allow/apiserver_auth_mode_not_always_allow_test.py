from tests.providers.kubernetes.services.apiserver.conftest import (
    make_apiserver_pod,
    make_apiserver_pod_with_containers,
    run_check,
)

MODULE = (
    "prowler.providers.kubernetes.services.apiserver."
    "apiserver_auth_mode_not_always_allow.apiserver_auth_mode_not_always_allow"
)
CLASS = "apiserver_auth_mode_not_always_allow"

TALOS_COMMAND = [
    "kube-apiserver",
    "--authorization-config=/system/config/kubernetes/kube-apiserver/authorization-config.yaml",
    "--admission-control-config-file=/system/config/kubernetes/kube-apiserver/admission-control-config.yaml",
    "--etcd-servers=https://127.0.0.1:2379",
]


class TestApiserverAuthModeNotAlwaysAllow:
    def test_no_pods_no_findings(self):
        result = run_check(MODULE, CLASS, [])

        assert result == []

    def test_authorization_config_file_no_finding(self):
        pod = make_apiserver_pod(command=TALOS_COMMAND)

        result = run_check(MODULE, CLASS, [pod])

        assert result == []

    def test_authorization_config_separate_arg_no_finding(self):
        pod = make_apiserver_pod(
            command=[
                "kube-apiserver",
                "--authorization-config",
                "/system/config/kubernetes/kube-apiserver/authorization-config.yaml",
            ]
        )

        result = run_check(MODULE, CLASS, [pod])

        assert result == []

    def test_authorization_mode_rbac_pass(self):
        pod = make_apiserver_pod(
            command=["kube-apiserver", "--authorization-mode=RBAC,Node"]
        )

        result = run_check(MODULE, CLASS, [pod])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].status_extended == (
            "API Server authorization mode is not set to AlwaysAllow "
            "in pod kube-apiserver-node-1."
        )
        assert result[0].resource_id == "kube-apiserver-node-1-uid"
        assert result[0].resource_name == "kube-apiserver-node-1"
        assert result[0].namespace == "kube-system"

    def test_authorization_mode_always_allow_fail(self):
        pod = make_apiserver_pod(
            command=["kube-apiserver", "--authorization-mode=AlwaysAllow"]
        )

        result = run_check(MODULE, CLASS, [pod])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            "API Server authorization mode is set to AlwaysAllow "
            "in pod kube-apiserver-node-1."
        )
        assert result[0].resource_id == "kube-apiserver-node-1-uid"
        assert result[0].resource_name == "kube-apiserver-node-1"
        assert result[0].namespace == "kube-system"

    def test_two_pods_one_pass_one_fail(self):
        passing_pod = make_apiserver_pod(
            command=["kube-apiserver", "--authorization-mode=RBAC,Node"],
            name="kube-apiserver-node-1",
            uid="kube-apiserver-node-1-uid",
        )
        failing_pod = make_apiserver_pod(
            command=["kube-apiserver", "--authorization-mode=AlwaysAllow"],
            name="kube-apiserver-node-2",
            uid="kube-apiserver-node-2-uid",
        )

        result = run_check(MODULE, CLASS, [passing_pod, failing_pod])

        assert len(result) == 2
        assert result[0].status == "PASS"
        assert result[0].status_extended == (
            "API Server authorization mode is not set to AlwaysAllow "
            "in pod kube-apiserver-node-1."
        )
        assert result[0].resource_id == "kube-apiserver-node-1-uid"
        assert result[0].resource_name == "kube-apiserver-node-1"
        assert result[0].namespace == "kube-system"
        assert result[1].status == "FAIL"
        assert result[1].status_extended == (
            "API Server authorization mode is set to AlwaysAllow "
            "in pod kube-apiserver-node-2."
        )
        assert result[1].resource_id == "kube-apiserver-node-2-uid"
        assert result[1].resource_name == "kube-apiserver-node-2"
        assert result[1].namespace == "kube-system"

    def test_no_authorization_flags_fail(self):
        pod = make_apiserver_pod(
            command=["kube-apiserver", "--etcd-servers=https://127.0.0.1:2379"]
        )

        result = run_check(MODULE, CLASS, [pod])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "AlwaysAllow" in result[0].status_extended

    def test_authorization_config_in_later_container_no_finding(self):
        pod = make_apiserver_pod_with_containers(
            [
                ["kube-apiserver", "--etcd-servers=https://127.0.0.1:2379"],
                TALOS_COMMAND,
            ]
        )

        result = run_check(MODULE, CLASS, [pod])

        assert result == []

    def test_container_without_command_no_crash(self):
        pod = make_apiserver_pod(command=None)

        result = run_check(MODULE, CLASS, [pod])

        assert result == []

    def test_commandless_sidecar_ignored_next_to_rbac_container(self):
        pod = make_apiserver_pod_with_containers(
            [
                None,
                ["kube-apiserver", "--authorization-mode=RBAC,Node"],
            ]
        )

        result = run_check(MODULE, CLASS, [pod])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].status_extended == (
            "API Server authorization mode is not set to AlwaysAllow "
            "in pod kube-apiserver-node-1."
        )
        assert result[0].resource_id == "kube-apiserver-node-1-uid"
        assert result[0].resource_name == "kube-apiserver-node-1"
        assert result[0].namespace == "kube-system"

    def test_none_command_first_container_authorization_config_later_no_finding(self):
        pod = make_apiserver_pod_with_containers(
            [
                None,
                TALOS_COMMAND,
            ]
        )

        result = run_check(MODULE, CLASS, [pod])

        assert result == []

    def test_authorization_config_first_container_with_always_allow_later_no_finding(self):
        pod = make_apiserver_pod_with_containers(
            [
                TALOS_COMMAND,
                ["kube-apiserver", "--authorization-mode=AlwaysAllow"],
            ]
        )

        result = run_check(MODULE, CLASS, [pod])

        assert result == []

    def test_authorization_mode_space_separated_always_allow_fail(self):
        pod = make_apiserver_pod(
            command=["kube-apiserver", "--authorization-mode", "AlwaysAllow"]
        )

        result = run_check(MODULE, CLASS, [pod])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "AlwaysAllow" in result[0].status_extended

    def test_authorization_mode_space_separated_rbac_pass(self):
        pod = make_apiserver_pod(
            command=["kube-apiserver", "--authorization-mode", "RBAC,Node"]
        )

        result = run_check(MODULE, CLASS, [pod])

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_authorization_mode_repeated_rbac_then_always_allow_fail(self):
        pod = make_apiserver_pod(
            command=[
                "kube-apiserver",
                "--authorization-mode",
                "RBAC",
                "--authorization-mode=AlwaysAllow",
            ]
        )

        result = run_check(MODULE, CLASS, [pod])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "AlwaysAllow" in result[0].status_extended

    def test_authorization_mode_repeated_always_allow_then_rbac_fail(self):
        pod = make_apiserver_pod(
            command=[
                "kube-apiserver",
                "--authorization-mode=AlwaysAllow",
                "--authorization-mode",
                "RBAC",
            ]
        )

        result = run_check(MODULE, CLASS, [pod])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "AlwaysAllow" in result[0].status_extended

    def test_authorization_mode_repeated_safe_modes_pass(self):
        pod = make_apiserver_pod(
            command=[
                "kube-apiserver",
                "--authorization-mode=Node",
                "--authorization-mode",
                "RBAC",
            ]
        )

        result = run_check(MODULE, CLASS, [pod])

        assert len(result) == 1
        assert result[0].status == "PASS"
