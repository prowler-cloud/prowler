from unittest import mock

from prowler.providers.kubernetes.services.core.core_service import Container, Pod
from tests.providers.kubernetes.kubernetes_fixtures import (
    KUBERNETES_CONFIG,
    set_mocked_kubernetes_provider,
)

MODULE = "prowler.providers.kubernetes.services.apiserver.apiserver_audit_log_maxbackup_set.apiserver_audit_log_maxbackup_set"
POD_NAME = "kube-apiserver-control-plane"


def make_apiserver_pod(command):
    return Pod(
        name=POD_NAME,
        uid=f"{POD_NAME}-uid",
        namespace="kube-system",
        labels=None,
        annotations=None,
        node_name="control-plane",
        service_account=None,
        status_phase="Running",
        pod_ip="10.0.0.1",
        host_ip="192.168.1.1",
        host_pid=False,
        host_ipc=False,
        host_network=False,
        security_context={},
        containers={
            "kube-apiserver": Container(
                name="kube-apiserver",
                image="registry.k8s.io/kube-apiserver:v1.30.0",
                command=["kube-apiserver", *command],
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


def run_check(pods, audit_config=KUBERNETES_CONFIG):
    apiserver_client = mock.MagicMock()
    apiserver_client.apiserver_pods = pods
    apiserver_client.audit_config = audit_config
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_kubernetes_provider(),
        ),
        mock.patch(f"{MODULE}.apiserver_client", new=apiserver_client),
    ):
        from prowler.providers.kubernetes.services.apiserver.apiserver_audit_log_maxbackup_set.apiserver_audit_log_maxbackup_set import (
            apiserver_audit_log_maxbackup_set,
        )

        return apiserver_audit_log_maxbackup_set().execute()


class Test_apiserver_audit_log_maxbackup_set:
    def test_no_apiserver_pods(self):
        assert run_check([]) == []

    def test_flag_missing(self):
        result = run_check([make_apiserver_pod([])])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == "Audit log max backup is not set to 10 or as appropriate in pod kube-apiserver-control-plane."
        )

    def test_flag_set_to_minimum(self):
        result = run_check([make_apiserver_pod(["--audit-log-maxbackup=10"])])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == "Audit log max backup is set appropriately in the API server in pod kube-apiserver-control-plane."
        )
        assert result[0].resource_name == POD_NAME
        assert result[0].namespace == "kube-system"

    def test_flag_set_above_minimum(self):
        result = run_check([make_apiserver_pod(["--audit-log-maxbackup=20"])])

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_flag_set_below_minimum(self):
        result = run_check([make_apiserver_pod(["--audit-log-maxbackup=5"])])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == "Audit log max backup is not set to 10 or as appropriate in pod kube-apiserver-control-plane."
        )

    def test_configured_minimum_is_used(self):
        result = run_check(
            [make_apiserver_pod(["--audit-log-maxbackup=10"])],
            audit_config={"audit_log_maxbackup": 20},
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_null_config_falls_back_to_default(self):
        result = run_check(
            [
                make_apiserver_pod(["--audit-log-maxbackup=10"]),
                make_apiserver_pod(["--audit-log-maxbackup=5"]),
            ],
            audit_config={"audit_log_maxbackup": None},
        )

        assert [finding.status for finding in result] == ["PASS", "FAIL"]

    def test_numeric_string_config_is_compared_as_integer(self):
        result = run_check(
            [
                make_apiserver_pod(["--audit-log-maxbackup=20"]),
                make_apiserver_pod(["--audit-log-maxbackup=19"]),
            ],
            audit_config={"audit_log_maxbackup": "20"},
        )

        assert [finding.status for finding in result] == ["PASS", "FAIL"]
