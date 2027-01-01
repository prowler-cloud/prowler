from unittest import mock

from prowler.providers.kubernetes.services.core.core_service import Container, Pod
from tests.providers.kubernetes.kubernetes_fixtures import (
    KUBERNETES_CONFIG,
    set_mocked_kubernetes_provider,
)

MODULE = "prowler.providers.kubernetes.services.apiserver.apiserver_strong_ciphers_only.apiserver_strong_ciphers_only"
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
        from prowler.providers.kubernetes.services.apiserver.apiserver_strong_ciphers_only.apiserver_strong_ciphers_only import (
            apiserver_strong_ciphers_only,
        )

        return apiserver_strong_ciphers_only().execute()


class Test_apiserver_strong_ciphers_only:
    def test_no_apiserver_pods(self):
        assert run_check([]) == []

    def test_flag_missing(self):
        result = run_check([make_apiserver_pod([])])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"API Server is not using only strong cryptographic ciphers in pod {POD_NAME}."
        )

    def test_equals_form_with_strong_ciphers_passes(self):
        result = run_check(
            [
                make_apiserver_pod(
                    [
                        "--tls-cipher-suites=TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384",
                    ]
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"API Server is configured with strong cryptographic ciphers in pod {POD_NAME}."
        )

    def test_equals_form_with_weak_cipher_fails(self):
        result = run_check(
            [
                make_apiserver_pod(
                    [
                        "--tls-cipher-suites=TLS_AES_128_GCM_SHA256,TLS_RSA_WITH_AES_128_CBC_SHA",
                    ]
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_separate_argument_with_strong_ciphers_passes(self):
        result = run_check(
            [
                make_apiserver_pod(
                    [
                        "--tls-cipher-suites",
                        "TLS_AES_128_GCM_SHA256,TLS_CHACHA20_POLY1305_SHA256",
                    ]
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_separate_argument_with_weak_cipher_fails(self):
        result = run_check(
            [
                make_apiserver_pod(
                    [
                        "--tls-cipher-suites",
                        "TLS_AES_128_GCM_SHA256,TLS_RSA_WITH_AES_128_CBC_SHA",
                    ]
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_separate_argument_without_value_fails(self):
        result = run_check([make_apiserver_pod(["--tls-cipher-suites"])])

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_configured_strong_ciphers_are_used(self):
        result = run_check(
            [make_apiserver_pod(["--tls-cipher-suites", "TLS_AES_128_GCM_SHA256"])],
            audit_config={"apiserver_strong_ciphers": ["TLS_AES_256_GCM_SHA384"]},
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
