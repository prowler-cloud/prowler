from unittest import mock

from prowler.providers.kubernetes.services.core.core_service import ConfigMap
from tests.providers.kubernetes.kubernetes_fixtures import (
    KUBERNETES_CONFIG,
    set_mocked_kubernetes_provider,
)

MODULE = "prowler.providers.kubernetes.services.kubelet.kubelet_strong_ciphers_only.kubelet_strong_ciphers_only"


def make_kubelet_config_map(kubelet_args):
    config_map = ConfigMap(
        name="kubelet-config",
        namespace="kube-system",
        uid="kubelet-config-uid",
        data={},
        labels=None,
        annotations=None,
    )
    config_map.kubelet_args = kubelet_args
    return config_map


def run_check(config_maps, audit_config=KUBERNETES_CONFIG):
    kubelet_client = mock.MagicMock()
    kubelet_client.kubelet_config_maps = config_maps
    kubelet_client.audit_config = audit_config
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_kubernetes_provider(),
        ),
        mock.patch(f"{MODULE}.kubelet_client", new=kubelet_client),
    ):
        from prowler.providers.kubernetes.services.kubelet.kubelet_strong_ciphers_only.kubelet_strong_ciphers_only import (
            kubelet_strong_ciphers_only,
        )

        return kubelet_strong_ciphers_only().execute()


class Test_kubelet_strong_ciphers_only:
    def test_no_config_maps(self):
        assert run_check([]) == []

    def test_tls_cipher_suites_missing(self):
        result = run_check([make_kubelet_config_map({})])

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert (
            result[0].status_extended
            == "Kubelet does not have the argument `tlsCipherSuites` in config file kubelet-config, verify it in the node's arguments."
        )

    def test_only_strong_ciphers(self):
        # tlsCipherSuites is a YAML list in the KubeletConfiguration.
        result = run_check(
            [
                make_kubelet_config_map(
                    {
                        "tlsCipherSuites": [
                            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                        ]
                    }
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == "Kubelet is configured with strong cryptographic ciphers in config file kubelet-config."
        )
        assert result[0].resource_name == "kubelet-config"
        assert result[0].namespace == "kube-system"

    def test_weak_cipher_included(self):
        result = run_check(
            [
                make_kubelet_config_map(
                    {
                        "tlsCipherSuites": [
                            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                            "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
                        ]
                    }
                )
            ]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == "Kubelet is not using only strong cryptographic ciphers in config file kubelet-config."
        )

    def test_default_ciphers_when_not_configured(self):
        result = run_check(
            [
                make_kubelet_config_map(
                    {"tlsCipherSuites": ["TLS_RSA_WITH_AES_128_GCM_SHA256"]}
                )
            ],
            audit_config={},
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_one_finding_per_config_map(self):
        strong = make_kubelet_config_map(
            {"tlsCipherSuites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]}
        )
        weak = make_kubelet_config_map(
            {"tlsCipherSuites": ["TLS_RSA_WITH_AES_128_CBC_SHA"]}
        )
        weak.name = "kubelet-config-weak"

        result = run_check([strong, weak])

        assert [finding.status for finding in result] == ["PASS", "FAIL"]
