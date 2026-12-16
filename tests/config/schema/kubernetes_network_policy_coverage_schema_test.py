from pathlib import Path

import pytest
from pydantic import ValidationError

from prowler.config.config import (
    default_config_file_path,
    load_and_validate_config_file,
)
from prowler.config.schema.kubernetes import (
    KubernetesProviderConfig,
    NetworkPolicyCoverageConfig,
)


def test_network_policy_coverage_defaults():
    assert KubernetesProviderConfig().network_policy_coverage is None
    assert NetworkPolicyCoverageConfig().model_dump() == {
        "enabled": False,
        "namespaces": [],
        "require_ingress": False,
        "require_egress": False,
        "disallow_unrestricted_ingress": False,
        "disallow_unrestricted_egress": False,
        "exclude_pods": {},
        "page_size": 200,
        "collection_timeout_seconds": 300,
    }


def test_shipped_config_block_is_disabled():
    loaded = load_and_validate_config_file("kubernetes", default_config_file_path)
    assert (
        loaded["network_policy_coverage"] == NetworkPolicyCoverageConfig().model_dump()
    )


@pytest.mark.parametrize(
    "field",
    [
        "enabled",
        "require_ingress",
        "require_egress",
        "disallow_unrestricted_ingress",
        "disallow_unrestricted_egress",
    ],
)
@pytest.mark.parametrize("value", ["false", "true", 0, 1])
def test_bool_fields_require_actual_booleans(field, value):
    with pytest.raises(ValidationError, match=field):
        NetworkPolicyCoverageConfig.model_validate({field: value})


@pytest.mark.parametrize("field", ["page_size", "collection_timeout_seconds"])
@pytest.mark.parametrize("value", [True, "200", 200.0])
def test_numeric_fields_require_actual_integers(field, value):
    with pytest.raises(ValidationError, match=field):
        NetworkPolicyCoverageConfig.model_validate({field: value})


@pytest.mark.parametrize("page_size, timeout", [(1, 30), (500, 1800)])
def test_range_endpoints_are_inclusive(page_size, timeout):
    config = NetworkPolicyCoverageConfig(
        page_size=page_size, collection_timeout_seconds=timeout
    )
    assert (config.page_size, config.collection_timeout_seconds) == (page_size, timeout)


@pytest.mark.parametrize(
    "field, value",
    [
        ("page_size", 0),
        ("page_size", 501),
        ("collection_timeout_seconds", 29),
        ("collection_timeout_seconds", 1801),
    ],
)
def test_values_outside_ranges_are_rejected(field, value):
    with pytest.raises(ValidationError, match=field):
        NetworkPolicyCoverageConfig.model_validate({field: value})


@pytest.mark.parametrize(
    "data, message",
    [
        ({"enabled": True}, "at least one namespace"),
        ({"namespaces": ["*"]}, "namespaces"),
        ({"namespaces": ["A"]}, "namespaces"),
        ({"namespaces": ["bad.name"]}, "namespaces"),
        ({"namespaces": ["-app"]}, "namespaces"),
        ({"namespaces": ["app\n"]}, "namespaces"),
        ({"namespaces": ["a" * 64]}, "namespaces"),
        ({"namespaces": ["app", "app"]}, "duplicates"),
        ({"namespaces": ("app",)}, "namespaces"),
        ({"namespaces": [True]}, "namespaces"),
        (
            {"namespaces": ["app"], "exclude_pods": {"other": ["web"]}},
            "not in namespaces",
        ),
        (
            {"namespaces": ["app"], "exclude_pods": {"app": ["web", "web"]}},
            "duplicate names",
        ),
        ({"namespaces": ["app"], "exclude_pods": {"app": ["a..b"]}}, "exclude_pods"),
        ({"namespaces": ["app"], "exclude_pods": {"app": ["a" * 254]}}, "exclude_pods"),
        ({"namespaces": ["app"], "exclude_pods": {"app": "web"}}, "exclude_pods"),
        ({"namespaces": ["app"], "exclude_pods": {"app": [False]}}, "exclude_pods"),
    ],
)
def test_invalid_namespaces_and_exclusions_are_rejected(data, message):
    with pytest.raises(ValidationError, match=message):
        NetworkPolicyCoverageConfig.model_validate(data)


def test_valid_names_and_per_namespace_exclusions():
    namespaces = ["1-app", "a" * 63]
    pod_name = ".".join(["a" * 63] * 3 + ["b" * 61])
    config = NetworkPolicyCoverageConfig(
        enabled=True,
        namespaces=namespaces,
        exclude_pods={name: [pod_name] for name in namespaces},
    )
    assert len(pod_name) == 253
    assert config.namespaces == namespaces
    assert config.exclude_pods == {name: [pod_name] for name in namespaces}


def test_unknown_key_is_rejected_in_coverage_block():
    with pytest.raises(ValidationError, match="page_sizes"):
        NetworkPolicyCoverageConfig.model_validate({"page_sizes": 200})


def test_existing_kubernetes_settings_and_plugin_keys_are_compatible():
    config = KubernetesProviderConfig.model_validate(
        {
            "audit_log_maxage": "30",
            "kubelet_strong_ciphers": ["TLS_AES_128_GCM_SHA256"],
            "plugin_option": "custom",
        }
    )
    assert config.model_dump(exclude_unset=True) == {
        "audit_log_maxage": 30,
        "kubelet_strong_ciphers": ["TLS_AES_128_GCM_SHA256"],
        "plugin_option": "custom",
    }


def test_valid_yaml_and_inline_dict_share_the_same_schema(tmp_path: Path):
    path = tmp_path / "config.yaml"
    path.write_text(
        "kubernetes:\n"
        "  network_policy_coverage:\n"
        "    enabled: true\n"
        "    namespaces: [app]\n"
        "    require_ingress: true\n",
        encoding="utf-8",
    )
    yaml_config = load_and_validate_config_file("kubernetes", str(path))
    inline_config = NetworkPolicyCoverageConfig.model_validate(
        {"enabled": True, "namespaces": ["app"], "require_ingress": True}
    )
    assert (
        NetworkPolicyCoverageConfig.model_validate(
            yaml_config["network_policy_coverage"]
        )
        == inline_config
    )


@pytest.mark.parametrize(
    "invalid_config",
    [
        '    enabled: "false"\n',
        "    enabled: true\n",
        "    namespaces: [app]\n    exclude_pods: {other: [web]}\n",
    ],
)
def test_loader_drops_only_invalid_coverage_block(tmp_path: Path, invalid_config):
    path = tmp_path / "config.yaml"
    path.write_text(
        "kubernetes:\n"
        "  audit_log_maxbackup: '10'\n"
        "  plugin_option: custom\n"
        "  network_policy_coverage:\n" + invalid_config,
        encoding="utf-8",
    )
    assert load_and_validate_config_file("kubernetes", str(path)) == {
        "audit_log_maxbackup": 10,
        "plugin_option": "custom",
    }


@pytest.mark.parametrize(
    "setting",
    [
        "enabled: sensitive-input",
        "sensitive-input: true",
        "namespaces: [{data: sensitive-input}]",
        "exclude_pods: {sensitive-input: [web]}",
    ],
)
def test_invalid_network_policy_input_is_not_logged(tmp_path, caplog, setting):
    path = tmp_path / "config.yaml"
    path.write_text(
        "kubernetes:\n"
        "  audit_log_maxbackup: '10'\n"
        "  audit_log_maxage: -1\n"
        "  network_policy_coverage:\n"
        f"    {setting}\n",
        encoding="utf-8",
    )
    assert load_and_validate_config_file("kubernetes", str(path)) == {
        "audit_log_maxbackup": 10
    }
    assert "network_policy_coverage" in caplog.text
    assert "sensitive-input" not in caplog.text
