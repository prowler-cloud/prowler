import pytest

from kubernetes import client
from prowler.providers.kubernetes.services.core.core_service import Core
from tests.providers.kubernetes.services.core.conftest import (
    make_core_client,
    make_pod,
    run_check,
)

MODULE = "prowler.providers.kubernetes.services.core.core_no_secrets_envs.core_no_secrets_envs"
CLASS = "core_no_secrets_envs"

SECRET_ENV = client.V1EnvVar(
    name="DB_PASSWORD",
    value_from=client.V1EnvVarSource(
        secret_key_ref=client.V1SecretKeySelector(name="db", key="password")
    ),
)
CONFIG_MAP_ENV = client.V1EnvVar(
    name="MODE",
    value_from=client.V1EnvVarSource(
        config_map_key_ref=client.V1ConfigMapKeySelector(name="app", key="mode")
    ),
)
FIELD_ENV = client.V1EnvVar(
    name="POD_IP",
    value_from=client.V1EnvVarSource(
        field_ref=client.V1ObjectFieldSelector(field_path="status.podIP")
    ),
)
LITERAL_ENV = client.V1EnvVar(name="LOG_LEVEL", value="info")


def run_with_env(env, env_from=None):
    containers = Core._build_containers(
        [client.V1Container(name="app", image="nginx:1.25", env=env, env_from=env_from)]
    )
    pod = make_pod(containers=containers)
    return run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))


class TestCoreNoSecretsEnvs:
    def test_no_resources(self):
        assert run_check(MODULE, CLASS, make_core_client({})) == []

    @pytest.mark.parametrize(
        "env",
        [
            pytest.param([SECRET_ENV], id="only-secret"),
            pytest.param([LITERAL_ENV, SECRET_ENV], id="secret-after-literal"),
        ],
    )
    def test_secret_key_ref_fails(self, env):
        result = run_with_env(env)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            "Pod test-pod contains secret environment variables in container app."
        )

    @pytest.mark.parametrize(
        ("container_group", "container_type"),
        [
            pytest.param("init_containers", client.V1Container, id="init"),
            pytest.param(
                "ephemeral_containers", client.V1EphemeralContainer, id="ephemeral"
            ),
        ],
    )
    def test_secret_key_ref_in_other_containers_fails(
        self, container_group, container_type
    ):
        containers = Core._build_containers(
            [container_type(name="extra", image="busybox:1.36", env=[SECRET_ENV])]
        )
        pod = make_pod(**{container_group: containers})

        result = run_check(MODULE, CLASS, make_core_client({pod.uid: pod}))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            "Pod test-pod contains secret environment variables in container extra."
        )

    @pytest.mark.parametrize(
        "env",
        [
            pytest.param(None, id="no-env"),
            pytest.param([LITERAL_ENV], id="literal"),
            pytest.param([CONFIG_MAP_ENV], id="config-map"),
            pytest.param([FIELD_ENV], id="field-ref"),
        ],
    )
    def test_env_without_secret_passes(self, env):
        result = run_with_env(env)

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert result[0].status_extended == (
            "Pod test-pod does not contain any secret environment variables."
        )

    def test_env_from_secret_fails(self):
        result = run_with_env(
            None,
            env_from=[
                client.V1EnvFromSource(
                    config_map_ref=client.V1ConfigMapEnvSource(name="app")
                ),
                client.V1EnvFromSource(secret_ref=client.V1SecretEnvSource(name="db")),
            ],
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert result[0].status_extended == (
            "Pod test-pod contains secret environment variables in container app."
        )

    def test_env_from_config_map_passes(self):
        result = run_with_env(
            None,
            env_from=[
                client.V1EnvFromSource(
                    config_map_ref=client.V1ConfigMapEnvSource(name="app")
                )
            ],
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_secret_names_are_not_stored(self):
        containers = Core._build_containers(
            [client.V1Container(name="app", image="nginx:1.25", env=[SECRET_ENV])]
        )

        assert containers["app"].env == [{"name": "DB_PASSWORD", "value": None}]
