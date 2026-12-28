from unittest import mock

import pytest

from kubernetes import client
from prowler.providers.kubernetes.services.core.core_service import Core
from tests.providers.kubernetes.kubernetes_fixtures import (
    set_mocked_kubernetes_provider,
)

CHECK_PATH = (
    "prowler.providers.kubernetes.services.apiserver."
    "apiserver_anonymous_requests.apiserver_anonymous_requests"
)


def collect_apiserver_pods(command, args):
    """Collect a kube-apiserver Pod through the Core service."""
    core = Core.__new__(Core)
    core.namespaces = ["kube-system"]
    core.pods = {}
    core.client = mock.MagicMock()
    core.client.list_namespaced_pod.return_value = client.V1PodList(
        items=[
            client.V1Pod(
                metadata=client.V1ObjectMeta(
                    name="kube-apiserver-server-1",
                    uid="apiserver-uid",
                    namespace="kube-system",
                ),
                spec=client.V1PodSpec(
                    containers=[
                        client.V1Container(
                            name="kube-apiserver",
                            image="registry.k8s.io/kube-apiserver:v1.34.0",
                            command=command,
                            args=args,
                        )
                    ]
                ),
                status=client.V1PodStatus(phase="Running"),
            )
        ]
    )
    core._get_pods()
    return list(core.pods.values())


class Test_apiserver_anonymous_requests:
    @pytest.mark.parametrize(
        "value, status, status_extended",
        [
            (
                "true",
                "FAIL",
                "API Server has anonymous-auth enabled in pod kube-apiserver-server-1.",
            ),
            (
                "false",
                "PASS",
                "API Server does not have anonymous-auth enabled in pod kube-apiserver-server-1.",
            ),
        ],
    )
    @pytest.mark.parametrize("flags_in", ["command", "args"])
    def test_anonymous_auth(self, flags_in, value, status, status_extended):
        """Report the same result for a flag set in command or in args."""
        flag = f"--anonymous-auth={value}"
        command, args = (
            (["kube-apiserver", flag], None)
            if flags_in == "command"
            else (["kube-apiserver"], [flag])
        )
        apiserver_client = mock.MagicMock()
        apiserver_client.apiserver_pods = collect_apiserver_pods(command, args)

        with (
            mock.patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=set_mocked_kubernetes_provider(),
            ),
            mock.patch(f"{CHECK_PATH}.apiserver_client", new=apiserver_client),
        ):
            from prowler.providers.kubernetes.services.apiserver.apiserver_anonymous_requests.apiserver_anonymous_requests import (
                apiserver_anonymous_requests,
            )

            findings = apiserver_anonymous_requests().execute()

        assert len(findings) == 1
        assert findings[0].status == status
        assert findings[0].status_extended == status_extended
        assert findings[0].resource_id == "apiserver-uid"
