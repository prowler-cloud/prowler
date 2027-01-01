import socket
from typing import List, Optional

from pydantic.v1 import BaseModel

from kubernetes import client
from prowler.lib.logger import logger
from prowler.providers.kubernetes.kubernetes_provider import KubernetesProvider
from prowler.providers.kubernetes.lib.service.service import KubernetesService

CONTROL_PLANE_CONTAINERS = (
    "etcd",
    "kube-apiserver",
    "kube-controller-manager",
    "kube-scheduler",
)


class Core(KubernetesService):
    def __init__(self, provider: KubernetesProvider):
        super().__init__(provider)
        self.client = client.CoreV1Api(self.api_client)
        self.namespaces = provider.namespaces
        self.pods = {}
        self._get_pods()
        self.config_maps = {}
        self._list_config_maps()
        self.nodes = {}
        self._list_nodes()
        self._in_worker_node()

    def _get_pods(self):
        try:
            for namespace in self.namespaces:
                pods = self.client.list_namespaced_pod(namespace)
                for pod in pods.items:
                    containers = self._build_containers(
                        pod.spec.containers, pod.metadata.namespace
                    )
                    init_containers = self._build_containers(pod.spec.init_containers)
                    ephemeral_containers = self._build_containers(
                        pod.spec.ephemeral_containers
                    )
                    volumes = self._build_volumes(pod.spec.volumes)
                    self.pods[pod.metadata.uid] = Pod(
                        name=pod.metadata.name,
                        uid=pod.metadata.uid,
                        namespace=pod.metadata.namespace,
                        labels=pod.metadata.labels,
                        annotations=pod.metadata.annotations,
                        node_name=pod.spec.node_name,
                        os_name=pod.spec.os.name if pod.spec.os else None,
                        service_account=pod.spec.service_account_name,
                        status_phase=pod.status.phase,
                        pod_ip=pod.status.pod_ip,
                        host_ip=pod.status.host_ip,
                        host_pid=pod.spec.host_pid,
                        host_ipc=pod.spec.host_ipc,
                        host_network=pod.spec.host_network,
                        security_context=(
                            pod.spec.security_context.to_dict()
                            if pod.spec.security_context
                            else {}
                        ),
                        containers=containers,
                        init_containers=init_containers,
                        ephemeral_containers=ephemeral_containers,
                        volumes=volumes,
                    )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    @staticmethod
    def _build_containers(containers, namespace: str = None) -> dict:
        """Build container models while preserving container and host port values.

        The args of the control plane containers are added to their command, because
        some distributions, such as RKE2, set the flags there. The args of any other
        container are left out, since they can hold secrets and findings include them.
        """
        pod_containers = {}
        for container in containers or []:
            command = container.command or []
            if (
                namespace == "kube-system"
                and container.name in CONTROL_PLANE_CONTAINERS
            ):
                command = [*command, *(container.args or [])]
            pod_containers[container.name] = Container(
                name=container.name,
                image=container.image,
                command=command or None,
                ports=(
                    [
                        {
                            "containerPort": port.container_port,
                            "hostPort": port.host_port,
                        }
                        for port in container.ports
                    ]
                    if container.ports
                    else None
                ),
                env=(
                    [{"name": env.name, "value": env.value} for env in container.env]
                    if container.env
                    else None
                ),
                has_secret_env=any(
                    env.value_from and env.value_from.secret_key_ref
                    for env in container.env or []
                )
                or any(source.secret_ref for source in container.env_from or []),
                security_context=(
                    container.security_context.to_dict()
                    if container.security_context
                    else {}
                ),
                resources=(
                    container.resources.to_dict()
                    if getattr(container, "resources", None)
                    else None
                ),
                liveness_probe=(
                    container.liveness_probe.to_dict()
                    if getattr(container, "liveness_probe", None)
                    else None
                ),
                readiness_probe=(
                    container.readiness_probe.to_dict()
                    if getattr(container, "readiness_probe", None)
                    else None
                ),
            )
        return pod_containers

    @staticmethod
    def _build_volumes(volumes) -> List[dict]:
        pod_volumes = []
        for volume in volumes or []:
            pod_volumes.append(
                {
                    "name": volume.name,
                    "host_path": (
                        volume.host_path.to_dict() if volume.host_path else None
                    ),
                }
            )
        return pod_volumes

    def _list_config_maps(self):
        try:
            response = self.client.list_config_map_for_all_namespaces()
            for cm in response.items:
                self.config_maps[cm.metadata.uid] = ConfigMap(
                    name=cm.metadata.name,
                    namespace=cm.metadata.namespace,
                    uid=cm.metadata.uid,
                    data=cm.data,
                    labels=cm.metadata.labels,
                    annotations=cm.metadata.annotations,
                )
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_nodes(self):
        try:
            response = self.client.list_node()
            for node in response.items:
                node_model = Node(
                    name=node.metadata.name,
                    uid=node.metadata.uid,
                    namespace=(
                        node.metadata.namespace
                        if node.metadata.namespace
                        else "cluster-wide"
                    ),
                    labels=node.metadata.labels,
                    annotations=node.metadata.annotations,
                    unschedulable=node.spec.unschedulable,
                    node_info=(
                        node.status.node_info.to_dict()
                        if node.status.node_info
                        else None
                    ),
                )
                self.nodes[node.metadata.uid] = node_model
        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _in_worker_node(self):
        try:
            hostname = socket.gethostname()
            for node in self.nodes.values():
                if hostname == node.name:
                    node.inside = True

        except Exception as error:
            logger.error(
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )


class Container(BaseModel):
    name: str
    image: str
    command: Optional[List[str]]
    ports: Optional[List[dict]]
    env: Optional[List[dict]]
    has_secret_env: bool = False
    security_context: dict
    resources: Optional[dict] = None
    liveness_probe: Optional[dict] = None
    readiness_probe: Optional[dict] = None


class Pod(BaseModel):
    name: str
    uid: str
    namespace: str
    labels: Optional[dict]
    annotations: Optional[dict]
    node_name: Optional[str]
    os_name: Optional[str] = None
    service_account: Optional[str]
    status_phase: Optional[str]
    pod_ip: Optional[str]
    host_ip: Optional[str]
    host_pid: Optional[bool]
    host_ipc: Optional[bool]
    host_network: Optional[bool]
    security_context: Optional[dict]
    containers: Optional[dict]
    init_containers: Optional[dict] = None
    ephemeral_containers: Optional[dict] = None
    volumes: Optional[List[dict]] = None


class ConfigMap(BaseModel):
    name: str
    namespace: str
    uid: str
    data: Optional[dict]
    labels: Optional[dict]
    kubelet_args: list = []
    annotations: Optional[dict]


class Node(BaseModel):
    name: str
    uid: str
    namespace: str
    labels: Optional[dict]
    annotations: Optional[dict]
    unschedulable: Optional[bool]
    node_info: Optional[dict]
    inside: bool = False
