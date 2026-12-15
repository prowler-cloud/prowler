from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.ecs.ecs_client import ecs_client

# Common host paths for the Docker daemon socket. /var/run is conventionally a
# symlink to /run, so both forms resolve to the same socket.
DOCKER_SOCKET_PATHS = {"/var/run/docker.sock", "/run/docker.sock"}


class ecs_task_definitions_no_host_docker_socket_mount(Check):
    """Ensure ECS task definitions do not bind-mount the host Docker socket."""

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the check logic.

        Returns:
            One report per described task definition: FAIL when one of its volumes
            uses the host Docker socket as its source path, PASS otherwise. Task
            definitions whose details could not be retrieved are not reported.
        """
        findings = []
        for task_definition in ecs_client.task_definitions.values():
            if task_definition.container_definitions is None:
                continue
            report = Check_Report_AWS(
                metadata=self.metadata(), resource=task_definition
            )
            report.resource_id = f"{task_definition.name}:{task_definition.revision}"
            report.status = "PASS"
            report.status_extended = f"ECS task definition {task_definition.name} with revision {task_definition.revision} does not mount the host Docker socket."

            socket_volumes = [
                volume.name
                for volume in task_definition.volumes
                if volume.host_path in DOCKER_SOCKET_PATHS
            ]
            if socket_volumes:
                report.status = "FAIL"
                report.status_extended = f"ECS task definition {task_definition.name} with revision {task_definition.revision} mounts the host Docker socket in volume(s): {', '.join(socket_volumes)}."

            findings.append(report)
        return findings
