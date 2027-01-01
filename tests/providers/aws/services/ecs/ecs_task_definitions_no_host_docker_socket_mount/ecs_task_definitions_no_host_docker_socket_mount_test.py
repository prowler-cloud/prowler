from unittest.mock import patch

from boto3 import client
from moto import mock_aws

from tests.providers.aws.utils import AWS_REGION_US_EAST_1, set_mocked_aws_provider

TASK_NAME = "test-task"
TASK_REVISION = "1"
CONTAINER_NAME = "test-container"

CHECK_PATH = "prowler.providers.aws.services.ecs.ecs_task_definitions_no_host_docker_socket_mount.ecs_task_definitions_no_host_docker_socket_mount"


class Test_ecs_task_definitions_no_host_docker_socket_mount:
    def test_no_task_definitions(self):
        from prowler.providers.aws.services.ecs.ecs_service import ECS

        mocked_aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])

        with (
            patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=mocked_aws_provider,
            ),
            patch(f"{CHECK_PATH}.ecs_client", new=ECS(mocked_aws_provider)),
        ):
            from prowler.providers.aws.services.ecs.ecs_task_definitions_no_host_docker_socket_mount.ecs_task_definitions_no_host_docker_socket_mount import (
                ecs_task_definitions_no_host_docker_socket_mount,
            )

            check = ecs_task_definitions_no_host_docker_socket_mount()
            result = check.execute()
            assert len(result) == 0

    @mock_aws
    def test_task_definition_no_docker_socket_mount(self):
        ecs_client = client("ecs", region_name=AWS_REGION_US_EAST_1)

        task_arn = ecs_client.register_task_definition(
            family=TASK_NAME,
            containerDefinitions=[
                {
                    "name": CONTAINER_NAME,
                    "image": "ubuntu",
                    "memory": 128,
                    "environment": [],
                }
            ],
            volumes=[
                {"name": "data-volume", "host": {"sourcePath": "/ecs/data"}},
            ],
        )["taskDefinition"]["taskDefinitionArn"]

        from prowler.providers.aws.services.ecs.ecs_service import ECS

        mocked_aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])

        with (
            patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=mocked_aws_provider,
            ),
            patch(f"{CHECK_PATH}.ecs_client", new=ECS(mocked_aws_provider)),
        ):
            from prowler.providers.aws.services.ecs.ecs_task_definitions_no_host_docker_socket_mount.ecs_task_definitions_no_host_docker_socket_mount import (
                ecs_task_definitions_no_host_docker_socket_mount,
            )

            check = ecs_task_definitions_no_host_docker_socket_mount()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "PASS"
            assert (
                result[0].status_extended
                == f"ECS task definition {TASK_NAME} with revision {TASK_REVISION} does not mount the host Docker socket."
            )
            assert result[0].resource_id == f"{TASK_NAME}:{TASK_REVISION}"
            assert result[0].resource_arn == task_arn
            assert result[0].region == AWS_REGION_US_EAST_1

    @mock_aws
    def test_task_definition_mounts_docker_socket(self):
        ecs_client = client("ecs", region_name=AWS_REGION_US_EAST_1)

        task_arn = ecs_client.register_task_definition(
            family=TASK_NAME,
            containerDefinitions=[
                {
                    "name": CONTAINER_NAME,
                    "image": "ubuntu",
                    "memory": 128,
                    "environment": [],
                    "mountPoints": [
                        {
                            "sourceVolume": "docker-socket",
                            "containerPath": "/var/run/docker.sock",
                        }
                    ],
                }
            ],
            volumes=[
                {
                    "name": "docker-socket",
                    "host": {"sourcePath": "/var/run/docker.sock"},
                },
            ],
        )["taskDefinition"]["taskDefinitionArn"]

        from prowler.providers.aws.services.ecs.ecs_service import ECS

        mocked_aws_provider = set_mocked_aws_provider([AWS_REGION_US_EAST_1])

        with (
            patch(
                "prowler.providers.common.provider.Provider.get_global_provider",
                return_value=mocked_aws_provider,
            ),
            patch(f"{CHECK_PATH}.ecs_client", new=ECS(mocked_aws_provider)),
        ):
            from prowler.providers.aws.services.ecs.ecs_task_definitions_no_host_docker_socket_mount.ecs_task_definitions_no_host_docker_socket_mount import (
                ecs_task_definitions_no_host_docker_socket_mount,
            )

            check = ecs_task_definitions_no_host_docker_socket_mount()
            result = check.execute()
            assert len(result) == 1
            assert result[0].status == "FAIL"
            assert (
                result[0].status_extended
                == f"ECS task definition {TASK_NAME} with revision {TASK_REVISION} mounts the host Docker socket in volume(s): docker-socket."
            )
            assert result[0].resource_id == f"{TASK_NAME}:{TASK_REVISION}"
            assert result[0].resource_arn == task_arn
            assert result[0].region == AWS_REGION_US_EAST_1
