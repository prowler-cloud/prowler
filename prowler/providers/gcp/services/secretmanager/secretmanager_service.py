from typing import Optional

from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.providers.gcp.config import DEFAULT_RETRY_ATTEMPTS
from prowler.providers.gcp.gcp_provider import GcpProvider
from prowler.providers.gcp.lib.service.service import GCPService


class SecretManager(GCPService):
    """Secret Manager service client.

    Enumerates Secret Manager secrets across every accessible project using
    the `secretmanager.googleapis.com` v1 API and exposes them through the
    `secrets` attribute.
    """

    def __init__(self, provider: GcpProvider) -> None:
        """Initialize the service and preload secrets with their IAM policies."""
        super().__init__("secretmanager", provider)
        self.secrets = []
        self._get_secrets()
        self._get_secrets_iam_policy()

    def _get_secrets(self) -> None:
        """Fetch Secret Manager secrets for every project."""
        for project_id in self.project_ids:
            try:
                request = (
                    self.client.projects()
                    .secrets()
                    .list(parent=f"projects/{project_id}")
                )
                while request is not None:
                    response = request.execute(num_retries=DEFAULT_RETRY_ATTEMPTS)
                    for secret in response.get("secrets", []):
                        rotation = secret.get("rotation") or {}
                        self.secrets.append(
                            Secret(
                                id=secret["name"],
                                name=secret["name"].split("/")[-1],
                                project_id=project_id,
                                rotation_period=rotation.get("rotationPeriod"),
                                next_rotation_time=rotation.get("nextRotationTime"),
                            )
                        )
                    request = (
                        self.client.projects()
                        .secrets()
                        .list_next(previous_request=request, previous_response=response)
                    )
            except Exception as error:
                logger.error(
                    f"{project_id} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )

    def _get_secrets_iam_policy(self) -> None:
        """Fetch IAM policy for every Secret Manager secret in parallel."""
        self.__threading_call__(self._get_secret_iam_policy, self.secrets)

    def _get_secret_iam_policy(self, secret: "Secret") -> None:
        """Mark whether a secret is bound to `allUsers` or `allAuthenticatedUsers`.

        Leaves `publicly_accessible` as `None` when the IAM policy cannot be read.
        """
        try:
            response = (
                self.client.projects()
                .secrets()
                .getIamPolicy(resource=secret.id)
                .execute(
                    http=self.__get_AuthorizedHttp_client__(),
                    num_retries=DEFAULT_RETRY_ATTEMPTS,
                )
            )
            is_public = False
            for binding in response.get("bindings", []):
                members = binding.get("members", [])
                if "allUsers" in members or "allAuthenticatedUsers" in members:
                    is_public = True
                    break
            secret.publicly_accessible = is_public
        except Exception as error:
            logger.error(
                f"{secret.project_id} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )


class Secret(BaseModel):
    """Secret Manager secret resource consumed by GCP checks."""

    id: str
    name: str
    project_id: str
    location: str = "global"
    rotation_period: Optional[str] = None
    next_rotation_time: Optional[str] = None
    # None means the IAM policy could not be read
    publicly_accessible: Optional[bool] = None
