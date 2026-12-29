from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.providers.gcp.config import DEFAULT_RETRY_ATTEMPTS
from prowler.providers.gcp.gcp_provider import GcpProvider
from prowler.providers.gcp.lib.service.service import GCPService


class DNS(GCPService):
    def __init__(self, provider: GcpProvider):
        super().__init__(__class__.__name__, provider)
        self.managed_zones = []
        self._get_managed_zones()
        self.policies = []
        self._get_policies()

    def _get_managed_zones(self):
        for project_id in self.project_ids:
            try:
                request = self.client.managedZones().list(project=project_id)
                while request is not None:
                    response = request.execute(num_retries=DEFAULT_RETRY_ATTEMPTS)
                    for managed_zone in response.get("managedZones"):
                        self.managed_zones.append(
                            ManagedZone(
                                name=managed_zone["name"],
                                id=managed_zone["id"],
                                dnssec=managed_zone.get("dnssecConfig", {}).get(
                                    "state", ""
                                )
                                == "on",
                                key_specs=managed_zone.get("dnssecConfig", {}).get(
                                    "defaultKeySpecs", []
                                ),
                                visibility=managed_zone.get("visibility", "public"),
                                project_id=project_id,
                            )
                        )

                    request = self.client.managedZones().list_next(
                        previous_request=request, previous_response=response
                    )
            except Exception as error:
                logger.error(
                    f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )

    def _get_policies(self):
        for project_id in self.project_ids:
            try:
                request = self.client.policies().list(project=project_id)
                while request is not None:
                    response = request.execute(num_retries=DEFAULT_RETRY_ATTEMPTS)

                    for policy in response.get("policies", []):
                        policy_networks = []
                        for network in policy.get("networks", []):
                            # networkUrl is of the form
                            # ".../projects/<project>/global/networks/<name>".
                            # A policy can be attached to networks in other
                            # projects, so keep the project from the URL
                            # instead of assuming the policy owner's project.
                            url_parts = network["networkUrl"].strip("/").split("/")
                            network_project_id = project_id
                            if "projects" in url_parts:
                                projects_index = url_parts.index("projects")
                                if projects_index + 1 < len(url_parts):
                                    network_project_id = url_parts[projects_index + 1]
                            policy_networks.append((network_project_id, url_parts[-1]))
                        self.policies.append(
                            Policy(
                                name=policy["name"],
                                id=policy["id"],
                                logging=policy.get("enableLogging", False),
                                networks=policy_networks,
                                project_id=project_id,
                            )
                        )

                    request = self.client.policies().list_next(
                        previous_request=request, previous_response=response
                    )
            except Exception as error:
                logger.error(
                    f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )


class ManagedZone(BaseModel):
    name: str
    id: str
    dnssec: bool
    key_specs: list
    visibility: str = "public"
    project_id: str


class Policy(BaseModel):
    name: str
    id: str
    logging: bool
    # (project_id, network name) pairs the policy is attached to. The
    # project is the network's project, which may differ from the policy
    # owner's project_id below.
    networks: list[tuple[str, str]]
    project_id: str
