from typing import Optional

from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.providers.gcp.config import DEFAULT_RETRY_ATTEMPTS
from prowler.providers.gcp.gcp_provider import GcpProvider
from prowler.providers.gcp.lib.service.service import GCPService


class CertificateManager(GCPService):
    """Certificate Manager service client.

    Enumerates TLS certificates across every accessible project using the
    `certificatemanager.googleapis.com` v1 API and exposes them through the
    `certificates` attribute. The API returns `pemCertificate` as the
    PEM-encoded certificate chain (leaf first, followed by intermediates),
    which the P-256 CA chain check evaluates. Private keys are never
    requested.
    """

    def __init__(self, provider: GcpProvider) -> None:
        """Initialize the service and preload certificates."""
        super().__init__("certificatemanager", provider)
        self.certificates = []
        self._get_certificates()

    def _get_certificates(self) -> None:
        """Fetch Certificate Manager certificates for every project."""
        for project_id in self.project_ids:
            try:
                request = (
                    self.client.projects()
                    .locations()
                    .certificates()
                    .list(parent=f"projects/{project_id}/locations/-")
                )
                while request is not None:
                    response = request.execute(num_retries=DEFAULT_RETRY_ATTEMPTS)
                    for certificate in response.get("certificates", []):
                        managed = certificate.get("managed") or {}
                        name = certificate.get("name", "")
                        parts = name.split("/")
                        location = (
                            parts[parts.index("locations") + 1]
                            if "locations" in parts
                            else "global"
                        )
                        self.certificates.append(
                            Certificate(
                                id=name,
                                name=name.split("/")[-1],
                                project_id=project_id,
                                location=location,
                                pem_certificate=certificate.get(
                                    "pemCertificate", ""
                                ),
                                issuance_config=managed.get("issuanceConfig", ""),
                                san_dnsnames=certificate.get("sanDnsnames", []),
                            )
                        )
                    request = (
                        self.client.projects()
                        .locations()
                        .certificates()
                        .list_next(
                            previous_request=request, previous_response=response
                        )
                    )
            except Exception as error:
                logger.error(
                    f"{project_id} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )


class Certificate(BaseModel):
    """Certificate Manager certificate resource consumed by GCP checks."""

    id: str
    name: str
    project_id: str
    location: str = "global"
    pem_certificate: Optional[str] = ""
    issuance_config: Optional[str] = ""
    san_dnsnames: Optional[list] = []
