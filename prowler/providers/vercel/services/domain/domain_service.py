from typing import Optional

from pydantic import AwareDatetime, BaseModel, Field

from prowler.lib.logger import logger
from prowler.providers.vercel.lib.service.service import VercelService


class Domain(VercelService):
    """Retrieve Vercel domains with DNS and SSL information."""

    def __init__(self, provider):
        super().__init__("Domain", provider)
        self.domains: dict[str, VercelDomain] = {}
        self._list_domains()
        self.__threading_call__(self._fetch_dns_records, list(self.domains.values()))
        self._fetch_ssl_certificates()

    def _list_domains(self):
        """List all domains."""
        try:
            raw_domains = self._paginate_scopes("/v5/domains", "domains")

            seen_names: set[str] = set()

            for team_id, domain in raw_domains:
                domain_name = domain.get("name", "")
                if not domain_name or domain_name in seen_names:
                    continue
                seen_names.add(domain_name)

                self.domains[domain_name] = VercelDomain(
                    name=domain_name,
                    id=domain.get("id", domain_name),
                    apex_name=domain.get("apexName"),
                    verified=domain.get("verified", False),
                    configured=(
                        domain.get("configured", False)
                        if "configured" in domain
                        else domain.get("verified", False)
                    ),
                    redirect=domain.get("redirect"),
                    team_id=team_id,
                )

            logger.info(f"Domain - Found {len(self.domains)} domain(s)")

        except Exception as error:
            logger.error(
                f"Domain - Error listing domains: "
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _fetch_dns_records(self, domain: "VercelDomain"):
        """Fetch DNS records for a single domain."""
        try:
            data = self._get(
                f"/v4/domains/{domain.name}/records",
                self._team_params(domain.team_id),
            )
            if data and "records" in data:
                domain.dns_records = data["records"]
                logger.debug(
                    f"Domain - Fetched {len(domain.dns_records)} DNS records for {domain.name}"
                )
        except Exception as error:
            logger.error(
                f"Domain - Error fetching DNS records for {domain.name}: "
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _fetch_ssl_certificates(self):
        """Match each domain with the certificates of its own team.

        ``GET /v8/certs/{domain}`` answers 404 for domains whose
        certificates are issued by Vercel, even though the certificates
        exist and cover the domains. ``GET /v4/certs`` lists those
        certificates, so match each domain against the ``cns`` of the
        certificates listed for its team instead.
        """
        for team_id in {domain.team_id for domain in self.domains.values()}:
            domains = [d for d in self.domains.values() if d.team_id == team_id]
            try:
                certs = [
                    VercelSSLCertificate(
                        id=cert.get("uid", ""),
                        created_at=cert.get("created"),
                        expires_at=cert["expiration"],
                        auto_renew=cert.get("autoRenew", False),
                        cns=cert["cns"],
                    )
                    for cert in self._paginate(
                        "/v4/certs",
                        "certs",
                        self._team_params(team_id),
                        raise_on_denied=True,
                    )
                ]
                for domain in domains:
                    names = {domain.name, f"*.{domain.name.partition('.')[2]}"}
                    domain.ssl_certificate = max(
                        (cert for cert in certs if names & set(cert.cns)),
                        key=lambda cert: cert.expires_at,
                        default=None,
                    )
            except Exception as error:
                for domain in domains:
                    domain.ssl_certificate_fetched = False
                logger.error(
                    f"Domain - Error listing SSL certificates of {team_id or 'the default scope'}: "
                    f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
                )


class VercelSSLCertificate(BaseModel):
    """Vercel SSL certificate representation."""

    id: str = ""
    created_at: Optional[AwareDatetime] = None
    expires_at: Optional[AwareDatetime] = None
    auto_renew: bool = False
    cns: list[str] = Field(default_factory=list)


class VercelDomain(BaseModel):
    """Vercel domain representation."""

    name: str
    id: str = ""
    apex_name: Optional[str] = None
    verified: bool = False
    configured: bool = False
    ssl_certificate: Optional[VercelSSLCertificate] = None
    ssl_certificate_fetched: bool = True
    redirect: Optional[str] = None
    dns_records: list[dict] = Field(default_factory=list)
    team_id: Optional[str] = None
    project_id: Optional[str] = None
