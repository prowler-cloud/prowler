from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, Field, ValidationError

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
        """Fetch SSL certificates for all domains via the certs list endpoint.

        ``GET /v8/certs/{domain}`` answers 404 for domains whose certificates
        are issued by Vercel, even though the certificates exist and cover the
        domains. ``GET /v4/certs`` lists those certificates, so match each
        domain against the ``cns`` of the listed certificates instead.
        """
        incomplete = False
        try:
            raw_certs = self._paginate_scopes(
                "/v4/certs", "certs", preserve_partial=True
            )
            incomplete = self._incomplete_pagination
        except Exception as error:
            logger.error(
                "Domain - Error listing SSL certificates: "
                f"{error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )
            raw_certs = []
            incomplete = True

        seen_cert_ids: set[str] = set()
        certs = []
        for _team_id, raw_cert in raw_certs or []:
            try:
                cert = self._build_ssl_certificate(raw_cert)
            except ValidationError as error:
                # One malformed list item must not stop Domain construction
                # for every domain; skip it and mark the lookup incomplete.
                incomplete = True
                logger.error(
                    "Domain - Skipping malformed SSL certificate entry: "
                    f"{error.__class__.__name__}"
                    f"[{error.__traceback__.tb_lineno}]: {error}"
                )
                continue
            if cert is None:
                continue
            dedupe_key = cert.id or repr(sorted(cert.cns))
            if dedupe_key in seen_cert_ids:
                continue
            seen_cert_ids.add(dedupe_key)
            certs.append(cert)

        for domain in self.domains.values():
            domain.ssl_certificate_lookup_incomplete = incomplete
            matches = [
                cert for cert in certs if self._cert_covers_domain(cert, domain.name)
            ]
            if matches:
                # Prefer the certificate valid for longest when several cover
                # the domain (e.g. an old certificate next to its renewal).
                domain.ssl_certificate = max(
                    matches,
                    key=lambda cert: cert.expires_at
                    or datetime.min.replace(tzinfo=timezone.utc),
                )
                logger.debug(f"Domain - Fetched SSL certificate for {domain.name}")

    @staticmethod
    def _parse_iso_datetime(value) -> "Optional[datetime]":
        """Parse an ISO 8601 timestamp string into an aware datetime.

        The ``/v4/certs`` list response carries ``created`` and
        ``expiration`` as ISO 8601 strings (e.g. ``2026-01-15T00:00:00.000Z``),
        matching the ``Cert`` type in ``@vercel-internals/types``. Returns
        ``None`` for missing or unparseable values.
        """
        if not value or not isinstance(value, str):
            return None
        try:
            # fromisoformat() does not accept the "Z" suffix before 3.11.
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed
        except ValueError:
            return None

    @staticmethod
    def _build_ssl_certificate(data: dict) -> "Optional[VercelSSLCertificate]":
        """Build a VercelSSLCertificate from a certs list payload.

        Reads the list-response fields ``uid``/``created``/``expiration``
        (see the ``Cert`` type in ``@vercel-internals/types``): the
        single-certificate ``id``/``createdAt``/``expiresAt`` fields do not
        exist on this endpoint, so reading them left ``expires_at`` unset and
        an expired certificate was reported as valid.
        """
        if not data:
            return None
        return VercelSSLCertificate(
            id=data.get("uid", ""),
            created_at=Domain._parse_iso_datetime(data.get("created")),
            expires_at=Domain._parse_iso_datetime(data.get("expiration")),
            auto_renew=data.get("autoRenew", False),
            cns=data.get("cns", []),
        )

    @staticmethod
    def _cert_covers_domain(cert: "VercelSSLCertificate", domain_name: str) -> bool:
        """Check whether a certificate covers a domain.

        Matches an exact ``cns`` entry or a single-level wildcard entry
        (``*.example.com`` covers ``app.example.com`` but not
        ``deep.app.example.com``).
        """
        for cn in cert.cns:
            if cn == domain_name:
                return True
            if cn.startswith("*."):
                parent = cn[1:]
                if domain_name.endswith(parent) and domain_name.count(
                    "."
                ) == parent.count("."):
                    return True
        return False


class VercelSSLCertificate(BaseModel):
    """Vercel SSL certificate representation."""

    id: str = ""
    created_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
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
    # True when the certificate listing could not be read completely, so a
    # missing ssl_certificate is unresolved rather than confirmed absent.
    ssl_certificate_lookup_incomplete: bool = False
    redirect: Optional[str] = None
    dns_records: list[dict] = Field(default_factory=list)
    team_id: Optional[str] = None
    project_id: Optional[str] = None
