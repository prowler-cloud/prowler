from datetime import datetime
from typing import ClassVar, Optional

from pydantic.v1 import BaseModel

from prowler.lib.logger import logger
from prowler.lib.scan_filters.scan_filters import is_resource_filtered
from prowler.providers.aws.lib.service.service import AWSService


class ACM(AWSService):
    def __init__(self, provider):
        # Call AWSService's __init__
        super().__init__(__class__.__name__, provider)
        self.certificates = {}
        self.__threading_call__(self._list_certificates)
        self.__threading_call__(self._describe_certificates, self.certificates.values())
        self.__threading_call__(
            self._list_tags_for_certificate, self.certificates.values()
        )
        self.__threading_call__(self._get_certificate_chain, self.certificates.values())

    def _list_certificates(self, regional_client):
        logger.info("ACM - Listing Certificates...")
        try:
            includes = {
                "keyTypes": [
                    "RSA_1024",
                    "RSA_2048",
                    "RSA_3072",
                    "RSA_4096",
                    "EC_prime256v1",
                    "EC_secp384r1",
                    "EC_secp521r1",
                ]
            }
            list_certificates_paginator = regional_client.get_paginator(
                "list_certificates"
            )
            for page in list_certificates_paginator.paginate(Includes=includes):
                for certificate in page["CertificateSummaryList"]:
                    if not self.audit_resources or (
                        is_resource_filtered(
                            certificate["CertificateArn"], self.audit_resources
                        )
                    ):
                        if "NotAfter" in certificate:
                            # We need to get the TZ info to be able to do the math
                            certificate_expiration_time = (
                                certificate["NotAfter"]
                                - datetime.now(
                                    certificate["NotAfter"].tzinfo
                                    if hasattr(certificate["NotAfter"], "tzinfo")
                                    else None
                                )
                            ).days
                        else:
                            certificate_expiration_time = 0
                        self.certificates[certificate["CertificateArn"]] = Certificate(
                            arn=certificate["CertificateArn"],
                            name=certificate.get("DomainName", ""),
                            id=certificate["CertificateArn"].split("/")[-1],
                            type=certificate["Type"],
                            key_algorithm=certificate["KeyAlgorithm"],
                            expiration_days=certificate_expiration_time,
                            in_use=certificate.get("InUse", False),
                            transparency_logging=False,
                            region=regional_client.region,
                        )
        except Exception as error:
            logger.error(
                f"{regional_client.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _describe_certificates(self, certificate):
        logger.info("ACM - Describing Certificates...")
        try:
            regional_client = self.regional_clients[certificate.region]
            response = regional_client.describe_certificate(
                CertificateArn=certificate.arn
            )["Certificate"]
            if (
                response["Options"]["CertificateTransparencyLoggingPreference"]
                == "ENABLED"
            ):
                certificate.transparency_logging = True
        except Exception as error:
            logger.error(
                f"{certificate.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _list_tags_for_certificate(self, certificate):
        logger.info("ACM - List Tags...")
        try:
            regional_client = self.regional_clients[certificate.region]
            response = regional_client.list_tags_for_certificate(
                CertificateArn=certificate.arn
            )["Tags"]
            certificate.tags = response
        except Exception as error:
            logger.error(
                f"{certificate.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )

    def _get_certificate_chain(self, certificate):
        """Fetch the presented PEM chain for a certificate.

        Needed by acm_certificates_with_p256_ca_chain: browser trust
        programs will reject chains containing a P-256 CA, which cannot
        be detected from the leaf key algorithm alone. Requires the
        ``acm:GetCertificate`` permission. ACM Private CA certificates
        are skipped: they are out of scope for the public distrust, so
        no extra API call is spent on them. Note this still runs at
        client init for every other ACM certificate, matching how
        _describe_certificates and _list_tags_for_certificate already
        enrich every certificate at init; scoping the fetch to only
        when the chain check runs would need lazy-loading support in
        the AWS service framework.

        Args:
            certificate: Certificate model to enrich in place with
                ``certificate_pem`` and ``certificate_chain_pem``.
        """
        if getattr(certificate, "type", "") == "PRIVATE":
            return
        logger.info("ACM - Getting Certificate Chains...")
        try:
            regional_client = self.regional_clients[certificate.region]
            response = regional_client.get_certificate(CertificateArn=certificate.arn)
            certificate.certificate_pem = response.get("Certificate", "")
            certificate.certificate_chain_pem = response.get("CertificateChain", "")
        except Exception as error:
            logger.error(
                f"{certificate.region} -- {error.__class__.__name__}[{error.__traceback__.tb_lineno}]: {error}"
            )


class Certificate(BaseModel):
    arn: str
    name: str
    id: str
    type: str
    key_algorithm: str
    tags: Optional[list] = []
    expiration_days: int
    in_use: bool
    transparency_logging: Optional[bool] = None
    # PEM chain is public material, but keep it out of finding output.
    sensitive_fields: ClassVar[tuple[str, ...]] = (
        "certificate_pem",
        "certificate_chain_pem",
    )
    certificate_pem: Optional[str] = ""
    certificate_chain_pem: Optional[str] = ""
    region: str
