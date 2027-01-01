"""Kubernetes provider config schema with safety bounds."""

from typing import Annotated, Optional, get_args

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    ValidationError,
    model_validator,
)
from pydantic_core import ErrorType

from prowler.config.schema.base import ProviderConfigBase
from prowler.lib.logger import logger

_DNS_LABEL = r"[a-z0-9](?:[-a-z0-9]*[a-z0-9])?"
_VALID_COVERAGE_ERRORS = frozenset(get_args(ErrorType))
_NamespaceName = Annotated[
    str, StringConstraints(max_length=63, pattern=rf"^{_DNS_LABEL}$")
]
_PodName = Annotated[
    str,
    StringConstraints(max_length=253, pattern=rf"^{_DNS_LABEL}(?:\.{_DNS_LABEL})*$"),
]


class NetworkPolicyCoverageConfig(BaseModel):
    """Opt-in settings and criteria for Kubernetes NetworkPolicy coverage."""

    model_config = ConfigDict(strict=True, extra="forbid")

    enabled: bool = False
    namespaces: list[_NamespaceName] = Field(default_factory=list)
    require_ingress: bool = False
    require_egress: bool = False
    disallow_unrestricted_ingress: bool = False
    disallow_unrestricted_egress: bool = False
    exclude_pods: dict[_NamespaceName, list[_PodName]] = Field(default_factory=dict)
    page_size: int = Field(default=200, ge=1, le=500)
    collection_timeout_seconds: int = Field(default=300, ge=30, le=1800)

    @model_validator(mode="after")
    def validate_scope_fields(self) -> "NetworkPolicyCoverageConfig":
        """Require an explicit scope when enabled and validate exact exclusions."""
        namespaces = set(self.namespaces)
        if self.enabled and not namespaces:
            raise ValueError(
                "namespaces must contain at least one namespace when enabled"
            )
        if len(namespaces) != len(self.namespaces):
            raise ValueError("namespaces must not contain duplicates")
        for namespace, pod_names in self.exclude_pods.items():
            if namespace not in namespaces:
                raise ValueError(
                    f"exclude_pods namespace {namespace!r} is not in namespaces"
                )
            if len(pod_names) != len(set(pod_names)):
                raise ValueError(
                    f"exclude_pods contains duplicate names for {namespace!r}"
                )
        return self


def validate_network_policy_block(raw: object) -> NetworkPolicyCoverageConfig | None:
    """Apply the same opt-in validation and diagnostic to file and SDK input."""
    if raw is None:
        return None
    if isinstance(raw, NetworkPolicyCoverageConfig):
        raw = raw.model_dump()
    try:
        return NetworkPolicyCoverageConfig.model_validate(raw)
    except ValidationError as error:
        diagnostics = set()
        for entry in error.errors(
            include_input=False, include_context=False, include_url=False
        ):
            location = entry["loc"]
            field = (
                location[0]
                if location and location[0] in NetworkPolicyCoverageConfig.model_fields
                else "configuration"
            )
            error_type = (
                entry["type"]
                if entry["type"] in _VALID_COVERAGE_ERRORS
                else "validation_error"
            )
            diagnostics.add((field, error_type))
        logger.warning(
            "Networking: invalid network_policy_coverage configuration (%s)",
            ", ".join(f"{field} ({code})" for field, code in sorted(diagnostics)),
        )
        return None


class KubernetesProviderConfig(ProviderConfigBase):
    """Provider configuration for Kubernetes checks."""

    audit_log_maxbackup: Optional[int] = Field(
        default=None,
        ge=2,
        le=1000,
        description=(
            "API server audit log file rotations to keep. Range: 2..1000 "
            "(CIS Kubernetes 1.2.18 recommends ≥10)."
        ),
    )
    audit_log_maxsize: Optional[int] = Field(
        default=None,
        ge=10,
        le=10000,
        description=(
            "Max MB per audit log file before rotation. Range: 10..10000 MB "
            "(CIS Kubernetes 1.2.19 recommends ≥100 MB)."
        ),
    )
    audit_log_maxage: Optional[int] = Field(
        default=None,
        ge=7,
        le=3650,
        description=(
            "Days an audit log file is retained. Range: 7..3650 "
            "(CIS Kubernetes 1.2.17 recommends ≥30 days)."
        ),
    )
    apiserver_strong_ciphers: Optional[list[str]] = Field(
        default=None,
        description="Whitelist of strong TLS cipher suites required on the API server.",
    )
    kubelet_strong_ciphers: Optional[list[str]] = Field(
        default=None,
        description="Whitelist of strong TLS cipher suites required on kubelet.",
    )
    network_policy_coverage: NetworkPolicyCoverageConfig | None = None

    @model_validator(mode="before")
    @staticmethod
    def remove_invalid_network_policy_block(raw: object) -> object:
        """Discard the invalid feature block before the legacy loader logs it."""
        if (
            isinstance(raw, dict)
            and (block := raw.get("network_policy_coverage")) is not None
            and validate_network_policy_block(block) is None
        ):
            cleaned = raw.copy()
            del cleaned["network_policy_coverage"]
            return cleaned
        return raw
