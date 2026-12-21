"""Collect NetworkPolicy evidence independently for each enabled check."""

from collections.abc import Mapping

from prowler.config.schema.kubernetes import (
    NetworkPolicyCoverageConfig,
    validate_network_policy_block,
)
from prowler.lib.check.models import Check_Report_Kubernetes
from prowler.lib.logger import logger
from prowler.providers.common.provider import Provider
from prowler.providers.kubernetes.kubernetes_provider import KubernetesProvider
from prowler.providers.kubernetes.services.networking.lib.analyzer import (
    analyze_namespace,
    requested_directions,
)
from prowler.providers.kubernetes.services.networking.lib.reports import build_reports
from prowler.providers.kubernetes.services.networking.networking_models import (
    CheckKind,
    NamespaceAuditResult,
    NamespaceCollection,
)
from prowler.providers.kubernetes.services.networking.networking_service import (
    Networking,
)


class NetworkingClient:
    """Keep the shared service client free of provider and scan state."""

    @staticmethod
    def collect_for(
        kind: CheckKind,
    ) -> tuple[NetworkPolicyCoverageConfig, tuple[NamespaceAuditResult, ...]] | None:
        """Read one provider's configured namespaces for the requested control."""
        provider = Provider.get_global_provider()
        if not isinstance(provider, KubernetesProvider):
            return None
        if not isinstance(provider.audit_config, Mapping):
            logger.warning("Networking: invalid Kubernetes audit configuration")
            return None
        config = validate_network_policy_block(
            provider.audit_config.get("network_policy_coverage")
        )
        if not config or not config.enabled or not requested_directions(config, kind):
            return None

        # Check.execute() receives no scan owner. Never guess which cluster to
        # query when multiple providers can be driving checks in this process.
        if not provider.has_unique_session():
            logger.warning(
                "Networking: multiple Kubernetes providers or a changed session detected. "
                "Run each cluster in a separate process. Skipping NetworkPolicy checks."
            )
            return None

        def analyze(collection: NamespaceCollection) -> NamespaceAuditResult:
            excluded = config.exclude_pods.get(collection.namespace, ())
            return analyze_namespace(collection, frozenset(excluded))

        service = Networking(provider)
        results = service.collect(config, analyze=analyze)
        if (
            not provider.has_unique_session()
            or not set(config.namespaces).issubset(provider.namespaces)
            or validate_network_policy_block(
                provider.audit_config.get("network_policy_coverage")
            )
            != config
        ):
            logger.warning(
                "Networking: provider or audit scope changed during collection"
            )
            return None
        return config, results

    def reports_for(
        self, kind: CheckKind, check_metadata: str
    ) -> list[Check_Report_Kubernetes]:
        """Return reports for complete namespaces, releasing results on return."""
        try:
            audit = self.collect_for(kind)
            if audit is None:
                return []
            config, results = audit
            return build_reports(check_metadata, kind, results, config)
        except Exception as error:
            # Provider exceptions may contain credentials or raw response bodies.
            logger.error(
                "Networking: NetworkPolicy audit failed (%s)", type(error).__name__
            )
            return []


networking_client = NetworkingClient()
