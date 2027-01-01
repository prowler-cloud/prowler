"""Check that ELBv2 HTTPS/TLS listeners use post-quantum TLS policies."""

from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.elbv2.elbv2_client import elbv2_client

PQ_TLS_POLICIES_DEFAULT = [
    "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09",
    "ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07",
    "ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07",
]


class elbv2_listener_pqc_tls_enabled(Check):
    """Verify that every ELBv2 HTTPS or TLS listener uses a post-quantum TLS policy.

    This check evaluates whether each HTTPS (ALB) or TLS (NLB) listener on an
    ELBv2 load balancer terminates TLS with a security policy that offers
    post-quantum (PQ) key exchange, either hybrid (ML-KEM 768 combined with
    ECDHE) or ML-KEM 1024 on its own (CNSA 2.0 policies).
    - PASS: All HTTPS/TLS listeners on the load balancer use a PQ TLS policy.
    - FAIL: At least one HTTPS/TLS listener uses a non-PQ TLS policy.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the PQ TLS policy check for every ELBv2 load balancer.

        Returns:
            A list of reports for load balancers with discovered listeners.
        """
        findings = []
        pq_tls_policies = elbv2_client.audit_config.get(
            "elbv2_listener_pqc_tls_allowed_policies", PQ_TLS_POLICIES_DEFAULT
        )
        for lb in elbv2_client.loadbalancersv2.values():
            report = Check_Report_AWS(metadata=self.metadata(), resource=lb)

            if lb.listener_discovery_failed:
                continue

            has_tls_listeners = False
            non_pq_listeners = []
            for listener_arn, listener in lb.listeners.items():
                if listener.protocol in ("HTTPS", "TLS"):
                    has_tls_listeners = True
                    if listener.ssl_policy not in pq_tls_policies:
                        ssl_policy = listener.ssl_policy or "<none>"
                        non_pq_listeners.append(
                            f"{listener.protocol}:{listener.port} ({listener_arn}) uses {ssl_policy}"
                        )

            if not has_tls_listeners:
                report.status = "PASS"
                report.status_extended = f"ELBv2 {lb.name} has no HTTPS/TLS listeners."
                findings.append(report)
                continue

            if non_pq_listeners:
                report.status = "FAIL"
                report.status_extended = f"ELBv2 {lb.name} has HTTPS/TLS listeners without post-quantum TLS policy: {', '.join(non_pq_listeners)}."
            else:
                report.status = "PASS"
                report.status_extended = f"ELBv2 {lb.name} has all HTTPS/TLS listeners using a post-quantum TLS policy."

            findings.append(report)

        return findings
