from unittest import mock

from prowler.providers.aws.services.bedrockagentcore.bedrockagentcore_service import (
    AgentCoreRuntime,
)
from prowler.providers.aws.services.cloudwatch.cloudwatch_service import (
    Delivery,
    DeliverySource,
)
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

RUNTIME_ID = "runtime-12345"
RUNTIME_NAME = "test-runtime"
RUNTIME_ARN = f"arn:aws:bedrock-agentcore:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:runtime/{RUNTIME_ID}"
LOGS_ARN_PREFIX = f"arn:aws:logs:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}"
CHECK_MODULE = "prowler.providers.aws.services.bedrockagentcore.bedrockagentcore_runtime_observability_enabled.bedrockagentcore_runtime_observability_enabled"


def _runtime(region=AWS_REGION_US_EAST_1, arn=RUNTIME_ARN):
    return AgentCoreRuntime(
        id=RUNTIME_ID,
        name=RUNTIME_NAME,
        arn=arn,
        region=region,
        detail_retrieved=True,
    )


def _source(name, log_type, resource_arn=RUNTIME_ARN, region=AWS_REGION_US_EAST_1):
    """A delivery source as DescribeDeliverySources returns it: name, resourceArns, logType."""
    return DeliverySource(
        arn=f"{LOGS_ARN_PREFIX}:delivery-source:{name}",
        name=name,
        resource_arns=[resource_arn],
        service="bedrock-agentcore",
        log_type=log_type,
        region=region,
    )


def _delivery(source_name, destination_type, region=AWS_REGION_US_EAST_1):
    """A delivery as DescribeDeliveries returns it: deliverySourceName, deliveryDestinationType."""
    return Delivery(
        arn=f"{LOGS_ARN_PREFIX}:delivery:{source_name}-delivery",
        id=f"{source_name}-delivery",
        delivery_source_name=source_name,
        delivery_destination_arn=f"{LOGS_ARN_PREFIX}:delivery-destination:{source_name}-dest",
        delivery_destination_type=destination_type,
        region=region,
    )


def _fully_configured():
    sources = [
        _source("runtime-logs", "APPLICATION_LOGS"),
        _source("runtime-traces", "TRACES"),
    ]
    deliveries = [
        _delivery("runtime-logs", "CWL"),
        _delivery("runtime-traces", "XRAY"),
    ]
    return sources, deliveries


def _run(
    runtimes=(),
    runtime_scan_errors=None,
    sources=(),
    deliveries=(),
    sources_errors=None,
    deliveries_errors=None,
):
    agentcore = mock.MagicMock()
    agentcore.agent_runtimes = {runtime.arn: runtime for runtime in runtimes}
    agentcore.agent_runtimes_scan_errors = runtime_scan_errors or {}

    logs = mock.MagicMock()
    logs.delivery_sources = {source.arn: source for source in sources}
    logs.deliveries = {delivery.arn: delivery for delivery in deliveries}
    logs.delivery_sources_scan_errors = sources_errors or {}
    logs.deliveries_scan_errors = deliveries_errors or {}

    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_aws_provider([AWS_REGION_US_EAST_1]),
        ),
        mock.patch(f"{CHECK_MODULE}.bedrockagentcore_client", new=agentcore),
        mock.patch(f"{CHECK_MODULE}.logs_client", new=logs),
    ):
        from prowler.providers.aws.services.bedrockagentcore.bedrockagentcore_runtime_observability_enabled.bedrockagentcore_runtime_observability_enabled import (
            bedrockagentcore_runtime_observability_enabled,
        )

        return bedrockagentcore_runtime_observability_enabled().execute()


class Test_bedrockagentcore_runtime_observability_enabled:
    def test_no_runtimes(self):
        assert _run() == []

    def test_no_runtimes_ignores_delivery_errors(self):
        assert (
            _run(sources_errors={AWS_REGION_US_EAST_1: "AccessDeniedException"}) == []
        )

    def test_logs_and_traces_delivered_passes(self):
        sources, deliveries = _fully_configured()
        result = _run([_runtime()], sources=sources, deliveries=deliveries)
        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"Bedrock AgentCore runtime {RUNTIME_NAME} has application log delivery and tracing enabled in region {AWS_REGION_US_EAST_1}."
        )
        assert result[0].resource_id == RUNTIME_ID
        assert result[0].resource_arn == RUNTIME_ARN
        assert result[0].region == AWS_REGION_US_EAST_1

    def test_application_logs_to_s3_passes(self):
        sources, deliveries = _fully_configured()
        deliveries[0] = _delivery("runtime-logs", "S3")
        result = _run([_runtime()], sources=sources, deliveries=deliveries)
        assert result[0].status == "PASS"

    def test_nothing_configured_fails(self):
        result = _run([_runtime()])
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"Bedrock AgentCore runtime {RUNTIME_NAME} does not have application log delivery or tracing enabled in region {AWS_REGION_US_EAST_1}."
        )

    def test_only_logs_fails(self):
        result = _run(
            [_runtime()],
            sources=[_source("runtime-logs", "APPLICATION_LOGS")],
            deliveries=[_delivery("runtime-logs", "CWL")],
        )
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"Bedrock AgentCore runtime {RUNTIME_NAME} does not have tracing enabled in region {AWS_REGION_US_EAST_1}."
        )

    def test_only_traces_fails(self):
        result = _run(
            [_runtime()],
            sources=[_source("runtime-traces", "TRACES")],
            deliveries=[_delivery("runtime-traces", "XRAY")],
        )
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"Bedrock AgentCore runtime {RUNTIME_NAME} does not have application log delivery enabled in region {AWS_REGION_US_EAST_1}."
        )

    def test_sources_without_deliveries_fail(self):
        sources, _ = _fully_configured()
        result = _run([_runtime()], sources=sources)
        assert result[0].status == "FAIL"

    def test_usage_logs_do_not_count_as_application_logs(self):
        _, deliveries = _fully_configured()
        sources = [
            _source("runtime-logs", "USAGE_LOGS"),
            _source("runtime-traces", "TRACES"),
        ]
        result = _run([_runtime()], sources=sources, deliveries=deliveries)
        assert result[0].status == "FAIL"
        assert "does not have application log delivery enabled" in (
            result[0].status_extended
        )

    def test_sources_for_another_runtime_fail(self):
        other_arn = RUNTIME_ARN.replace(RUNTIME_ID, "runtime-other")
        sources = [
            _source("runtime-logs", "APPLICATION_LOGS", resource_arn=other_arn),
            _source("runtime-traces", "TRACES", resource_arn=other_arn),
        ]
        _, deliveries = _fully_configured()
        result = _run([_runtime()], sources=sources, deliveries=deliveries)
        assert result[0].status == "FAIL"

    def test_deliveries_in_another_region_fail(self):
        sources, _ = _fully_configured()
        deliveries = [
            _delivery("runtime-logs", "CWL", region=AWS_REGION_EU_WEST_1),
            _delivery("runtime-traces", "XRAY", region=AWS_REGION_EU_WEST_1),
        ]
        result = _run([_runtime()], sources=sources, deliveries=deliveries)
        assert result[0].status == "FAIL"

    def test_delivery_sources_unreadable_emits_no_finding(self):
        result = _run(
            [_runtime()],
            sources_errors={AWS_REGION_US_EAST_1: "AccessDeniedException"},
        )
        assert result == []

    def test_deliveries_unreadable_emits_no_finding_even_with_sources(self):
        sources, _ = _fully_configured()
        result = _run(
            [_runtime()],
            sources=sources,
            deliveries_errors={AWS_REGION_US_EAST_1: "ThrottlingException"},
        )
        assert result == []

    def test_delivery_error_in_other_region_does_not_affect_runtime(self):
        sources, deliveries = _fully_configured()
        result = _run(
            [_runtime()],
            sources=sources,
            deliveries=deliveries,
            sources_errors={AWS_REGION_EU_WEST_1: "AccessDeniedException"},
        )
        assert result[0].status == "PASS"

    def test_unlisted_region_emits_no_finding(self):
        sources, deliveries = _fully_configured()
        result = _run(
            [_runtime()],
            runtime_scan_errors={AWS_REGION_EU_WEST_1: "AccessDeniedException"},
            sources=sources,
            deliveries=deliveries,
        )
        assert [finding.status for finding in result] == ["PASS"]
        assert result[0].resource_arn == RUNTIME_ARN
