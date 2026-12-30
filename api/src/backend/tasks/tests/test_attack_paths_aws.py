import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import aioboto3
import boto3
import neo4j.exceptions
import pytest
from prowler.providers.aws.config import BOTO3_USER_AGENT_EXTRA
from tasks.jobs.attack_paths import aws

DATABASE_NOT_FOUND_CODE = "Neo.ClientError.Database.DatabaseNotFound"


def _make_neo4j_error(code: str) -> neo4j.exceptions.Neo4jError:
    return neo4j.exceptions.Neo4jError._hydrate_neo4j(
        code=code,
        message="graph query failed",
    )


def _resource_functions(failing_sync, following_sync):
    return {
        "failing_sync": failing_sync,
        "following_sync": following_sync,
        "permission_relationships": MagicMock(),
        "resourcegroupstaggingapi": MagicMock(),
    }


def test_sync_aws_account_reraises_database_not_found_immediately():
    error = _make_neo4j_error(DATABASE_NOT_FOUND_CODE)
    failing_sync = MagicMock(side_effect=error)
    following_sync = MagicMock()

    with (
        patch.object(
            aws.cartography_aws,
            "RESOURCE_FUNCTIONS",
            _resource_functions(failing_sync, following_sync),
        ),
        patch.object(aws.db_utils, "update_attack_paths_scan_progress"),
        patch.object(aws.utils, "stringify_exception") as stringify_exception,
        patch.object(aws.logger, "warning") as warning,
        pytest.raises(neo4j.exceptions.Neo4jError) as exc_info,
    ):
        aws.sync_aws_account(
            SimpleNamespace(uid="123456789012"),
            [
                "failing_sync",
                "following_sync",
                "permission_relationships",
                "resourcegroupstaggingapi",
            ],
            {},
            MagicMock(),
        )

    assert exc_info.value is error
    following_sync.assert_not_called()
    stringify_exception.assert_not_called()
    warning.assert_not_called()


@pytest.mark.parametrize(
    "error",
    [
        _make_neo4j_error("Neo.ClientError.Statement.SyntaxError"),
        RuntimeError("resource sync failed"),
    ],
    ids=["different-neo4j-error", "non-neo4j-error"],
)
def test_sync_aws_account_warns_and_continues_for_other_exceptions(error):
    failing_sync = MagicMock(side_effect=error)
    following_sync = MagicMock()

    with (
        patch.object(
            aws.cartography_aws,
            "RESOURCE_FUNCTIONS",
            _resource_functions(failing_sync, following_sync),
        ),
        patch.object(aws.db_utils, "update_attack_paths_scan_progress"),
        patch.object(
            aws.utils,
            "stringify_exception",
            return_value="formatted failure",
        ),
        patch.object(aws.logger, "warning") as warning,
    ):
        failed_syncs = aws.sync_aws_account(
            SimpleNamespace(uid="123456789012"),
            [
                "failing_sync",
                "following_sync",
                "permission_relationships",
                "resourcegroupstaggingapi",
            ],
            {},
            MagicMock(),
        )

    assert failed_syncs == {"failing_sync": "formatted failure"}
    following_sync.assert_called_once_with()
    warning.assert_called_once()
    assert "Continuing to the next AWS sync function" in warning.call_args.args[0]


@pytest.mark.parametrize("failed", [None, "iam", "eks"])
def test_eks_enrichment_requires_complete_inventory(failed):
    graph, session = MagicMock(), MagicMock()
    provider = SimpleNamespace(uid="123456789012", alias="test")
    sdk = SimpleNamespace(identity=SimpleNamespace(partition="aws"))
    with (
        patch.object(aws, "cartography_aws") as cartography,
        patch.object(aws, "get_boto3_session", return_value=session),
        patch.object(aws, "resolve_aws_regions", return_value=["us-east-1"]),
        patch.object(aws.db_utils, "update_attack_paths_scan_progress"),
        patch.object(
            aws, "sync_aws_account", return_value={failed: "denied"} if failed else {}
        ),
        patch(
            "tasks.jobs.attack_paths.eks.sync_access_entries",
            return_value={"eks:access_entries": "throttled"},
        ) as enrich,
    ):
        cartography.RESOURCE_FUNCTIONS = {"iam": MagicMock(), "eks": MagicMock()}
        errors = aws.start_aws_ingestion(graph, MagicMock(), provider, sdk, MagicMock())

    if failed:
        enrich.assert_not_called()
        assert errors == {failed: "denied"}
    else:
        enrich.assert_called_once_with(graph, session, provider.uid, "aws")
        assert errors == {"eks:access_entries": "throttled"}


def test_get_aioboto3_session_builds_async_clients_with_session_credentials():
    boto3_session = boto3.Session(
        aws_access_key_id="AKIAEXAMPLE",
        aws_secret_access_key="secret",
        aws_session_token="token",
        region_name="eu-west-1",
    )

    async def open_ecr_client():
        aioboto3_session = aws.get_aioboto3_session(boto3_session)
        async with aioboto3_session.client("ecr") as client:
            credentials = await aioboto3_session.get_credentials()
            return client.meta.region_name, await credentials.get_frozen_credentials()

    region, credentials = asyncio.run(open_ecr_client())

    assert region == "eu-west-1"
    assert credentials.access_key == "AKIAEXAMPLE"
    assert credentials.secret_key == "secret"
    assert credentials.token == "token"


def test_get_aioboto3_session_clients_send_the_partner_user_agent():
    session_arguments = {
        "aws_access_key_id": "AKIAEXAMPLE",
        "aws_secret_access_key": "secret",
        "region_name": "eu-west-1",
    }
    boto3_session = boto3.Session(**session_arguments)

    async def get_ecr_client_config(session):
        async with session.client("ecr") as client:
            return client.meta.config

    config = asyncio.run(get_ecr_client_config(aws.get_aioboto3_session(boto3_session)))
    plain_config = asyncio.run(
        get_ecr_client_config(aioboto3.Session(**session_arguments))
    )

    assert config.user_agent.endswith(BOTO3_USER_AGENT_EXTRA)
    # Only the user agent changes: timeouts and retries stay as aiobotocore sets them
    for option in ("connect_timeout", "read_timeout", "retries"):
        assert getattr(config, option) == getattr(plain_config, option)
