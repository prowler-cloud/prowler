"""Tests for the sparse fieldsets the tools request.

JSON:API applies ``fields[type]`` to relationships as well as attributes, so a
tool that reads a relationship has to name it there. The router answers like the
API does: a relationship that was not requested is left out of the response.
"""

import httpx
import pytest
from fastmcp import Client

from tests.helpers.jsonapi import (
    jsonapi_collection,
    jsonapi_document,
    jsonapi_relationship_many,
    jsonapi_relationship_one,
    jsonapi_resource,
)

SCAN = jsonapi_resource(
    "scans",
    "s1",
    {"name": "Nightly", "trigger": "manual", "state": "completed"},
    {"provider": jsonapi_relationship_one("providers", "p1")},
)
FINDING = jsonapi_resource(
    "findings",
    "f1",
    {
        "uid": "finding-uid",
        "status": "FAIL",
        "severity": "high",
        "status_extended": "S3 bucket my-bucket is publicly accessible.",
        "delta": "new",
        "muted": False,
        "muted_reason": None,
        "check_metadata": {
            "checkid": "s3_bucket_public_access",
            "checktitle": "Ensure S3 buckets block public access",
            "description": "Checks whether the bucket blocks public access.",
            "provider": "aws",
            "servicename": "s3",
            "resourcetype": "AwsS3Bucket",
            "risk": "Public buckets expose data to the internet.",
            "additionalurls": [],
            "categories": [],
        },
        "inserted_at": "2025-01-15T10:00:00Z",
        "updated_at": "2025-01-15T10:00:00Z",
    },
    {
        "scan": jsonapi_relationship_one("scans", "s1"),
        "resources": jsonapi_relationship_many("resources", "r1", "r2"),
    },
)
RESOURCE = jsonapi_resource(
    "resources",
    "r1",
    {
        "uid": "arn:aws:s3:::my-bucket",
        "name": "my-bucket",
        "region": "us-east-1",
        "service": "s3",
        "type": "AwsS3Bucket",
        "failed_findings_count": 1,
        "tags": {},
    },
    {"provider": jsonapi_relationship_one("providers", "p1")},
)


def respond_with_requested_fields(item: dict, *, many: bool = False):
    """Build a handler that drops the relationships missing from ``fields``."""

    def handler(request: httpx.Request) -> httpx.Response:
        fields = request.url.params[f"fields[{item['type']}]"].split(",")
        requested = {
            **item,
            "relationships": {
                name: relationship
                for name, relationship in item["relationships"].items()
                if name in fields
            },
        }
        return httpx.Response(
            200,
            json=jsonapi_collection([requested])
            if many
            else jsonapi_document(requested),
        )

    return handler


async def test_get_scan_returns_its_provider(
    mcp_root_server, mock_api_client, mock_router
):
    mock_router.add_handler(
        "GET", "/api/v1/scans/s1", respond_with_requested_fields(SCAN)
    )

    async with Client(mcp_root_server) as client:
        result = await client.call_tool("prowler_get_scan", {"scan_id": "s1"})

    assert result.data["provider_id"] == "p1"


async def test_get_finding_details_returns_its_scan_and_resources(
    mcp_root_server, mock_api_client, mock_router
):
    mock_router.add_handler(
        "GET", "/api/v1/findings/f1", respond_with_requested_fields(FINDING)
    )

    async with Client(mcp_root_server) as client:
        result = await client.call_tool(
            "prowler_get_finding_details", {"finding_id": "f1"}
        )

    assert result.data["scan_id"] == "s1"
    assert result.data["resource_ids"] == ["r1", "r2"]


@pytest.mark.parametrize(
    "path, arguments",
    [
        ("/api/v1/resources/latest", {}),
        (
            "/api/v1/resources",
            {"date_from": "2025-01-15", "date_to": "2025-01-15"},
        ),
    ],
)
async def test_list_resources_returns_their_provider(
    mcp_root_server, mock_api_client, mock_router, path, arguments
):
    mock_router.add_handler(
        "GET", path, respond_with_requested_fields(RESOURCE, many=True)
    )

    async with Client(mcp_root_server) as client:
        result = await client.call_tool("prowler_list_resources", arguments)

    assert result.data["resources"][0]["provider_id"] == "p1"
