"""Enrich Cartography's EKS inventory with cluster-wide IAM user grants."""

import boto3
import neo4j
from botocore.exceptions import BotoCoreError, ClientError
from cartography.intel.aws.util.botocore_config import create_boto3_client
from celery.utils.log import get_task_logger
from tasks.jobs.attack_paths import utils

logger = get_task_logger(__name__)

PUBLIC_CLUSTERS = """
    MATCH (:AWSAccount {id: $account_id})-[:RESOURCE]->(cluster:EKSCluster)
    WHERE cluster.status = 'ACTIVE' AND cluster.endpoint_public_access = true
    RETURN cluster.arn AS arn, cluster.name AS name, cluster.region AS region
"""

# EKS retains entries for deleted users. A newer IAM user with the same ARN
# has a different internal ID and cannot use the original entry.
LINK_ACCESS_ENTRIES = """
    MATCH (account:AWSAccount {id: $account_id})-[:RESOURCE]->(cluster:EKSCluster {arn: $cluster_arn})
    UNWIND $entries AS row
    MATCH (account)-[:RESOURCE]->(user:AWSUser {arn: row.principal_arn})
    WHERE user.createdate_dt <= row.created_at
    MERGE (entry:EKSAccessEntry {id: row.arn})
    SET entry.arn = row.arn, entry.type = 'STANDARD', entry.created_at = row.created_at,
        entry.name = 'Cluster admin', entry.principal_arn = row.principal_arn,
        entry.cluster_name = cluster.name, entry.authentication_mode = $mode,
        entry.unrestricted_ipv4_cidr = $ipv4, entry.unrestricted_ipv6_cidr = $ipv6
    MERGE (cluster)-[:HAS_ACCESS_ENTRY]->(entry)
    MERGE (entry)-[:PRINCIPAL]->(user)
    MERGE (policy:EKSAccessPolicy {id: $policy_arn})
    SET policy.arn = $policy_arn, policy.name = 'AmazonEKSClusterAdminPolicy'
    MERGE (entry)-[:ASSOCIATED_POLICY {scope: 'cluster'}]->(policy)
    WITH entry, user
    MATCH (user)<-[:OWNED_BY]-(:AccountAccessKey {status: 'Active'})
    SET entry.has_active_access_key = true
"""


def _has_cluster_policy(client, target: dict, policy_arn: str) -> bool:
    """Read every page, including those after a match, to catch partial reads."""
    found = False
    for page in client.get_paginator("list_associated_access_policies").paginate(
        **target
    ):
        if (
            page["clusterName"] != target["clusterName"]
            or page["principalArn"] != target["principalArn"]
        ):
            raise ValueError("Mismatched EKS access policy response")
        for policy in page["associatedAccessPolicies"]:
            if (
                policy["policyArn"] == policy_arn
                and policy["accessScope"]["type"] == "cluster"
            ):
                found = True
    return found


def _admin_entries(client, name: str, user_prefix: str, policy_arn: str) -> list[dict]:
    """Finish both paginations before publishing any entries for this cluster."""
    entries = []
    pages = client.get_paginator("list_access_entries").paginate(
        clusterName=name, associatedPolicyArn=policy_arn
    )
    for page in pages:
        for principal in page["accessEntries"]:
            if not principal.startswith(user_prefix):
                continue
            target = {"clusterName": name, "principalArn": principal}
            entry = client.describe_access_entry(**target)["accessEntry"]
            if entry["clusterName"] != name or entry["principalArn"] != principal:
                raise ValueError("Mismatched EKS access entry response")
            if entry["type"] != "STANDARD":
                continue
            if not entry["accessEntryArn"] or not entry["createdAt"]:
                raise ValueError("Incomplete EKS access entry")
            if _has_cluster_policy(client, target, policy_arn):
                entries.append(
                    {
                        "arn": entry["accessEntryArn"],
                        "principal_arn": principal,
                        "created_at": entry["createdAt"],
                    }
                )
    return entries


def sync_access_entries(
    graph: neo4j.Session, session: boto3.Session, account_id: str, partition: str
) -> dict[str, str]:
    """Join grants to existing inventory, isolating incomplete reads by cluster."""
    failures = {}
    user_prefix = f"arn:{partition}:iam::{account_id}:user/"
    policy_arn = (
        f"arn:{partition}:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"
    )
    clients = {}
    for cluster in graph.run(PUBLIC_CLUSTERS, account_id=account_id).data():
        region, name, arn = cluster["region"], cluster["name"], cluster["arn"]
        if (
            not name
            or not region
            or arn != f"arn:{partition}:eks:{region}:{account_id}:cluster/{name}"
        ):
            continue
        try:
            if region not in clients:
                clients[region] = create_boto3_client(
                    session, "eks", region_name=region
                )
            client = clients[region]
            # Cartography only records whether the public endpoint is enabled.
            details = client.describe_cluster(name=name)["cluster"]
            vpc = details["resourcesVpcConfig"]
            mode = details["accessConfig"]["authenticationMode"]
            if (
                details["arn"] != arn
                or details["status"] != "ACTIVE"
                or mode not in ("API", "API_AND_CONFIG_MAP")
                or vpc["endpointPublicAccess"] is not True
            ):
                continue
            cidrs = vpc["publicAccessCidrs"]
            ipv4 = "0.0.0.0/0" if "0.0.0.0/0" in cidrs else None
            ipv6 = "::/0" if "::/0" in cidrs else None
            if not (ipv4 or ipv6):
                continue
            entries = _admin_entries(client, name, user_prefix, policy_arn)
        except (BotoCoreError, ClientError, KeyError, TypeError, ValueError) as error:
            context = f"Could not collect EKS access entries for {arn}"
            failures[f"eks:access_entries:{region}:{name}"] = utils.stringify_exception(
                error, context
            )
            logger.warning(context, exc_info=True)
            continue

        if entries:
            graph.run(
                LINK_ACCESS_ENTRIES,
                account_id=account_id,
                cluster_arn=arn,
                mode=mode,
                ipv4=ipv4,
                ipv6=ipv6,
                policy_arn=policy_arn,
                entries=entries,
            ).consume()
    return failures
