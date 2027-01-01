"""Behavioral tests for the ECS exposure query against a disposable Neo4j graph.

Set PROWLER_TEST_NEO4J_URI to a local, dedicated Neo4j test database to run
these tests. Synthetic graph changes are rolled back after each test.
"""

import os
from uuid import uuid4

import pytest
from api.attack_paths.queries.aws import (
    AWS_INTERNET_EXPOSED_ECS_OVERPRIVILEGED_TASK_ROLE,
)
from neo4j import GraphDatabase

QUERY = AWS_INTERNET_EXPOSED_ECS_OVERPRIVILEGED_TASK_ROLE.cypher

# The graph mirrors Cartography's ECS, ELBv2, network and IAM properties
# and Prowler's normalized IAM policy items and Internet relationship.
CREATE_GRAPH = """
    CREATE (aws:AWSAccount {id: $uid, fixture_id: $uid}),
           (internet:Internet {id: 'Internet', fixture_id: $uid}),
           (lb:AWSLoadBalancerV2 {id: 'lb', scheme: 'internet-facing',
               exposed_internet: true, type: 'application', region: 'us-east-1', fixture_id: $uid}),
           (tg:ELBV2TargetGroup {id: 'tg', arn: 'tg-arn', target_type: 'ip',
               vpc_id: 'vpc-1', region: 'us-east-1', fixture_id: $uid}),
           (service:ECSService {id: 'service', name: 'app', cluster_arn: 'cluster-arn',
               region: 'us-east-1', fixture_id: $uid}),
           (ip:EC2PrivateIp {id: 'ip', private_ip_address: '10.0.1.10', fixture_id: $uid}),
           (eni:NetworkInterface {id: 'eni', region: 'us-east-1', fixture_id: $uid}),
           (subnet:EC2Subnet {id: 'subnet', vpc_id: 'vpc-1', region: 'us-east-1', fixture_id: $uid}),
           (task:ECSTask {id: 'task', last_status: 'RUNNING', service_name: 'app',
               cluster_arn: 'cluster-arn', region: 'us-east-1',
               task_definition_arn: 'definition-arn', fixture_id: $uid}),
           (container:ECSContainer {id: 'container', last_status: 'RUNNING',
               name: 'app', region: 'us-east-1', fixture_id: $uid}),
           (definition:ECSTaskDefinition {id: 'definition', arn: 'definition-arn',
               network_mode: 'awsvpc', task_role_arn: 'role-arn', region: 'us-east-1', fixture_id: $uid}),
           (role:AWSRole {id: 'role', arn: 'role-arn', fixture_id: $uid}),
           (policy:AWSPolicy {id: 'policy', fixture_id: $uid}),
           (stmt:AWSPolicyStatement {id: 'stmt', effect: 'Allow', fixture_id: $uid}),
           (act:AWSPolicyStatementActionItem {id: 'action', value: '*', fixture_id: $uid}),
           (res:AWSPolicyStatementResourceItem {id: 'resource', value: '*', fixture_id: $uid}),
           (fail:ProwlerFinding {id: 'fail', status: 'FAIL', fixture_id: $uid}),
           (pass:ProwlerFinding {id: 'pass', status: 'PASS', fixture_id: $uid}),
           (aws)-[:RESOURCE]->(lb), (aws)-[:RESOURCE]->(tg), (aws)-[:RESOURCE]->(service),
           (aws)-[:RESOURCE]->(eni), (aws)-[:RESOURCE]->(subnet), (aws)-[:RESOURCE]->(task),
           (aws)-[:RESOURCE]->(container), (aws)-[:RESOURCE]->(definition), (aws)-[:RESOURCE]->(role),
           (internet)-[:CAN_ACCESS]->(lb),
           (lb)-[:EXPOSE {target_group_arn: 'tg-arn'}]->(ip),
           (lb)-[:ELBV2_TARGET_GROUP]->(tg),
           (tg)-[:TARGETS {container_name: 'app', container_port: 443}]->(service),
           (eni)-[:PRIVATE_IP_ADDRESS]->(ip), (eni)-[:PART_OF_SUBNET]->(subnet),
           (task)-[:NETWORK_INTERFACE]->(eni), (container)-[:WORKLOAD_PARENT]->(task),
           (task)-[:HAS_TASK_DEFINITION]->(definition), (definition)-[:HAS_TASK_ROLE]->(role),
           (role)-[:POLICY]->(policy), (policy)-[:STATEMENT]->(stmt),
           (stmt)-[:HAS_ACTION]->(act), (stmt)-[:HAS_RESOURCE]->(res),
           (task)-[:HAS_FINDING]->(fail), (task)-[:HAS_FINDING]->(pass)
"""


@pytest.fixture(scope="module")
def ecs_neo4j_driver():
    uri = os.environ.get("PROWLER_TEST_NEO4J_URI")
    if not uri:
        pytest.skip("PROWLER_TEST_NEO4J_URI is not set to a dedicated test graph")
    # Authentication is optional for a local disposable Neo4j instance.
    user = os.environ.get("PROWLER_TEST_NEO4J_USER")
    auth = (user, os.environ["PROWLER_TEST_NEO4J_PASSWORD"]) if user else None
    with GraphDatabase.driver(uri, auth=auth) as driver:
        driver.verify_connectivity()
        yield driver


@pytest.fixture
def ecs_graph(ecs_neo4j_driver):
    uid = str(uuid4().int % 10**12).zfill(12)
    with ecs_neo4j_driver.session(database="neo4j") as session:
        with session.begin_transaction() as tx:
            tx.run(CREATE_GRAPH, uid=uid).consume()
            yield tx, uid
            tx.rollback()


@pytest.mark.parametrize(
    "mutation",
    [
        pytest.param(
            "MATCH (n:AWSLoadBalancerV2 {fixture_id: $uid}) SET n.scheme = 'internal'",
            id="internal-lb",
        ),
        pytest.param(
            "MATCH (n:AWSLoadBalancerV2 {fixture_id: $uid}) SET n.exposed_internet = false",
            id="not-exposed",
        ),
        pytest.param(
            "MATCH (n:ELBV2TargetGroup {fixture_id: $uid}) SET n.target_type = 'instance'",
            id="unsupported-instance-target",
        ),
        pytest.param(
            "MATCH (:Internet {fixture_id: $uid})-[r:CAN_ACCESS]->() DELETE r",
            id="missing-internet-edge",
        ),
        pytest.param(
            "MATCH (n:ECSTask {fixture_id: $uid}) SET n.last_status = 'STOPPED'",
            id="stopped-task",
        ),
        pytest.param(
            "MATCH (n:ECSContainer {fixture_id: $uid}) SET n.last_status = 'STOPPED'",
            id="stopped-container",
        ),
        pytest.param(
            "MATCH (n:ECSTaskDefinition {fixture_id: $uid}) SET n.network_mode = 'bridge'",
            id="unsupported-network-mode",
        ),
        pytest.param(
            "MATCH (n:AWSPolicyStatement {fixture_id: $uid}) SET n.effect = 'Deny'",
            id="deny-only",
        ),
        pytest.param(
            "MATCH (n:AWSPolicyStatementActionItem {fixture_id: $uid}) SET n.value = 's3:*'",
            id="limited-action",
        ),
        pytest.param(
            "MATCH (n:AWSPolicyStatementResourceItem {fixture_id: $uid}) SET n.value = 'arn:aws:s3:::limited'",
            id="limited-resource",
        ),
        pytest.param(
            "MATCH (n:AWSPolicyStatement {fixture_id: $uid}) SET n.condition = '[{\"Bool\":{}}]'",
            id="condition",
        ),
        pytest.param(
            "MATCH (n:ECSTask {fixture_id: $uid}) SET n.region = 'us-west-2'",
            id="task-region-mismatch",
        ),
        pytest.param(
            "MATCH (n:ECSContainer {fixture_id: $uid}) SET n.region = 'us-west-2'",
            id="container-region-mismatch",
        ),
        pytest.param(
            "MATCH (n:EC2Subnet {fixture_id: $uid}) SET n.vpc_id = 'vpc-other'",
            id="different-vpc",
        ),
        pytest.param(
            "MATCH (n:ECSTask {fixture_id: $uid}) SET n.cluster_arn = 'other-cluster'",
            id="different-cluster",
        ),
        pytest.param(
            "MATCH (n:ECSTask {fixture_id: $uid}) SET n.service_name = 'other-service'",
            id="different-service",
        ),
        pytest.param(
            "MATCH (n:ECSContainer {fixture_id: $uid}) SET n.name = 'sidecar'",
            id="wrong-container",
        ),
        pytest.param(
            "MATCH (n:ECSTask {fixture_id: $uid}) REMOVE n.task_definition_arn",
            id="missing-definition-arn",
        ),
        pytest.param(
            "MATCH (n:ECSTaskDefinition {fixture_id: $uid}) SET n.task_role_arn = 'other-role'",
            id="wrong-role-arn",
        ),
        pytest.param(
            "MATCH (:AWSLoadBalancerV2 {fixture_id: $uid})-[r:EXPOSE]->() SET r.target_group_arn = 'other-group'",
            id="wrong-target-group",
        ),
        pytest.param(
            "MATCH (:ELBV2TargetGroup {fixture_id: $uid})-[r:TARGETS]->() DELETE r",
            id="missing-service-registration",
        ),
        pytest.param(
            "MATCH (:NetworkInterface {fixture_id: $uid})-[r:PART_OF_SUBNET]->() DELETE r",
            id="missing-subnet",
        ),
        pytest.param(
            "MATCH (:AWSAccount {fixture_id: $uid})-[r:RESOURCE]->(:AWSRole) DELETE r",
            id="unowned-role",
        ),
        pytest.param(
            "MATCH (:AWSAccount {fixture_id: $uid})-[r:RESOURCE]->(:ECSTask) DELETE r",
            id="unowned-task",
        ),
        pytest.param(
            """
        MATCH (policy:AWSPolicy {fixture_id: $uid})-[:STATEMENT]->(stmt)-[r:HAS_RESOURCE]->(res)
        DELETE r
        CREATE (policy)-[:STATEMENT]->(:AWSPolicyStatement {effect: 'Allow'})-[:HAS_RESOURCE]->(res)
        """,
            id="split-wildcards",
        ),
        pytest.param(
            """
        MATCH (definition:ECSTaskDefinition {fixture_id: $uid})-[r:HAS_TASK_ROLE]->(role),
              (aws:AWSAccount {fixture_id: $uid})
        DELETE r
        CREATE (definition)-[:HAS_EXECUTION_ROLE]->(role),
               (definition)-[:HAS_TASK_ROLE]->(limited:AWSRole {arn: 'limited-role'}),
               (aws)-[:RESOURCE]->(limited)
        SET definition.task_role_arn = 'limited-role'
        """,
            id="execution-role-only",
        ),
    ],
)
def test_excludes_unproven_or_out_of_scope_paths(ecs_graph, mutation):
    tx, uid = ecs_graph
    summary = tx.run(mutation, uid=uid).consume()
    assert summary.counters.contains_updates, "Mutation did not change the graph"
    assert list(tx.run(QUERY, provider_uid=uid)) == []


@pytest.mark.parametrize(
    "mutation",
    [
        pytest.param(None, id="application-lb"),
        pytest.param(
            "MATCH (n:AWSLoadBalancerV2 {fixture_id: $uid}) SET n.type = 'network'",
            id="network-lb",
        ),
        pytest.param(
            """
        MATCH (policy:AWSPolicy {fixture_id: $uid})
        CREATE (policy)-[:STATEMENT]->(deny:AWSPolicyStatement {effect: 'Deny'}),
               (deny)-[:HAS_ACTION]->(:AWSPolicyStatementActionItem {value: '*'}),
               (deny)-[:HAS_RESOURCE]->(:AWSPolicyStatementResourceItem {value: '*'})
        """,
            id="allow-with-separate-deny",
        ),
        pytest.param(
            """
        MATCH (aws:AWSAccount {fixture_id: $uid})-[:RESOURCE]->(lb:AWSLoadBalancerV2),
              (aws)-[:RESOURCE]->(definition:ECSTaskDefinition)
        CREATE (other_ip:EC2PrivateIp {id: 'other-ip', private_ip_address: '10.0.1.10'}),
               (other_eni:NetworkInterface {id: 'other-eni', region: 'us-east-1'}),
               (other_subnet:EC2Subnet {id: 'other-subnet', vpc_id: 'vpc-other', region: 'us-east-1'}),
               (other_task:ECSTask {id: 'other-task', last_status: 'RUNNING', service_name: 'app',
                   cluster_arn: 'cluster-arn', region: 'us-east-1', task_definition_arn: 'definition-arn'}),
               (other_container:ECSContainer {id: 'other-container', name: 'app',
                   last_status: 'RUNNING', region: 'us-east-1'}),
               (aws)-[:RESOURCE]->(other_eni), (aws)-[:RESOURCE]->(other_subnet),
               (aws)-[:RESOURCE]->(other_task), (aws)-[:RESOURCE]->(other_container),
               (lb)-[:EXPOSE {target_group_arn: 'tg-arn'}]->(other_ip),
               (other_eni)-[:PRIVATE_IP_ADDRESS]->(other_ip),
               (other_eni)-[:PART_OF_SUBNET]->(other_subnet),
               (other_task)-[:NETWORK_INTERFACE]->(other_eni),
               (other_container)-[:WORKLOAD_PARENT]->(other_task),
               (other_task)-[:HAS_TASK_DEFINITION]->(definition)
        """,
            id="overlapping-ip-in-other-vpc",
        ),
        pytest.param(
            """
        MATCH (stmt:AWSPolicyStatement {fixture_id: $uid}),
              (aws:AWSAccount {fixture_id: $uid})-[:RESOURCE]->(task:ECSTask)
        CREATE (stmt)-[:HAS_ACTION]->(:AWSPolicyStatementActionItem {value: '*'}),
               (stmt)-[:HAS_RESOURCE]->(:AWSPolicyStatementResourceItem {value: '*'}),
               (sidecar:ECSContainer {id: 'sidecar', name: 'sidecar',
                   last_status: 'RUNNING', region: 'us-east-1'}),
               (aws)-[:RESOURCE]->(sidecar), (sidecar)-[:WORKLOAD_PARENT]->(task)
        """,
            id="duplicate-items-and-sidecar",
        ),
    ],
)
def test_returns_only_the_registered_workload(ecs_graph, mutation):
    tx, uid = ecs_graph
    if mutation:
        summary = tx.run(mutation, uid=uid).consume()
        assert summary.counters.contains_updates, "Mutation did not change the graph"

    (record,) = tx.run(QUERY, provider_uid=uid)
    paths = record["paths"]
    assert len(paths) == len(set(paths)) == 5
    assert {node["id"] for path in paths for node in path.nodes} == {
        uid,
        "lb",
        "ip",
        "eni",
        "tg",
        "service",
        "task",
        "container",
        "definition",
        "role",
        "policy",
        "stmt",
        "subnet",
    }
    assert record["internet"]["id"] == "Internet"
    assert len(record["can_access"]) == 1
    assert [finding["id"] for finding in record["dpf"]] == ["fail"]
    assert len(record["dpfr"]) == 1


def test_query_does_not_match_another_account(ecs_graph):
    tx, uid = ecs_graph
    other_uid = f"{(int(uid) + 1) % 10**12:012d}"
    assert list(tx.run(QUERY, provider_uid=other_uid)) == []
