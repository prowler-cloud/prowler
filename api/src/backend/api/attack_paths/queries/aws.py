from api.attack_paths.queries.types import (
    AttackPathsQueryAttribution,
    AttackPathsQueryDefinition,
    AttackPathsQueryOutcome,
    AttackPathsQueryParameterDefinition,
)
from tasks.jobs.attack_paths.config import PROWLER_FINDING_LABEL

# Custom Attack Path Queries

AWS_INTERNET_EXPOSED_EC2_SENSITIVE_S3_ACCESS = AttackPathsQueryDefinition(
    id="aws-internet-exposed-ec2-sensitive-s3-access",
    name="Internet-Exposed EC2 with Sensitive S3 Access",
    short_description="Find SSH-exposed EC2 instances that can assume roles to read tagged sensitive S3 buckets.",
    description="Detect EC2 instances with SSH exposed to the internet that can assume higher-privileged roles to read tagged sensitive S3 buckets despite bucket-level public access blocks.",
    provider="aws",
    outcome=AttackPathsQueryOutcome.PUBLIC_EXPOSURE,
    cypher=f"""
        MATCH path_s3 = (aws:AWSAccount {{id: $provider_uid}})--(s3:S3Bucket)--(t:AWSTag)
        WHERE toLower(t.key) = toLower($tag_key) AND toLower(t.value) = toLower($tag_value)

        MATCH path_ec2 = (aws)--(ec2:EC2Instance)--(sg:EC2SecurityGroup)--(ipi:IpPermissionInbound)
        WHERE ec2.exposed_internet = true
            AND ipi.toport = 22

        MATCH path_role = (r:AWSRole)-[:POLICY]->(pol:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement)
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value CONTAINS s3.name
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) STARTS WITH 's3:listbucket'
           OR toLower(act.value) STARTS WITH 's3:getobject'

        MATCH path_assume_role = (ec2)-[p:STS_ASSUMEROLE_ALLOW*1..9]-(r:AWSRole)

        OPTIONAL MATCH (internet:Internet)-[can_access:CAN_ACCESS]->(ec2)

        WITH DISTINCT path_s3, path_ec2, path_role, path_assume_role, internet, can_access
        WITH collect(path_s3) + collect(path_ec2) + collect(path_role) + collect(path_assume_role) AS paths,
            head(collect(internet)) AS internet, collect(can_access) AS can_access
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, internet, can_access, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr, internet, can_access
    """,
    parameters=[
        AttackPathsQueryParameterDefinition(
            name="tag_key",
            label="Tag key",
            description="Tag key to filter the S3 bucket, e.g. DataClassification.",
            placeholder="DataClassification",
        ),
        AttackPathsQueryParameterDefinition(
            name="tag_value",
            label="Tag value",
            description="Tag value to filter the S3 bucket, e.g. Sensitive.",
            placeholder="Sensitive",
        ),
    ],
)


# Basic Resource Queries

AWS_RDS_INSTANCES = AttackPathsQueryDefinition(
    id="aws-rds-instances",
    name="RDS Instances Inventory",
    short_description="List all provisioned RDS database instances in the account.",
    description="List the selected AWS account alongside the RDS instances it owns.",
    provider="aws",
    outcome=AttackPathsQueryOutcome.RESOURCE_INVENTORY,
    cypher=f"""
        MATCH path = (aws:AWSAccount {{id: $provider_uid}})--(rds:RDSInstance)

        WITH collect(path) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

AWS_RDS_UNENCRYPTED_STORAGE = AttackPathsQueryDefinition(
    id="aws-rds-unencrypted-storage",
    name="Unencrypted RDS Instances",
    short_description="Find RDS instances with storage encryption disabled.",
    description="Find RDS instances with storage encryption disabled within the selected account.",
    provider="aws",
    outcome=AttackPathsQueryOutcome.RESOURCE_INVENTORY,
    cypher=f"""
        MATCH path = (aws:AWSAccount {{id: $provider_uid}})--(rds:RDSInstance)
        WHERE rds.storage_encrypted = false

        WITH collect(path) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

AWS_S3_ANONYMOUS_ACCESS_BUCKETS = AttackPathsQueryDefinition(
    id="aws-s3-anonymous-access-buckets",
    name="S3 Buckets with Anonymous Access",
    short_description="Find S3 buckets that allow anonymous access.",
    description="Find S3 buckets that allow anonymous access within the selected account.",
    provider="aws",
    outcome=AttackPathsQueryOutcome.PUBLIC_EXPOSURE,
    cypher=f"""
        MATCH path = (aws:AWSAccount {{id: $provider_uid}})--(s3:S3Bucket)
        WHERE s3.anonymous_access = true

        WITH collect(path) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

AWS_IAM_STATEMENTS_ALLOW_ALL_ACTIONS = AttackPathsQueryDefinition(
    id="aws-iam-statements-allow-all-actions",
    name="IAM Statements Allowing All Actions",
    short_description="Find IAM policy statements that allow all actions via wildcard (*).",
    description="Find IAM policy statements that allow all actions via '*' within the selected account.",
    provider="aws",
    outcome=AttackPathsQueryOutcome.RESOURCE_INVENTORY,
    cypher=f"""
        MATCH path = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(pol:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE act.value = '*'

        WITH DISTINCT path
        WITH collect(path) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]->(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

AWS_IAM_STATEMENTS_ALLOW_DELETE_POLICY = AttackPathsQueryDefinition(
    id="aws-iam-statements-allow-delete-policy",
    name="IAM Statements Allowing Policy Deletion",
    short_description="Find IAM policy statements that allow iam:DeletePolicy.",
    description="Find IAM policy statements that allow the iam:DeletePolicy action within the selected account.",
    provider="aws",
    outcome=AttackPathsQueryOutcome.RESOURCE_INVENTORY,
    cypher=f"""
        MATCH path = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(pol:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE act.value = 'iam:DeletePolicy'

        WITH DISTINCT path
        WITH collect(path) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

AWS_IAM_STATEMENTS_ALLOW_CREATE_ACTIONS = AttackPathsQueryDefinition(
    id="aws-iam-statements-allow-create-actions",
    name="IAM Statements Allowing Create Actions",
    short_description="Find IAM policy statements that allow any create action.",
    description="Find IAM policy statements that allow actions containing 'create' within the selected account.",
    provider="aws",
    outcome=AttackPathsQueryOutcome.RESOURCE_INVENTORY,
    cypher=f"""
        MATCH path = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(pol:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) CONTAINS 'create'

        WITH DISTINCT path
        WITH collect(path) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)


# Network Exposure Queries

AWS_EC2_INSTANCES_INTERNET_EXPOSED = AttackPathsQueryDefinition(
    id="aws-ec2-instances-internet-exposed",
    name="Internet-Exposed EC2 Instances",
    short_description="Find EC2 instances flagged as exposed to the internet.",
    description="Find EC2 instances flagged as exposed to the internet within the selected account.",
    provider="aws",
    outcome=AttackPathsQueryOutcome.PUBLIC_EXPOSURE,
    cypher=f"""
        MATCH path = (aws:AWSAccount {{id: $provider_uid}})--(ec2:EC2Instance)
        WHERE ec2.exposed_internet = true

        OPTIONAL MATCH (internet:Internet)-[can_access:CAN_ACCESS]->(ec2)

        WITH collect(path) AS paths, head(collect(internet)) AS internet, collect(can_access) AS can_access
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, internet, can_access, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr, internet, can_access
    """,
    parameters=[],
)

AWS_SECURITY_GROUPS_OPEN_INTERNET_FACING = AttackPathsQueryDefinition(
    id="aws-security-groups-open-internet-facing",
    name="Open Security Groups on Internet-Facing Resources",
    short_description="Find internet-facing resources with security groups allowing inbound from 0.0.0.0/0.",
    description="Find internet-facing resources associated with security groups that allow inbound access from '0.0.0.0/0'.",
    provider="aws",
    outcome=AttackPathsQueryOutcome.PUBLIC_EXPOSURE,
    cypher=f"""
        MATCH path = (aws:AWSAccount {{id: $provider_uid}})--(ec2:EC2Instance)--(sg:EC2SecurityGroup)--(ipi:IpPermissionInbound)--(ir:IpRange)
        WHERE ec2.exposed_internet = true
            AND ir.range = "0.0.0.0/0"

        OPTIONAL MATCH (internet:Internet)-[can_access:CAN_ACCESS]->(ec2)

        WITH collect(path) AS paths, head(collect(internet)) AS internet, collect(can_access) AS can_access
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, internet, can_access, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr, internet, can_access
    """,
    parameters=[],
)

AWS_CLASSIC_ELB_INTERNET_EXPOSED = AttackPathsQueryDefinition(
    id="aws-classic-elb-internet-exposed",
    name="Internet-Exposed Classic Load Balancers",
    short_description="Find Classic Load Balancers exposed to the internet with their listeners.",
    description="Find Classic Load Balancers exposed to the internet along with their listeners.",
    provider="aws",
    outcome=AttackPathsQueryOutcome.PUBLIC_EXPOSURE,
    cypher=f"""
        MATCH path = (aws:AWSAccount {{id: $provider_uid}})--(elb:LoadBalancer)--(listener:ELBListener)
        WHERE elb.exposed_internet = true

        OPTIONAL MATCH (internet:Internet)-[can_access:CAN_ACCESS]->(elb)

        WITH collect(path) AS paths, head(collect(internet)) AS internet, collect(can_access) AS can_access
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, internet, can_access, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr, internet, can_access
    """,
    parameters=[],
)

AWS_ELBV2_INTERNET_EXPOSED = AttackPathsQueryDefinition(
    id="aws-elbv2-internet-exposed",
    name="Internet-Exposed ALB/NLB Load Balancers",
    short_description="Find ELBv2 (ALB/NLB) load balancers exposed to the internet with their listeners.",
    description="Find ELBv2 load balancers exposed to the internet along with their listeners.",
    provider="aws",
    outcome=AttackPathsQueryOutcome.PUBLIC_EXPOSURE,
    cypher=f"""
        MATCH path = (aws:AWSAccount {{id: $provider_uid}})--(elbv2:LoadBalancerV2)--(listener:ELBV2Listener)
        WHERE elbv2.exposed_internet = true

        OPTIONAL MATCH (internet:Internet)-[can_access:CAN_ACCESS]->(elbv2)

        WITH collect(path) AS paths, head(collect(internet)) AS internet, collect(can_access) AS can_access
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, internet, can_access, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr, internet, can_access
    """,
    parameters=[],
)

AWS_INTERNET_EXPOSED_ECS_OVERPRIVILEGED_TASK_ROLE = AttackPathsQueryDefinition(
    id="aws-internet-exposed-ecs-overprivileged-task-role",
    name="Internet-Exposed ECS with Broad Task Role Permissions",
    short_description="Find running ECS service workloads behind internet-exposed load balancers with broadly permissive task role policies.",
    description=(
        "Identifies running ECS service tasks in awsvpc network mode registered as "
        "IP targets of an internet-exposed application or network load balancer. "
        "The task definition's configured task role has an unconditional identity "
        "policy statement allowing all actions on all resources. Review the role's "
        "permissions and reduce its access to the application's needs. This query "
        "reports configuration-level risk, not effective administrative access or "
        "confirmed exploitability. Runtime role overrides, explicit denies, SCPs, "
        "permissions boundaries, session policies and complete network reachability "
        "are not evaluated."
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PUBLIC_EXPOSURE,
    cypher=f"""
        // Follow actual IP target registrations to a running task and its task role.
        MATCH path_workload = (aws:AWSAccount {{id: $provider_uid}})-[:RESOURCE]->(lb:AWSLoadBalancerV2 {{scheme: 'internet-facing', exposed_internet: true}})
            -[exposure:EXPOSE]->(ip:EC2PrivateIp)<-[:PRIVATE_IP_ADDRESS]-(eni:NetworkInterface)
            <-[:NETWORK_INTERFACE]-(task:ECSTask {{last_status: 'RUNNING'}})
            -[:HAS_TASK_DEFINITION]->(definition:ECSTaskDefinition {{network_mode: 'awsvpc'}})
            -[:HAS_TASK_ROLE]->(role:AWSRole)
        WHERE lb.type IN ['application', 'network']
          AND task.region = lb.region AND eni.region = lb.region AND definition.region = lb.region
          AND task.task_definition_arn = definition.arn AND definition.task_role_arn = role.arn

        // Confirm the target group's service registration rather than relying on a shared IP.
        MATCH path_service = (lb)-[:ELBV2_TARGET_GROUP]->(tg:ELBV2TargetGroup {{target_type: 'ip'}})-[registration:TARGETS]->(service:ECSService)
        WHERE exposure.target_group_arn = tg.arn AND tg.region = lb.region AND service.region = lb.region
          AND task.service_name = service.name AND task.cluster_arn = service.cluster_arn

        // Scope the IP to its VPC, avoiding identical private IPs in different VPCs.
        MATCH path_subnet = (eni)-[:PART_OF_SUBNET]->(subnet:EC2Subnet)
        WHERE subnet.vpc_id = tg.vpc_id AND subnet.region = lb.region

        // Only report the named, running container registered by the ECS service.
        MATCH path_container = (task)<-[:WORKLOAD_PARENT]-(container:ECSContainer {{last_status: 'RUNNING'}})
        WHERE container.name = registration.container_name AND container.region = lb.region

        // All account-owned evidence must belong to the selected AWS account.
        MATCH (aws)-[:RESOURCE]->(eni), (aws)-[:RESOURCE]->(subnet),
              (aws)-[:RESOURCE]->(task), (aws)-[:RESOURCE]->(definition),
              (aws)-[:RESOURCE]->(role), (aws)-[:RESOURCE]->(tg),
              (aws)-[:RESOURCE]->(service), (aws)-[:RESOURCE]->(container)
        WITH DISTINCT path_workload, path_service, path_subnet, path_container, lb, role

        // Require both wildcards on the same unconditional Allow statement.
        MATCH path_policy = (role)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        WHERE stmt.condition IS NULL
        // Action and resource arrays are normalized into child nodes.
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE act.value = '*'
        // A wildcard action alone is insufficient.
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'

        // Require Prowler's Internet exposure relationship for this load balancer.
        MATCH (internet:Internet)-[can_access:CAN_ACCESS]->(lb)

        WITH collect(DISTINCT path_workload) AS workloads, collect(DISTINCT path_service) AS services,
             collect(DISTINCT path_subnet) AS subnets, collect(DISTINCT path_container) AS containers,
             collect(DISTINCT path_policy) AS policies, head(collect(internet)) AS internet,
             collect(DISTINCT can_access) AS can_access
        WITH workloads + services + subnets + containers + policies AS paths, internet, can_access
        UNWIND paths AS p
        UNWIND nodes(p) AS n
        WITH paths, internet, can_access, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        // Overlay existing failed Prowler findings on matching graph resources.
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr, internet, can_access
    """,
    parameters=[],
)

AWS_EKS_PUBLIC_CLUSTER_ADMIN = AttackPathsQueryDefinition(
    id="aws-eks-public-cluster-admin",
    name="Admins of Public EKS Clusters",
    short_description="Find IAM users with active access keys.",
    description=(
        "Shows the unrestricted public endpoint, the same-account IAM user and the "
        "STANDARD access entry granting AmazonEKSClusterAdminPolicy at cluster scope. "
        "The user has an active access key. Review the endpoint CIDRs, access entry "
        "and key status. This path describes configuration only and does not imply "
        "that credentials have been compromised or used."
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PUBLIC_EXPOSURE,
    cypher=f"""
        // Public endpoints can still restrict clients to trusted networks.
        MATCH path = (aws:AWSAccount {{id: $provider_uid}})--(cluster:EKSCluster)-[:HAS_ACCESS_ENTRY]->(entry:EKSAccessEntry {{type: 'STANDARD'}})-[:PRINCIPAL]->(user:AWSUser)
        WHERE cluster.status = 'ACTIVE' AND cluster.endpoint_public_access = true
          AND entry.authentication_mode IN ['API', 'API_AND_CONFIG_MAP']
          AND (entry.unrestricted_ipv4_cidr = '0.0.0.0/0' OR entry.unrestricted_ipv6_cidr = '::/0')

        // Scope belongs to the association, not to the shared managed policy.
        MATCH policy_path = (entry)-[:ASSOCIATED_POLICY {{scope: 'cluster'}}]->(:EKSAccessPolicy {{name: 'AmazonEKSClusterAdminPolicy'}})
        // Check key ownership without returning key identifiers to the graph viewer.
        MATCH (user)<-[:OWNED_BY]-(:AccountAccessKey {{status: 'Active'}})
        // Require the Internet edge for this cluster.
        MATCH (internet:Internet)-[can_access:CAN_ACCESS]->(cluster)

        WITH collect(DISTINCT path) + collect(DISTINCT policy_path) AS paths,
             head(collect(internet)) AS internet, collect(DISTINCT can_access) AS can_access
        UNWIND paths AS p
        UNWIND nodes(p) AS n
        WITH paths, internet, can_access, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr, internet, can_access
    """,
    parameters=[],
)

AWS_PUBLIC_IP_RESOURCE_LOOKUP = AttackPathsQueryDefinition(
    id="aws-public-ip-resource-lookup",
    name="Resource Lookup by Public IP",
    short_description="Find the AWS resource associated with a given public IP address.",
    description="Given a public IP address, find the related AWS resource and its adjacent node within the selected account.",
    provider="aws",
    outcome=AttackPathsQueryOutcome.PUBLIC_EXPOSURE,
    cypher=f"""
        MATCH path = (aws:AWSAccount {{id: $provider_uid}})-[r]-(x)-[q]-(y)
        WHERE (x:EC2PrivateIp AND x.public_ip = $ip)
           OR (x:EC2Instance AND x.publicipaddress = $ip)
           OR (x:NetworkInterface AND x.public_ip = $ip)
           OR (x:ElasticIPAddress AND x.public_ip = $ip)

        OPTIONAL MATCH (internet:Internet)-[can_access:CAN_ACCESS]->(x)

        WITH collect(path) AS paths, head(collect(internet)) AS internet, collect(can_access) AS can_access
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, internet, can_access, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr, internet, can_access
    """,
    parameters=[
        AttackPathsQueryParameterDefinition(
            name="ip",
            label="IP address",
            description="Public IP address, e.g. 192.0.2.0.",
            placeholder="192.0.2.0",
        ),
    ],
)

# Privilege Escalation Queries (based on pathfinding.cloud research)
# https://github.com/DataDog/pathfinding.cloud

# APPRUNNER-001
AWS_APPRUNNER_PRIVESC_PASSROLE_CREATE_SERVICE = AttackPathsQueryDefinition(
    id="aws-apprunner-privesc-passrole-create-service",
    name="App Runner Service Creation with Privileged Role (APPRUNNER-001)",
    short_description="Create an App Runner service with a privileged IAM role to gain its permissions.",
    description="Detect principals who can pass IAM roles and create App Runner services. This allows creating a service with a privileged role attached, gaining that role's permissions via StartCommand execution, a container web shell, or a malicious apprunner.yaml configuration.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - APPRUNNER-001 - iam:PassRole + apprunner:CreateService",
        link="https://pathfinding.cloud/paths/apprunner-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find apprunner:CreateService permission
        MATCH (principal)-[:POLICY]->(apprunner_policy:AWSPolicy)-[:STATEMENT]->(stmt_apprunner:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_apprunner)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['apprunner:*', 'apprunner:createservice']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust App Runner tasks service (can be passed to App Runner)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'tasks.apprunner.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# APPRUNNER-002
AWS_APPRUNNER_PRIVESC_UPDATE_SERVICE = AttackPathsQueryDefinition(
    id="aws-apprunner-privesc-update-service",
    name="App Runner Service Update for Role Access (APPRUNNER-002)",
    short_description="Update an existing App Runner service to leverage its already-attached privileged role.",
    description="Detect principals who can update existing App Runner services. This allows modifying a service's configuration to execute arbitrary code with the service's already-attached IAM role, without requiring iam:PassRole. Exploitation methods include injecting a malicious StartCommand, updating to a container image with a web shell, or pointing to a repository with a malicious apprunner.yaml file.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - APPRUNNER-002 - apprunner:UpdateService",
        link="https://pathfinding.cloud/paths/apprunner-002",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with apprunner:UpdateService permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(update_policy:AWSPolicy)-[:STATEMENT]->(stmt_update:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_update)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['apprunner:*', 'apprunner:updateservice']
            OR act.value = '*'
        WITH aws, collect(DISTINCT path_principal) AS principal_paths

        // Find existing App Runner services with roles attached (potential targets)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'tasks.apprunner.amazonaws.com'}})

        WITH principal_paths, collect(DISTINCT path_target) AS target_paths
        WITH principal_paths + target_paths AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# BATCH-001
AWS_BATCH_PRIVESC_PASSROLE_SUBMIT_JOB = AttackPathsQueryDefinition(
    id="aws-batch-privesc-passrole-submit-job",
    name="AWS Batch Job Submission with Privileged Role (BATCH-001)",
    short_description="Register and submit an AWS Batch job that runs with a privileged job-role to gain that role's permissions.",
    description="Detect principals who can pass IAM roles, register AWS Batch job definitions, and submit jobs. This lets an actor register a job definition referencing a privileged job role and submit it, executing arbitrary commands as that role.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - BATCH-001 - iam:PassRole + batch:RegisterJobDefinition + batch:SubmitJob",
        link="https://pathfinding.cloud/paths/batch-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find batch:registerjobdefinition permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['batch:*', 'batch:registerjobdefinition']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find batch:submitjob permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['batch:*', 'batch:submitjob']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Pre-aggregate the PassRole statement resources (see docs: Avoiding Cartesian Products)
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, principal, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, principal, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Target Batch job role that trusts the ecs-tasks.amazonaws.com service and can be passed
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'ecs-tasks.amazonaws.com'}})
        WITH path_principal, path_target, res_values, res_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE res_wildcard
            OR size([rv IN res_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# BATCH-002
AWS_BATCH_PRIVESC_SUBMIT_EXISTING_JOB = AttackPathsQueryDefinition(
    id="aws-batch-privesc-submit-existing-job",
    name="AWS Batch Existing Job Definition Submission (BATCH-002)",
    short_description="Submit an existing AWS Batch job definition bound to a privileged job role to run commands as that role.",
    description="Detect principals who can submit AWS Batch jobs. Using an existing job definition that references a privileged job role, an actor can submit a job and execute commands as that role without iam:PassRole. The graph does not model which job definition is bound to which role, so this lists every role trusting the ecs-tasks.amazonaws.com service; each result needs manual review to confirm an existing job definition actually uses the role.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - BATCH-002 - batch:SubmitJob",
        link="https://pathfinding.cloud/paths/batch-002",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with batch:submitjob permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['batch:*', 'batch:submitjob']
            OR act.value = '*'
        WITH DISTINCT aws, principal, path_principal

        // Target Batch job role attached to the existing job definition, trusting the ecs-tasks.amazonaws.com service
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'ecs-tasks.amazonaws.com'}})

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# BEDROCK-001
AWS_BEDROCK_PRIVESC_PASSROLE_CODE_INTERPRETER = AttackPathsQueryDefinition(
    id="aws-bedrock-privesc-passrole-code-interpreter",
    name="Bedrock Code Interpreter with Privileged Role (BEDROCK-001)",
    short_description="Create a Bedrock AgentCore Code Interpreter with a privileged role attached.",
    description="Detect principals who can pass IAM roles and create Bedrock AgentCore Code Interpreters. This allows creating a code interpreter with a privileged role attached, gaining that role's permissions.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - BEDROCK-001 - iam:PassRole + bedrock-agentcore:CreateCodeInterpreter + bedrock-agentcore:StartCodeInterpreterSession + bedrock-agentcore:InvokeCodeInterpreter",
        link="https://pathfinding.cloud/paths/bedrock-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find bedrock-agentcore:CreateCodeInterpreter permission
        MATCH (principal)-[:POLICY]->(bedrock_policy:AWSPolicy)-[:STATEMENT]->(stmt_bedrock:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_bedrock)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['bedrock-agentcore:*', 'bedrock-agentcore:createcodeinterpreter']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find bedrock-agentcore:StartCodeInterpreterSession permission
        MATCH (principal)-[:POLICY]->(session_policy:AWSPolicy)-[:STATEMENT]->(stmt_session:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_session)-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['bedrock-agentcore:*', 'bedrock-agentcore:startcodeinterpretersession']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find bedrock-agentcore:InvokeCodeInterpreter permission
        MATCH (principal)-[:POLICY]->(invoke_policy:AWSPolicy)-[:STATEMENT]->(stmt_invoke:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_invoke)-[:HAS_ACTION]->(act4:AWSPolicyStatementActionItem)
        WHERE toLower(act4.value) IN ['bedrock-agentcore:*', 'bedrock-agentcore:invokecodeinterpreter']
            OR act4.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust the Bedrock AgentCore service (can be passed to a code interpreter)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'bedrock-agentcore.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# BEDROCK-002
AWS_BEDROCK_PRIVESC_INVOKE_CODE_INTERPRETER = AttackPathsQueryDefinition(
    id="aws-bedrock-privesc-invoke-code-interpreter",
    name="Bedrock Code Interpreter Session Hijacking (BEDROCK-002)",
    short_description="Start a session on an existing Bedrock code interpreter to exfiltrate its privileged role credentials.",
    description="Detect principals who can start sessions and invoke code on existing Bedrock AgentCore code interpreters. This allows executing arbitrary Python code within an interpreter that has a privileged role attached, gaining that role's credentials via the MicroVM Metadata Service without requiring iam:PassRole.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - BEDROCK-002 - bedrock-agentcore:StartCodeInterpreterSession + bedrock-agentcore:InvokeCodeInterpreter",
        link="https://pathfinding.cloud/paths/bedrock-002",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with bedrock-agentcore:StartCodeInterpreterSession permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(session_policy:AWSPolicy)-[:STATEMENT]->(stmt_session:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_session)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['bedrock-agentcore:*', 'bedrock-agentcore:startcodeinterpretersession']
            OR act.value = '*'
        WITH DISTINCT aws, principal, path_principal

        // Find bedrock-agentcore:InvokeCodeInterpreter permission
        MATCH (principal)-[:POLICY]->(invoke_policy:AWSPolicy)-[:STATEMENT]->(stmt_invoke:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_invoke)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['bedrock-agentcore:*', 'bedrock-agentcore:invokecodeinterpreter']
            OR act2.value = '*'
        WITH aws, collect(DISTINCT path_principal) AS principal_paths

        // Find roles that trust the Bedrock AgentCore service (already attached to existing code interpreters)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'bedrock-agentcore.amazonaws.com'}})

        WITH principal_paths, collect(DISTINCT path_target) AS target_paths
        WITH principal_paths + target_paths AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# BRAKET-001
AWS_BRAKET_PRIVESC_PASSROLE_CREATE_JOB = AttackPathsQueryDefinition(
    id="aws-braket-privesc-passrole-create-job",
    name="Amazon Braket Job Creation with Privileged Role (BRAKET-001)",
    short_description="Create an Amazon Braket hybrid job with a privileged execution role to run arbitrary code as that role.",
    description="Detect principals who can pass IAM roles and create Amazon Braket jobs. A Braket job runs a container with an attached execution role, so an actor can execute arbitrary code and obtain that role's credentials.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - BRAKET-001 - iam:PassRole + braket:CreateJob",
        link="https://pathfinding.cloud/paths/braket-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find braket:createjob permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['braket:*', 'braket:createjob']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Pre-aggregate the PassRole statement resources (see docs: Avoiding Cartesian Products)
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, principal, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, principal, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Target role that trusts the braket.amazonaws.com service and can be passed
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'braket.amazonaws.com'}})
        WITH path_principal, path_target, res_values, res_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE res_wildcard
            OR size([rv IN res_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# CLOUDFORMATION-001
AWS_CLOUDFORMATION_PRIVESC_PASSROLE_CREATE_STACK = AttackPathsQueryDefinition(
    id="aws-cloudformation-privesc-passrole-create-stack",
    name="CloudFormation Stack Creation with Privileged Role (CLOUDFORMATION-001)",
    short_description="Create a CloudFormation stack with a privileged role to provision arbitrary AWS resources.",
    description="Detect principals who can pass IAM roles and create CloudFormation stacks. This allows launching a stack with a malicious template that executes with the passed role's permissions, enabling creation of resources like IAM users, Lambda functions, or EC2 instances controlled by the attacker.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - CLOUDFORMATION-001 - iam:PassRole + cloudformation:CreateStack",
        link="https://pathfinding.cloud/paths/cloudformation-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find cloudformation:CreateStack permission
        MATCH (principal)-[:POLICY]->(cfn_policy:AWSPolicy)-[:STATEMENT]->(stmt_cfn:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_cfn)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['cloudformation:*', 'cloudformation:createstack']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust CloudFormation service (can be passed to CloudFormation)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'cloudformation.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# CLOUDFORMATION-002
AWS_CLOUDFORMATION_PRIVESC_UPDATE_STACK = AttackPathsQueryDefinition(
    id="aws-cloudformation-privesc-update-stack",
    name="CloudFormation Stack Update for Role Access (CLOUDFORMATION-002)",
    short_description="Update an existing CloudFormation stack to leverage its already-attached privileged service role.",
    description="Detect principals who can update existing CloudFormation stacks. This allows modifying a stack's template to add new resources (such as IAM roles with admin access) that are created with the stack's already-attached service role permissions, without requiring iam:PassRole.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - CLOUDFORMATION-002 - cloudformation:UpdateStack",
        link="https://pathfinding.cloud/paths/cloudformation-002",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with cloudformation:UpdateStack permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(update_policy:AWSPolicy)-[:STATEMENT]->(stmt_update:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_update)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['cloudformation:*', 'cloudformation:updatestack']
            OR act.value = '*'
        WITH aws, collect(DISTINCT path_principal) AS principal_paths

        // Find roles that trust CloudFormation service (already attached to existing stacks)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'cloudformation.amazonaws.com'}})

        WITH principal_paths, collect(DISTINCT path_target) AS target_paths
        WITH principal_paths + target_paths AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# CLOUDFORMATION-003
AWS_CLOUDFORMATION_PRIVESC_PASSROLE_CREATE_STACKSET = AttackPathsQueryDefinition(
    id="aws-cloudformation-privesc-passrole-create-stackset",
    name="CloudFormation StackSet Creation with Privileged Role (CLOUDFORMATION-003)",
    short_description="Create a CloudFormation StackSet with a privileged execution role to provision arbitrary resources across accounts.",
    description="Detect principals who can pass IAM roles, create CloudFormation StackSets, and deploy stack instances. This allows creating a StackSet with a malicious template and a privileged execution role, then deploying instances that create resources (such as IAM roles with admin access) using that role's permissions.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - CLOUDFORMATION-003 - iam:PassRole + cloudformation:CreateStackSet + cloudformation:CreateStackInstances",
        link="https://pathfinding.cloud/paths/cloudformation-003",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find cloudformation:CreateStackSet permission
        MATCH (principal)-[:POLICY]->(cfn_policy:AWSPolicy)-[:STATEMENT]->(stmt_cfn:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_cfn)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['cloudformation:*', 'cloudformation:createstackset']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find cloudformation:CreateStackInstances permission
        MATCH (principal)-[:POLICY]->(cfn_instances_policy:AWSPolicy)-[:STATEMENT]->(stmt_cfn_instances:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_cfn_instances)-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['cloudformation:*', 'cloudformation:createstackinstances']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust CloudFormation service (can be passed as execution role)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'cloudformation.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# CLOUDFORMATION-004
AWS_CLOUDFORMATION_PRIVESC_PASSROLE_UPDATE_STACKSET = AttackPathsQueryDefinition(
    id="aws-cloudformation-privesc-passrole-update-stackset",
    name="CloudFormation StackSet Update with Privileged Role (CLOUDFORMATION-004)",
    short_description="Update an existing CloudFormation StackSet to inject malicious resources using a privileged execution role.",
    description="Detect principals who can pass IAM roles and update CloudFormation StackSets. This allows modifying an existing StackSet's template to add resources (such as IAM roles with admin access) that are provisioned by the StackSet's privileged execution role across target accounts.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - CLOUDFORMATION-004 - iam:PassRole + cloudformation:UpdateStackSet",
        link="https://pathfinding.cloud/paths/cloudformation-004",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find cloudformation:UpdateStackSet permission
        MATCH (principal)-[:POLICY]->(cfn_policy:AWSPolicy)-[:STATEMENT]->(stmt_cfn:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_cfn)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['cloudformation:*', 'cloudformation:updatestackset']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust CloudFormation service (can be passed as execution role)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'cloudformation.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# CLOUDFORMATION-005
AWS_CLOUDFORMATION_PRIVESC_CHANGESET = AttackPathsQueryDefinition(
    id="aws-cloudformation-privesc-changeset",
    name="CloudFormation Change Set Privilege Escalation (CLOUDFORMATION-005)",
    short_description="Create and execute a change set on an existing stack to leverage its privileged service role.",
    description="Detect principals who can create and execute CloudFormation change sets. This allows modifying an existing stack's template through a staged change set, inheriting the stack's already-attached service role permissions to provision arbitrary resources without requiring iam:PassRole.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - CLOUDFORMATION-005 - cloudformation:CreateChangeSet + cloudformation:ExecuteChangeSet",
        link="https://pathfinding.cloud/paths/cloudformation-005",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with cloudformation:CreateChangeSet permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(create_policy:AWSPolicy)-[:STATEMENT]->(stmt_create:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_create)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['cloudformation:*', 'cloudformation:createchangeset']
            OR act.value = '*'
        WITH DISTINCT aws, principal, path_principal

        // Find cloudformation:ExecuteChangeSet permission
        MATCH (principal)-[:POLICY]->(exec_policy:AWSPolicy)-[:STATEMENT]->(stmt_exec:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_exec)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['cloudformation:*', 'cloudformation:executechangeset']
            OR act2.value = '*'
        WITH aws, collect(DISTINCT path_principal) AS principal_paths

        // Find roles that trust CloudFormation service (already attached to existing stacks)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'cloudformation.amazonaws.com'}})

        WITH principal_paths, collect(DISTINCT path_target) AS target_paths
        WITH principal_paths + target_paths AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# CODEBUILD-001
AWS_CODEBUILD_PRIVESC_PASSROLE_CREATE_PROJECT = AttackPathsQueryDefinition(
    id="aws-codebuild-privesc-passrole-create-project",
    name="CodeBuild Project Creation with Privileged Role (CODEBUILD-001)",
    short_description="Create a CodeBuild project with a privileged role to execute arbitrary code via a malicious buildspec.",
    description="Detect principals who can pass IAM roles, create CodeBuild projects, and start builds. This allows creating a project with a privileged role attached and executing arbitrary code through a malicious buildspec, gaining that role's permissions.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - CODEBUILD-001 - iam:PassRole + codebuild:CreateProject + codebuild:StartBuild",
        link="https://pathfinding.cloud/paths/codebuild-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find codebuild:CreateProject permission
        MATCH (principal)-[:POLICY]->(create_policy:AWSPolicy)-[:STATEMENT]->(stmt_create:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_create)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['codebuild:*', 'codebuild:createproject']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find codebuild:StartBuild permission
        MATCH (principal)-[:POLICY]->(build_policy:AWSPolicy)-[:STATEMENT]->(stmt_build:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_build)-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['codebuild:*', 'codebuild:startbuild']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust CodeBuild service (can be passed to CodeBuild)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'codebuild.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# CODEBUILD-002
AWS_CODEBUILD_PRIVESC_START_BUILD = AttackPathsQueryDefinition(
    id="aws-codebuild-privesc-start-build",
    name="CodeBuild Buildspec Override for Role Access (CODEBUILD-002)",
    short_description="Start a build on an existing CodeBuild project with a buildspec override to execute code with its privileged role.",
    description="Detect principals who can start builds on existing CodeBuild projects. This allows overriding the buildspec with malicious commands that execute with the project's already-attached service role permissions, without requiring iam:PassRole or codebuild:CreateProject.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - CODEBUILD-002 - codebuild:StartBuild",
        link="https://pathfinding.cloud/paths/codebuild-002",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with codebuild:StartBuild permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(build_policy:AWSPolicy)-[:STATEMENT]->(stmt_build:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_build)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['codebuild:*', 'codebuild:startbuild']
            OR act.value = '*'
        WITH aws, collect(DISTINCT path_principal) AS principal_paths

        // Find roles that trust CodeBuild service (already attached to existing projects)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'codebuild.amazonaws.com'}})

        WITH principal_paths, collect(DISTINCT path_target) AS target_paths
        WITH principal_paths + target_paths AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# CODEBUILD-003
AWS_CODEBUILD_PRIVESC_START_BUILD_BATCH = AttackPathsQueryDefinition(
    id="aws-codebuild-privesc-start-build-batch",
    name="CodeBuild Batch Buildspec Override for Role Access (CODEBUILD-003)",
    short_description="Start a batch build on an existing CodeBuild project with a buildspec override to execute code with its privileged role.",
    description="Detect principals who can start batch builds on existing CodeBuild projects. This allows overriding the buildspec with malicious commands that execute with the project's already-attached service role permissions, without requiring iam:PassRole or codebuild:CreateProject.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - CODEBUILD-003 - codebuild:StartBuildBatch",
        link="https://pathfinding.cloud/paths/codebuild-003",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with codebuild:StartBuildBatch permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(build_policy:AWSPolicy)-[:STATEMENT]->(stmt_build:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_build)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['codebuild:*', 'codebuild:startbuildbatch']
            OR act.value = '*'
        WITH aws, collect(DISTINCT path_principal) AS principal_paths

        // Find roles that trust CodeBuild service (already attached to existing projects)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'codebuild.amazonaws.com'}})

        WITH principal_paths, collect(DISTINCT path_target) AS target_paths
        WITH principal_paths + target_paths AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# CODEBUILD-004
AWS_CODEBUILD_PRIVESC_PASSROLE_CREATE_PROJECT_BATCH = AttackPathsQueryDefinition(
    id="aws-codebuild-privesc-passrole-create-project-batch",
    name="CodeBuild Batch Project Creation with Privileged Role (CODEBUILD-004)",
    short_description="Create a CodeBuild project configured for batch builds with a privileged role to execute arbitrary code via a malicious buildspec.",
    description="Detect principals who can pass IAM roles, create CodeBuild projects, and start batch builds. This allows creating a project with a privileged role attached and executing arbitrary code through a malicious batch buildspec, gaining that role's permissions.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - CODEBUILD-004 - iam:PassRole + codebuild:CreateProject + codebuild:StartBuildBatch",
        link="https://pathfinding.cloud/paths/codebuild-004",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find codebuild:CreateProject permission
        MATCH (principal)-[:POLICY]->(create_policy:AWSPolicy)-[:STATEMENT]->(stmt_create:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_create)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['codebuild:*', 'codebuild:createproject']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find codebuild:StartBuildBatch permission
        MATCH (principal)-[:POLICY]->(batch_policy:AWSPolicy)-[:STATEMENT]->(stmt_batch:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_batch)-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['codebuild:*', 'codebuild:startbuildbatch']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust CodeBuild service (can be passed to CodeBuild)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'codebuild.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# CODEDEPLOY-001
AWS_CODEDEPLOY_PRIVESC_CREATE_DEPLOYMENT = AttackPathsQueryDefinition(
    id="aws-codedeploy-privesc-create-deployment",
    name="CodeDeploy Deployment with Existing Instance Role (CODEDEPLOY-001)",
    short_description="Create a CodeDeploy deployment on an existing application to run lifecycle hooks with the target instances' privileged EC2 role.",
    description="Detect principals who can create CodeDeploy deployments. Using an existing application and deployment group bound to EC2 instances with a privileged instance-profile role, an actor can deploy a revision whose lifecycle hooks run on those instances as that role. The graph does not model which deployment group targets which instances, so this lists every role trusting the ec2.amazonaws.com service; each result needs manual review to confirm an existing application/deployment group actually uses the role.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - CODEDEPLOY-001 - codedeploy:CreateDeployment + codedeploy:RegisterApplicationRevision",
        link="https://pathfinding.cloud/paths/codedeploy-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with codedeploy:createdeployment permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['codedeploy:*', 'codedeploy:createdeployment']
            OR act.value = '*'
        WITH DISTINCT aws, principal, path_principal

        // Find codedeploy:registerapplicationrevision permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['codedeploy:*', 'codedeploy:registerapplicationrevision']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, path_principal

        // Find codedeploy:getdeploymentconfig permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['codedeploy:*', 'codedeploy:getdeploymentconfig']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, path_principal

        // Target EC2 instance role whose credentials the lifecycle hooks run with, trusting the ec2.amazonaws.com service
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'ec2.amazonaws.com'}})

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# COGNITOIDENTITY-001
AWS_COGNITO_PRIVESC_PASSROLE_SET_IDENTITY_POOL_ROLES = AttackPathsQueryDefinition(
    id="aws-cognito-privesc-passrole-set-identity-pool-roles",
    name="Cognito Identity Pool Role Assignment with Privileged Role (COGNITOIDENTITY-001)",
    short_description="Attach a privileged role to a Cognito identity pool and assume it through federated identity to gain its permissions.",
    description="Detect principals who can pass IAM roles and set Cognito identity pool roles. An actor can point an identity pool at a privileged role and then obtain credentials for it through the identity pool's federated web-identity trust.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - COGNITOIDENTITY-001 - iam:PassRole + cognito-identity:SetIdentityPoolRoles",
        link="https://pathfinding.cloud/paths/cognitoidentity-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find cognito-identity:setidentitypoolroles permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['cognito-identity:*', 'cognito-identity:setidentitypoolroles']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Pre-aggregate the PassRole statement resources (see docs: Avoiding Cartesian Products)
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, principal, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, principal, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Target role that trusts the cognito-identity.amazonaws.com service and can be passed
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'cognito-identity.amazonaws.com'}})
        WITH path_principal, path_target, res_values, res_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE res_wildcard
            OR size([rv IN res_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# DATAPIPELINE-001
AWS_DATAPIPELINE_PRIVESC_PASSROLE_CREATE_PIPELINE = AttackPathsQueryDefinition(
    id="aws-datapipeline-privesc-passrole-create-pipeline",
    name="Data Pipeline Creation with Privileged Role (DATAPIPELINE-001)",
    short_description="Create a Data Pipeline with a privileged role to execute arbitrary commands on provisioned infrastructure.",
    description="Detect principals who can pass IAM roles, create Data Pipelines, define pipeline objects, and activate them. This allows creating a pipeline with a privileged role attached and executing arbitrary commands on the provisioned EC2 instances or EMR clusters, gaining that role's permissions.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - DATAPIPELINE-001 - iam:PassRole + datapipeline:CreatePipeline + datapipeline:PutPipelineDefinition + datapipeline:ActivatePipeline",
        link="https://pathfinding.cloud/paths/datapipeline-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find datapipeline:CreatePipeline permission
        MATCH (principal)-[:POLICY]->(create_policy:AWSPolicy)-[:STATEMENT]->(stmt_create:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_create)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['datapipeline:*', 'datapipeline:createpipeline']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find datapipeline:PutPipelineDefinition permission
        MATCH (principal)-[:POLICY]->(put_policy:AWSPolicy)-[:STATEMENT]->(stmt_put:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_put)-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['datapipeline:*', 'datapipeline:putpipelinedefinition']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find datapipeline:ActivatePipeline permission
        MATCH (principal)-[:POLICY]->(activate_policy:AWSPolicy)-[:STATEMENT]->(stmt_activate:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_activate)-[:HAS_ACTION]->(act4:AWSPolicyStatementActionItem)
        WHERE toLower(act4.value) IN ['datapipeline:*', 'datapipeline:activatepipeline']
            OR act4.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust Data Pipeline or EMR service (can be passed to DataPipeline)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(trusted_principal:AWSPrincipal)
        WHERE trusted_principal.arn IN ['datapipeline.amazonaws.com', 'elasticmapreduce.amazonaws.com']
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# EC2-001
AWS_EC2_PRIVESC_PASSROLE_IAM = AttackPathsQueryDefinition(
    id="aws-ec2-privesc-passrole-iam",
    name="EC2 Instance Launch with Privileged Role (EC2-001)",
    short_description="Launch EC2 instances with privileged IAM roles to gain their permissions via IMDS.",
    description="Detect principals who can launch EC2 instances with privileged IAM roles attached. This allows gaining the permissions of the passed role by accessing the EC2 instance metadata service.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - EC2-001 - iam:PassRole + ec2:RunInstances",
        link="https://pathfinding.cloud/paths/ec2-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find ec2:RunInstances permission
        MATCH (principal)-[:POLICY]->(ec2_policy:AWSPolicy)-[:STATEMENT]->(stmt_ec2:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_ec2)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['ec2:*', 'ec2:runinstances']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust EC2 service (can be passed to EC2)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'ec2.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# EC2-002
AWS_EC2_PRIVESC_MODIFY_INSTANCE_ATTRIBUTE = AttackPathsQueryDefinition(
    id="aws-ec2-privesc-modify-instance-attribute",
    name="EC2 Role Hijacking via UserData Injection (EC2-002)",
    short_description="Inject malicious scripts into EC2 instance userData to gain the attached role's permissions.",
    description="Detect principals who can modify EC2 instance userData, stop, and start instances. This allows injecting malicious scripts that execute on instance restart, gaining the permissions of the instance's attached IAM role.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - EC2-002 - ec2:ModifyInstanceAttribute + ec2:StopInstances + ec2:StartInstances",
        link="https://pathfinding.cloud/paths/ec2-002",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with ec2:ModifyInstanceAttribute permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(modify_policy:AWSPolicy)-[:STATEMENT]->(stmt_modify:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_modify)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['ec2:*', 'ec2:modifyinstanceattribute']
            OR act.value = '*'
        WITH DISTINCT aws, principal, path_principal

        // Find ec2:StopInstances permission (can be same or different policy)
        MATCH (principal)-[:POLICY]->(stop_policy:AWSPolicy)-[:STATEMENT]->(stmt_stop:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_stop)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['ec2:*', 'ec2:stopinstances']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, path_principal

        // Find ec2:StartInstances permission (can be same or different policy)
        MATCH (principal)-[:POLICY]->(start_policy:AWSPolicy)-[:STATEMENT]->(stmt_start:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_start)-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['ec2:*', 'ec2:startinstances']
            OR act3.value = '*'
        WITH aws, collect(DISTINCT path_principal) AS principal_paths

        // Find EC2 instances with instance profiles (potential targets)
        MATCH path_target = (aws)--(ec2:EC2Instance)-[:STS_ASSUMEROLE_ALLOW]->(target_role:AWSRole)

        WITH principal_paths, collect(DISTINCT path_target) AS target_paths
        WITH principal_paths + target_paths AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# EC2-003
AWS_EC2_PRIVESC_PASSROLE_SPOT_INSTANCES = AttackPathsQueryDefinition(
    id="aws-ec2-privesc-passrole-spot-instances",
    name="Spot Instance Launch with Privileged Role (EC2-003)",
    short_description="Launch EC2 Spot Instances with privileged IAM roles to gain their permissions via IMDS.",
    description="Detect principals who can pass IAM roles and request EC2 Spot Instances. This allows launching a spot instance with a privileged role attached, gaining that role's permissions via the instance metadata service.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - EC2-003 - iam:PassRole + ec2:RequestSpotInstances",
        link="https://pathfinding.cloud/paths/ec2-003",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find ec2:RequestSpotInstances permission
        MATCH (principal)-[:POLICY]->(spot_policy:AWSPolicy)-[:STATEMENT]->(stmt_spot:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_spot)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['ec2:*', 'ec2:requestspotinstances']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust EC2 service (can be passed to EC2 spot instances)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'ec2.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# EC2-004
AWS_EC2_PRIVESC_LAUNCH_TEMPLATE = AttackPathsQueryDefinition(
    id="aws-ec2-privesc-launch-template",
    name="Launch Template Poisoning for Role Access (EC2-004)",
    short_description="Inject malicious userData into launch templates that reference privileged roles, no PassRole needed.",
    description="Detect principals who can create new launch template versions and modify launch templates. This allows injecting malicious user data into existing templates that already reference privileged IAM roles, without requiring iam:PassRole permissions.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - EC2-004 - ec2:CreateLaunchTemplateVersion + ec2:ModifyLaunchTemplate",
        link="https://pathfinding.cloud/paths/ec2-004",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with ec2:CreateLaunchTemplateVersion permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(create_policy:AWSPolicy)-[:STATEMENT]->(stmt_create:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_create)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['ec2:*', 'ec2:createlaunchtemplateversion']
            OR act.value = '*'
        WITH DISTINCT aws, principal, path_principal

        // Find ec2:ModifyLaunchTemplate permission
        MATCH (principal)-[:POLICY]->(modify_policy:AWSPolicy)-[:STATEMENT]->(stmt_modify:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_modify)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['ec2:*', 'ec2:modifylaunchtemplate']
            OR act2.value = '*'
        WITH aws, collect(DISTINCT path_principal) AS principal_paths

        // Find launch templates in the account (potential targets)
        MATCH path_target = (aws)--(template:LaunchTemplate)

        WITH principal_paths, collect(DISTINCT path_target) AS target_paths
        WITH principal_paths + target_paths AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# EC2INSTANCECONNECT-003
AWS_EC2INSTANCECONNECT_PRIVESC_SEND_SSH_PUBLIC_KEY = AttackPathsQueryDefinition(
    id="aws-ec2instanceconnect-privesc-send-ssh-public-key",
    name="EC2 Instance Connect SSH Access for Role Credentials (EC2INSTANCECONNECT-003)",
    short_description="Push a temporary SSH key to an EC2 instance via Instance Connect to access its attached role credentials through IMDS.",
    description="Detect principals who can send SSH public keys via EC2 Instance Connect. This allows establishing an SSH session on a running EC2 instance and retrieving the attached IAM role's temporary credentials from the Instance Metadata Service (IMDS), gaining that role's permissions.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - EC2INSTANCECONNECT-003 - ec2-instance-connect:SendSSHPublicKey",
        link="https://pathfinding.cloud/paths/ec2instanceconnect-003",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with ec2-instance-connect:SendSSHPublicKey permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(connect_policy:AWSPolicy)-[:STATEMENT]->(stmt_connect:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_connect)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['ec2-instance-connect:*', 'ec2-instance-connect:sendsshpublickey']
            OR act.value = '*'
        WITH aws, collect(DISTINCT path_principal) AS principal_paths

        // Find EC2 instances with attached roles (targets for credential theft via IMDS)
        MATCH path_target = (aws)--(ec2:EC2Instance)-[:STS_ASSUMEROLE_ALLOW]->(target_role:AWSRole)

        WITH principal_paths, collect(DISTINCT path_target) AS target_paths
        WITH principal_paths + target_paths AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# ECS-001
AWS_ECS_PRIVESC_PASSROLE_CREATE_SERVICE = AttackPathsQueryDefinition(
    id="aws-ecs-privesc-passrole-create-service",
    name="ECS Service Creation with Privileged Role (ECS-001 - New Cluster)",
    short_description="Create an ECS cluster and service with a privileged Fargate task role to execute arbitrary code.",
    description="Detect principals who can pass IAM roles, create ECS clusters, register task definitions, and create services. This allows creating a Fargate task with a privileged role attached, gaining that role's permissions to execute arbitrary code via the container.",
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - ECS-001 - iam:PassRole + ecs:CreateCluster + ecs:RegisterTaskDefinition + ecs:CreateService",
        link="https://pathfinding.cloud/paths/ecs-001",
    ),
    cypher=f"""
        // Find principals with iam:PassRole permission (this IS path_principal)
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
           OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Gate: ecs:CreateCluster (existence only)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(a2:AWSPolicyStatementActionItem)
        WHERE toLower(a2.value) IN ['ecs:*', 'ecs:createcluster']
           OR a2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Gate: ecs:RegisterTaskDefinition (existence only)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(a3:AWSPolicyStatementActionItem)
        WHERE toLower(a3.value) IN ['ecs:*', 'ecs:registertaskdefinition']
           OR a3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Gate: ecs:CreateService (existence only)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(a4:AWSPolicyStatementActionItem)
        WHERE toLower(a4.value) IN ['ecs:*', 'ecs:createservice']
           OR a4.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Target: a role trusting ECS tasks that the passrole resource can target
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'ecs-tasks.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
           OR res.value CONTAINS target_role.name
           OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# ECS-002
AWS_ECS_PRIVESC_PASSROLE_RUN_TASK = AttackPathsQueryDefinition(
    id="aws-ecs-privesc-passrole-run-task",
    name="ECS Task Execution with Privileged Role (ECS-002 - New Cluster)",
    short_description="Create an ECS cluster and run a one-off Fargate task with a privileged role to execute arbitrary code.",
    description="Detect principals who can pass IAM roles, create ECS clusters, register task definitions, and run tasks. This allows creating a Fargate task with a privileged role attached, gaining that role's permissions to execute arbitrary code via the container. Unlike ecs:CreateService, ecs:RunTask executes the task once without creating a persistent service.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - ECS-002 - iam:PassRole + ecs:CreateCluster + ecs:RegisterTaskDefinition + ecs:RunTask",
        link="https://pathfinding.cloud/paths/ecs-002",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission (this IS path_principal)
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
           OR act.value = '*'

        // Collapse: one row per (passrole chain), independent of how many action items matched
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Gate: ecs:CreateCluster exists on the principal -> collapse back to one row
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(s2:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(a2:AWSPolicyStatementActionItem)
        WHERE toLower(a2.value) IN ['ecs:*', 'ecs:createcluster']
           OR a2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Gate: ecs:RegisterTaskDefinition exists on the principal
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(s3:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(a3:AWSPolicyStatementActionItem)
        WHERE toLower(a3.value) IN ['ecs:*', 'ecs:registertaskdefinition']
           OR a3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Gate: ecs:RunTask exists on the principal
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(s4:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(a4:AWSPolicyStatementActionItem)
        WHERE toLower(a4.value) IN ['ecs:*', 'ecs:runtask']
           OR a4.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Target: a role that trusts ECS tasks and that the passrole resource can target
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'ecs-tasks.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
           OR res.value CONTAINS target_role.name
           OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# ECS-003
AWS_ECS_PRIVESC_PASSROLE_CREATE_SERVICE_EXISTING_CLUSTER = AttackPathsQueryDefinition(
    id="aws-ecs-privesc-passrole-create-service-existing-cluster",
    name="ECS Service Creation with Privileged Role (ECS-003 - Existing Cluster)",
    short_description="Deploy a Fargate service with a privileged role on an existing ECS cluster.",
    description="Detect principals who can pass IAM roles, register ECS task definitions, and create services on existing clusters. Unlike ECS-001, this does not require ecs:CreateCluster since it targets clusters that already exist. The attacker registers a task definition with a privileged role and launches it as a Fargate service, gaining that role's permissions.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - ECS-003 - iam:PassRole + ecs:RegisterTaskDefinition + ecs:CreateService",
        link="https://pathfinding.cloud/paths/ecs-003",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission (this IS path_principal)
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
           OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Gate: ecs:RegisterTaskDefinition (existence only)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(a2:AWSPolicyStatementActionItem)
        WHERE toLower(a2.value) IN ['ecs:*', 'ecs:registertaskdefinition']
           OR a2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Gate: ecs:CreateService (existence only)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(a3:AWSPolicyStatementActionItem)
        WHERE toLower(a3.value) IN ['ecs:*', 'ecs:createservice']
           OR a3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Target: a role trusting ECS tasks that the passrole resource can target
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'ecs-tasks.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
           OR res.value CONTAINS target_role.name
           OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# ECS-004
AWS_ECS_PRIVESC_PASSROLE_RUN_TASK_EXISTING_CLUSTER = AttackPathsQueryDefinition(
    id="aws-ecs-privesc-passrole-run-task-existing-cluster",
    name="ECS Task Execution with Privileged Role (ECS-004 - Existing Cluster)",
    short_description="Run a one-off Fargate task with a privileged role on an existing ECS cluster.",
    description="Detect principals who can pass IAM roles, register ECS task definitions, and run tasks on existing clusters. Unlike ECS-002, this does not require ecs:CreateCluster since it targets clusters that already exist. The attacker registers a task definition with a privileged role and runs it as a one-off Fargate task, gaining that role's permissions.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - ECS-004 - iam:PassRole + ecs:RegisterTaskDefinition + ecs:RunTask",
        link="https://pathfinding.cloud/paths/ecs-004",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission (this IS path_principal)
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
           OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Gate: ecs:RegisterTaskDefinition (existence only)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(a2:AWSPolicyStatementActionItem)
        WHERE toLower(a2.value) IN ['ecs:*', 'ecs:registertaskdefinition']
           OR a2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Gate: ecs:RunTask (existence only)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(a3:AWSPolicyStatementActionItem)
        WHERE toLower(a3.value) IN ['ecs:*', 'ecs:runtask']
           OR a3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Target: a role trusting ECS tasks that the passrole resource can target
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'ecs-tasks.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
           OR res.value CONTAINS target_role.name
           OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# ECS-005
AWS_ECS_PRIVESC_PASSROLE_START_TASK_EXISTING_CLUSTER = AttackPathsQueryDefinition(
    id="aws-ecs-privesc-passrole-start-task-existing-cluster",
    name="ECS Task Start with Privileged Role on EC2 (ECS-005 - Existing Cluster)",
    short_description="Register a task definition with a privileged role and start it on an EC2 container instance to execute arbitrary code.",
    description="Detect principals who can pass IAM roles, register ECS task definitions, and start tasks on existing EC2 container instances. Unlike ecs:RunTask which works with both EC2 and Fargate, ecs:StartTask is specific to EC2 launch types and requires specifying an existing container instance ARN. The attacker registers a task definition with a privileged role and starts it on a container instance, gaining that role's permissions.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - ECS-005 - iam:PassRole + ecs:RegisterTaskDefinition + ecs:StartTask",
        link="https://pathfinding.cloud/paths/ecs-005",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission (this IS path_principal)
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
           OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Gate: ecs:RegisterTaskDefinition (existence only)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(a2:AWSPolicyStatementActionItem)
        WHERE toLower(a2.value) IN ['ecs:*', 'ecs:registertaskdefinition']
           OR a2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Gate: ecs:StartTask (existence only)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(a3:AWSPolicyStatementActionItem)
        WHERE toLower(a3.value) IN ['ecs:*', 'ecs:starttask']
           OR a3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Target: a role trusting ECS tasks that the passrole resource can target
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'ecs-tasks.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
           OR res.value CONTAINS target_role.name
           OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# ECS-006
AWS_ECS_PRIVESC_EXECUTE_COMMAND = AttackPathsQueryDefinition(
    id="aws-ecs-privesc-execute-command",
    name="ECS Exec Container Hijacking for Role Credentials (ECS-006)",
    short_description="Shell into a running ECS container via ECS Exec to steal the attached task role's credentials.",
    description="Detect principals who can execute commands in running ECS containers and describe tasks. This allows establishing an interactive shell session in a container where ECS Exec is enabled, then retrieving the task role's temporary credentials from the container metadata service, without requiring iam:PassRole.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - ECS-006 - ecs:ExecuteCommand + ecs:DescribeTasks",
        link="https://pathfinding.cloud/paths/ecs-006",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with ecs:ExecuteCommand permission (this IS path_principal)
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(exec_policy:AWSPolicy)-[:STATEMENT]->(stmt_exec:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_exec)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['ecs:*', 'ecs:executecommand']
           OR act.value = '*'
        WITH DISTINCT aws, principal, path_principal

        // Gate: ecs:DescribeTasks (existence only)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(a2:AWSPolicyStatementActionItem)
        WHERE toLower(a2.value) IN ['ecs:*', 'ecs:describetasks']
           OR a2.value = '*'
        WITH aws, collect(DISTINCT path_principal) AS principal_paths

        // Target: roles already attached to running tasks (trust ECS tasks service)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'ecs-tasks.amazonaws.com'}})

        WITH principal_paths, collect(DISTINCT path_target) AS target_paths
        WITH principal_paths + target_paths AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# ECS-009
AWS_ECS_PRIVESC_PASSROLE_START_EXISTING_TASK = AttackPathsQueryDefinition(
    id="aws-ecs-privesc-passrole-start-existing-task",
    name="ECS Existing Task Launch with Privileged Role (ECS-009)",
    short_description="Start an existing ECS task definition that has a privileged task role to run arbitrary commands as that role.",
    description="Detect principals who can pass IAM roles and start ECS tasks. Using an existing task definition bound to a privileged task role, an actor can start the task and gain that role's permissions without registering a new definition.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - ECS-009 - iam:PassRole + ecs:StartTask",
        link="https://pathfinding.cloud/paths/ecs-009",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find ecs:starttask permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['ecs:*', 'ecs:starttask']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Pre-aggregate the PassRole statement resources (see docs: Avoiding Cartesian Products)
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, principal, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, principal, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Target role that trusts the ecs-tasks.amazonaws.com service and can be passed
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'ecs-tasks.amazonaws.com'}})
        WITH path_principal, path_target, res_values, res_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE res_wildcard
            OR size([rv IN res_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# EMR-001
AWS_EMR_PRIVESC_PASSROLE_RUN_JOB_FLOW = AttackPathsQueryDefinition(
    id="aws-emr-privesc-passrole-run-job-flow",
    name="EMR Cluster Launch with Privileged Role (EMR-001)",
    short_description="Launch an EMR cluster with a privileged EC2 instance (JobFlow) role to execute steps that use that role's permissions.",
    description="Detect principals who can pass IAM roles and run EMR job flows. An actor can launch a cluster with a privileged EC2 instance (JobFlow) role and run steps that act with that role's permissions.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - EMR-001 - iam:PassRole + elasticmapreduce:RunJobFlow",
        link="https://pathfinding.cloud/paths/emr-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find elasticmapreduce:runjobflow permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['elasticmapreduce:*', 'elasticmapreduce:runjobflow']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Pre-aggregate the PassRole statement resources (see docs: Avoiding Cartesian Products)
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, principal, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, principal, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Target EC2 instance (JobFlow) role that trusts the ec2.amazonaws.com service and can be passed
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'ec2.amazonaws.com'}})
        WITH path_principal, path_target, res_values, res_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE res_wildcard
            OR size([rv IN res_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# EMRSERVERLESS-001
AWS_EMRSERVERLESS_PRIVESC_PASSROLE_START_JOB = AttackPathsQueryDefinition(
    id="aws-emrserverless-privesc-passrole-start-job",
    name="EMR Serverless Job Execution with Privileged Role (EMRSERVERLESS-001)",
    short_description="Create an EMR Serverless application and run a job with a privileged runtime role to gain its permissions.",
    description="Detect principals who can pass IAM roles, create EMR Serverless applications, and start job runs. An actor can run a job with a privileged runtime role and execute arbitrary code as that role.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - EMRSERVERLESS-001 - iam:PassRole + emr-serverless:CreateApplication + emr-serverless:StartJobRun",
        link="https://pathfinding.cloud/paths/emrserverless-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find emr-serverless:createapplication permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['emr-serverless:*', 'emr-serverless:createapplication']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find emr-serverless:startjobrun permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['emr-serverless:*', 'emr-serverless:startjobrun']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Pre-aggregate the PassRole statement resources (see docs: Avoiding Cartesian Products)
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, principal, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, principal, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Target role that trusts the emr-serverless.amazonaws.com service and can be passed
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'emr-serverless.amazonaws.com'}})
        WITH path_principal, path_target, res_values, res_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE res_wildcard
            OR size([rv IN res_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# GAMELIFT-001
AWS_GAMELIFT_PRIVESC_PASSROLE_CREATE_FLEET = AttackPathsQueryDefinition(
    id="aws-gamelift-privesc-passrole-create-fleet",
    name="GameLift Fleet Creation with Privileged Role (GAMELIFT-001)",
    short_description="Create a GameLift build and fleet with a privileged instance role to run arbitrary code as that role.",
    description="Detect principals who can pass IAM roles, upload a GameLift build, and create a fleet. The fleet instances run the build with an attached privileged role, allowing arbitrary code execution as that role.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - GAMELIFT-001 - iam:PassRole + gamelift:CreateBuild + gamelift:RequestUploadCredentials + gamelift:CreateFleet",
        link="https://pathfinding.cloud/paths/gamelift-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find gamelift:createbuild permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['gamelift:*', 'gamelift:createbuild']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find gamelift:createfleet permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['gamelift:*', 'gamelift:createfleet']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find gamelift:requestuploadcredentials permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act4:AWSPolicyStatementActionItem)
        WHERE toLower(act4.value) IN ['gamelift:*', 'gamelift:requestuploadcredentials']
            OR act4.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Pre-aggregate the PassRole statement resources (see docs: Avoiding Cartesian Products)
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, principal, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, principal, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Target role that trusts the gamelift.amazonaws.com service and can be passed
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'gamelift.amazonaws.com'}})
        WITH path_principal, path_target, res_values, res_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE res_wildcard
            OR size([rv IN res_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# GLUE-001
AWS_GLUE_PRIVESC_PASSROLE_DEV_ENDPOINT = AttackPathsQueryDefinition(
    id="aws-glue-privesc-passrole-dev-endpoint",
    name="Glue Dev Endpoint with Privileged Role (GLUE-001)",
    short_description="Create a Glue development endpoint with a privileged role attached to gain its permissions.",
    description="Detect principals who can pass IAM roles and create Glue development endpoints. This allows creating a dev endpoint with a privileged role attached, gaining that role's permissions.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - GLUE-001 - iam:PassRole + glue:CreateDevEndpoint",
        link="https://pathfinding.cloud/paths/glue-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find glue:CreateDevEndpoint permission
        MATCH (principal)-[:POLICY]->(glue_policy:AWSPolicy)-[:STATEMENT]->(stmt_glue:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_glue)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['glue:*', 'glue:createdevendpoint']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust Glue service (can be passed to Glue)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'glue.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# GLUE-002
AWS_GLUE_PRIVESC_UPDATE_DEV_ENDPOINT = AttackPathsQueryDefinition(
    id="aws-glue-privesc-update-dev-endpoint",
    name="Glue Dev Endpoint SSH Hijacking via Update (GLUE-002)",
    short_description="Update an existing Glue development endpoint to inject an SSH public key and access its attached role credentials.",
    description="Detect principals who can update Glue development endpoints. This allows adding an attacker-controlled SSH public key to an existing dev endpoint that already has a privileged role attached, then SSHing into it to steal the role's temporary credentials without requiring iam:PassRole.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - GLUE-002 - glue:UpdateDevEndpoint",
        link="https://pathfinding.cloud/paths/glue-002",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with glue:UpdateDevEndpoint permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['glue:*', 'glue:updatedevendpoint']
            OR act.value = '*'
        WITH aws, collect(DISTINCT path_principal) AS principal_paths

        // Find roles that trust Glue service (already attached to existing dev endpoints)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'glue.amazonaws.com'}})

        WITH principal_paths, collect(DISTINCT path_target) AS target_paths
        WITH principal_paths + target_paths AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# GLUE-003
AWS_GLUE_PRIVESC_PASSROLE_CREATE_JOB = AttackPathsQueryDefinition(
    id="aws-glue-privesc-passrole-create-job",
    name="Glue Job Creation with Privileged Role (GLUE-003)",
    short_description="Create a Glue job with a privileged role and start it to execute arbitrary code with that role's permissions.",
    description="Detect principals who can pass IAM roles, create Glue jobs, and start job runs. This allows creating a Python shell job with a privileged role attached and executing arbitrary code that modifies IAM permissions, a cost-effective alternative to Glue development endpoints.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - GLUE-003 - iam:PassRole + glue:CreateJob + glue:StartJobRun",
        link="https://pathfinding.cloud/paths/glue-003",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find glue:CreateJob permission
        MATCH (principal)-[:POLICY]->(createjob_policy:AWSPolicy)-[:STATEMENT]->(stmt_createjob:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_createjob)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['glue:*', 'glue:createjob']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find glue:StartJobRun permission
        MATCH (principal)-[:POLICY]->(startjob_policy:AWSPolicy)-[:STATEMENT]->(stmt_startjob:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_startjob)-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['glue:*', 'glue:startjobrun']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust Glue service (can be passed to Glue jobs)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'glue.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# GLUE-004
AWS_GLUE_PRIVESC_PASSROLE_CREATE_JOB_TRIGGER = AttackPathsQueryDefinition(
    id="aws-glue-privesc-passrole-create-job-trigger",
    name="Glue Job Creation with Scheduled Trigger and Privileged Role (GLUE-004)",
    short_description="Create a Glue job with a privileged role and a scheduled trigger to persistently execute arbitrary code.",
    description="Detect principals who can pass IAM roles, create Glue jobs, and create triggers with automatic activation. Unlike manual execution via StartJobRun, this creates a persistent attack by scheduling the job to run repeatedly, making it harder to detect and remediate.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - GLUE-004 - iam:PassRole + glue:CreateJob + glue:CreateTrigger",
        link="https://pathfinding.cloud/paths/glue-004",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find glue:CreateJob permission
        MATCH (principal)-[:POLICY]->(createjob_policy:AWSPolicy)-[:STATEMENT]->(stmt_createjob:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_createjob)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['glue:*', 'glue:createjob']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find glue:CreateTrigger permission
        MATCH (principal)-[:POLICY]->(trigger_policy:AWSPolicy)-[:STATEMENT]->(stmt_trigger:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_trigger)-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['glue:*', 'glue:createtrigger']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust Glue service (can be passed to Glue jobs)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'glue.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# GLUE-005
AWS_GLUE_PRIVESC_PASSROLE_UPDATE_JOB = AttackPathsQueryDefinition(
    id="aws-glue-privesc-passrole-update-job",
    name="Glue Job Hijacking via Update with Privileged Role (GLUE-005)",
    short_description="Update an existing Glue job to attach a privileged role and inject malicious code, then start it to gain that role's permissions.",
    description="Detect principals who can pass IAM roles, update existing Glue jobs, and start job runs. This allows modifying an existing job's role and script to execute arbitrary code with elevated privileges, a stealthier variant of job creation since it reuses existing infrastructure rather than creating new resources.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - GLUE-005 - iam:PassRole + glue:UpdateJob + glue:StartJobRun",
        link="https://pathfinding.cloud/paths/glue-005",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find glue:UpdateJob permission
        MATCH (principal)-[:POLICY]->(updatejob_policy:AWSPolicy)-[:STATEMENT]->(stmt_updatejob:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_updatejob)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['glue:*', 'glue:updatejob']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find glue:StartJobRun permission
        MATCH (principal)-[:POLICY]->(startjob_policy:AWSPolicy)-[:STATEMENT]->(stmt_startjob:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_startjob)-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['glue:*', 'glue:startjobrun']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust Glue service (can be passed to Glue jobs)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'glue.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# GLUE-006
AWS_GLUE_PRIVESC_PASSROLE_UPDATE_JOB_TRIGGER = AttackPathsQueryDefinition(
    id="aws-glue-privesc-passrole-update-job-trigger",
    name="Glue Job Hijacking with Scheduled Trigger and Privileged Role (GLUE-006)",
    short_description="Update an existing Glue job to attach a privileged role and inject malicious code, then create a scheduled trigger for persistent automated execution.",
    description="Detect principals who can pass IAM roles, update existing Glue jobs, and create triggers with automatic activation. This combines the stealth of modifying existing infrastructure with the persistence of scheduled automation, creating a recurring backdoor that re-executes even after remediation attempts.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - GLUE-006 - iam:PassRole + glue:UpdateJob + glue:CreateTrigger",
        link="https://pathfinding.cloud/paths/glue-006",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find glue:UpdateJob permission
        MATCH (principal)-[:POLICY]->(updatejob_policy:AWSPolicy)-[:STATEMENT]->(stmt_updatejob:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_updatejob)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['glue:*', 'glue:updatejob']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find glue:CreateTrigger permission
        MATCH (principal)-[:POLICY]->(trigger_policy:AWSPolicy)-[:STATEMENT]->(stmt_trigger:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_trigger)-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['glue:*', 'glue:createtrigger']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust Glue service (can be passed to Glue jobs)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'glue.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# GLUE-007
AWS_GLUE_PRIVESC_PASSROLE_CREATE_SESSION = AttackPathsQueryDefinition(
    id="aws-glue-privesc-passrole-create-session",
    name="Glue Interactive Session with Privileged Role (GLUE-007)",
    short_description="Create a Glue interactive session with a privileged role and run statements that execute as that role.",
    description="Detect principals who can pass IAM roles, create Glue interactive sessions, and run statements. An actor can open a session bound to a privileged role and run arbitrary code as that role.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - GLUE-007 - iam:PassRole + glue:CreateSession + glue:RunStatement",
        link="https://pathfinding.cloud/paths/glue-007",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find glue:createsession permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['glue:*', 'glue:createsession']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find glue:runstatement permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['glue:*', 'glue:runstatement']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Pre-aggregate the PassRole statement resources (see docs: Avoiding Cartesian Products)
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, principal, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, principal, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Target role that trusts the glue.amazonaws.com service and can be passed
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'glue.amazonaws.com'}})
        WITH path_principal, path_target, res_values, res_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE res_wildcard
            OR size([rv IN res_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-001
AWS_IAM_PRIVESC_CREATE_POLICY_VERSION = AttackPathsQueryDefinition(
    id="aws-iam-privesc-create-policy-version",
    name="Policy Version Override for Self-Escalation (IAM-001)",
    short_description="Create a new version of an attached policy with administrative permissions, instantly escalating the principal's own privileges.",
    description="Detect principals who can create new policy versions. If a customer-managed policy is already attached to a principal and that principal has iam:CreatePolicyVersion on that policy, they can replace its contents with a fully permissive policy and set it as the default, gaining immediate administrative access.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-001 - iam:CreatePolicyVersion",
        link="https://pathfinding.cloud/paths/iam-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:CreatePolicyVersion permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:createpolicyversion']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Find customer-managed policies attached to the same principal that can be overwritten
        MATCH path_target = (aws)--(target_policy:AWSPolicy)--(principal)
        WHERE target_policy.arn CONTAINS $provider_uid
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR target_policy.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-002
AWS_IAM_PRIVESC_CREATE_ACCESS_KEY = AttackPathsQueryDefinition(
    id="aws-iam-privesc-create-access-key",
    name="Access Key Creation for Lateral Movement (IAM-002)",
    short_description="Create access keys for other IAM users to gain their permissions and move laterally across the account.",
    description="Detect principals who can create access keys for other IAM users. This allows generating new credentials for any target user within the resource scope, immediately gaining that user's permissions without needing their password or existing keys.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-002 - iam:CreateAccessKey",
        link="https://pathfinding.cloud/paths/iam-002",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:CreateAccessKey permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:createaccesskey']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Pre-aggregate this statement's resource values into a list so the user
        // match below is evaluated once per user (in-memory `any`) instead of
        // building an (all-users x all-resource-items) cartesian product.
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Find target users that the principal can create access keys for.
        // Bind name/arn once so the `any` predicate reads locals.
        MATCH path_target = (aws)--(target_user:AWSUser)
        WITH path_principal, path_target, res_values, res_wildcard,
             target_user.name AS uname, target_user.arn AS uarn
        WHERE res_wildcard
           OR size([rv IN res_values WHERE rv CONTAINS uname OR uarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-003
AWS_IAM_PRIVESC_DELETE_CREATE_ACCESS_KEY = AttackPathsQueryDefinition(
    id="aws-iam-privesc-delete-create-access-key",
    name="Access Key Rotation Attack for Lateral Movement (IAM-003)",
    short_description="Delete and recreate access keys for other IAM users to bypass the two-key limit and gain their permissions.",
    description="Detect principals who can both delete and create access keys for other IAM users. This variation of IAM-002 handles the scenario where a target user already has the maximum of two access keys by first deleting one, then creating a replacement under the attacker's control.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-003 - iam:CreateAccessKey + iam:DeleteAccessKey",
        link="https://pathfinding.cloud/paths/iam-003",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:CreateAccessKey permission (this IS path_principal)
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:createaccesskey']
           OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Find iam:DeleteAccessKey permission (keep stmt2: its resource is checked)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(stmt2:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt2)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['iam:*', 'iam:deleteaccesskey']
           OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt, stmt2, path_principal

        // Pre-aggregate both statements' resource values into lists so the user
        // match below is evaluated once per user (in-memory `any`) instead of
        // building an (all-users x res x res2) cartesian product.
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, stmt2, path_principal, collect(DISTINCT res.value) AS res_values
        MATCH (stmt2)-[:HAS_RESOURCE]->(res2:AWSPolicyStatementResourceItem)
        WITH aws, path_principal, res_values, collect(DISTINCT res2.value) AS res2_values
        WITH aws, path_principal, res_values, res2_values,
             ('*' IN res_values) AS res_wildcard,
             ('*' IN res2_values) AS res2_wildcard

        // Find target users that the principal can rotate access keys for.
        // Bind name/arn once so the `any` predicates read locals.
        MATCH path_target = (aws)--(target_user:AWSUser)
        WITH path_principal, path_target, res_values, res_wildcard, res2_values, res2_wildcard,
             target_user.name AS uname, target_user.arn AS uarn
        WHERE (res_wildcard OR size([rv IN res_values WHERE rv CONTAINS uname OR uarn CONTAINS rv]) > 0)
          AND (res2_wildcard OR size([rv IN res2_values WHERE rv CONTAINS uname OR uarn CONTAINS rv]) > 0)

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-004
AWS_IAM_PRIVESC_CREATE_LOGIN_PROFILE = AttackPathsQueryDefinition(
    id="aws-iam-privesc-create-login-profile",
    name="Console Login Profile Creation for Lateral Movement (IAM-004)",
    short_description="Create console login profiles for other IAM users to access the AWS Console with their permissions.",
    description="Detect principals who can create console login profiles for other IAM users. By setting a known password on a target user that lacks a login profile, the attacker gains AWS Console access with that user's permissions without needing their existing credentials.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-004 - iam:CreateLoginProfile",
        link="https://pathfinding.cloud/paths/iam-004",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:CreateLoginProfile permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:createloginprofile']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Pre-aggregate this statement's resource values into a list so the user
        // match below is evaluated once per user (in-memory `any`) instead of
        // building an (all-users x all-resource-items) cartesian product.
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Find target users that the principal can create login profiles for.
        // Bind name/arn once so the `any` predicate reads locals.
        MATCH path_target = (aws)--(target_user:AWSUser)
        WITH path_principal, path_target, res_values, res_wildcard,
             target_user.name AS uname, target_user.arn AS uarn
        WHERE res_wildcard
           OR size([rv IN res_values WHERE rv CONTAINS uname OR uarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-005
AWS_IAM_PRIVESC_PUT_ROLE_POLICY = AttackPathsQueryDefinition(
    id="aws-iam-privesc-put-role-policy",
    name="Inline Policy Injection for Self-Escalation (IAM-005)",
    short_description="Attach an inline policy with administrative permissions to your own role, instantly escalating privileges.",
    description="Detect roles that can use iam:PutRolePolicy on themselves. A role with this permission can attach an inline policy granting any permissions, including full administrative access, without needing to modify or assume any other resource.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-005 - iam:PutRolePolicy",
        link="https://pathfinding.cloud/paths/iam-005",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find roles with iam:PutRolePolicy permission scoped to themselves
        MATCH path = (aws:AWSAccount {{id: $provider_uid}})--(role:AWSRole)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:putrolepolicy']
           OR act.value = '*'
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
           OR res.value CONTAINS role.name
           OR role.arn CONTAINS res.value

        WITH DISTINCT path
        WITH collect(path) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-006
AWS_IAM_PRIVESC_UPDATE_LOGIN_PROFILE = AttackPathsQueryDefinition(
    id="aws-iam-privesc-update-login-profile",
    name="Console Password Override for Lateral Movement (IAM-006)",
    short_description="Change the console password of other IAM users to log in as them and gain their permissions.",
    description="Detect principals who can update console login profiles for other IAM users. By resetting a target user's password, the attacker gains AWS Console access with that user's permissions. Unlike IAM-004, this targets users who already have a login profile configured.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-006 - iam:UpdateLoginProfile",
        link="https://pathfinding.cloud/paths/iam-006",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:UpdateLoginProfile permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:updateloginprofile']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Pre-aggregate this statement's resource values into a list so the user
        // match below is evaluated once per user (in-memory `any`) instead of
        // building an (all-users x all-resource-items) cartesian product.
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Find target users that the principal can update login profiles for.
        // Bind name/arn once so the `any` predicate reads locals.
        MATCH path_target = (aws)--(target_user:AWSUser)
        WITH path_principal, path_target, res_values, res_wildcard,
             target_user.name AS uname, target_user.arn AS uarn
        WHERE res_wildcard
           OR size([rv IN res_values WHERE rv CONTAINS uname OR uarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-007
AWS_IAM_PRIVESC_PUT_USER_POLICY = AttackPathsQueryDefinition(
    id="aws-iam-privesc-put-user-policy",
    name="Inline Policy Injection on User for Self-Escalation (IAM-007)",
    short_description="Attach an inline policy with administrative permissions to your own IAM user, instantly escalating privileges.",
    description="Detect IAM users that can use iam:PutUserPolicy on themselves. A user with this permission can attach an inline policy granting any permissions, including full administrative access, without needing to modify or assume any other resource. This is the user equivalent of IAM-005 (PutRolePolicy).",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-007 - iam:PutUserPolicy",
        link="https://pathfinding.cloud/paths/iam-007",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find users with iam:PutUserPolicy permission scoped to themselves
        MATCH path = (aws:AWSAccount {{id: $provider_uid}})--(user:AWSUser)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:putuserpolicy']
           OR act.value = '*'
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
           OR res.value CONTAINS user.name
           OR user.arn CONTAINS res.value

        WITH DISTINCT path
        WITH collect(path) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-008
AWS_IAM_PRIVESC_ATTACH_USER_POLICY = AttackPathsQueryDefinition(
    id="aws-iam-privesc-attach-user-policy",
    name="Managed Policy Attachment on User for Self-Escalation (IAM-008)",
    short_description="Attach existing managed policies with administrative permissions to your own IAM user, instantly escalating privileges.",
    description="Detect IAM users that can use iam:AttachUserPolicy on themselves. A user with this permission can attach any existing managed policy, including AdministratorAccess, to themselves without needing to modify or assume any other resource. Unlike IAM-007 (PutUserPolicy), this requires an existing managed policy with elevated permissions.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-008 - iam:AttachUserPolicy",
        link="https://pathfinding.cloud/paths/iam-008",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find users with iam:AttachUserPolicy permission scoped to themselves
        MATCH path = (aws:AWSAccount {{id: $provider_uid}})--(user:AWSUser)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:attachuserpolicy']
           OR act.value = '*'
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
           OR res.value CONTAINS user.name
           OR user.arn CONTAINS res.value

        WITH DISTINCT path
        WITH collect(path) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-009
AWS_IAM_PRIVESC_ATTACH_ROLE_POLICY = AttackPathsQueryDefinition(
    id="aws-iam-privesc-attach-role-policy",
    name="Managed Policy Attachment on Role for Self-Escalation (IAM-009)",
    short_description="Attach existing managed policies with administrative permissions to your own IAM role, instantly escalating privileges.",
    description="Detect IAM roles that can use iam:AttachRolePolicy on themselves. A role with this permission can attach any existing managed policy, including AdministratorAccess, to itself without needing to modify or assume any other resource. Unlike IAM-005 (PutRolePolicy), this requires an existing managed policy with elevated permissions.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-009 - iam:AttachRolePolicy",
        link="https://pathfinding.cloud/paths/iam-009",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find roles with iam:AttachRolePolicy permission scoped to themselves
        MATCH path = (aws:AWSAccount {{id: $provider_uid}})--(role:AWSRole)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:attachrolepolicy']
           OR act.value = '*'
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
           OR res.value CONTAINS role.name
           OR role.arn CONTAINS res.value

        WITH DISTINCT path
        WITH collect(path) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-010
AWS_IAM_PRIVESC_ATTACH_GROUP_POLICY = AttackPathsQueryDefinition(
    id="aws-iam-privesc-attach-group-policy",
    name="Managed Policy Attachment on Group for Self-Escalation (IAM-010)",
    short_description="Attach existing managed policies with administrative permissions to a group you belong to, escalating privileges for all group members.",
    description="Detect IAM users that can use iam:AttachGroupPolicy on a group they are a member of. A user with this permission can attach any existing managed policy, including AdministratorAccess, to a group they belong to, immediately escalating privileges for all group members.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-010 - iam:AttachGroupPolicy",
        link="https://pathfinding.cloud/paths/iam-010",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find users with iam:AttachGroupPolicy permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(user:AWSUser)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:attachgrouppolicy']
            OR act.value = '*'
        WITH DISTINCT aws, user, stmt, path_principal

        // Find groups the user is a member of and can attach policies to
        MATCH path_target = (aws)--(target_group:AWSGroup)<-[:MEMBER_AWS_GROUP]-(user)
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_group.name
            OR target_group.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-011
AWS_IAM_PRIVESC_PUT_GROUP_POLICY = AttackPathsQueryDefinition(
    id="aws-iam-privesc-put-group-policy",
    name="Inline Policy Injection on Group for Self-Escalation (IAM-011)",
    short_description="Attach an inline policy with administrative permissions to a group you belong to, escalating privileges for all group members.",
    description="Detect IAM users that can use iam:PutGroupPolicy on a group they are a member of. A user with this permission can attach an inline policy granting any permissions to a group they belong to, immediately escalating privileges for all group members. Unlike IAM-010, this does not require an existing managed policy.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-011 - iam:PutGroupPolicy",
        link="https://pathfinding.cloud/paths/iam-011",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find users with iam:PutGroupPolicy permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(user:AWSUser)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:putgrouppolicy']
            OR act.value = '*'
        WITH DISTINCT aws, user, stmt, path_principal

        // Find groups the user is a member of and can put policies on
        MATCH path_target = (aws)--(target_group:AWSGroup)<-[:MEMBER_AWS_GROUP]-(user)
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_group.name
            OR target_group.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-012
AWS_IAM_PRIVESC_UPDATE_ASSUME_ROLE_POLICY = AttackPathsQueryDefinition(
    id="aws-iam-privesc-update-assume-role-policy",
    name="Trust Policy Hijacking for Role Assumption (IAM-012)",
    short_description="Modify a role's trust policy to allow yourself to assume it, gaining the role's permissions.",
    description="Detect principals who can update the assume role policy (trust policy) of other IAM roles. By modifying a target role's trust policy to trust the attacker's principal, the attacker can then assume the role and gain all its permissions, including potential administrative access.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-012 - iam:UpdateAssumeRolePolicy",
        link="https://pathfinding.cloud/paths/iam-012",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:UpdateAssumeRolePolicy permission (this IS path_principal)
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:updateassumerolepolicy']
           OR act.value = '*'

        // Collapse the action-item fan-out: one row per (statement chain), not per matching action
        WITH DISTINCT aws, stmt, path_principal

        // Pre-aggregate this statement's resource values into a list so the role
        // match below is evaluated once per role (in-memory `any`) instead of
        // building an (all-roles x all-resource-items) cartesian product.
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Find target roles whose trust policy this statement's resource can target.
        // Bind the role's name/arn once so the `any` predicate reads them from a
        // local variable instead of re-reading the property store per resource.
        MATCH path_target = (aws)--(target_role:AWSRole)
        WITH path_principal, path_target, res_values, res_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE res_wildcard
           OR size([rv IN res_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-013
AWS_IAM_PRIVESC_ADD_USER_TO_GROUP = AttackPathsQueryDefinition(
    id="aws-iam-privesc-add-user-to-group",
    name="Group Membership Hijacking for Privilege Escalation (IAM-013)",
    short_description="Add yourself to a privileged IAM group to inherit its permissions, gaining access to all policies attached to the group.",
    description="Detect principals who can add users to IAM groups. By adding themselves to a group with elevated permissions such as AdministratorAccess, the attacker immediately inherits all policies attached to that group. The level of access gained depends on the permissions of the target group.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-013 - iam:AddUserToGroup",
        link="https://pathfinding.cloud/paths/iam-013",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:AddUserToGroup permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:addusertogroup']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Pre-aggregate this statement's resource values into a list so the group
        // match below is evaluated once per group (in-memory `any`) instead of
        // building an (all-groups x all-resource-items) cartesian product.
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Find target groups the principal can add users to.
        // Bind name/arn once so the `any` predicate reads locals.
        MATCH path_target = (aws)--(target_group:AWSGroup)
        WITH path_principal, path_target, res_values, res_wildcard,
             target_group.name AS gname, target_group.arn AS garn
        WHERE res_wildcard
           OR size([rv IN res_values WHERE rv CONTAINS gname OR garn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-014
AWS_IAM_PRIVESC_ATTACH_ROLE_POLICY_ASSUME_ROLE = AttackPathsQueryDefinition(
    id="aws-iam-privesc-attach-role-policy-assume-role",
    name="Managed Policy Attachment with Role Assumption for Lateral Movement (IAM-014)",
    short_description="Attach administrative managed policies to another role you can assume, then assume it to gain elevated privileges.",
    description="Detect principals who can attach managed policies to a different IAM role and also assume that role. By attaching AdministratorAccess to a target role and then assuming it, the attacker gains full administrative access. This is a variation of IAM-009 for lateral movement where the principal targets another assumable role instead of their own.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-014 - iam:AttachRolePolicy + sts:AssumeRole",
        link="https://pathfinding.cloud/paths/iam-014",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:AttachRolePolicy permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:attachrolepolicy']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Find target roles the principal can assume and attach policies to
        MATCH path_target = (aws)--(target_role:AWSRole)<-[:STS_ASSUMEROLE_ALLOW]-(principal)
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-015
AWS_IAM_PRIVESC_ATTACH_USER_POLICY_CREATE_ACCESS_KEY = AttackPathsQueryDefinition(
    id="aws-iam-privesc-attach-user-policy-create-access-key",
    name="Managed Policy Attachment with Access Key Creation for Lateral Movement (IAM-015)",
    short_description="Attach administrative managed policies to another IAM user and create access keys for them to gain programmatic access with elevated privileges.",
    description="Detect principals who can attach managed policies to another IAM user and also create access keys for that user. By attaching AdministratorAccess to a target user and creating access keys, the attacker gains programmatic access with the target user's elevated permissions. This combines IAM-008 (AttachUserPolicy) with IAM-002 (CreateAccessKey) for lateral movement.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-015 - iam:AttachUserPolicy + iam:CreateAccessKey",
        link="https://pathfinding.cloud/paths/iam-015",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:AttachUserPolicy permission (this IS path_principal)
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:attachuserpolicy']
           OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Find iam:CreateAccessKey permission (keep stmt2: its resource is checked)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(stmt2:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt2)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['iam:*', 'iam:createaccesskey']
           OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt, stmt2, path_principal

        // Pre-aggregate both statements' resource values into lists so the user
        // match below is evaluated once per user (in-memory `any`) instead of
        // building an (all-users x res x res2) cartesian product.
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, stmt2, path_principal, collect(DISTINCT res.value) AS res_values
        MATCH (stmt2)-[:HAS_RESOURCE]->(res2:AWSPolicyStatementResourceItem)
        WITH aws, path_principal, res_values, collect(DISTINCT res2.value) AS res2_values
        WITH aws, path_principal, res_values, res2_values,
             ('*' IN res_values) AS res_wildcard,
             ('*' IN res2_values) AS res2_wildcard

        // Find target users the principal can attach policies to and create keys for.
        // Bind name/arn once so the `any` predicates read locals.
        MATCH path_target = (aws)--(target_user:AWSUser)
        WITH path_principal, path_target, res_values, res_wildcard, res2_values, res2_wildcard,
             target_user.name AS uname, target_user.arn AS uarn
        WHERE (res_wildcard OR size([rv IN res_values WHERE rv CONTAINS uname OR uarn CONTAINS rv]) > 0)
          AND (res2_wildcard OR size([rv IN res2_values WHERE rv CONTAINS uname OR uarn CONTAINS rv]) > 0)

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-016
AWS_IAM_PRIVESC_CREATE_POLICY_VERSION_ASSUME_ROLE = AttackPathsQueryDefinition(
    id="aws-iam-privesc-create-policy-version-assume-role",
    name="Policy Version Override with Role Assumption for Lateral Movement (IAM-016)",
    short_description="Create a new version of a customer-managed policy attached to another role with administrative permissions, then assume that role to gain elevated access.",
    description="Detect principals who can create new versions of customer-managed policies attached to other roles and also assume those roles. By creating a new policy version with administrative permissions on a policy attached to a target role, then assuming that role, the attacker gains full administrative access. This is a variation of IAM-001 for lateral movement where the modified policy is attached to an assumable role rather than the attacker's own principal.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-016 - iam:CreatePolicyVersion + sts:AssumeRole",
        link="https://pathfinding.cloud/paths/iam-016",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:CreatePolicyVersion permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:createpolicyversion']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Find target roles the principal can assume that have customer-managed policies the principal can modify
        MATCH path_target = (aws)--(target_role:AWSRole)<-[:STS_ASSUMEROLE_ALLOW]-(principal)
        MATCH (target_role)--(target_policy:AWSPolicy)
        WHERE target_policy.arn CONTAINS $provider_uid
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR target_policy.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-017
AWS_IAM_PRIVESC_PUT_ROLE_POLICY_ASSUME_ROLE = AttackPathsQueryDefinition(
    id="aws-iam-privesc-put-role-policy-assume-role",
    name="Inline Policy Injection with Role Assumption for Lateral Movement (IAM-017)",
    short_description="Attach an inline policy with administrative permissions to another role you can assume, then assume it to gain elevated privileges.",
    description="Detect principals who can add inline policies to a different IAM role and also assume that role. By adding an inline policy granting administrative permissions to a target role and then assuming it, the attacker gains full administrative access. This is a variation of IAM-005 for lateral movement where the principal targets another assumable role instead of their own.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-017 - iam:PutRolePolicy + sts:AssumeRole",
        link="https://pathfinding.cloud/paths/iam-017",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:PutRolePolicy permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:putrolepolicy']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Find target roles the principal can assume and put inline policies on
        MATCH path_target = (aws)--(target_role:AWSRole)<-[:STS_ASSUMEROLE_ALLOW]-(principal)
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-018
AWS_IAM_PRIVESC_PUT_USER_POLICY_CREATE_ACCESS_KEY = AttackPathsQueryDefinition(
    id="aws-iam-privesc-put-user-policy-create-access-key",
    name="Inline Policy Injection with Access Key Creation for Lateral Movement (IAM-018)",
    short_description="Attach an inline policy with administrative permissions to another IAM user and create access keys for them to gain programmatic access with elevated privileges.",
    description="Detect principals who can add inline policies to another IAM user and also create access keys for that user. By adding an administrative inline policy to a target user and creating access keys, the attacker gains programmatic access with the target user's elevated permissions. This combines IAM-007 (PutUserPolicy) with IAM-002 (CreateAccessKey) for lateral movement.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-018 - iam:PutUserPolicy + iam:CreateAccessKey",
        link="https://pathfinding.cloud/paths/iam-018",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:PutUserPolicy permission (this IS path_principal)
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:putuserpolicy']
           OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Find iam:CreateAccessKey permission (keep stmt2: its resource is checked)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(stmt2:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt2)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['iam:*', 'iam:createaccesskey']
           OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt, stmt2, path_principal

        // Pre-aggregate both statements' resource values into lists so the user
        // match below is evaluated once per user (in-memory `any`) instead of
        // building an (all-users x res x res2) cartesian product.
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, stmt2, path_principal, collect(DISTINCT res.value) AS res_values
        MATCH (stmt2)-[:HAS_RESOURCE]->(res2:AWSPolicyStatementResourceItem)
        WITH aws, path_principal, res_values, collect(DISTINCT res2.value) AS res2_values
        WITH aws, path_principal, res_values, res2_values,
             ('*' IN res_values) AS res_wildcard,
             ('*' IN res2_values) AS res2_wildcard

        // Find target users the principal can put policies on and create keys for.
        // Bind name/arn once so the `any` predicates read locals.
        MATCH path_target = (aws)--(target_user:AWSUser)
        WITH path_principal, path_target, res_values, res_wildcard, res2_values, res2_wildcard,
             target_user.name AS uname, target_user.arn AS uarn
        WHERE (res_wildcard OR size([rv IN res_values WHERE rv CONTAINS uname OR uarn CONTAINS rv]) > 0)
          AND (res2_wildcard OR size([rv IN res2_values WHERE rv CONTAINS uname OR uarn CONTAINS rv]) > 0)

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-019
AWS_IAM_PRIVESC_ATTACH_ROLE_POLICY_UPDATE_ASSUME_ROLE = AttackPathsQueryDefinition(
    id="aws-iam-privesc-attach-role-policy-update-assume-role",
    name="Managed Policy Attachment with Trust Policy Hijacking for Privilege Escalation (IAM-019)",
    short_description="Attach administrative managed policies to a role and modify its trust policy to allow yourself to assume it, gaining elevated privileges without prior assume-role access.",
    description="Detect principals who can attach managed policies to an IAM role and also update that role's trust policy. By attaching AdministratorAccess and modifying the trust policy to allow the attacker, the principal can then assume the role without needing pre-existing sts:AssumeRole permission. This combines IAM-009 (AttachRolePolicy) with IAM-012 (UpdateAssumeRolePolicy).",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-019 - iam:AttachRolePolicy + iam:UpdateAssumeRolePolicy",
        link="https://pathfinding.cloud/paths/iam-019",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:AttachRolePolicy permission (this IS path_principal)
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:attachrolepolicy']
           OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Find iam:UpdateAssumeRolePolicy permission (keep stmt2: its resource is checked)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(stmt2:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt2)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['iam:*', 'iam:updateassumerolepolicy']
           OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt, stmt2, path_principal

        // Pre-aggregate both statements' resource values into lists so the role
        // match below is evaluated once per role (in-memory `any`) instead of
        // building an (all-roles x res x res2) cartesian product.
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, stmt2, path_principal, collect(DISTINCT res.value) AS res_values
        MATCH (stmt2)-[:HAS_RESOURCE]->(res2:AWSPolicyStatementResourceItem)
        WITH aws, path_principal, res_values, collect(DISTINCT res2.value) AS res2_values
        WITH aws, path_principal, res_values, res2_values,
             ('*' IN res_values) AS res_wildcard,
             ('*' IN res2_values) AS res2_wildcard

        // Find target roles the principal can attach policies to and update trust
        // policy for. Bind name/arn once so the `any` predicates read locals.
        MATCH path_target = (aws)--(target_role:AWSRole)
        WITH path_principal, path_target, res_values, res_wildcard, res2_values, res2_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE (res_wildcard OR size([rv IN res_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0)
          AND (res2_wildcard OR size([rv IN res2_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0)

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-020
AWS_IAM_PRIVESC_CREATE_POLICY_VERSION_UPDATE_ASSUME_ROLE = AttackPathsQueryDefinition(
    id="aws-iam-privesc-create-policy-version-update-assume-role",
    name="Policy Version Override with Trust Policy Hijacking for Privilege Escalation (IAM-020)",
    short_description="Create a new version of a customer-managed policy attached to a role with administrative permissions and modify its trust policy to assume it, without prior assume-role access.",
    description="Detect principals who can create new versions of customer-managed policies attached to roles and also update those roles' trust policies. By creating an administrative policy version and modifying the trust policy to allow the attacker, the principal can assume the role without needing pre-existing sts:AssumeRole permission. This combines IAM-001 (CreatePolicyVersion) with IAM-012 (UpdateAssumeRolePolicy).",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-020 - iam:CreatePolicyVersion + iam:UpdateAssumeRolePolicy",
        link="https://pathfinding.cloud/paths/iam-020",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:CreatePolicyVersion permission (this IS path_principal)
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:createpolicyversion']
           OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Find iam:UpdateAssumeRolePolicy permission (keep stmt2: its resource is checked)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(stmt2:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt2)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['iam:*', 'iam:updateassumerolepolicy']
           OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt, stmt2, path_principal

        // Pre-aggregate both statements' resource values into lists so the role
        // and policy matches below are evaluated with an in-memory `any` instead
        // of building an (all-roles x res2) x (policies x res) cartesian product.
        MATCH (stmt2)-[:HAS_RESOURCE]->(res2:AWSPolicyStatementResourceItem)
        WITH aws, stmt, path_principal, collect(DISTINCT res2.value) AS res2_values
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, path_principal, res2_values, collect(DISTINCT res.value) AS res_values
        WITH aws, path_principal, res2_values, res_values,
             ('*' IN res2_values) AS res2_wildcard,
             ('*' IN res_values) AS res_wildcard

        // Find target roles with customer-managed policies the principal can
        // modify and update trust policy for. Bind name/arn once so the `any`
        // predicates read locals instead of re-reading the property store.
        MATCH path_target = (aws)--(target_role:AWSRole)
        WITH path_principal, path_target, target_role, res_values, res_wildcard,
             res2_values, res2_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE res2_wildcard
           OR size([rv IN res2_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0
        MATCH (target_role)-[:POLICY]->(target_policy:AWSPolicy)
        WITH path_principal, path_target, res_values, res_wildcard,
             target_policy.arn AS parn
        WHERE parn CONTAINS $provider_uid
          AND (res_wildcard OR size([rv IN res_values WHERE parn CONTAINS rv]) > 0)

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-021
AWS_IAM_PRIVESC_PUT_ROLE_POLICY_UPDATE_ASSUME_ROLE = AttackPathsQueryDefinition(
    id="aws-iam-privesc-put-role-policy-update-assume-role",
    name="Inline Policy Injection with Trust Policy Hijacking for Privilege Escalation (IAM-021)",
    short_description="Add an inline policy with administrative permissions to a role and modify its trust policy to allow yourself to assume it, gaining elevated privileges without prior assume-role access.",
    description="Detect principals who can add inline policies to an IAM role and also update that role's trust policy. By adding an administrative inline policy and modifying the trust policy to allow the attacker, the principal can then assume the role without needing pre-existing sts:AssumeRole permission. This combines IAM-005 (PutRolePolicy) with IAM-012 (UpdateAssumeRolePolicy).",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-021 - iam:PutRolePolicy + iam:UpdateAssumeRolePolicy",
        link="https://pathfinding.cloud/paths/iam-021",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:PutRolePolicy permission (this IS path_principal)
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:putrolepolicy']
           OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Find iam:UpdateAssumeRolePolicy permission (keep stmt2: its resource is checked)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(stmt2:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt2)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['iam:*', 'iam:updateassumerolepolicy']
           OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt, stmt2, path_principal

        // Pre-aggregate both statements' resource values into lists so the role
        // match below is evaluated once per role (in-memory `any`) instead of
        // building an (all-roles x res x res2) cartesian product.
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, stmt2, path_principal, collect(DISTINCT res.value) AS res_values
        MATCH (stmt2)-[:HAS_RESOURCE]->(res2:AWSPolicyStatementResourceItem)
        WITH aws, path_principal, res_values, collect(DISTINCT res2.value) AS res2_values
        WITH aws, path_principal, res_values, res2_values,
             ('*' IN res_values) AS res_wildcard,
             ('*' IN res2_values) AS res2_wildcard

        // Find target roles the principal can put inline policies on and update
        // trust policy for. Bind name/arn once so the `any` predicates read locals.
        MATCH path_target = (aws)--(target_role:AWSRole)
        WITH path_principal, path_target, res_values, res_wildcard, res2_values, res2_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE (res_wildcard OR size([rv IN res_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0)
          AND (res2_wildcard OR size([rv IN res2_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0)

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-022
AWS_IAM_PRIVESC_DELETE_USER_PERMISSIONS_BOUNDARY = AttackPathsQueryDefinition(
    id="aws-iam-privesc-delete-user-permissions-boundary",
    name="Permissions Boundary Removal for Self-Escalation (IAM-022)",
    short_description="IAM users that can remove their own permissions boundary, if one is attached.",
    description="Find IAM users whose policies allow iam:DeleteUserPermissionsBoundary on their own user ARN. The graph does not record whether a boundary is attached or whether removing it grants more access, so each result needs manual review.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-022 - iam:DeleteUserPermissionsBoundary",
        link="https://pathfinding.cloud/paths/iam-022",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find IAM users with iam:DeleteUserPermissionsBoundary permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSUser)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:deleteuserpermissionsboundary']
            OR act.value = '*'
        WITH DISTINCT principal, stmt, path_principal

        // Keep only users that can remove the boundary from their own user ARN
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value = principal.arn
            OR (res.value ENDS WITH '*' AND principal.arn STARTS WITH left(res.value, size(res.value) - 1))

        WITH DISTINCT path_principal
        WITH collect(path_principal) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IAM-023
AWS_IAM_PRIVESC_DELETE_ROLE_BOUNDARY_ASSUME_ROLE = AttackPathsQueryDefinition(
    id="aws-iam-privesc-delete-role-boundary-assume-role",
    name="Role Permissions Boundary Removal with Role Assumption (IAM-023)",
    short_description="Delete an assumable role's permissions boundary to unlock its full permissions, then assume it.",
    description="Detect principals who can delete a role's permissions boundary and also assume that role. Removing the boundary restores the role's broader attached permissions, which the actor then gains by assuming the role. The graph does not record whether a boundary is actually attached to the target role, so each result needs manual review.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IAM-023 - iam:DeleteRolePermissionsBoundary + sts:AssumeRole",
        link="https://pathfinding.cloud/paths/iam-023",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:DeleteRolePermissionsBoundary permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:deleterolepermissionsboundary']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Find sts:AssumeRole permission on the same principal
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['sts:*', 'sts:assumerole']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Target role the principal can assume (bidirectional trust via Cartography)
        MATCH path_target = (aws)--(target_role:AWSRole)<-[:STS_ASSUMEROLE_ALLOW]-(principal)

        // Keep only when the boundary can be removed from that same assumable role
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value = target_role.arn
            OR (res.value ENDS WITH '*' AND target_role.arn STARTS WITH left(res.value, size(res.value) - 1))

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# IMAGEBUILDER-001
AWS_IMAGEBUILDER_PRIVESC_PASSROLE_CREATE_IMAGE = AttackPathsQueryDefinition(
    id="aws-imagebuilder-privesc-passrole-create-image",
    name="EC2 Image Builder Pipeline with Privileged Role (IMAGEBUILDER-001)",
    short_description="Build an EC2 Image Builder image whose infrastructure instance profile is a privileged role to run arbitrary code as that role.",
    description="Detect principals who can pass IAM roles and drive an EC2 Image Builder pipeline. The build runs component code on an instance using a privileged instance-profile role, allowing arbitrary code execution as that role.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - IMAGEBUILDER-001 - iam:PassRole + imagebuilder:CreateComponent + imagebuilder:CreateImage",
        link="https://pathfinding.cloud/paths/imagebuilder-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find imagebuilder:createcomponent permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['imagebuilder:*', 'imagebuilder:createcomponent']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find imagebuilder:createinfrastructureconfiguration permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['imagebuilder:*', 'imagebuilder:createinfrastructureconfiguration']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find imagebuilder:createimage permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act4:AWSPolicyStatementActionItem)
        WHERE toLower(act4.value) IN ['imagebuilder:*', 'imagebuilder:createimage']
            OR act4.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find imagebuilder:createimagerecipe permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act5:AWSPolicyStatementActionItem)
        WHERE toLower(act5.value) IN ['imagebuilder:*', 'imagebuilder:createimagerecipe']
            OR act5.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Pre-aggregate the PassRole statement resources (see docs: Avoiding Cartesian Products)
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, principal, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, principal, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Target role that trusts the ec2.amazonaws.com service and can be passed
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'ec2.amazonaws.com'}})
        WITH path_principal, path_target, res_values, res_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE res_wildcard
            OR size([rv IN res_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# KINESISANALYTICS-001
AWS_KINESISANALYTICS_PRIVESC_PASSROLE_CREATE_APP = AttackPathsQueryDefinition(
    id="aws-kinesisanalytics-privesc-passrole-create-application",
    name="Kinesis Data Analytics Application with Privileged Role (KINESISANALYTICS-001)",
    short_description="Create and start a Kinesis Data Analytics application with a privileged role to run code as that role.",
    description="Detect principals who can pass IAM roles, create Kinesis Data Analytics applications, and start them. The application runs with an attached privileged role, allowing code execution as that role.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - KINESISANALYTICS-001 - iam:PassRole + kinesisanalytics:CreateApplication + kinesisanalytics:StartApplication",
        link="https://pathfinding.cloud/paths/kinesisanalytics-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find kinesisanalytics:createapplication permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['kinesisanalytics:*', 'kinesisanalytics:createapplication']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find kinesisanalytics:startapplication permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['kinesisanalytics:*', 'kinesisanalytics:startapplication']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Pre-aggregate the PassRole statement resources (see docs: Avoiding Cartesian Products)
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, principal, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, principal, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Target role that trusts the kinesisanalytics.amazonaws.com service and can be passed
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'kinesisanalytics.amazonaws.com'}})
        WITH path_principal, path_target, res_values, res_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE res_wildcard
            OR size([rv IN res_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# LAMBDA-001
AWS_LAMBDA_PRIVESC_PASSROLE_CREATE_FUNCTION = AttackPathsQueryDefinition(
    id="aws-lambda-privesc-passrole-create-function",
    name="Lambda Function Creation with Privileged Role (LAMBDA-001)",
    short_description="Create a Lambda function with a privileged IAM role and invoke it to execute code with that role's permissions.",
    description="Detect principals who can create Lambda functions with privileged IAM roles and invoke them. By passing a privileged role to a new Lambda function and invoking it, the attacker executes code with the role's permissions, gaining access to any resources the role can access.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - LAMBDA-001 - iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction",
        link="https://pathfinding.cloud/paths/lambda-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find lambda:CreateFunction permission
        MATCH (principal)-[:POLICY]->(create_policy:AWSPolicy)-[:STATEMENT]->(stmt_create:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_create)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['lambda:*', 'lambda:createfunction']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find lambda:InvokeFunction permission
        MATCH (principal)-[:POLICY]->(invoke_policy:AWSPolicy)-[:STATEMENT]->(stmt_invoke:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_invoke)-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['lambda:*', 'lambda:invokefunction']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust Lambda service (can be passed to Lambda)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'lambda.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# LAMBDA-002
AWS_LAMBDA_PRIVESC_PASSROLE_CREATE_FUNCTION_EVENT_SOURCE = AttackPathsQueryDefinition(
    id="aws-lambda-privesc-passrole-create-function-event-source",
    name="Lambda Function Creation with Event Source Trigger (LAMBDA-002)",
    short_description="Create a Lambda function with a privileged IAM role and an event source mapping to trigger it automatically, executing code with the role's permissions.",
    description="Detect principals who can create Lambda functions with privileged IAM roles and configure event source mappings to trigger them. By passing a privileged role to a new Lambda function and creating an event source mapping (DynamoDB stream, Kinesis, SQS), the attacker executes code with elevated privileges without needing to invoke the function directly.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - LAMBDA-002 - iam:PassRole + lambda:CreateFunction + lambda:CreateEventSourceMapping",
        link="https://pathfinding.cloud/paths/lambda-002",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find lambda:CreateFunction permission
        MATCH (principal)-[:POLICY]->(create_policy:AWSPolicy)-[:STATEMENT]->(stmt_create:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_create)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['lambda:*', 'lambda:createfunction']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find lambda:CreateEventSourceMapping permission
        MATCH (principal)-[:POLICY]->(event_policy:AWSPolicy)-[:STATEMENT]->(stmt_event:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_event)-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['lambda:*', 'lambda:createeventsourcemapping']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust Lambda service (can be passed to Lambda)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'lambda.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# LAMBDA-003
AWS_LAMBDA_PRIVESC_UPDATE_FUNCTION_CODE = AttackPathsQueryDefinition(
    id="aws-lambda-privesc-update-function-code",
    name="Lambda Function Code Injection (LAMBDA-003)",
    short_description="Modify the code of an existing Lambda function to execute arbitrary commands with the function's execution role permissions.",
    description="Detect principals who can update the code of existing Lambda functions. By replacing a Lambda function's code with malicious code, the attacker executes arbitrary commands with the privileges of the function's execution role when it is next invoked, either manually or via automatic triggers.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - LAMBDA-003 - lambda:UpdateFunctionCode",
        link="https://pathfinding.cloud/paths/lambda-003",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with lambda:UpdateFunctionCode permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['lambda:*', 'lambda:updatefunctioncode']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Find existing Lambda functions with execution roles
        MATCH path_target = (aws)--(lambda_fn:AWSLambda)-[:STS_ASSUMEROLE_ALLOW]->(target_role:AWSRole)
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS lambda_fn.name
            OR lambda_fn.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# LAMBDA-004
AWS_LAMBDA_PRIVESC_UPDATE_FUNCTION_CODE_INVOKE = AttackPathsQueryDefinition(
    id="aws-lambda-privesc-update-function-code-invoke",
    name="Lambda Function Code Injection with Direct Invocation (LAMBDA-004)",
    short_description="Modify the code of an existing Lambda function and invoke it directly to execute arbitrary commands with the function's execution role permissions.",
    description="Detect principals who can update the code of existing Lambda functions and invoke them. By replacing a Lambda function's code with malicious code and invoking it directly, the attacker executes arbitrary commands with the privileges of the function's execution role immediately, without waiting for automatic triggers.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - LAMBDA-004 - lambda:UpdateFunctionCode + lambda:InvokeFunction",
        link="https://pathfinding.cloud/paths/lambda-004",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with lambda:UpdateFunctionCode permission (this IS path_principal)
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['lambda:*', 'lambda:updatefunctioncode']
           OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Find lambda:InvokeFunction permission (keep stmt2: its resource is checked)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(stmt2:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt2)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['lambda:*', 'lambda:invokefunction']
           OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt, stmt2, path_principal

        // Find existing Lambda functions with execution roles
        MATCH path_target = (aws)--(lambda_fn:AWSLambda)-[:STS_ASSUMEROLE_ALLOW]->(target_role:AWSRole)
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
           OR res.value CONTAINS lambda_fn.name
           OR lambda_fn.arn CONTAINS res.value
        MATCH (stmt2)-[:HAS_RESOURCE]->(res2:AWSPolicyStatementResourceItem)
        WHERE res2.value = '*'
           OR res2.value CONTAINS lambda_fn.name
           OR lambda_fn.arn CONTAINS res2.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# LAMBDA-005
AWS_LAMBDA_PRIVESC_UPDATE_FUNCTION_CODE_ADD_PERMISSION = AttackPathsQueryDefinition(
    id="aws-lambda-privesc-update-function-code-add-permission",
    name="Lambda Function Code Injection with Resource Policy Grant (LAMBDA-005)",
    short_description="Modify the code of an existing Lambda function and grant yourself invocation permission via its resource-based policy to execute code with the function's execution role.",
    description="Detect principals who can update the code of existing Lambda functions and add permissions to their resource-based policies. By replacing a Lambda function's code and granting themselves invoke access through the resource-based policy, the attacker executes malicious code with the function's execution role without needing lambda:InvokeFunction as an IAM permission.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - LAMBDA-005 - lambda:UpdateFunctionCode + lambda:AddPermission",
        link="https://pathfinding.cloud/paths/lambda-005",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with lambda:UpdateFunctionCode permission (this IS path_principal)
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['lambda:*', 'lambda:updatefunctioncode']
           OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Find lambda:AddPermission permission (keep stmt2: its resource is checked)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(stmt2:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt2)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['lambda:*', 'lambda:addpermission']
           OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt, stmt2, path_principal

        // Find existing Lambda functions with execution roles
        MATCH path_target = (aws)--(lambda_fn:AWSLambda)-[:STS_ASSUMEROLE_ALLOW]->(target_role:AWSRole)
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
           OR res.value CONTAINS lambda_fn.name
           OR lambda_fn.arn CONTAINS res.value
        MATCH (stmt2)-[:HAS_RESOURCE]->(res2:AWSPolicyStatementResourceItem)
        WHERE res2.value = '*'
           OR res2.value CONTAINS lambda_fn.name
           OR lambda_fn.arn CONTAINS res2.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# LAMBDA-006
AWS_LAMBDA_PRIVESC_PASSROLE_CREATE_FUNCTION_ADD_PERMISSION = AttackPathsQueryDefinition(
    id="aws-lambda-privesc-passrole-create-function-add-permission",
    name="Lambda Function Creation with Resource Policy Invocation (LAMBDA-006)",
    short_description="Create a Lambda function with a privileged IAM role and grant yourself invocation permission via its resource-based policy to execute code with the role's permissions.",
    description="Detect principals who can create Lambda functions with privileged IAM roles and add permissions to their resource-based policies. By passing a privileged role to a new Lambda function and granting themselves invoke access through the resource-based policy, the attacker executes malicious code with elevated privileges without needing lambda:InvokeFunction as an IAM permission.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - LAMBDA-006 - iam:PassRole + lambda:CreateFunction + lambda:AddPermission",
        link="https://pathfinding.cloud/paths/lambda-006",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find lambda:CreateFunction permission
        MATCH (principal)-[:POLICY]->(create_policy:AWSPolicy)-[:STATEMENT]->(stmt_create:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_create)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['lambda:*', 'lambda:createfunction']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find lambda:AddPermission permission
        MATCH (principal)-[:POLICY]->(perm_policy:AWSPolicy)-[:STATEMENT]->(stmt_perm:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_perm)-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['lambda:*', 'lambda:addpermission']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust Lambda service (can be passed to Lambda)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'lambda.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# OMICS-001
AWS_OMICS_PRIVESC_PASSROLE_START_RUN = AttackPathsQueryDefinition(
    id="aws-omics-privesc-passrole-start-run",
    name="HealthOmics Workflow Run with Privileged Role (OMICS-001)",
    short_description="Create and start an AWS HealthOmics workflow run with a privileged role to execute as that role.",
    description="Detect principals who can pass IAM roles, create HealthOmics workflows, and start runs. A run executes with an attached privileged role, allowing arbitrary workflow code to act as that role.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - OMICS-001 - iam:PassRole + omics:CreateWorkflow + omics:StartRun",
        link="https://pathfinding.cloud/paths/omics-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find omics:createworkflow permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['omics:*', 'omics:createworkflow']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find omics:startrun permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['omics:*', 'omics:startrun']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find s3:getobject permission (read the workflow definition object)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act4:AWSPolicyStatementActionItem)
        WHERE toLower(act4.value) IN ['s3:*', 's3:getobject']
            OR act4.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Pre-aggregate the PassRole statement resources (see docs: Avoiding Cartesian Products)
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, principal, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, principal, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Target role that trusts the omics.amazonaws.com service and can be passed
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'omics.amazonaws.com'}})
        WITH path_principal, path_target, res_values, res_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE res_wildcard
            OR size([rv IN res_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# SAGEMAKER-001
AWS_SAGEMAKER_PRIVESC_PASSROLE_CREATE_NOTEBOOK = AttackPathsQueryDefinition(
    id="aws-sagemaker-privesc-passrole-create-notebook",
    name="SageMaker Notebook Creation with Privileged Role (SAGEMAKER-001)",
    short_description="Create a SageMaker notebook instance with a privileged IAM role to execute arbitrary code with the role's permissions via the Jupyter environment.",
    description="Detect principals who can create SageMaker notebook instances with privileged IAM roles. By passing a privileged role to a new notebook instance, the attacker gains shell access through the Jupyter environment and can execute arbitrary commands with the role's permissions.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - SAGEMAKER-001 - iam:PassRole + sagemaker:CreateNotebookInstance",
        link="https://pathfinding.cloud/paths/sagemaker-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find sagemaker:CreateNotebookInstance permission
        MATCH (principal)-[:POLICY]->(sm_policy:AWSPolicy)-[:STATEMENT]->(stmt_sm:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_sm)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['sagemaker:*', 'sagemaker:createnotebookinstance']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust SageMaker service (can be passed to SageMaker)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'sagemaker.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# SAGEMAKER-002
AWS_SAGEMAKER_PRIVESC_PASSROLE_CREATE_TRAINING_JOB = AttackPathsQueryDefinition(
    id="aws-sagemaker-privesc-passrole-create-training-job",
    name="SageMaker Training Job Creation with Privileged Role (SAGEMAKER-002)",
    short_description="Create a SageMaker training job with a privileged IAM role to execute arbitrary container code with the role's permissions.",
    description="Detect principals who can create SageMaker training jobs with privileged IAM roles. By passing a privileged role to a new training job with a malicious training script or container, the attacker executes code with elevated privileges and can exfiltrate credentials or modify AWS resources.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - SAGEMAKER-002 - iam:PassRole + sagemaker:CreateTrainingJob",
        link="https://pathfinding.cloud/paths/sagemaker-002",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find sagemaker:CreateTrainingJob permission
        MATCH (principal)-[:POLICY]->(sm_policy:AWSPolicy)-[:STATEMENT]->(stmt_sm:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_sm)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['sagemaker:*', 'sagemaker:createtrainingjob']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust SageMaker service (can be passed to SageMaker)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'sagemaker.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# SAGEMAKER-003
AWS_SAGEMAKER_PRIVESC_PASSROLE_CREATE_PROCESSING_JOB = AttackPathsQueryDefinition(
    id="aws-sagemaker-privesc-passrole-create-processing-job",
    name="SageMaker Processing Job Creation with Privileged Role (SAGEMAKER-003)",
    short_description="Create a SageMaker processing job with a privileged IAM role to execute arbitrary container code with the role's permissions.",
    description="Detect principals who can create SageMaker processing jobs with privileged IAM roles. By passing a privileged role to a new processing job with a malicious script or container, the attacker executes code with elevated privileges and can exfiltrate credentials or modify AWS resources.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - SAGEMAKER-003 - iam:PassRole + sagemaker:CreateProcessingJob",
        link="https://pathfinding.cloud/paths/sagemaker-003",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find sagemaker:CreateProcessingJob permission
        MATCH (principal)-[:POLICY]->(sm_policy:AWSPolicy)-[:STATEMENT]->(stmt_sm:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_sm)-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['sagemaker:*', 'sagemaker:createprocessingjob']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find roles that trust SageMaker service (can be passed to SageMaker)
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'sagemaker.amazonaws.com'}})
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# SAGEMAKER-004
AWS_SAGEMAKER_PRIVESC_PRESIGNED_NOTEBOOK_URL = AttackPathsQueryDefinition(
    id="aws-sagemaker-privesc-presigned-notebook-url",
    name="SageMaker Presigned Notebook URL for Privilege Escalation (SAGEMAKER-004)",
    short_description="Generate a presigned URL to access an existing SageMaker notebook instance and execute code with its execution role's permissions.",
    description="Detect principals who can generate presigned URLs to access existing SageMaker notebook instances. By accessing the Jupyter environment via a presigned URL, the attacker can execute arbitrary code with the permissions of the notebook's execution role without creating any new resources.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - SAGEMAKER-004 - sagemaker:CreatePresignedNotebookInstanceUrl",
        link="https://pathfinding.cloud/paths/sagemaker-004",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with sagemaker:CreatePresignedNotebookInstanceUrl permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['sagemaker:*', 'sagemaker:createpresignednotebookinstanceurl']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Find existing SageMaker notebook instances with execution roles
        MATCH path_target = (aws)--(notebook:AWSSageMakerNotebookInstance)-[:HAS_EXECUTION_ROLE]->(target_role:AWSRole)
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS notebook.notebook_instance_name
            OR notebook.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# SAGEMAKER-005
AWS_SAGEMAKER_PRIVESC_LIFECYCLE_CONFIG_NOTEBOOK = AttackPathsQueryDefinition(
    id="aws-sagemaker-privesc-lifecycle-config-notebook",
    name="SageMaker Notebook Lifecycle Config Injection (SAGEMAKER-005)",
    short_description="Inject a malicious lifecycle configuration into an existing SageMaker notebook to execute code with the notebook's execution role during startup.",
    description="Detect principals who can inject malicious lifecycle configurations into existing SageMaker notebook instances. By stopping a notebook, attaching a malicious lifecycle config, and restarting it, the attacker executes arbitrary code with the notebook's execution role permissions during startup.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - SAGEMAKER-005 - sagemaker:CreateNotebookInstanceLifecycleConfig + sagemaker:StopNotebookInstance + sagemaker:UpdateNotebookInstance + sagemaker:StartNotebookInstance",
        link="https://pathfinding.cloud/paths/sagemaker-005",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with sagemaker:CreateNotebookInstanceLifecycleConfig permission (this IS path_principal)
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['sagemaker:*', 'sagemaker:createnotebookinstancelifecycleconfig']
           OR act.value = '*'
        WITH DISTINCT aws, principal, path_principal

        // Gate: sagemaker:UpdateNotebookInstance (keep stmt2: its resource is checked)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(stmt2:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['sagemaker:*', 'sagemaker:updatenotebookinstance']
           OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt2, path_principal

        // Gate: sagemaker:StopNotebookInstance (existence only)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['sagemaker:*', 'sagemaker:stopnotebookinstance']
           OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt2, path_principal

        // Gate: sagemaker:StartNotebookInstance (existence only)
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act4:AWSPolicyStatementActionItem)
        WHERE toLower(act4.value) IN ['sagemaker:*', 'sagemaker:startnotebookinstance']
           OR act4.value = '*'
        WITH DISTINCT aws, principal, stmt2, path_principal

        // Find existing SageMaker notebook instances with execution roles
        MATCH path_target = (aws)--(notebook:AWSSageMakerNotebookInstance)-[:HAS_EXECUTION_ROLE]->(target_role:AWSRole)
        MATCH (stmt2)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
           OR res.value CONTAINS notebook.notebook_instance_name
           OR notebook.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n
        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# SCHEDULER-001
AWS_SCHEDULER_PRIVESC_PASSROLE_CREATE_SCHEDULE = AttackPathsQueryDefinition(
    id="aws-scheduler-privesc-passrole-create-schedule",
    name="EventBridge Scheduler Target with Privileged Role (SCHEDULER-001)",
    short_description="Create an EventBridge Scheduler schedule that invokes a target using a privileged role to act as that role.",
    description="Detect principals who can pass IAM roles and create EventBridge Scheduler schedules. A schedule invokes its target with an attached privileged role, letting an actor perform privileged API calls as that role.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - SCHEDULER-001 - iam:PassRole + scheduler:CreateSchedule",
        link="https://pathfinding.cloud/paths/scheduler-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find scheduler:createschedule permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['scheduler:*', 'scheduler:createschedule']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Pre-aggregate the PassRole statement resources (see docs: Avoiding Cartesian Products)
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, principal, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, principal, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Target role that trusts the scheduler.amazonaws.com service and can be passed
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'scheduler.amazonaws.com'}})
        WITH path_principal, path_target, res_values, res_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE res_wildcard
            OR size([rv IN res_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# SSM-001
AWS_SSM_PRIVESC_START_SESSION = AttackPathsQueryDefinition(
    id="aws-ssm-privesc-start-session",
    name="SSM Session Access for EC2 Role Credentials (SSM-001)",
    short_description="Start an SSM session on an EC2 instance to access its attached role credentials through IMDS.",
    description="Detect principals who can start SSM sessions on EC2 instances. This allows establishing a shell session on a running EC2 instance and retrieving the attached IAM role's temporary credentials from the Instance Metadata Service (IMDS), gaining that role's permissions.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - SSM-001 - ssm:StartSession",
        link="https://pathfinding.cloud/paths/ssm-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with ssm:StartSession permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['ssm:*', 'ssm:startsession']
            OR act.value = '*'
        WITH aws, collect(DISTINCT path_principal) AS principal_paths

        // Find EC2 instances with attached roles (targets for credential theft via IMDS)
        MATCH path_target = (aws)--(ec2:EC2Instance)-[:STS_ASSUMEROLE_ALLOW]->(target_role:AWSRole)

        WITH principal_paths, collect(DISTINCT path_target) AS target_paths
        WITH principal_paths + target_paths AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# SSM-002
AWS_SSM_PRIVESC_SEND_COMMAND = AttackPathsQueryDefinition(
    id="aws-ssm-privesc-send-command",
    name="SSM Send Command for EC2 Role Credentials (SSM-002)",
    short_description="Execute commands on an EC2 instance via SSM Run Command to access its attached role credentials through IMDS.",
    description="Detect principals who can send SSM commands to EC2 instances. This allows executing arbitrary commands on a running EC2 instance and retrieving the attached IAM role's temporary credentials from the Instance Metadata Service (IMDS), gaining that role's permissions.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - SSM-002 - ssm:SendCommand",
        link="https://pathfinding.cloud/paths/ssm-002",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with ssm:SendCommand permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['ssm:*', 'ssm:sendcommand']
            OR act.value = '*'
        WITH aws, collect(DISTINCT path_principal) AS principal_paths

        // Find EC2 instances with attached roles (targets for credential theft via IMDS)
        MATCH path_target = (aws)--(ec2:EC2Instance)-[:STS_ASSUMEROLE_ALLOW]->(target_role:AWSRole)

        WITH principal_paths, collect(DISTINCT path_target) AS target_paths
        WITH principal_paths + target_paths AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# SSM-003
AWS_SSM_PRIVESC_PASSROLE_AUTOMATION = AttackPathsQueryDefinition(
    id="aws-ssm-privesc-passrole-automation",
    name="SSM Automation Document with Privileged Role (SSM-003)",
    short_description="Create and run an SSM Automation document with a privileged automation assume-role to act as that role.",
    description="Detect principals who can pass IAM roles, create SSM documents, and start automation executions. An automation runs with a privileged assume-role, allowing arbitrary automation steps to act as that role.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - SSM-003 - iam:PassRole + ssm:CreateDocument + ssm:StartAutomationExecution",
        link="https://pathfinding.cloud/paths/ssm-003",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.CODE_EXECUTION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find ssm:createdocument permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['ssm:*', 'ssm:createdocument']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find ssm:startautomationexecution permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['ssm:*', 'ssm:startautomationexecution']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Pre-aggregate the PassRole statement resources (see docs: Avoiding Cartesian Products)
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, principal, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, principal, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Target role that trusts the ssm.amazonaws.com service and can be passed
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'ssm.amazonaws.com'}})
        WITH path_principal, path_target, res_values, res_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE res_wildcard
            OR size([rv IN res_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# SSO-001
AWS_SSO_PRIVESC_PERMISSION_SET_ESCALATION = AttackPathsQueryDefinition(
    id="aws-sso-privesc-permission-set-escalation",
    name="Identity Center Permission Set Escalation (SSO-001)",
    short_description="Create an administrative Identity Center permission set and assign it to gain organization-wide admin access.",
    description="Detect principals that hold sso:CreatePermissionSet, sso:AttachManagedPolicyToPermissionSet, and sso:CreateAccountAssignment together. With all three, a principal can create a new IAM Identity Center permission set, attach the AdministratorAccess managed policy to it, and assign it to their own user or group for any account in the organization, gaining administrative access across the organization through the Identity Center portal.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - SSO-001 - sso:CreatePermissionSet + sso:AttachManagedPolicyToPermissionSet + sso:CreateAccountAssignment",
        link="https://pathfinding.cloud/paths/sso-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with sso:CreatePermissionSet permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['sso:*', 'sso:createpermissionset']
            OR act.value = '*'
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
        WITH DISTINCT aws, principal, path_principal

        // Find sso:AttachManagedPolicyToPermissionSet permission on the same principal
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(stmt2:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['sso:*', 'sso:attachmanagedpolicytopermissionset']
            OR act2.value = '*'
        MATCH (stmt2)-[:HAS_RESOURCE]->(res2:AWSPolicyStatementResourceItem)
        WHERE res2.value = '*'
        WITH DISTINCT principal, path_principal

        // Find sso:CreateAccountAssignment permission on the same principal
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(stmt3:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['sso:*', 'sso:createaccountassignment']
            OR act3.value = '*'
        MATCH (stmt3)-[:HAS_RESOURCE]->(res3:AWSPolicyStatementResourceItem)
        WHERE res3.value = '*'

        WITH DISTINCT path_principal
        WITH collect(path_principal) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# SSO-002
AWS_SSO_PRIVESC_ATTACH_MANAGED_POLICY = AttackPathsQueryDefinition(
    id="aws-sso-privesc-attach-managed-policy-permission-set",
    name="Identity Center Managed Policy Attachment (SSO-002)",
    short_description="Attach an administrative managed policy to an existing permission set assigned to the actor to gain admin access.",
    description="Detect principals with sso:AttachManagedPolicyToPermissionSet. Attaching AdministratorAccess to a permission set already assigned to the actor's identity escalates that assignment to administrative access.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - SSO-002 - sso:AttachManagedPolicyToPermissionSet",
        link="https://pathfinding.cloud/paths/sso-002",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with sso:attachmanagedpolicytopermissionset permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['sso:*', 'sso:attachmanagedpolicytopermissionset']
            OR act.value = '*'

        // Require the action on a wildcard resource (permission sets are not graph nodes)
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'

        WITH DISTINCT path_principal
        WITH collect(path_principal) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# SSO-003
AWS_SSO_PRIVESC_PUT_INLINE_POLICY = AttackPathsQueryDefinition(
    id="aws-sso-privesc-put-inline-policy-permission-set",
    name="Identity Center Inline Policy Injection (SSO-003)",
    short_description="Inject an administrative inline policy into an existing permission set assigned to the actor to gain admin access.",
    description="Detect principals with sso:PutInlinePolicyToPermissionSet. Writing an administrative inline policy onto a permission set already assigned to the actor's identity escalates that assignment to administrative access.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - SSO-003 - sso:PutInlinePolicyToPermissionSet",
        link="https://pathfinding.cloud/paths/sso-003",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with sso:putinlinepolicytopermissionset permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['sso:*', 'sso:putinlinepolicytopermissionset']
            OR act.value = '*'

        // Require the action on a wildcard resource (permission sets are not graph nodes)
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'

        WITH DISTINCT path_principal
        WITH collect(path_principal) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)


# STEPFUNCTIONS-001
AWS_STEPFUNCTIONS_PRIVESC_PASSROLE_CREATE_STATE_MACHINE = AttackPathsQueryDefinition(
    id="aws-stepfunctions-privesc-passrole-create-state-machine",
    name="Step Functions State Machine with Privileged Role (STEPFUNCTIONS-001)",
    short_description="Create and execute a Step Functions state machine with a privileged role to make API calls as that role.",
    description="Detect principals who can pass IAM roles, create Step Functions state machines, and start executions. A state machine executes tasks with an attached privileged role, allowing privileged API calls as that role.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - STEPFUNCTIONS-001 - iam:PassRole + states:CreateStateMachine + states:StartExecution",
        link="https://pathfinding.cloud/paths/stepfunctions-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with iam:PassRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(passrole_policy:AWSPolicy)-[:STATEMENT]->(stmt_passrole:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt_passrole)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['iam:*', 'iam:passrole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find states:createstatemachine permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['states:*', 'states:createstatemachine']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Find states:startexecution permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act3:AWSPolicyStatementActionItem)
        WHERE toLower(act3.value) IN ['states:*', 'states:startexecution']
            OR act3.value = '*'
        WITH DISTINCT aws, principal, stmt_passrole, path_principal

        // Pre-aggregate the PassRole statement resources (see docs: Avoiding Cartesian Products)
        MATCH (stmt_passrole)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WITH aws, principal, path_principal, collect(DISTINCT res.value) AS res_values
        WITH aws, principal, path_principal, res_values, ('*' IN res_values) AS res_wildcard

        // Target role that trusts the states.amazonaws.com service and can be passed
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'states.amazonaws.com'}})
        WITH path_principal, path_target, res_values, res_wildcard,
             target_role.name AS rname, target_role.arn AS rarn
        WHERE res_wildcard
            OR size([rv IN res_values WHERE rv CONTAINS rname OR rarn CONTAINS rv]) > 0

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# STEPFUNCTIONS-002
AWS_STEPFUNCTIONS_PRIVESC_UPDATE_STATE_MACHINE = AttackPathsQueryDefinition(
    id="aws-stepfunctions-privesc-update-state-machine",
    name="Step Functions Existing State Machine Update (STEPFUNCTIONS-002)",
    short_description="Update an existing Step Functions state machine and execute it to make API calls as its privileged role.",
    description="Detect principals who can update Step Functions state machines and start executions. Editing an existing state machine that already has a privileged role lets an actor run arbitrary tasks as that role without iam:PassRole. The graph does not model which state machine uses which role, so this lists every role trusting the states.amazonaws.com service; each result needs manual review to confirm an existing state machine actually uses the role.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - STEPFUNCTIONS-002 - states:UpdateStateMachine + states:StartExecution",
        link="https://pathfinding.cloud/paths/stepfunctions-002",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with states:updatestatemachine permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['states:*', 'states:updatestatemachine']
            OR act.value = '*'
        WITH DISTINCT aws, principal, path_principal

        // Find states:startexecution permission
        MATCH (principal)-[:POLICY]->(:AWSPolicy)-[:STATEMENT]->(:AWSPolicyStatement {{effect: 'Allow'}})-[:HAS_ACTION]->(act2:AWSPolicyStatementActionItem)
        WHERE toLower(act2.value) IN ['states:*', 'states:startexecution']
            OR act2.value = '*'
        WITH DISTINCT aws, principal, path_principal

        // Target role attached to the existing resource, trusting the states.amazonaws.com service
        MATCH path_target = (aws)--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(:AWSPrincipal {{arn: 'states.amazonaws.com'}})

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# STS-001
AWS_STS_PRIVESC_ASSUME_ROLE = AttackPathsQueryDefinition(
    id="aws-sts-privesc-assume-role",
    name="Role Assumption for Privilege Escalation (STS-001)",
    short_description="Assume IAM roles with elevated permissions by exploiting bidirectional trust between the starting principal and the target role.",
    description="Detect principals who can assume other IAM roles via sts:AssumeRole. When a principal has sts:AssumeRole permission and the target role's trust policy allows the principal to assume it (bidirectional trust), the attacker gains all permissions of the target role. This enables privilege escalation when the target role has higher privileges than the starting principal.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - STS-001 - sts:AssumeRole",
        link="https://pathfinding.cloud/paths/sts-001",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find principals with sts:AssumeRole permission
        MATCH path_principal = (aws:AWSAccount {{id: $provider_uid}})--(principal:AWSPrincipal)-[:POLICY]->(policy:AWSPolicy)-[:STATEMENT]->(stmt:AWSPolicyStatement {{effect: 'Allow'}})
        MATCH (stmt)-[:HAS_ACTION]->(act:AWSPolicyStatementActionItem)
        WHERE toLower(act.value) IN ['sts:*', 'sts:assumerole']
            OR act.value = '*'
        WITH DISTINCT aws, principal, stmt, path_principal

        // Find target roles the principal can assume (bidirectional trust via Cartography)
        MATCH path_target = (aws)--(target_role:AWSRole)<-[:STS_ASSUMEROLE_ALLOW]-(principal)
        MATCH (stmt)-[:HAS_RESOURCE]->(res:AWSPolicyStatementResourceItem)
        WHERE res.value = '*'
            OR res.value CONTAINS target_role.name
            OR target_role.arn CONTAINS res.value

        WITH DISTINCT path_principal, path_target
        WITH collect(path_principal) + collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# STS-002
AWS_STS_PRIVESC_CROSS_ACCOUNT_TRUST = AttackPathsQueryDefinition(
    id="aws-sts-privesc-cross-account-trust",
    name="Cross-Account Role Trust for Privilege Escalation (STS-002)",
    short_description="Roles that trust an external account's root principal can be assumed by any principal in that account, enabling confused-deputy escalation.",
    description="Detect IAM roles whose trust policy allows an external AWS account root principal (arn:aws:iam::<account-id>:root) to assume them. Any principal in the trusted external account that holds sts:AssumeRole can assume the role and gain its permissions, which is the confused-deputy escalation surface. The ingested graph does not record trust-policy conditions, so roles protected by an sts:ExternalId condition cannot be filtered out automatically and are surfaced here for manual review.",
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - STS-002 - sts:AssumeRole",
        link="https://pathfinding.cloud/paths/sts-002",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find roles that trust an external account's root principal (cross-account trust)
        MATCH path_target = (aws:AWSAccount {{id: $provider_uid}})--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(trusted:AWSRootPrincipal)
        WHERE trusted.arn CONTAINS ':root'
            AND NOT trusted.arn CONTAINS aws.id

        WITH DISTINCT path_target
        WITH collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# STS-003
AWS_STS_PRIVESC_WILDCARD_TRUST = AttackPathsQueryDefinition(
    id="aws-sts-privesc-wildcard-trust",
    name="Potential Wildcard Role Trust (STS-003)",
    short_description="Potential wildcard role trusts that need manual review before they are treated as assumable.",
    description='Find IAM roles linked to a wildcard principal ("AWS": "*"). The ingested graph does not preserve trust-policy Effect or Condition fields, so a match can come from a Deny statement or a restricted Allow statement. Treat each result as a candidate for manual review, not as a confirmed assumable role.',
    attribution=AttackPathsQueryAttribution(
        text="pathfinding.cloud - STS-003 - sts:AssumeRole",
        link="https://pathfinding.cloud/paths/sts-003",
    ),
    provider="aws",
    outcome=AttackPathsQueryOutcome.PRIVILEGE_ESCALATION,
    cypher=f"""
        // Find roles linked to a wildcard principal for manual review
        MATCH path_target = (aws:AWSAccount {{id: $provider_uid}})--(target_role:AWSRole)-[:TRUSTS_AWS_PRINCIPAL]->(trusted:AWSPrincipal)
        WHERE trusted.arn = '*'

        WITH DISTINCT path_target
        WITH collect(path_target) AS paths
        UNWIND paths AS p
        UNWIND nodes(p) AS n

        WITH paths, collect(DISTINCT n) AS unique_nodes
        UNWIND unique_nodes AS n

        OPTIONAL MATCH (n)-[pfr:HAS_FINDING]-(pf:{PROWLER_FINDING_LABEL} {{status: 'FAIL'}})

        RETURN paths, collect(DISTINCT pf) as dpf, collect(DISTINCT pfr) as dpfr
    """,
    parameters=[],
)

# AWS Queries List

AWS_QUERIES: list[AttackPathsQueryDefinition] = [
    AWS_INTERNET_EXPOSED_EC2_SENSITIVE_S3_ACCESS,
    AWS_RDS_INSTANCES,
    AWS_RDS_UNENCRYPTED_STORAGE,
    AWS_S3_ANONYMOUS_ACCESS_BUCKETS,
    AWS_IAM_STATEMENTS_ALLOW_ALL_ACTIONS,
    AWS_IAM_STATEMENTS_ALLOW_DELETE_POLICY,
    AWS_IAM_STATEMENTS_ALLOW_CREATE_ACTIONS,
    AWS_EC2_INSTANCES_INTERNET_EXPOSED,
    AWS_SECURITY_GROUPS_OPEN_INTERNET_FACING,
    AWS_CLASSIC_ELB_INTERNET_EXPOSED,
    AWS_ELBV2_INTERNET_EXPOSED,
    AWS_EKS_PUBLIC_CLUSTER_ADMIN,
    AWS_INTERNET_EXPOSED_ECS_OVERPRIVILEGED_TASK_ROLE,
    AWS_PUBLIC_IP_RESOURCE_LOOKUP,
    AWS_APPRUNNER_PRIVESC_PASSROLE_CREATE_SERVICE,
    AWS_APPRUNNER_PRIVESC_UPDATE_SERVICE,
    AWS_BATCH_PRIVESC_PASSROLE_SUBMIT_JOB,
    AWS_BATCH_PRIVESC_SUBMIT_EXISTING_JOB,
    AWS_BEDROCK_PRIVESC_PASSROLE_CODE_INTERPRETER,
    AWS_BEDROCK_PRIVESC_INVOKE_CODE_INTERPRETER,
    AWS_BRAKET_PRIVESC_PASSROLE_CREATE_JOB,
    AWS_CLOUDFORMATION_PRIVESC_PASSROLE_CREATE_STACK,
    AWS_CLOUDFORMATION_PRIVESC_UPDATE_STACK,
    AWS_CLOUDFORMATION_PRIVESC_PASSROLE_CREATE_STACKSET,
    AWS_CLOUDFORMATION_PRIVESC_PASSROLE_UPDATE_STACKSET,
    AWS_CLOUDFORMATION_PRIVESC_CHANGESET,
    AWS_CODEBUILD_PRIVESC_PASSROLE_CREATE_PROJECT,
    AWS_CODEBUILD_PRIVESC_START_BUILD,
    AWS_CODEBUILD_PRIVESC_START_BUILD_BATCH,
    AWS_CODEBUILD_PRIVESC_PASSROLE_CREATE_PROJECT_BATCH,
    AWS_CODEDEPLOY_PRIVESC_CREATE_DEPLOYMENT,
    AWS_COGNITO_PRIVESC_PASSROLE_SET_IDENTITY_POOL_ROLES,
    AWS_DATAPIPELINE_PRIVESC_PASSROLE_CREATE_PIPELINE,
    AWS_EC2_PRIVESC_PASSROLE_IAM,
    AWS_EC2_PRIVESC_MODIFY_INSTANCE_ATTRIBUTE,
    AWS_EC2_PRIVESC_PASSROLE_SPOT_INSTANCES,
    AWS_EC2_PRIVESC_LAUNCH_TEMPLATE,
    AWS_EC2INSTANCECONNECT_PRIVESC_SEND_SSH_PUBLIC_KEY,
    AWS_ECS_PRIVESC_PASSROLE_CREATE_SERVICE,
    AWS_ECS_PRIVESC_PASSROLE_RUN_TASK,
    AWS_ECS_PRIVESC_PASSROLE_CREATE_SERVICE_EXISTING_CLUSTER,
    AWS_ECS_PRIVESC_PASSROLE_RUN_TASK_EXISTING_CLUSTER,
    AWS_ECS_PRIVESC_PASSROLE_START_TASK_EXISTING_CLUSTER,
    AWS_ECS_PRIVESC_EXECUTE_COMMAND,
    AWS_ECS_PRIVESC_PASSROLE_START_EXISTING_TASK,
    AWS_EMR_PRIVESC_PASSROLE_RUN_JOB_FLOW,
    AWS_EMRSERVERLESS_PRIVESC_PASSROLE_START_JOB,
    AWS_GAMELIFT_PRIVESC_PASSROLE_CREATE_FLEET,
    AWS_GLUE_PRIVESC_PASSROLE_DEV_ENDPOINT,
    AWS_GLUE_PRIVESC_UPDATE_DEV_ENDPOINT,
    AWS_GLUE_PRIVESC_PASSROLE_CREATE_JOB,
    AWS_GLUE_PRIVESC_PASSROLE_CREATE_JOB_TRIGGER,
    AWS_GLUE_PRIVESC_PASSROLE_UPDATE_JOB,
    AWS_GLUE_PRIVESC_PASSROLE_UPDATE_JOB_TRIGGER,
    AWS_GLUE_PRIVESC_PASSROLE_CREATE_SESSION,
    AWS_IAM_PRIVESC_CREATE_POLICY_VERSION,
    AWS_IAM_PRIVESC_CREATE_ACCESS_KEY,
    AWS_IAM_PRIVESC_DELETE_CREATE_ACCESS_KEY,
    AWS_IAM_PRIVESC_CREATE_LOGIN_PROFILE,
    AWS_IAM_PRIVESC_PUT_ROLE_POLICY,
    AWS_IAM_PRIVESC_UPDATE_LOGIN_PROFILE,
    AWS_IAM_PRIVESC_PUT_USER_POLICY,
    AWS_IAM_PRIVESC_ATTACH_USER_POLICY,
    AWS_IAM_PRIVESC_ATTACH_ROLE_POLICY,
    AWS_IAM_PRIVESC_ATTACH_GROUP_POLICY,
    AWS_IAM_PRIVESC_PUT_GROUP_POLICY,
    AWS_IAM_PRIVESC_UPDATE_ASSUME_ROLE_POLICY,
    AWS_IAM_PRIVESC_ADD_USER_TO_GROUP,
    AWS_IAM_PRIVESC_ATTACH_ROLE_POLICY_ASSUME_ROLE,
    AWS_IAM_PRIVESC_ATTACH_USER_POLICY_CREATE_ACCESS_KEY,
    AWS_IAM_PRIVESC_CREATE_POLICY_VERSION_ASSUME_ROLE,
    AWS_IAM_PRIVESC_PUT_ROLE_POLICY_ASSUME_ROLE,
    AWS_IAM_PRIVESC_PUT_USER_POLICY_CREATE_ACCESS_KEY,
    AWS_IAM_PRIVESC_ATTACH_ROLE_POLICY_UPDATE_ASSUME_ROLE,
    AWS_IAM_PRIVESC_CREATE_POLICY_VERSION_UPDATE_ASSUME_ROLE,
    AWS_IAM_PRIVESC_PUT_ROLE_POLICY_UPDATE_ASSUME_ROLE,
    AWS_IAM_PRIVESC_DELETE_USER_PERMISSIONS_BOUNDARY,
    AWS_IAM_PRIVESC_DELETE_ROLE_BOUNDARY_ASSUME_ROLE,
    AWS_IMAGEBUILDER_PRIVESC_PASSROLE_CREATE_IMAGE,
    AWS_KINESISANALYTICS_PRIVESC_PASSROLE_CREATE_APP,
    AWS_LAMBDA_PRIVESC_PASSROLE_CREATE_FUNCTION,
    AWS_LAMBDA_PRIVESC_PASSROLE_CREATE_FUNCTION_EVENT_SOURCE,
    AWS_LAMBDA_PRIVESC_UPDATE_FUNCTION_CODE,
    AWS_LAMBDA_PRIVESC_UPDATE_FUNCTION_CODE_INVOKE,
    AWS_LAMBDA_PRIVESC_UPDATE_FUNCTION_CODE_ADD_PERMISSION,
    AWS_LAMBDA_PRIVESC_PASSROLE_CREATE_FUNCTION_ADD_PERMISSION,
    AWS_OMICS_PRIVESC_PASSROLE_START_RUN,
    AWS_SAGEMAKER_PRIVESC_PASSROLE_CREATE_NOTEBOOK,
    AWS_SAGEMAKER_PRIVESC_PASSROLE_CREATE_TRAINING_JOB,
    AWS_SAGEMAKER_PRIVESC_PASSROLE_CREATE_PROCESSING_JOB,
    AWS_SAGEMAKER_PRIVESC_PRESIGNED_NOTEBOOK_URL,
    AWS_SAGEMAKER_PRIVESC_LIFECYCLE_CONFIG_NOTEBOOK,
    AWS_SCHEDULER_PRIVESC_PASSROLE_CREATE_SCHEDULE,
    AWS_SSM_PRIVESC_START_SESSION,
    AWS_SSM_PRIVESC_SEND_COMMAND,
    AWS_SSM_PRIVESC_PASSROLE_AUTOMATION,
    AWS_SSO_PRIVESC_PERMISSION_SET_ESCALATION,
    AWS_SSO_PRIVESC_ATTACH_MANAGED_POLICY,
    AWS_SSO_PRIVESC_PUT_INLINE_POLICY,
    AWS_STEPFUNCTIONS_PRIVESC_PASSROLE_CREATE_STATE_MACHINE,
    AWS_STEPFUNCTIONS_PRIVESC_UPDATE_STATE_MACHINE,
    AWS_STS_PRIVESC_ASSUME_ROLE,
    AWS_STS_PRIVESC_CROSS_ACCOUNT_TRUST,
    AWS_STS_PRIVESC_WILDCARD_TRUST,
]
