# Too Many Findings, Not Enough Meaning: Building an AWS-Native Security Graph for Permission Governance, Boundary Detection, and Threat Containment

## Abstract

Your AWS environment changed again overnight. IAM roles gained or retained access to thousands of resources, test accounts acquired new network paths into protected workloads, Inspector reported vulnerable assets, and GuardDuty raised suspicious-activity findings. Which of these signals represents real business risk—and which Security Group, IAM permission, or AWS relationship should defenders change first?

Most cloud security tools answer only one part of that question. Static IAM analysis shows what a role can do, but not how those permissions are used on each connected resource. CloudTrail shows observed activity, but not whether an unusual permission reaches a critical business asset. Raw graph diff reports every changed edge, but not whether hundreds of edges represent one boundary failure. Inspector and GuardDuty identify local asset risk, but do not explain the downstream network, identity, and business impact.

In this talk, we will show how we built an AWS-native security graph that combines network reachability, IAM permissions, CloudTrail behavior, AWS-native security findings, business context, and root-cause evidence. In a recent enterprise snapshot, the graph contained 61,330 active nodes and more than 5.9 million security-relevant relationships, including 4.32 million network edges and 1.61 million permission edges.

We will present two relationship-level permission analyses using 30 days of CloudTrail activity for 238 IAM roles associated with business-critical assets. The first compares configured and observed actions for each role-to-resource relationship to identify least-privilege review candidates. The second derives dominant permission patterns across groups of similar adjacent resources and identifies individual configuration outliers. The resulting report surfaced findings for 97 roles. Permission-convergence analysis compressed 37,483 adjacent relationships into 137 reviewable findings, while peer analysis identified isolated exceptions inside resource groups containing as many as 3,761 neighbors. Unobserved actions are treated as evidence for review—not as instructions for automatic removal.

We will also show how risk-adaptive aggregation converts network change into operational boundary events. In one cross-snapshot analysis, the system identified 1,670 newly added test-to-non-test network edges. Rather than generating 1,670 alerts, it preserved the edges as evidence and compressed them into 29 events: 28 destination-centric alerts involving business-critical assets or protected VPCs, and one account-pair summary. In one case, 92 new edges from two test accounts converged on a single critical EC2 workload and became one actionable alert tied to the Security Groups responsible for the access.

Finally, we will explain how the graph incorporates AWS-native exposure features, Inspector vulnerability evidence, and GuardDuty threat evidence to create explainable risk states. Inspector tells us what may be exploitable. GuardDuty tells us what may already be happening. The graph tells us what the affected asset can reach, why it matters to the business, and which AWS control can contain it.

Attendees will leave with practical algorithms and design patterns for turning millions of AWS relationships into a small number of explainable permission findings, business-boundary events, and defensive decisions.

## Audience Takeaways

1. A practical method for building an AWS-native security graph that combines network reachability, IAM permissions, CloudTrail behavior, Inspector and GuardDuty findings, business-critical asset context, and remediable AWS root-cause evidence.
2. Relationship-level techniques for comparing configured and observed IAM actions, finding permission outliers among thousands of similar adjacent resources, and converting the results into reviewable least-privilege governance candidates rather than unsafe automatic removals.
3. A risk-adaptive approach for preserving large volumes of graph evidence while compressing them into business-relevant events, tracing those events to Security Groups and IAM configurations, and using AWS-native threat and vulnerability evidence to prioritize containment.

## Presentation Outline

### I. Introduction: Too Many Findings, Not Enough Meaning

Your AWS environment changed again overnight. New network relationships appeared, permissions shifted, resources were replaced, and security tools generated another wave of findings. But which of those changes actually made a critical business asset easier to reach, misuse, or compromise?

Cloud security teams already collect the necessary evidence. IAM describes what identities are allowed to do. CloudTrail records which actions were observed. Security Groups and routes define network connectivity. GuardDuty and vulnerability scanners identify suspicious activity and weaknesses. Business metadata identifies owners and critical systems. The problem is that these signals are usually analyzed separately, leaving defenders to reconstruct the real risk by hand.

In this part of the talk, we will introduce the central problem: cloud risk is created by relationships, not isolated findings. A broad permission matters differently when it reaches a critical data service. A new network edge matters differently when it connects a test account to a protected production workload. A vulnerability matters differently when the affected asset is Internet-facing, carries an IAM role, and has downstream access to important business systems.

To represent both network reachability and identity permissions as analyzable relationships in a single graph, we standardize and engineer the construction process as follows.

All relationships are derived directly from AWS native configuration—no traffic capture or agent deployment is required. Network edges pass through three filtering layers: subnet route reachability, Security Group rule matching, and Network Firewall policy evaluation. Only node pairs that survive all three layers produce a NETWORK_ACCESS edge. Permission edges are derived from flattened IAM Policy Statements. Each resolved Action is mapped to a security-relevant sub-type, and sub-types are grouped into six edge categories:

| Edge Type             | Security Meaning                                     | Example Actions                                    |
| --------------------- | ---------------------------------------------------- | -------------------------------------------------- |
| `ADMIN_ACCESS`      | Wildcard permissions on target (weight fixed at 1.0) | `*`                                              |
| `IDENTITY_TRANSFER` | Can assume another identity                          | `sts:AssumeRole`                                 |
| `PRIVILEGE_CONTROL` | Can modify or escalate IAM permissions               | `iam:AttachRolePolicy`, `iam:PassRole`         |
| `CODE_PUBLISH`      | Can modify code or trigger deployments               | `lambda:UpdateFunctionCode`, `ecr:PutImage`    |
| `CREDENTIAL_ACCESS` | Can read or destroy secrets and keys                 | `secretsmanager:GetSecretValue`, `kms:Decrypt` |
| `STORAGE_WRITE`     | Can write, delete, or destroy data                   | `s3:DeleteObject`, `rds:DeleteDBInstance`      |

Each permission edge carries a weight between 0 and 1, computed from matched sub-type scores using a marginal-diminishing formula: `weight = s₁ + s₂×0.15 + s₃×0.075 + ...`, capped at 1.0. For example, an edge that matches both `iam:AttachRolePolicy` (score 0.90) and `iam:PassRole` (score 0.90) receives weight `0.90 + 0.90×0.15 = 1.0`, signaling a high-severity privilege escalation path.
After graph construction, intermediate nodes such as ENIs, Security Groups, and route tables are removed from the final graph, but the security information they carry—specific SG rules, ports, protocols, and CIDR ranges—is preserved as edge properties. This allows downstream analysis and alerts to reference actual AWS control evidence without tracing back through intermediate layers. A representative network edge looks like:

```json
{
  "edge_type": "NETWORK_ACCESS",
  "source_id": "arn:aws:ec2:us-east-1:111111111111:instance/i-0a1b2c3d",
  "target_id": "arn:aws:ec2:us-east-1:222222222222:instance/i-4e5f6a7b",
  "cross_account": true,
  "source_sg_arns": ["arn:aws:ec2:us-east-1:222222222222:security-group/sg-abc123"],
  "source_sg_rules": [{
    "sg_arn": "arn:aws:ec2:us-east-1:222222222222:security-group/sg-abc123",
    "rule_set": [
      {"direction": "inbound", "protocol": "tcp", "port_range": "22",
       "source": {"type": "cidr", "value": "0.0.0.0/0"}},
      {"direction": "inbound", "protocol": "tcp", "port_range": "443",
       "source": {"type": "cidr", "value": "0.0.0.0/0"}}
    ]
  }]
}
```

A representative permission edge looks like:

```json
{
  "edge_type": "PRIVILEGE_CONTROL",
  "source_id": "arn:aws:iam::111111111111:role/DeployRole",
  "target_id": "arn:aws:iam::111111111111:role/AdminRole",
  "weight": 0.95,
  "sub_types": ["role_policy_modify", "role_binding"],
  "sub_scores": {"role_policy_modify": 0.90, "role_binding": 0.90},
  "effective_actions": ["iam:AttachRolePolicy", "iam:PutRolePolicy", "iam:PassRole"],
  "all_actions": ["iam:AttachRolePolicy", "iam:PutRolePolicy", "iam:PassRole",
                   "iam:ListRoles", "iam:GetRole"],
  "source_policy_arns": ["arn:aws:iam::111111111111:policy/DeployPolicy"]
}
```

The effective_actions field contains only security-relevant actions that triggered a sub-type match; all_actions preserves the full set of granted actions for governance review. The source_policy_arns field traces the edge back to the specific IAM Policies that produced it.

To quantify each node's position in attack-relevant paths, we run bidirectional Personalized PageRank on the graph. Forward PR propagates from Internet entry nodes, measuring how easily an attacker can reach each node from the public network. Backward PR propagates from L1/L2 critical business assets on a reversed graph, measuring each node's ability to impact critical services. The final score is the geometric mean: combined = √(forward × backward). Only nodes that are both reachable from the Internet and connected to critical business assets receive high scores. On top of PageRank, we extract 30 per-node features and run a three-layer Isolation Forest—global baseline, per-resource-type, and per-business-tag—to detect structural anomalies at different granularities.

The security graph can be imported into Neo4j or Apache AGE for interactive analysis using Cypher. For example, to enumerate all attack paths from the Internet to a critical asset:

```SQL
MATCH path = (src)-[*1..5]->(tgt {node_id: '<target asset ARN>'})
WHERE src.node_id STARTS WITH 'Internet_'
RETURN path,
       [r IN relationships(path) | type(r)] AS edge_types,
       length(path) AS hops
ORDER BY hops;
```

Defenders can also write custom pattern queries to encode organization-specific compliance requirements as repeatable graph searches, and re-run the same queries after remediation to verify that target paths have been eliminated.

We will frame the questions that guide the rest of the presentation:

* What can this asset or identity reach?
* Which permissions were configured, and which were actually observed in use?
* Did an ordinary AWS change create a new business-critical path?
* Which Security Group, IAM permission, or cloud relationship caused the risk?
* What is the smallest defensive action that can remove the path?

We will then introduce our approach: an AWS-native security graph that continuously connects network reachability, identity permissions, observed behavior, security findings, and business context. In a recent enterprise snapshot, the graph contained 61,330 active nodes and more than 5.9 million network and permission relationships. We use this graph to analyze 30 days of permission behavior, detect meaningful boundary changes across graph snapshots, and trace risks back to the AWS objects defenders can actually change.

### II. Building an AWS-Native Security Graph at Enterprise Scale

Before defenders can connect cloud findings, they need an accurate model of how the environment is connected. A list of AWS resources is not enough. The security meaning lies in the relationships between workloads, networks, identities, permissions, accounts, and critical business assets.

In this section, we will explain how we use AWS-native interfaces to construct a security graph from cloud configuration and business metadata. The graph represents several types of security-relevant information:

* **Resource nodes:** AWS accounts, VPCs, subnets, workloads, identities, services, and other cloud objects.
* **Network relationships:** Reachability derived from Security Groups, routes, VPC connectivity, Transit Gateway relationships, and other network controls.
* **Permission relationships:** Actions that identities or services can perform on adjacent AWS resources.
* **Business context:** Production and test classifications, ownership, protected environments, and business-critical assets.
* **Root-cause evidence:** The Security Group, route, IAM policy, trust relationship, or other AWS object responsible for creating each relationship.

In a recent enterprise AWS snapshot, the graph contained 61,330 active nodes and 5,925,628 security-relevant relationships. These included 4,320,479 network edges and 1,605,149 permission edges. At this scale, even a small configuration change can create hundreds or thousands of new relationships, making manual review and isolated alerting impractical.

We will explain how network and permission edges are normalized so that they can be analyzed together. A network edge answers whether one node can reach another. A permission edge describes which actions an identity can perform on an adjacent resource. Business context then identifies whether the destination belongs to a protected production environment or supports a critical business service.

We will also show why retaining root-cause evidence is essential. A graph path is not actionable if it only says that one asset can reach another. Defenders need to know which Security Group rule, IAM permission, route, or trust relationship created the path so they can verify the finding and determine what to change.

The graph is updated as AWS resources and relationships change. This provides a consistent foundation for the analyses that follow: comparing configured permissions with observed behavior, detecting new network relationships across snapshots, and tracing security-relevant changes back to the AWS controls that caused them.

### III. What Permissions Are Actually Used? 30-Day Behavior and Configuration Analysis

Static IAM analysis tells defenders what a role is allowed to do, but not how those permissions are used across the resources connected to that role. A single role may carry thousands of resource relationships, with different action sets and different business impact. Reviewing the policy only at the role level can hide both excessive privilege and one-off configuration errors.

In this section, we will explain how we combined the static permission graph with 30 days of CloudTrail activity for 238 IAM roles associated with business-critical assets. We preserve the relationship between each role, its adjacent resources, and the actions available on those resources:

> IAM role → adjacent resource → configured actions → observed actions

This relationship-level model allows the same role to be evaluated differently depending on the resource it reaches. It also lets us distinguish two problems that are often grouped together: permissions that are much broader than observed behavior, and individual resource relationships that do not match their peers.

#### Permission-Convergence Analysis

For each role and adjacent resource type, we compare the statically configured action set with the actions observed during the previous 30 days. We record:

* The number of adjacent resources affected
* The configured action set
* The actions observed in CloudTrail
* The actions not observed during the analysis window
* The resulting permission-usage gap
* The business and graph context of the affected resources

The July 13 findings report contained 97 of the 238 analyzed roles with at least one permission-usage or configuration-consistency finding. Permission-convergence findings were produced for 88 roles, or 37.0% of the roles analyzed.

Across those roles, the system generated 137 role-to-resource-type convergence findings covering 37,483 adjacent role-resource relationships. The findings contained 1,909 configured action entries. Only 43 action entries were observed during the 30-day window, while 1,866 were flagged as candidates for permission-convergence review.

In 120 of the 137 findings—87.6%—none of the configured actions were observed during the analysis window. These findings covered multiple AWS resource types, including IAM roles, S3 buckets, SQS queues, Lambda functions, RDS instances and clusters, ECR repositories, EC2 instances, KMS keys, Secrets Manager resources, and CodeBuild projects.

We will explain why this does not mean that 97.7% of the reported permissions can be removed safely. CloudTrail records observed activity; it does not prove future business intent. A deployment permission may be used only during an emergency, a release, or an infrequent recovery operation. We therefore treat unobserved actions as review evidence, not automatic revocation instructions.

Graph context helps determine which findings require the most care. An unobserved read action on an isolated development resource may be a routine cleanup candidate. An unobserved `iam:PassRole`, role-management action, KMS action, or permission that reaches a business-critical service may require owner confirmation, additional observation, or a narrower resource scope rather than immediate removal.

#### Peer Configuration Outlier Analysis

Behavioral underuse is only one source of permission risk. Configuration inconsistency can reveal accidental, incomplete, or exceptional privilege even when a role’s overall policy appears normal.

For each role, we group adjacent resources of the same type and derive the dominant permission pattern within that local peer group. We then identify individual relationships whose action sets differ from the pattern followed by most comparable resources.

For example:

* One role may reach hundreds or thousands of other roles with the same action set.
* Most S3 buckets connected to a build role may expose the same permissions.
* Most EC2 instances connected to an operations role may follow a common configuration.
* A single relationship with additional or missing actions becomes a reviewable outlier.

The July 13 analysis identified 35 configuration-outlier patterns across 30 of the 238 roles. These patterns contained 45 reported outlier occurrences. The peer groups had a median size of 690 adjacent resources, and the largest contained 3,761.

This is important because the useful signal is often extremely small compared with the surrounding graph. In one anonymized case, a deployment role was connected to 3,761 adjacent IAM roles. A total of 3,760 followed the dominant permission pattern, while one relationship differed. That outlier exposed three IAM actions; two had been observed, while `iam:PassRole` had not.

The same deployment role also reached 3,866 ECR repositories with 11 configured actions. Only two actions were observed during the 30-day window, leaving nine actions as permission-convergence candidates.

In another case, an automation role had a single configuration outlier among 3,483 adjacent IAM roles. The outlier exposed six IAM actions, none of which were observed during the analysis window, including `iam:PassRole`. The same role reached 36 Lambda resources with 36 configured actions; only four were observed, and 32 were flagged for convergence review.

These examples show why the two analyses must be combined. Permission-convergence analysis identifies the gap between configured capability and observed behavior. Peer analysis identifies the one relationship that differs from thousands of apparently equivalent neighbors. The graph then shows how many resources are affected, whether the relationship reaches a business-critical asset, and which IAM policy or permission statement requires review.

We will show:

* The scope of the 238-role, 30-day analysis
* Role-to-resource relationships and configured action sets
* Actions observed and not observed in CloudTrail
* Permission-convergence findings by resource type
* Dominant permission patterns within peer groups
* Individual relationships that deviate from those patterns
* Representative findings involving `iam:PassRole`, Lambda, ECR, S3, RDS, and other AWS services
* The affected business context and downstream graph relationships
* The IAM policy or permission object that defenders need to review

We will also discuss how these findings are used operationally. They are review and governance candidates, not automatic permission removals. Defenders still need to consider observation-window length, CloudTrail coverage, emergency workflows, deployment cycles, and the operational purpose of each role.

### IV. When a Routine Network Change Breaks a Business Boundary

AWS network relationships change continuously. Security Groups are updated, workloads are replaced, VPC connectivity evolves, and new resources inherit existing configurations. Most of these changes are operationally normal. The defensive challenge is determining when an ordinary network change creates an unintended path from a test environment into a production-controlled environment or exposes a business-critical asset.

In this section, we will explain how we compare consecutive AWS network-graph snapshots and convert large volumes of edge-level change into a small number of operational boundary alerts.

The analysis follows this workflow:

> Added graph edges → cross-environment filtering → destination criticality classification → risk-adaptive aggregation → Security Group attribution

#### Filtering for Security-Relevant Cross-Environment Change

The algorithm does not alert on every edge added to the graph. It first selects only newly added relationships that meet all of the following conditions:

* The relationship is a `NETWORK_ACCESS` edge.
* The source belongs to a designated test account.
* The destination belongs to a non-test account.
* The relationship crosses an AWS account boundary.
* The source and destination are real AWS resources rather than Internet placeholder nodes.
* The source and destination accounts can be resolved from graph metadata or their ARNs.

This directional model intentionally evaluates test-to-non-test connectivity. Reverse production-to-test relationships are outside the scope of this detector.

In one cross-snapshot analysis, this filtering stage identified 1,670 newly added test-to-non-test network edges. The previous snapshot contained 11,903 existing test-to-non-test edges across 11 account pairs. The new edges involved eight source-and-destination account pairs.

These 1,670 edges were already security-relevant changes. The next challenge was not to discard them as noise, but to prevent 1,670 edge-level alerts from overwhelming defenders.

#### Risk-Adaptive Alert Compression

We preserve every qualifying edge as evidence, but aggregate the edges according to the business importance and remediation scope of their destinations.

The algorithm uses two aggregation strategies.

##### High-Priority Critical-Destination Alerts

If the destination is a business-critical asset, or is located inside a protected VPC containing business-critical workloads, the edge is classified as high priority.

All new edges reaching the same critical destination node are grouped into one destination-centric alert.

This means that:

* Hundreds of source nodes may reach the same protected workload.
* The source nodes may belong to multiple test accounts.
* The graph may contain hundreds of distinct `NETWORK_ACCESS` edges.
* Defenders still receive one alert centered on the business asset they need to protect.

The alert preserves:

* The total number of new edges
* The set of source test accounts
* The destination account and resource
* The destination resource type
* Cross-account and cross-VPC context
* Business-critical destination context
* Representative edge evidence
* The Security Groups associated with the full group of edges
* A targeted remediation recommendation

##### Lower-Priority Account-Pair Summaries

If the destination is in a non-test account but is not identified as a business-critical target or part of a protected VPC, the new edges are not expanded into one alert per destination.

Instead, they are grouped by:

> Source test account → destination non-test account

This keeps lower-priority cross-environment connectivity visible while avoiding one alert per resource or edge.

#### From 1,670 Edges to 29 Alerts

Using these two aggregation strategies, the analysis converted 1,670 qualifying network edges into 29 operational alerts:

* 28 destination-centric high-priority alerts involving business-critical assets or protected VPCs
* 1 lower-priority account-pair summary

This reduced the number of defender-facing units by approximately 98.3%, with each alert representing an average of approximately 57.6 underlying network edges.

This is not simple deletion or deduplication. The original edges remain attached to the analysis as evidence. The compression changes the operational unit from an individual graph edge to a business-relevant event with a shared target or remediation scope.

#### Case: 92 New Paths Become One Critical-Asset Alert

In one high-priority case, 92 nodes from two test accounts gained new direct network reachability to a single EC2 instance in another account. The destination was located inside a protected VPC containing business-critical workloads, and the new relationships crossed a VPC boundary.

At the graph level, this appeared as 92 distinct `NETWORK_ACCESS` edges.

At the operational level, all 92 edges answered the same defensive question:

> Why can workloads from two test accounts now directly reach this protected business asset?

Because the destination was the same, the algorithm grouped the 92 edges into one critical-destination alert. The alert summarized the number of affected source nodes and test accounts while retaining representative edge details and the evidence needed to investigate the full group.

This destination-centric model prevents defenders from investigating the same boundary failure 92 times.

#### Tracing the Boundary Failure to Security Groups

Alert compression is only useful if the resulting event can be mapped back to an AWS control that defenders can change.

For every qualifying network edge, the graph preserves the Security Group evidence associated with the relationship. When edges are grouped, the algorithm collects the Security Groups across the full alert group, removes duplicates, and generates a targeted recommendation to review the relevant ingress rules and remove unnecessary authorization from the test environment.

This is why the displayed representative edges and the Security Groups in the remediation recommendation may not be identical. The displayed edges are a small sample, while remediation evidence is aggregated across the complete set of edges represented by the alert.

The result is not simply:

> 92 new network paths exist.

It is:

> One business-critical EC2 workload gained 92 new direct connections from two test accounts, and these Security Groups should be reviewed to remove the access.

#### What the Algorithm Adds Beyond Raw Diff

A raw network diff answers:

* Which edges were added?
* Which edges were removed?
* Which account pairs contain changed connectivity?

The boundary algorithm answers:

* Is the change directed from a test environment into a non-test environment?
* Does it reach a business-critical asset or protected VPC?
* How many source nodes and test accounts converge on the same target?
* Should the event be investigated at the asset level or summarized at the account level?
* Which Security Groups created the connectivity?
* What AWS control should defenders review?

We will show:

* The consecutive network-graph snapshots
* The 11,903 existing cross-environment edges
* The 1,670 qualifying newly added edges
* The eight account pairs containing new connectivity
* The classification of critical and non-critical destinations
* The aggregation of 1,670 edges into 29 operational alerts
* The 28 critical-destination alerts and one account-pair summary
* The case in which 92 edges became one critical-asset alert
* The source accounts, destination resource, and cross-VPC evidence
* The Security Groups associated with the complete edge group
* The targeted ingress-rule remediation recommendation
* How the analysis can be repeated after a change to verify that the boundary has been restored

We will also discuss the limits of the result. Network reachability represents a possible communication path, not proof that unauthorized access or exploitation occurred. The algorithm identifies newly created exposure and organizes it according to business impact and remediation scope so defenders can determine whether the relationship is intended.

###V. From Millions of Relationships to Actionable Root Causes

At enterprise scale, graph analysis can easily reproduce the alert-fatigue problem it is supposed to solve. Our AWS security graph contains more than 5.9 million network and permission relationships. If every changed edge, unused action, inconsistent resource relationship, or reachable path became a separate alert, defenders would simply replace fragmented cloud findings with fragmented graph findings.

In this section, we will explain how we change the unit of analysis from individual relationships to governable security events.

The process has three stages:

> Preserve edge-level evidence → aggregate by security meaning → attribute the result to a remediable AWS object

#### Preserve the Evidence, Change the Operational Unit

We do not discard the underlying graph relationships. Every network or permission finding retains the evidence needed to explain:

* Which resources are connected
* Which accounts and environments are involved
* Which actions are configured
* Which actions were observed
* Which business-critical assets are affected
* Which AWS configuration created the relationship

The purpose of compression is not to hide detail. It is to stop presenting every low-level relationship as an independent incident.

Instead, we group related evidence according to the question a defender must answer and the AWS object they can actually change.

#### Compressing Permission Relationships into Governance Findings

The 30-day permission analysis operates across individual role-to-resource relationships, but defenders do not review tens of thousands of adjacent relationships one by one.

We organize these relationships into two remediation-oriented finding types.

##### Permission-Convergence Findings

Relationships are grouped by IAM role and adjacent resource type. Each finding summarizes:

* The number of affected adjacent resources
* The configured action set
* The observed action set
* The actions not observed during the 30-day window
* The business context and downstream impact
* The IAM role or permission configuration requiring review

In the July 13 analysis, 37,483 adjacent role-resource relationships were organized into 137 permission-convergence findings across 88 IAM roles.

This grouping lets one finding represent a repeated permission pattern across hundreds or thousands of resources. For example, one deployment role reached 3,866 ECR repositories with 11 configured actions. Only two actions were observed, leaving nine actions as convergence candidates. The defender reviews one repeated permission pattern rather than 3,866 separate resource relationships.

#### Peer Configuration Outlier Findings

For configuration-consistency analysis, the remediation unit is not every role-resource relationship. It is the small number of relationships that deviate from a dominant peer-group pattern.

The July 13 analysis identified 35 configuration-outlier patterns across 30 IAM roles. The peer groups had a median size of 690 adjacent resources and reached a maximum of 3,761.

In one case, 3,760 of 3,761 adjacent IAM-role relationships followed the dominant action pattern. Only one relationship differed, and the difference included an unobserved `iam:PassRole` action. The algorithm directs the defender to that single exceptional relationship instead of asking them to inspect all 3,761 neighbors.

This is a different form of compression:

> Thousands of apparently equivalent relationships → one local configuration exception

#### Compressing Network Edges into Boundary Events

Network changes require a different aggregation strategy because the remediation question depends on the destination’s business importance.

In one cross-snapshot analysis, 1,670 newly added test-to-non-test `NETWORK_ACCESS` edges were compressed into 29 operational alerts.

For high-priority relationships, all edges reaching the same business-critical destination are grouped into one destination-centric alert. For other cross-environment relationships, edges are summarized by source and destination account pair. The code preserves the full edge count and representative evidence while changing the defender-facing unit from an individual edge to a critical target or account-level event.

In the representative case discussed earlier:

> 92 new network edges
> → two source test accounts
> → one business-critical EC2 destination
> → one high-priority boundary alert

The defender investigates one business boundary failure rather than 92 individual connectivity changes.

#### Root-Cause Attribution

Aggregation alone is not enough. A useful alert must identify the AWS object responsible for the relationship.

For network findings, each edge retains the Security Group evidence associated with the connectivity. When multiple edges are grouped, the system collects and deduplicates the Security Groups across the complete alert group and generates a recommendation to review the relevant ingress rules.

For permission findings, the result identifies:

* The IAM role
* The affected resource type
* The configured and observed actions
* The exceptional or convergence-candidate actions
* The adjacent resources affected
* The business context requiring review

This creates a direct path from graph evidence to the governance object:

* Network exposure → Security Group or routing control
* Excessive or dormant capability → IAM role or permission configuration
* Peer inconsistency → exceptional role-resource permission relationship
* Cross-environment connectivity → destination asset and responsible Security Groups

#### Prioritizing by Impact and Remediation Scope

Not every compressed finding has the same defensive priority. We rank and present findings using context such as:

* Whether a business-critical asset is affected
* Whether the relationship crosses an account or environment boundary
* How many adjacent resources or graph edges are represented
* Whether sensitive actions such as `iam:PassRole` are involved
* Whether the finding affects one resource or a repeated pattern across thousands
* Whether the root cause can be changed through one AWS control

This helps defenders distinguish between:

* A large but expected repeated configuration
* One anomalous relationship hidden inside a large peer group
* A low-use permission with limited downstream impact
* A low-use permission that reaches critical services
* Hundreds of new edges caused by one boundary failure
* Multiple unrelated events that require separate remediation owners

#### What Defenders Receive

Instead of millions of graph relationships or thousands of low-level changes, the output is a small set of explainable findings containing:

* Affected business asset or permission scope
* Source and destination context
* Aggregated relationship count
* Representative evidence
* Configured and observed actions
* Business impact
* Root-cause AWS objects
* Remediation recommendation

We will show:

* How 37,483 adjacent permission relationships became 137 convergence findings
* How peer analysis isolated individual exceptions inside groups of up to 3,761 resources
* How 1,670 network edges became 29 business-boundary alerts
* How 92 edges targeting one critical EC2 became one destination-centric event
* How Security Group evidence is aggregated across the complete event
* How permission findings identify the role, resource type, and actions requiring review
* How business criticality and blast radius affect remediation priority
* How the same graph can be recomputed after a change to verify that the relevant relationship has been removed

We will also explain an important operational boundary: root-cause attribution does not mean every recommendation should be applied automatically. An unobserved IAM action may support an infrequent workflow, and a shared Security Group may protect legitimate connectivity. The graph narrows the investigation and identifies the control point; the defender still validates the intended business behavior before making the change.

### VI. From Static Exposure to Active Risk: AWS-Native Risk Enrichment and Containment

A vulnerability finding, an open port, or a GuardDuty alert can tell defenders that something may be wrong with an individual asset. It does not explain whether the asset is actually reachable, whether suspicious activity is already occurring, or what an attacker could reach next.

In this section, we will explain how we enrich graph nodes with AWS-native exposure, vulnerability, and threat evidence. We will then use graph relationships to determine the potential business impact of the affected asset.

The model separates two questions:

* **Threat state:** What evidence suggests that this asset is exposed, vulnerable, or under attack?
* **Graph impact:** If the asset is compromised, which identities, resources, accounts, and business-critical systems could be affected?

Keeping these dimensions separate makes the resulting risk state explainable. A node does not become high priority simply because it has a high-severity CVE or a public IP. Its priority changes as additional evidence appears and the graph reveals what the node can reach.

#### Exposure and Identity Context

We begin with characteristics derived directly from AWS configuration and graph relationships.

These include:

* Public IP or Elastic IP assignment
* Internet reachability
* Publicly exposed management ports
* Broad Security Group ingress rules
* Cross-account or cross-VPC network access
* Test-to-production connectivity
* Attached IAM roles
* Broad or sensitive IAM permissions
* Long-lived or historically generated credentials
* Downstream access to AWS resources

These features describe the asset’s potential attack surface and capability.

For example, an EC2 instance with no public route and no privileged identity presents a different risk from an Internet-facing EC2 instance exposing SSH and carrying a role with access to sensitive AWS resources.

Exposure context answers:

> Can an attacker reach this asset, and what capability does the asset already carry?

#### Inspector Vulnerability Evidence

Amazon Inspector adds vulnerability evidence to the affected workload or image.

We associate Inspector findings with the relevant graph nodes and retain information such as:

* Vulnerability or CVE identifier
* Finding severity
* Affected workload, package, or image
* First-seen and last-seen time
* Remediation status
* Available vulnerability context

Inspector tells us that an asset may contain an exploitable weakness. It does not tell us whether an attacker can reach the asset or whether exploitation is currently occurring.

The graph adds that missing context by connecting the finding to the asset’s network exposure, attached identity, reachable resources, and business importance.

For example, two workloads may contain the same vulnerability:

* One is isolated, carries no privileged role, and has no path to a critical system.
* The other is Internet-facing, exposes a management port, and carries an IAM role with downstream access to a business-critical service.

The technical vulnerability may be identical, but the defensive priority is not.

#### GuardDuty Active Threat Evidence

Amazon GuardDuty adds dynamic threat evidence.

GuardDuty findings may indicate activity such as:

* Reconnaissance or port probing
* Communication with suspicious or malicious infrastructure
* Credential misuse
* Unusual API activity
* Suspicious IAM behavior
* Unexpected network activity
* Compromise-related workload behavior

We associate each GuardDuty finding with the affected asset or identity and preserve its type, severity, first-seen time, last-seen time, and status.

GuardDuty answers a different question from Inspector:

> Is there evidence that this asset or identity is currently being scanned, attacked, or abused?

A vulnerable asset with no active threat evidence may remain a remediation priority. The same asset becomes more urgent when GuardDuty indicates active reconnaissance, suspicious access, or credential misuse.

#### Evidence-Driven Risk-State Escalation

We use the accumulated evidence to describe how the threat state of a node changes.

A simplified progression is:

##### Exposed

The asset has a reachable attack surface, such as a public IP, Internet path, or broadly open Security Group rule.

##### Vulnerable

The asset is exposed or reachable and has an Inspector finding or another known weakness.

##### Under Active Threat

GuardDuty reports suspicious or malicious activity associated with the asset or its identity.

##### Critical Active Risk

Active threat evidence is combined with graph relationships showing access to business-critical systems, sensitive resources, privileged identities, or other AWS accounts.

The colors used in the graph are a visual representation of these evidence states. The system must still explain why the state changed.

For every escalation, we will show:

* Which exposure feature was present
* Which Inspector finding added vulnerability evidence
* Which GuardDuty finding added active-threat evidence
* Which network or IAM relationships increased the potential impact
* Which business-critical assets were downstream

The goal is not to create another opaque risk score. It is to provide an evidence chain that defenders can verify.

#### Graph-Based Business Impact

Local threat evidence explains what is happening on one node. The graph explains what may happen next.

We evaluate relationships such as:

* Internet source to exposed workload
* Workload to attached IAM role
* IAM role to permitted AWS resources
* Role-to-role or cross-account access
* Network reachability to downstream workloads
* Access to sensitive data
* Paths into business-critical services
* Shared network or identity control points

A representative impact path may look like:

> Internet exposure → vulnerable EC2 → attached IAM role → sensitive AWS resource → business-critical service

The graph does not claim that every reachable path has been exploited. It identifies the plausible impact and blast radius that defenders should consider when prioritizing the finding.

This lets two identical Inspector findings receive different priorities based on:

* Exposure
* Active threat evidence
* Identity capability
* Cross-account reachability
* Downstream business criticality

A useful summary of the model is:

> Inspector tells us what may be exploitable. GuardDuty tells us what may already be under attack. The graph tells us what the affected asset can reach.

#### From Risk State to AWS-Native Containment

Risk-state escalation is only useful if defenders can identify how to contain the affected node.

We map the risk paths back to the AWS controls responsible for them, including:

* Security Group rules
* Public IP or public endpoint configuration
* IAM roles and policy statements
* Trust relationships
* Cross-account permissions
* Long-lived credentials
* Network routes or shared connectivity

Possible containment actions include:

* Restricting a Security Group ingress rule
* Moving the workload into an isolation Security Group
* Removing unnecessary public exposure
* Narrowing IAM actions or resource scope
* Detaching or restricting an attached IAM role
* Reducing an overly broad trust relationship
* Revoking or rotating credentials

The graph does not block a color. It identifies the relationship that creates the risk and the AWS control that can remove it.

#### Validating Containment Through the Graph

After a defensive change, the AWS configuration can be collected again and the graph recomputed.

The updated graph can answer:

* Was the public entry path removed?
* Did the relevant network edge disappear?
* Was the IAM path to the critical target removed or narrowed?
* Is the business-critical asset still reachable through an alternative path?
* Did the node’s threat and impact state change?
* Were unrelated business relationships preserved?

This closes the loop:

> Exposure and vulnerability evidence → active threat evidence → graph-based business impact → AWS-native containment → graph-based validation

We will walk through this process using a controlled AWS scenario. The purpose is to demonstrate how AWS-native findings and graph relationships can support explainable risk escalation and containment decisions. The enterprise-scale quantitative results in the talk remain focused on graph construction, 30-day permission analysis, and cross-snapshot network-boundary detection.

We will show:

* Exposure and identity features attached to an AWS asset
* An Inspector finding mapped to the affected node
* A GuardDuty finding mapped to the same asset or identity
* The evidence that changes the node’s threat state
* Network and IAM paths to downstream business-critical assets
* The Security Group or IAM relationship responsible for the impact path
* The AWS-native containment options available to defenders
* How graph recomputation can verify whether the targeted path has been removed

### VII. Limitations, Lessons Learned, and Takeaways

Building a security graph does not eliminate uncertainty. It changes where that uncertainty is visible and gives defenders better evidence for deciding what to investigate or change.

In this final section, we will summarize the practical lessons learned from building and operating the graph across more than 61,000 active AWS nodes and 5.9 million network and permission relationships. We will also discuss the limitations of behavior analysis, reachability modeling, business metadata, and automated containment.

#### Observed Behavior Is Evidence, Not Intent

Our 30-day permission analysis compares statically configured actions with actions observed in CloudTrail. This reveals large gaps between granted capability and recorded use, but it cannot prove that an unobserved permission is unnecessary.

A permission may be used only during:

* Emergency response
* Disaster recovery
* Infrequent releases
* Account migration
* Security incidents
* Periodic maintenance

The observation window also matters. A permission that appears unused over 30 days may be required during a quarterly or annual operation.

For this reason, permission-convergence findings are review candidates rather than automatic revocation decisions. Defenders should combine the behavioral result with:

* Role ownership
* Deployment and maintenance schedules
* Business purpose
* Downstream graph impact
* The sensitivity of the action
* A longer observation window when required

#### Network Reachability Is Not Proof of Compromise

A network edge indicates that communication is possible under the modeled AWS configuration. It does not prove that an application accepts the connection, that valid credentials exist, or that exploitation has occurred.

Likewise, a new test-to-production path is not automatically malicious. It may result from an approved deployment, troubleshooting activity, shared infrastructure, or an intentional service dependency.

The value of the network analysis is therefore not to declare compromise. It is to identify newly created exposure, explain the affected boundary, and trace the relationship to the Security Group or network control that defenders should validate.

#### Business Context Determines Security Meaning

The same network edge or IAM permission can have very different importance depending on its destination.

A connection to an isolated test workload may be routine. The same connection to a payment system, signing service, sensitive data store, or other business-critical asset may require immediate review.

This makes business metadata essential:

* Production and test classification
* Asset ownership
* Business service mapping
* Criticality
* Protected VPC classification
* Sensitive-data relationships

Missing or inaccurate metadata can cause both false negatives and false positives. Graph analysis does not remove the need for good cloud governance; it makes the consequences of weak metadata easier to see.

#### Alert Compression Must Preserve Evidence

Reducing 1,670 qualifying network edges to 29 alerts is useful only if defenders can still inspect the underlying relationships.

Compression should not turn a complex event into an unexplained score. Each aggregated result must retain:

* The number of represented relationships
* Source and destination context
* Affected business assets
* Representative edge or permission evidence
* Root-cause Security Groups or IAM configurations
* The reason for the severity and aggregation decision

The lesson is that alert reduction and explainability must be designed together.

#### Different Risks Require Different Aggregation Units

There is no single correct way to group every graph finding.

For permission governance, the useful unit may be:

> IAM role + adjacent resource type + action pattern

For peer configuration analysis, the useful unit may be:

> One exceptional relationship inside a homogeneous resource group

For high-priority network drift, the useful unit may be:

> One business-critical destination receiving many new connections

For lower-priority network drift, the useful unit may be:

> One source-and-destination account pair

The aggregation key should match the question defenders need to answer and the AWS control they can change.

#### Root-Cause Attribution Is More Valuable Than Path Volume

A graph can generate a very large number of technically valid paths. Path count alone does not tell defenders how to reduce risk.

The more useful output is the small number of cloud objects responsible for those paths:

* A Security Group rule
* An IAM policy statement
* A trust relationship
* A public endpoint
* A role-resource permission exception
* A shared network or identity control point

This changes the defensive question from:

> How many paths exist?

to:

> Which AWS object creates the largest or most important set of paths, and what will happen if we change it?

#### Containment Requires Business-Safe Guardrails

The same AWS-native controls that can contain risk can also disrupt production.

Restricting a shared Security Group, detaching a role, or narrowing a trust relationship may remove the malicious or unintended path while also breaking legitimate business traffic.

Containment therefore requires:

* Clear root-cause evidence
* Impact analysis
* Owner approval where appropriate
* Reversible changes
* Audit logging
* Rollback procedures
* Post-change graph validation

The graph can identify the control point and predict which relationships may be affected, but high-impact remediation still requires operational safeguards.

#### Summary of Findings

The following table summarizes the key quantitative results from a recent enterprise AWS environment snapshot and 30-day analysis window:

| Dimension                       | Raw Scale                                                                | Compressed Output                                                  |
| ------------------------------- | ------------------------------------------------------------------------ | ------------------------------------------------------------------ |
| Security graph                  | 61,330 nodes; 5,925,628 edges (4,320,479 network + 1,605,149 permission) | Unified queryable graph                                            |
| Permission convergence          | 37,483 Role–resource adjacency relationships across 238 analyzed Roles  | 137 reviewable findings on 88 Roles                                |
| Configured vs. observed Actions | 1,909 configured Action entries                                          | 43 observed in 30 days; 1,866 marked as convergence candidates     |
| Zero-activity findings          | 120 of 137 convergence findings (87.6%)                                  | Had no observed Action usage in the entire analysis window         |
| Peer group anomaly detection    | 30 Roles with configuration anomalies; peer groups up to 3,761 neighbors | 35 anomaly patterns with 45 anomalous neighbor records             |
| Test-to-non-test network drift  | 1,670 new cross-environment network edges                                | 29 operational alerts (28 target-centric + 1 account-pair summary) |
| Target-centric aggregation      | 92 new edges from 2 test accounts to 1 critical EC2 workload             | 1 actionable boundary alert with specific Security Group evidence  |

These results illustrate a consistent pattern: at enterprise scale, the number of security-relevant AWS relationships is orders of magnitude larger than what defenders can review individually. The security graph does not reduce the underlying complexity—5.9 million edges still exist, and every one of them may matter in a specific context. What changes is the unit of analysis. Instead of reviewing millions of edges or thousands of individual changes, defenders work with a small number of explainable findings, each backed by full graph evidence, traced to a specific AWS control object, and prioritized by business impact.

The permission analysis reduced 37,483 adjacency relationships to 137 convergence findings without discarding any underlying evidence. The peer anomaly detection located single deviations in groups of up to 3,761 neighbors—cases where manual review would be impractical. The network drift analysis compressed 1,670 qualifying edges into 29 alerts, and in one representative case, collapsed 92 new edges into a single boundary event tied to the Security Groups that allowed the access.

None of these outputs are automatic remediation instructions. They are structured, evidence-backed starting points for defenders who need to decide what to investigate, what to modify, and what to verify after modification.

#### Lessons Learned

We will summarize the following lessons from the implementation:

1. **Cloud risk is relational.**
   Network exposure, IAM privilege, observed behavior, vulnerability evidence, and business criticality become useful when analyzed together.
2. **Behavior should calibrate static privilege, not replace it.**
   CloudTrail provides strong evidence for least-privilege review, but static capability and downstream impact remain important.
3. **The correct alert unit is usually larger than an edge and smaller than an account.**
   Destination-centric and peer-pattern aggregation can preserve meaning while reducing operational noise.
4. **A graph finding is only actionable when it maps back to an AWS control.**
   Security Groups, IAM statements, trust relationships, and other configuration objects must remain attached to the evidence.
5. **Risk priority depends on both local evidence and graph impact.**
   Inspector and GuardDuty describe the affected asset; the graph explains what that asset can reach.
6. **Remediation is not complete until the graph is recalculated.**
   A successful API call or configuration change does not prove that the risk path is gone or that an equivalent path did not remain.

#### Audience Takeaways

We will leave the audience with three practical takeaways:

1. A method for building an AWS-native security graph that combines network reachability, IAM permissions, observed behavior, AWS-native security findings, and business-critical asset context at enterprise scale.
2. Techniques for converting large volumes of permission and network relationships into explainable governance findings, peer-configuration exceptions, and business-boundary alerts without discarding the underlying evidence.
3. A defensive workflow that traces graph findings to Security Groups, IAM configurations, and other AWS root causes, then uses graph recomputation to validate whether the intended risk path has been removed.

### Research Novelty

There has been extensive work on cloud security graphs, attack-path analysis, IAM governance, vulnerability management, and AWS threat detection. However, these approaches are usually handled as separate capabilities. One tool reports excessive permissions, another reports network exposure, Inspector reports vulnerabilities, and GuardDuty reports suspicious activity. Defenders are still left to determine how those findings connect, which business-critical systems are affected, and which AWS control should be changed first.

We will present a new AWS-native approach that treats cloud security as a relationship problem rather than a collection of isolated findings. The security graph combines network reachability, IAM permissions, CloudTrail-observed behavior, Inspector and GuardDuty evidence, business context, and the AWS configuration responsible for each relationship.

A key part of the approach is analyzing permissions at the Role-to-resource level rather than only at the Role or Policy level. We compare configured Actions with Actions observed during the previous 30 days, then compare similar adjacent resources to identify individual permission relationships that differ from the normal pattern. This lets defenders find both broad, rarely observed privilege and a single configuration exception hidden among thousands of otherwise consistent relationships.

We also introduce a business-aware method for reducing graph-change noise. Instead of generating one alert for every new network edge, we preserve the edges as evidence and group them according to the asset affected and the remediation required. New connections reaching the same business-critical target become one target-centered event, while lower-priority cross-environment changes are summarized at the account-pair level.

In one enterprise analysis, this approach organized 37,483 Role–resource relationships into 137 reviewable permission findings. It also converted 1,670 new test-to-non-test network edges into 29 operational boundary events without discarding the underlying evidence.

Finally, we show how Inspector and GuardDuty findings can be evaluated with graph context. Inspector tells defenders what may be vulnerable, GuardDuty tells them what may already be under attack, and the graph shows what the affected asset can reach and which Security Group, IAM Policy, Trust Relationship, or other AWS control can contain the risk.

The new contribution is not another asset inventory or attack-path visualization. It is a practical method for turning AWS-native configuration, behavior, vulnerability, and threat evidence into a small number of explainable, business-aware, and remediable defensive decisions.
### Prior Release & New Material
No
### Plans to Publish Elsewhere
No
### New Vulnerabilities
No
### Disclosure Status (if applicable)
No
### New Tools
No
### Demo Plans

We will include one prerecorded demonstration rather than a live demo. The recording will use a controlled AWS environment so we can show the complete workflow reliably without depending on conference network access or waiting for AWS security findings to appear during the presentation.

The demo will begin with an Internet-reachable EC2 workload that has an exposed management port, an attached IAM Role, and downstream access to additional AWS resources. We will show how the security graph represents the workload’s network exposure, identity permissions, business context, and the AWS configuration responsible for each relationship.

We will then add AWS-native security evidence to the same node:

1. An Amazon Inspector finding showing that the workload contains a known vulnerability.
2. An Amazon GuardDuty finding showing suspicious activity associated with the workload or its identity.

The video will show how the node’s risk state changes as the evidence changes. Inspector adds vulnerability context, GuardDuty adds active-threat context, and the graph shows whether the affected workload can reach sensitive resources, another AWS account, or a business-critical service.

We will walk through the resulting impact path:

> Internet exposure → vulnerable workload → attached IAM Role → downstream AWS resource → business-critical system

The demo will also show the root-cause evidence attached to the path, including the relevant Security Group rule, IAM permissions, and other AWS relationships that make the path possible.

Finally, we will apply a containment action directly in AWS. Depending on the final scenario, this may include restricting the Security Group, moving the workload into an isolation Security Group, removing unnecessary public exposure, or narrowing the attached IAM Role.

After the change, we will collect the updated AWS configuration and recompute the graph. The recording will show whether:

* The public entry path was removed
* The relevant network or permission edge disappeared
* The business-critical target is still reachable through another path
* Unrelated business relationships remain available
* The node’s threat and impact state changed after containment

The goal of the demo is not to present a product interface. It is to show an end-to-end defensive workflow: combine AWS-native exposure, vulnerability, and threat evidence; understand downstream business impact through the graph; identify the AWS control responsible for the path; apply containment; and verify that the intended relationship was removed.

### Speaker Information
wait

### Video Sample
wait

### Company/Employer Affiliation
wait

### Publication Timing
Yes
