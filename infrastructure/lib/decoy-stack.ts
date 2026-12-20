// Live decoys on Fargate. The network and the task description cost nothing; a running decoy does.
import { Aws, CfnOutput, RemovalPolicy, Stack, type StackProps } from 'aws-cdk-lib';
import * as ec2 from 'aws-cdk-lib/aws-ec2';
import { Platform } from 'aws-cdk-lib/aws-ecr-assets';
import * as ecs from 'aws-cdk-lib/aws-ecs';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as logs from 'aws-cdk-lib/aws-logs';
import { LambdaDestination } from 'aws-cdk-lib/aws-logs-destinations';
import type { Construct } from 'constructs';
import type { PipelineStack } from './pipeline-stack.ts';
import { ROOT } from './shared.ts';

export interface DecoyProps extends StackProps {
  pipeline: PipelineStack;
  /** Who may visit a decoy, as an address range. Opening it to everyone is a deliberate choice. */
  visitors: string;
}

export class DecoyStack extends Stack {
  readonly cluster: ecs.Cluster;
  readonly task: ecs.FargateTaskDefinition;
  readonly network: ec2.Vpc;
  readonly firewall: ec2.SecurityGroup;

  constructor(scope: Construct, id: string, props: DecoyProps) {
    super(scope, id, props);

    // A network of its own, with no path to anything else in the account and no NAT gateway to pay for.
    this.network = new ec2.Vpc(this, 'Network', {
      ipAddresses: ec2.IpAddresses.cidr('10.30.0.0/24'),
      availabilityZones: [`${this.region}a`, `${this.region}b`],
      natGateways: 0,
      subnetConfiguration: [{ name: 'decoys', subnetType: ec2.SubnetType.PUBLIC, cidrMask: 26 }],
      restrictDefaultSecurityGroup: false,
    });
    this.firewall = new ec2.SecurityGroup(this, 'Firewall', { vpc: this.network, allowAllOutbound: false, description: 'Visitors in on 8080. Out only over HTTPS, to fetch the image and bundle and to write logs' });
    this.firewall.addIngressRule(ec2.Peer.ipv4(props.visitors), ec2.Port.tcp(8080), 'Visitors');
    // Fargate itself needs this. The decoy process cannot use it: its guard refuses every outgoing connection.
    this.firewall.addEgressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(443), 'Image, bundle and logs');

    this.cluster = new ecs.Cluster(this, 'Cluster', { vpc: this.network, clusterName: 'honeytrap-ai-v2-decoys', enableFargateCapacityProviders: true });
    const visits = new logs.LogGroup(this, 'Visits', { logGroupName: '/honeytrap-ai-v2/decoys', retention: logs.RetentionDays.ONE_WEEK, removalPolicy: RemovalPolicy.DESTROY });
    this.task = new ecs.FargateTaskDefinition(this, 'Decoy', {
      family: 'honeytrap-ai-v2-decoy',
      cpu: 256,
      memoryLimitMiB: 512,
      runtimePlatform: { cpuArchitecture: ecs.CpuArchitecture.X86_64, operatingSystemFamily: ecs.OperatingSystemFamily.LINUX },
    });
    // The task role keeps no permissions at all, and says so explicitly.
    this.task.addToTaskRolePolicy(new iam.PolicyStatement({ effect: iam.Effect.DENY, actions: ['*'], resources: ['*'] }));
    const decoy = this.task.addContainer('decoy', {
      image: ecs.ContainerImage.fromAsset(`${ROOT}/infrastructure/decoy`, { platform: Platform.LINUX_AMD64 }),
      portMappings: [{ containerPort: 8080 }],
      logging: ecs.LogDrivers.awsLogs({ logGroup: visits, streamPrefix: 'decoy' }),
      linuxParameters: new ecs.LinuxParameters(this, 'Linux', { initProcessEnabled: true }),
      user: 'node',
    });
    decoy.linuxParameters?.dropCapabilities(ecs.Capability.ALL);

    // Events leave a decoy only through its log.
    new logs.SubscriptionFilter(this, 'Events', {
      logGroup: visits,
      destination: new LambdaDestination(props.pipeline.ingest),
      filterPattern: logs.FilterPattern.stringValue('$.type', '=', 'event'),
    });

    const output = (name: string, value: string) => new CfnOutput(this, name.replaceAll('_', ''), { value, description: name });
    output('DECOY_CLUSTER', this.cluster.clusterName);
    output('DECOY_TASK', this.task.family);
    output('DECOY_SUBNETS', this.network.publicSubnets.map((s) => s.subnetId).join(','));
    output('DECOY_SECURITY_GROUP', this.firewall.securityGroupId);
  }

  /** Lets a platform start and stop decoys, and nothing else in ECS. */
  grantControl(role: iam.IGrantable): void {
    const tasks = `arn:${Aws.PARTITION}:ecs:${this.region}:${this.account}:task/${this.cluster.clusterName}/*`;
    const statements = [
      new iam.PolicyStatement({ actions: ['ecs:RunTask'], resources: [`arn:${Aws.PARTITION}:ecs:${this.region}:${this.account}:task-definition/${this.task.family}:*`], conditions: { ArnEquals: { 'ecs:cluster': this.cluster.clusterArn } } }),
      new iam.PolicyStatement({ actions: ['ecs:StopTask', 'ecs:DescribeTasks'], resources: [tasks] }),
      new iam.PolicyStatement({ actions: ['ecs:ListTasks'], resources: ['*'], conditions: { ArnEquals: { 'ecs:cluster': this.cluster.clusterArn } } }),
      new iam.PolicyStatement({ actions: ['ec2:DescribeNetworkInterfaces'], resources: ['*'] }),
      new iam.PolicyStatement({ actions: ['iam:PassRole'], resources: [this.task.taskRole.roleArn, this.task.obtainExecutionRole().roleArn], conditions: { StringEquals: { 'iam:PassedToService': 'ecs-tasks.amazonaws.com' } } }),
    ];
    for (const statement of statements) role.grantPrincipal.addToPrincipalPolicy(statement);
  }
}
