// The dashboard on AWS: one small server that runs the platform, behind HTTPS and a shared password.
import { Aws, CfnOutput, Duration, Fn, RemovalPolicy, Stack, type StackProps } from 'aws-cdk-lib';
import * as cognito from 'aws-cdk-lib/aws-cognito';
import * as ec2 from 'aws-cdk-lib/aws-ec2';
import { DockerImageAsset, Platform } from 'aws-cdk-lib/aws-ecr-assets';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as kms from 'aws-cdk-lib/aws-kms';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as secrets from 'aws-cdk-lib/aws-secretsmanager';
import type { Construct } from 'constructs';
import type { DecoyStack } from './decoy-stack.ts';
import { GEMINI_KEY_PARAMETER, type PipelineStack } from './pipeline-stack.ts';
import { LEFT_OUT, ROOT } from './shared.ts';

export interface SiteProps extends StackProps {
  pipeline: PipelineStack;
  decoys: DecoyStack;
  bedrockModelId: string;
  geminiModelId?: string;
  instanceType: string;
  /** When the server switches itself off, in UTC, so it cannot be forgotten. Empty means it stays on until someone stops it. */
  stopAt: string;
  /** The name the decoy is served under. Nothing in it should suggest the site is not the real one. */
  decoyLabel: string;
  /** Whether anyone may reach the decoy, rather than only a signed-in administrator. */
  publicDecoy: boolean;
  /** Anyone may use the dashboard without a password, as a guest (an open demo for judges). */
  openSite?: boolean;
  /** Client ID of the GitHub OAuth App used for each person's own GitHub sign-in (public, not a secret). */
  githubClientId?: string;
  /**
   * A name the customer owns and has pointed at this server, e.g. shop.their-company.com.
   * The decoy is then served there over HTTPS as well, with a certificate issued automatically.
   * Empty means the decoy is reachable only under the server's own address.
   */
  decoyDomain: string;
  /**
   * Where a decoy for visitors runs. Off: on this server, behind the decoy's own name, which is what that name serves.
   * On: in the Fargate cluster, reachable only from the `visitors` range on port 8080, and not under the decoy's name.
   */
  fargateDecoys?: boolean;
  /**
   * Whether a live decoy (the customer's own application, any stack, built from its Dockerfile) may run on this server.
   * It uses the server's Docker, with a private network that has no way out. The platform can then control Docker,
   * which on this single-purpose server means it could control the server.
   */
  liveDecoys?: boolean;
  /**
   * The free name service that turns the fixed address into host names: nip.io or sslip.io. Certificates are counted
   * per exact name, so changing it gives fresh ones when the other names have used up their weekly allowance.
   */
  hostSuffix?: string;
}

export class SiteStack extends Stack {
  readonly host: string;

  constructor(scope: Construct, id: string, props: SiteProps) {
    super(scope, id, props);
    const { pipeline, decoys } = props;

    const network = new ec2.Vpc(this, 'Network', { ipAddresses: ec2.IpAddresses.cidr('10.31.0.0/24'), availabilityZones: [`${this.region}a`], natGateways: 0, subnetConfiguration: [{ name: 'site', subnetType: ec2.SubnetType.PUBLIC, cidrMask: 26 }], restrictDefaultSecurityGroup: false });
    const firewall = new ec2.SecurityGroup(this, 'Firewall', { vpc: network, description: 'HTTPS to the password gateway, and HTTP for certificates and redirects' });
    firewall.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(443), 'HTTPS');
    firewall.addIngressRule(ec2.Peer.anyIpv4(), ec2.Port.tcp(80), 'Certificates and redirects');
    const address = new ec2.CfnEIP(this, 'Address', { domain: 'vpc' });
    this.host = `${Fn.join('-', Fn.split('.', address.ref, 4))}.${props.hostSuffix ?? 'nip.io'}`;
    const site = (name: string) => `https://${name}.${this.host}`;

    // ---- Secrets and people
    const secret = new secrets.Secret(this, 'Secrets', {
      secretName: 'honeytrap-ai-v2',
      description: 'A master key, from which the passwords and keys are derived. GITHUB_TOKEN can be added by hand',
      // By address: the server's role already may decrypt with this key, and the key must not depend on this stack.
      encryptionKey: kms.Key.fromKeyArn(this, 'Key', pipeline.key.keyArn),
      generateSecretString: { secretStringTemplate: JSON.stringify({ GITHUB_TOKEN: '' }), generateStringKey: 'MASTER_KEY', passwordLength: 64, excludePunctuation: true },
      removalPolicy: RemovalPolicy.DESTROY,
    });
    const pool = new cognito.UserPool(this, 'People', {
      userPoolName: 'honeytrap-ai-v2',
      selfSignUpEnabled: false, // An administrator invites people.
      signInAliases: { username: true, email: true },
      mfa: cognito.Mfa.OPTIONAL,
      mfaSecondFactor: { sms: false, otp: true },
      passwordPolicy: { minLength: 12, requireDigits: true, requireLowercase: true, requireUppercase: true, requireSymbols: false },
      accountRecovery: cognito.AccountRecovery.EMAIL_ONLY,
      featurePlan: cognito.FeaturePlan.LITE,
      removalPolicy: RemovalPolicy.DESTROY,
    });
    for (const [name, description] of [['admin', 'May run agents and decide about patches'], ['viewer', 'May look at everything']])
      new cognito.CfnUserPoolGroup(this, `Group-${name}`, { userPoolId: pool.userPoolId, groupName: name, description });
    const domain = pool.addDomain('SignIn', { cognitoDomain: { domainPrefix: `honeytrap-ai-v2-${this.account}` } });
    const client = pool.addClient('Dashboard', {
      generateSecret: false,
      authFlows: {},
      oAuth: { flows: { authorizationCodeGrant: true }, scopes: [cognito.OAuthScope.OPENID, cognito.OAuthScope.EMAIL, cognito.OAuthScope.PROFILE], callbackUrls: [`${site('dashboard')}/api/auth/cognito/callback`] },
      preventUserExistenceErrors: true,
      idTokenValidity: Duration.minutes(30),
    });

    // ---- What the server may do
    const role = new iam.Role(this, 'ServerRole', { assumedBy: new iam.ServicePrincipal('ec2.amazonaws.com'), managedPolicies: [iam.ManagedPolicy.fromAwsManagedPolicyName('AmazonSSMManagedInstanceCore')] });
    const image = new DockerImageAsset(this, 'Platform', { directory: ROOT, file: 'Dockerfile', exclude: LEFT_OUT, platform: Platform.LINUX_AMD64 });
    image.repository.grantPull(role);
    secret.grantRead(role);
    pipeline.table.grantReadWriteData(role);
    for (const prefix of ['runs/*', 'sources/*', 'twins/*', 'certificates/*']) pipeline.bucket.grantReadWrite(role, prefix);
    pipeline.bucket.grantRead(role, 'knowledge/*');
    pipeline.bus.grantPutEventsTo(role);
    pipeline.machine.grantTaskResponse(role);
    decoys.grantControl(role);
    if (props.geminiModelId)
      role.addToPolicy(new iam.PolicyStatement({ actions: ['ssm:GetParameter'], resources: [`arn:${Aws.PARTITION}:ssm:${this.region}:${this.account}:parameter${GEMINI_KEY_PARAMETER}`] }));
    if (props.bedrockModelId && !props.geminiModelId)
      role.addToPolicy(new iam.PolicyStatement({ actions: ['bedrock:InvokeModel', 'bedrock:InvokeModelWithResponseStream'], resources: [`arn:${Aws.PARTITION}:bedrock:*::foundation-model/*`, `arn:${Aws.PARTITION}:bedrock:*:${this.account}:inference-profile/*`] }));
    const logGroup = new logs.LogGroup(this, 'Logs', { logGroupName: '/honeytrap-ai-v2/site', retention: logs.RetentionDays.ONE_WEEK, removalPolicy: RemovalPolicy.DESTROY });
    logGroup.grantWrite(role);

    // ---- The server: three containers on one machine
    // Where the decoy answers: the customer's own name when they have pointed one here.
    const decoyUrl = props.decoyDomain ? `https://${props.decoyDomain}` : site(props.decoyLabel);
    const environment: Record<string, string> = {
      APP_ENV: 'hosted', LOCAL_SIGN_IN: 'no', ADMIN_USERNAME: 'admin', TWIN_RUNTIME: 'process', SECRETS_ARN: secret.secretArn,
      DASHBOARD_PUBLIC_URL: site('dashboard'), SHOP_PUBLIC_URL: `${site('dashboard')}/__open/shop`, DECOY_PUBLIC_URL: `${site('dashboard')}/__open/decoy`,
      FRAME_SOURCES: `${site('dashboard')} ${site('shop')} ${site(props.decoyLabel)}${props.decoyDomain ? ` ${decoyUrl}` : ''}`,
      CLOUD_REGION: this.region, CLOUD_TABLE: pipeline.table.tableName, CLOUD_BUCKET: pipeline.bucket.bucketName, CLOUD_BUS: pipeline.bus.eventBusName,
      COGNITO_DOMAIN: domain.baseUrl(), COGNITO_CLIENT_ID: client.userPoolClientId, COGNITO_USER_POOL_ID: pool.userPoolId,
      AI_PROVIDER: props.geminiModelId ? 'gemini' : props.bedrockModelId ? 'bedrock' : 'deterministic', BEDROCK_MODEL_ID: props.bedrockModelId, BEDROCK_REGION: this.region, BEDROCK_MAX_QUESTIONS: '150',
      GEMINI_MODEL_ID: props.geminiModelId ?? '', GEMINI_KEY_PARAMETER, MODEL_MAX_QUESTIONS: '150',
      DASHBOARD_URL: site('dashboard'), SHOP_URL: site('shop'), DECOY_URL: decoyUrl, PUBLIC_DECOY: props.publicDecoy ? 'yes' : 'no',
      OPEN_DASHBOARD: props.openSite ? 'yes' : 'no',
      GITHUB_APP_CLIENT_ID: props.githubClientId ?? '',
    }; // prettier-ignore
    if (props.liveDecoys) environment.LIVE_DECOYS = 'docker';
    if (props.fargateDecoys)
      Object.assign(environment, { DECOY_CLUSTER: decoys.cluster.clusterName, DECOY_TASK: decoys.task.family, DECOY_SUBNETS: decoys.network.publicSubnets.map((s) => s.subnetId).join(','), DECOY_SECURITY_GROUP: decoys.firewall.securityGroupId });
    const serve = (hostname: string, port: number) => `${hostname} {\n  reverse_proxy 127.0.0.1:${port} {\n    header_up x-origin-secret {$ORIGIN_SECRET}\n  }\n}`;
    const proxy = (name: string, port: number) => serve(`${name}.${this.host}`, port);
    // The customer's own name, once its DNS points here. Caddy gets the certificate itself.
    const customDecoy = props.decoyDomain ? `\n${serve(props.decoyDomain, 8200)}` : '';
    const data = ec2.UserData.forLinux();
    data.addCommands(
      'set -euxo pipefail',
      // The fixed address arrives shortly after boot and drops open downloads, so wait for it.
      `for i in $(seq 1 60); do T=$(curl -sX PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' || true); [ "$(curl -s -H "X-aws-ec2-metadata-token: $T" http://169.254.169.254/latest/meta-data/public-ipv4 || true)" = '${address.ref}' ] && break; sleep 5; done`,
      'fallocate -l 2G /swap && chmod 600 /swap && mkswap /swap && swapon /swap',
      'dnf install -y docker && systemctl enable --now docker',
      `cat > /etc/honeytrap.env <<'VARS'\n${Object.entries(environment).map(([k, v]) => `${k}=${v}`).join('\n')}\nVARS`,
      `cat > /etc/Caddyfile <<'CADDY'\n{\n  admin off\n}\n${proxy('dashboard', 8000)}\n${proxy('shop', 8100)}\n${proxy(props.decoyLabel, 8200)}${customDecoy}\nCADDY`,
      `cat > /usr/local/bin/honeytrap-up <<'UP'`,
      '#!/bin/bash',
      'set -euo pipefail',
      'umask 077',
      `IMAGE='${image.imageUri}'`,
      `aws ecr get-login-password --region ${this.region} | docker login --username AWS --password-stdin "\${IMAGE%%/*}"`,
      'docker pull -q "$IMAGE"',
      'docker run --rm --network host --env-file /etc/honeytrap.env "$IMAGE" .venv/bin/python -m cloud.secrets > /run/honeytrap-gateway.env',
      'docker rm -f platform gateway https 2>/dev/null || true',
      `run() { docker run -d --restart unless-stopped --network host --log-driver awslogs --log-opt awslogs-region=${this.region} --log-opt awslogs-group=${logGroup.logGroupName} --security-opt no-new-privileges "$@"; }`,
      ...(props.liveDecoys
        ? [
            // Docker on the server mounts a decoy's folder by its path, so the folder has the same path on the server and in the platform.
            'mkdir -p /app/generated-twins && chown 10001:10001 /app/generated-twins',
            'run --name platform --cap-drop ALL --env-file /etc/honeytrap.env --volume honeytrap-data:/app/.honeytrap --volume /app/generated-twins:/app/generated-twins --volume /var/run/docker.sock:/var/run/docker.sock --group-add "$(stat -c %g /var/run/docker.sock)" "$IMAGE"',
          ]
        : ['run --name platform --cap-drop ALL --env-file /etc/honeytrap.env --volume honeytrap-data:/app/.honeytrap "$IMAGE"']),
      'run --name gateway --cap-drop ALL --env-file /etc/honeytrap.env --env-file /run/honeytrap-gateway.env "$IMAGE" node infrastructure/gateway.js',
      // Certificates outlive the server: a new one starts with the last server's, instead of asking for new ones,
      // which the certificate authority allows only five times a week for the same names.
      'docker volume create honeytrap-certificates >/dev/null',
      `aws s3 sync --only-show-errors s3://${pipeline.bucket.bucketName}/certificates /var/lib/docker/volumes/honeytrap-certificates/_data || true`,
      'run --name https --cap-drop ALL --cap-add NET_BIND_SERVICE --env-file /run/honeytrap-gateway.env --volume /etc/Caddyfile:/etc/caddy/Caddyfile:ro --volume honeytrap-certificates:/data caddy:2-alpine',
      'UP',
      'chmod 700 /usr/local/bin/honeytrap-up',
      `cat > /etc/systemd/system/honeytrap.service <<'UNIT'\n[Unit]\nAfter=docker.service network-online.target\nRequires=docker.service\n[Service]\nType=oneshot\nRemainAfterExit=true\nExecStart=/usr/local/bin/honeytrap-up\nRestart=on-failure\nRestartSec=20\n[Install]\nWantedBy=multi-user.target\nUNIT`,
      ...(props.stopAt
        ? [
            `cat > /etc/systemd/system/honeytrap-stop.service <<'UNIT'\n[Service]\nType=oneshot\nExecStart=/usr/bin/systemctl poweroff\nUNIT`,
            `cat > /etc/systemd/system/honeytrap-stop.timer <<'UNIT'\n[Timer]\nOnCalendar=${props.stopAt} UTC\n[Install]\nWantedBy=timers.target\nUNIT`,
          ]
        : []),
      `cat > /etc/systemd/system/honeytrap-certificates.service <<'UNIT'\n[Service]\nType=oneshot\nExecStart=/usr/bin/aws s3 sync --only-show-errors /var/lib/docker/volumes/honeytrap-certificates/_data s3://${pipeline.bucket.bucketName}/certificates\nUNIT`,
      `cat > /etc/systemd/system/honeytrap-certificates.timer <<'UNIT'\n[Timer]\nOnBootSec=3min\nOnUnitActiveSec=10min\n[Install]\nWantedBy=timers.target\nUNIT`,
      `systemctl daemon-reload && systemctl enable --now honeytrap honeytrap-certificates.timer${props.stopAt ? ' honeytrap-stop.timer' : ''}`,
    );
    const server = new ec2.Instance(this, 'Server', {
      vpc: network,
      instanceType: new ec2.InstanceType(props.instanceType),
      machineImage: ec2.MachineImage.latestAmazonLinux2023({ cpuType: ec2.AmazonLinuxCpuType.X86_64 }),
      securityGroup: firewall,
      role,
      userData: data,
      // The start script runs only on a server's first boot, so a new version needs a new server.
      // The address is an Elastic IP and moves across; stored runs and certificates start again.
      userDataCausesReplacement: true,
      requireImdsv2: true,
      creditSpecification: ec2.CpuCredits.STANDARD, // Never bills for extra CPU.
      instanceInitiatedShutdownBehavior: ec2.InstanceInitiatedShutdownBehavior.STOP,
      blockDevices: [{ deviceName: '/dev/xvda', volume: ec2.BlockDeviceVolume.ebs(16, { encrypted: true, volumeType: ec2.EbsDeviceVolumeType.GP3, deleteOnTermination: true }) }],
    });
    new ec2.CfnEIPAssociation(this, 'AddressLink', { allocationId: address.attrAllocationId, instanceId: server.instanceId });

    new CfnOutput(this, 'Dashboard', { value: site('dashboard') });
    new CfnOutput(this, 'SecretArn', { value: secret.secretArn });
    new CfnOutput(this, 'InvitePeople', { value: `https://${this.region}.console.aws.amazon.com/cognito/v2/idp/user-pools/${pool.userPoolId}/user-management/users` });
  }
}
