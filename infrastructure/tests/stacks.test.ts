// Checks the templates CDK would deploy, without contacting AWS.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { App } from 'aws-cdk-lib';
import { Match, Template } from 'aws-cdk-lib/assertions';
import { DecoyStack } from '../lib/decoy-stack.ts';
import { PipelineStack } from '../lib/pipeline-stack.ts';
import { SiteStack } from '../lib/site-stack.ts';

const env = { account: '111111111111', region: 'ap-southeast-2' };
const app = new App();
const pipeline = new PipelineStack(app, 'pipeline', { env, bedrockModelId: '', alertEmail: '', monthlyBudget: 5 });
const decoys = new DecoyStack(app, 'decoys', { env, pipeline, visitors: '127.0.0.1/32' });
const site = new SiteStack(app, 'site', { env, pipeline, decoys, bedrockModelId: '', instanceType: 't3a.small', stopAt: '2026-12-23 18:30:00', decoyLabel: 'www', publicDecoy: true, decoyDomain: '' });
const [p, d, s] = [pipeline, decoys, site].map((stack) => Template.fromStack(stack));
const statements = (template: Template): any[] => Object.values(template.findResources('AWS::IAM::Policy')).flatMap((r: any) => r.Properties.PolicyDocument.Statement);
const list = (value: unknown): unknown[] => (Array.isArray(value) ? value : [value]);

test('storage is private, encrypted and cleans up after itself', () => {
  p.hasResourceProperties('AWS::S3::Bucket', {
    PublicAccessBlockConfiguration: { BlockPublicAcls: true, BlockPublicPolicy: true, IgnorePublicAcls: true, RestrictPublicBuckets: true },
    BucketEncryption: { ServerSideEncryptionConfiguration: [Match.objectLike({ ServerSideEncryptionByDefault: Match.objectLike({ SSEAlgorithm: 'aws:kms' }) })] },
  });
  p.hasResourceProperties('AWS::DynamoDB::GlobalTable', { BillingMode: 'PAY_PER_REQUEST', TimeToLiveSpecification: { AttributeName: 'expires', Enabled: true }, SSESpecification: { SSEEnabled: true, SSEType: 'KMS' } });
  for (const template of [p, d, s]) for (const group of Object.values(template.findResources('AWS::Logs::LogGroup')) as any[]) assert.ok(group.Properties.RetentionInDays <= 31);
});

test('the API accepts only requests signed by this account', () => {
  const routes = Object.values(p.findResources('AWS::ApiGatewayV2::Route')) as any[];
  assert.deepEqual(routes.map((r) => [r.Properties.RouteKey, r.Properties.AuthorizationType]), [['POST /events', 'AWS_IAM']]);
});

test('no model means no Bedrock permission at all', () => {
  for (const template of [p, s]) assert.ok(!JSON.stringify(template.toJSON()).includes('bedrock:'));
});

test('no role may do everything, and the decoy may do nothing', () => {
  for (const template of [p, d, s])
    for (const { Effect, Action } of statements(template)) if (Effect === 'Allow') assert.ok(!list(Action).some((a) => a === '*' || String(a).endsWith(':*')), JSON.stringify(Action));
  assert.ok(statements(d).some((x) => x.Effect === 'Deny' && x.Action === '*' && x.Resource === '*'));
});

test('nobody can reach a decoy until a range is chosen, and the network has nothing that costs money while idle', () => {
  d.hasResourceProperties('AWS::EC2::SecurityGroup', { SecurityGroupIngress: [Match.objectLike({ CidrIp: '127.0.0.1/32', FromPort: 8080 })], SecurityGroupEgress: [Match.objectLike({ FromPort: 443, ToPort: 443 })] });
  for (const template of [p, d, s]) for (const type of ['AWS::EC2::NatGateway', 'AWS::EC2::VPCEndpoint', 'AWS::ElasticLoadBalancingV2::LoadBalancer', 'AWS::ECS::Service', 'AWS::RDS::DBInstance']) template.resourceCountIs(type, 0);
});

test('the site needs a password, cannot register strangers and switches itself off', () => {
  s.hasResourceProperties('AWS::Cognito::UserPool', { AdminCreateUserConfig: { AllowAdminCreateUserOnly: true }, UserPoolTier: 'LITE' });
  s.hasResourceProperties('AWS::EC2::Instance', { CreditSpecification: { CPUCredits: 'standard' }, InstanceInitiatedShutdownBehavior: 'stop' });
  const start = JSON.stringify(s.findResources('AWS::EC2::Instance'));
  assert.ok(start.includes('OnCalendar=2026-12-23 18:30:00 UTC') && start.includes('infrastructure/gateway.js') && start.includes('LOCAL_SIGN_IN=no'));
  assert.ok(!/ORIGIN_SECRET=|SITE_PASSWORD=|ADMIN_PASSWORD=/.test(start), 'no secret is written into the template');
});

test('an investigation starts from EventBridge and the documents update weekly', () => {
  p.hasResourceProperties('AWS::Events::Rule', { EventPattern: { source: ['honeytrap.platform'], 'detail-type': ['InvestigationRequested'] }, Targets: [Match.objectLike({ InputPath: '$.detail' })] });
  p.hasResourceProperties('AWS::Events::Rule', { ScheduleExpression: 'rate(7 days)' });
});

test('decoys for visitors run behind the decoy name unless Fargate is asked for', () => {
  const start = JSON.stringify(s.findResources('AWS::EC2::Instance'));
  assert.ok(!start.includes('DECOY_CLUSTER='), 'the default server keeps its decoy where its public name points');
  const other = new App();
  const p2 = new PipelineStack(other, 'pipeline', { env, bedrockModelId: '', alertEmail: '', monthlyBudget: 5 });
  const d2 = new DecoyStack(other, 'decoys', { env, pipeline: p2, visitors: '127.0.0.1/32' });
  const s2 = new SiteStack(other, 'site', { env, pipeline: p2, decoys: d2, bedrockModelId: '', instanceType: 't3.small', stopAt: '', decoyLabel: 'www', publicDecoy: true, decoyDomain: '', fargateDecoys: true });
  assert.ok(JSON.stringify(Template.fromStack(s2).findResources('AWS::EC2::Instance')).includes('DECOY_CLUSTER='));
});

test('live decoys get the server Docker only when asked for', () => {
  const start = JSON.stringify(s.findResources('AWS::EC2::Instance'));
  assert.ok(!start.includes('docker.sock') && !start.includes('LIVE_DECOYS'), 'by default the platform cannot reach Docker');
  const other = new App();
  const p2 = new PipelineStack(other, 'pipeline', { env, bedrockModelId: '', alertEmail: '', monthlyBudget: 5 });
  const d2 = new DecoyStack(other, 'decoys', { env, pipeline: p2, visitors: '127.0.0.1/32' });
  const s2 = new SiteStack(other, 'site', { env, pipeline: p2, decoys: d2, bedrockModelId: '', instanceType: 't3.small', stopAt: '', decoyLabel: 'www', publicDecoy: true, decoyDomain: '', liveDecoys: true });
  const live = JSON.stringify(Template.fromStack(s2).findResources('AWS::EC2::Instance'));
  assert.ok(live.includes('LIVE_DECOYS=docker') && live.includes('/var/run/docker.sock') && live.includes('/app/generated-twins:/app/generated-twins'));
});

test('certificates outlive the server, and the host names come from nip.io', () => {
  const server = JSON.stringify(s.findResources('AWS::EC2::Instance'));
  assert.ok(server.includes('/certificates /var/lib/docker/volumes/honeytrap-certificates/_data'), 'a new server starts with the last one\u2019s certificates');
  assert.ok(server.includes('honeytrap-certificates.timer'), 'certificates are copied out regularly');
  assert.ok(server.includes('.nip.io'));
});
