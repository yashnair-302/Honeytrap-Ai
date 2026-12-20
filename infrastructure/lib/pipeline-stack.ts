// The investigation pipeline: cheap when idle, because nothing in it runs until an event arrives.
import { Aws, CfnOutput, Duration, RemovalPolicy, Stack, type StackProps } from 'aws-cdk-lib';
import * as apigw from 'aws-cdk-lib/aws-apigatewayv2';
import { HttpIamAuthorizer } from 'aws-cdk-lib/aws-apigatewayv2-authorizers';
import { HttpLambdaIntegration } from 'aws-cdk-lib/aws-apigatewayv2-integrations';
import * as budgets from 'aws-cdk-lib/aws-budgets';
import * as cloudwatch from 'aws-cdk-lib/aws-cloudwatch';
import * as codebuild from 'aws-cdk-lib/aws-codebuild';
import * as dynamodb from 'aws-cdk-lib/aws-dynamodb';
import { Platform } from 'aws-cdk-lib/aws-ecr-assets';
import * as events from 'aws-cdk-lib/aws-events';
import * as targets from 'aws-cdk-lib/aws-events-targets';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as kms from 'aws-cdk-lib/aws-kms';
import * as lambda from 'aws-cdk-lib/aws-lambda';
import * as logs from 'aws-cdk-lib/aws-logs';
import * as s3 from 'aws-cdk-lib/aws-s3';
import { Asset } from 'aws-cdk-lib/aws-s3-assets';
import * as sfn from 'aws-cdk-lib/aws-stepfunctions';
import type { Construct } from 'constructs';
import { LEFT_OUT, ROOT } from './shared.ts';

/** The agents' model settings: Gemini when a Gemini model is named, else Bedrock when one is, else built-in rules. */
export const GEMINI_KEY_PARAMETER = '/honeytrap-ai-v2/gemini-api-key';

export interface PipelineProps extends StackProps {
  /** Empty means built-in rules: no model is called and Bedrock costs nothing. */
  bedrockModelId: string;
  geminiModelId?: string;
  /** Where budget warnings go. Empty means no budget is created. */
  alertEmail: string;
  monthlyBudget: number;
  /** Printed by the knowledge stack, and given back here on the next deployment. */
  knowledgeBaseId?: string;
  knowledgeDataSourceId?: string;
}

export class PipelineStack extends Stack {
  readonly key: kms.Key;
  readonly table: dynamodb.TableV2;
  readonly bucket: s3.Bucket;
  readonly bus: events.EventBus;
  readonly ingest: lambda.DockerImageFunction;
  readonly stages: lambda.DockerImageFunction;
  readonly refresh: lambda.DockerImageFunction;
  readonly machine: sfn.StateMachine;
  readonly api: apigw.HttpApi;

  constructor(scope: Construct, id: string, props: PipelineProps) {
    super(scope, id, props);

    // ---- Storage, encrypted with one key
    this.key = new kms.Key(this, 'Key', { alias: 'honeytrap-ai-v2', enableKeyRotation: true, removalPolicy: RemovalPolicy.DESTROY, pendingWindow: Duration.days(7) });
    this.key.addToResourcePolicy(
      new iam.PolicyStatement({
        principals: [new iam.ServicePrincipal(`logs.${this.region}.amazonaws.com`)],
        actions: ['kms:Encrypt', 'kms:Decrypt', 'kms:ReEncrypt*', 'kms:GenerateDataKey*', 'kms:DescribeKey'],
        resources: ['*'],
        conditions: { ArnLike: { 'kms:EncryptionContext:aws:logs:arn': `arn:${Aws.PARTITION}:logs:${this.region}:${this.account}:*` } },
      }),
    );
    this.table = new dynamodb.TableV2(this, 'Runs', {
      partitionKey: { name: 'pk', type: dynamodb.AttributeType.STRING },
      sortKey: { name: 'sk', type: dynamodb.AttributeType.STRING },
      billing: dynamodb.Billing.onDemand({ maxReadRequestUnits: 100, maxWriteRequestUnits: 50 }),
      encryption: dynamodb.TableEncryptionV2.customerManagedKey(this.key),
      timeToLiveAttribute: 'expires',
      removalPolicy: RemovalPolicy.DESTROY,
    });
    this.bucket = new s3.Bucket(this, 'Artifacts', {
      encryption: s3.BucketEncryption.KMS,
      encryptionKey: this.key,
      bucketKeyEnabled: true,
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      enforceSSL: true,
      lifecycleRules: [
        { prefix: 'runs/', expiration: Duration.days(30) },
        { prefix: 'sources/', expiration: Duration.days(30) },
        { prefix: 'twins/', expiration: Duration.days(7) },
        { abortIncompleteMultipartUploadAfter: Duration.days(1) },
      ],
      removalPolicy: RemovalPolicy.DESTROY,
      autoDeleteObjects: true,
    });
    this.bus = new events.EventBus(this, 'Bus', { eventBusName: 'honeytrap-ai-v2' });

    // ---- Functions. One container image holds Python, Node.js, the agents and the scanners.
    const environment = { CLOUD_REGION: this.region, CLOUD_TABLE: this.table.tableName, CLOUD_BUCKET: this.bucket.bucketName, CLOUD_BUS: this.bus.eventBusName };
    const library: Record<string, string> = props.knowledgeBaseId ? { KNOWLEDGE_BASE_ID: props.knowledgeBaseId, KNOWLEDGE_DATA_SOURCE_ID: props.knowledgeDataSourceId ?? '' } : {};
    const fn = (name: string, module: string, memorySize: number, minutes: number, extra: Record<string, string> = {}) =>
      new lambda.DockerImageFunction(this, name, {
        code: lambda.DockerImageCode.fromImageAsset(ROOT, {
          file: 'Dockerfile',
          exclude: LEFT_OUT,
          platform: Platform.LINUX_AMD64,
          entrypoint: ['/app/.venv/bin/python', '-m', 'awslambdaric'],
          cmd: [`cloud.${module}.handler`],
          workingDirectory: '/app',
        }),
        architecture: lambda.Architecture.X86_64,
        memorySize,
        timeout: Duration.minutes(minutes),
        environment: { ...environment, ...extra },
        logGroup: new logs.LogGroup(this, `${name}Logs`, { retention: logs.RetentionDays.ONE_WEEK, encryptionKey: this.key, removalPolicy: RemovalPolicy.DESTROY }),
      });
    const bedrock: Record<string, string> = props.geminiModelId
      ? { AI_PROVIDER: 'gemini', GEMINI_MODEL_ID: props.geminiModelId, GEMINI_KEY_PARAMETER, MODEL_MAX_QUESTIONS: '20' }
      : props.bedrockModelId ? { AI_PROVIDER: 'bedrock', BEDROCK_MODEL_ID: props.bedrockModelId, BEDROCK_REGION: this.region, BEDROCK_MAX_QUESTIONS: '20' } : {};
    this.stages = fn('Stages', 'stages', 2048, 5, { ...bedrock, ...library });
    this.ingest = fn('Ingest', 'ingest', 512, 1);
    this.refresh = fn('Refresh', 'refresh', 1024, 10, library);

    // Each function gets only the parts of the storage it uses.
    this.table.grantReadWriteData(this.stages);
    this.bucket.grantReadWrite(this.stages, 'runs/*');
    this.bucket.grantRead(this.stages, 'sources/*');
    this.bucket.grantRead(this.stages, 'knowledge/*');
    this.table.grantWriteData(this.ingest);
    this.bus.grantPutEventsTo(this.ingest);
    this.bucket.grantReadWrite(this.refresh, 'knowledge/*');
    // Only the one parameter that holds the Gemini key; SSM decrypts it with its own AWS-managed key.
    if (props.geminiModelId)
      this.stages.addToRolePolicy(new iam.PolicyStatement({ actions: ['ssm:GetParameter'], resources: [`arn:${Aws.PARTITION}:ssm:${this.region}:${this.account}:parameter${GEMINI_KEY_PARAMETER}`] }));
    if (props.bedrockModelId && !props.geminiModelId)
      this.stages.addToRolePolicy(
        new iam.PolicyStatement({
          actions: ['bedrock:InvokeModel', 'bedrock:InvokeModelWithResponseStream'],
          resources: [`arn:${Aws.PARTITION}:bedrock:*::foundation-model/*`, `arn:${Aws.PARTITION}:bedrock:*:${this.account}:inference-profile/*`],
        }),
      );

    // ---- The workflow
    this.machine = new sfn.StateMachine(this, 'Investigation', {
      stateMachineName: 'honeytrap-ai-v2-investigation',
      definitionBody: sfn.DefinitionBody.fromFile(`${ROOT}/infrastructure/state-machine.asl.json`),
      definitionSubstitutions: { StageFunction: this.stages.functionArn },
      tracingEnabled: false,
      logs: {
        destination: new logs.LogGroup(this, 'WorkflowLogs', { logGroupName: '/aws/vendedlogs/states/honeytrap-ai-v2', retention: logs.RetentionDays.ONE_WEEK, encryptionKey: this.key, removalPolicy: RemovalPolicy.DESTROY }),
        level: sfn.LogLevel.ERROR,
      },
    });
    this.stages.grantInvoke(this.machine);
    new events.Rule(this, 'InvestigationRequested', {
      eventBus: this.bus,
      description: 'The platform asks for an investigation',
      eventPattern: { source: ['honeytrap.platform'], detailType: ['InvestigationRequested'] },
      targets: [new targets.SfnStateMachine(this.machine, { input: events.RuleTargetInput.fromEventPath('$.detail'), retryAttempts: 3, maxEventAge: Duration.minutes(10) })],
    });
    new events.Rule(this, 'SuspiciousVisits', {
      eventBus: this.bus,
      description: 'Keeps a readable record of suspicious visits to decoys',
      eventPattern: { source: ['honeytrap.decoy'], detailType: ['HoneypotEvent'], detail: { suspicious: [true] } },
      targets: [new targets.CloudWatchLogGroup(new logs.LogGroup(this, 'VisitLogs', { logGroupName: '/aws/events/honeytrap-ai-v2-visits', retention: logs.RetentionDays.ONE_MONTH, removalPolicy: RemovalPolicy.DESTROY }))],
    });
    new events.Rule(this, 'WeeklyKnowledgeUpdate', {
      description: 'Fetches the OWASP, MITRE, NIST and NVD documents again',
      schedule: events.Schedule.rate(Duration.days(7)),
      targets: [new targets.LambdaFunction(this.refresh, { retryAttempts: 1 })],
    });

    // ---- The way in for platforms that run elsewhere. Every request must be signed by this AWS account.
    this.api = new apigw.HttpApi(this, 'Api', { apiName: 'honeytrap-ai-v2', createDefaultStage: false });
    this.api.addRoutes({ path: '/events', methods: [apigw.HttpMethod.POST], integration: new HttpLambdaIntegration('IngestIntegration', this.ingest), authorizer: new HttpIamAuthorizer() });
    new apigw.HttpStage(this, 'Stage', { httpApi: this.api, stageName: '$default', autoDeploy: true, throttle: { rateLimit: 20, burstLimit: 40 } });

    // ---- Builds and tests in a clean environment, on request
    const source = new Asset(this, 'Source', { path: ROOT, exclude: LEFT_OUT });
    new codebuild.Project(this, 'Tests', {
      projectName: 'honeytrap-ai-v2-tests',
      description: 'Builds the project and runs the engine and platform tests',
      source: codebuild.Source.s3({ bucket: source.bucket, path: source.s3ObjectKey }),
      environment: { buildImage: codebuild.LinuxBuildImage.STANDARD_7_0, computeType: codebuild.ComputeType.SMALL, privileged: true },
      timeout: Duration.minutes(20),
      encryptionKey: this.key,
      buildSpec: codebuild.BuildSpec.fromObject({
        version: '0.2',
        phases: {
          build: {
            commands: [
              'docker build --quiet --tag honeytrap .',
              'docker run --rm --env TWIN_RUNTIME=process --user root honeytrap sh -c ".venv/bin/pip install -q -r backend/requirements-tools.txt && node --test --test-concurrency=1 tests/engine/engine.test.js && .venv/bin/python -m pytest -q tests/backend"',
            ],
          },
        },
      }),
    });

    // ---- Watching it
    const failed = this.machine.metricFailed({ period: Duration.minutes(5) });
    new cloudwatch.Alarm(this, 'InvestigationFailed', { metric: failed, threshold: 1, evaluationPeriods: 1, treatMissingData: cloudwatch.TreatMissingData.NOT_BREACHING, alarmDescription: 'An investigation ended with an error' });
    const stageMetric = (stage: string, metricName: string, statistic: string) => new cloudwatch.Metric({ namespace: 'HoneytrapAI', metricName, dimensionsMap: { Stage: stage }, statistic, label: stage });
    const stageNames = ['detect', 'research', 'audit', 'remediate', 'verify'];
    new cloudwatch.Dashboard(this, 'Dashboard', {
      dashboardName: 'honeytrap-ai-v2',
      widgets: [
        [
          new cloudwatch.GraphWidget({ title: 'Investigations', width: 12, left: [this.machine.metricStarted(), this.machine.metricSucceeded(), failed] }),
          new cloudwatch.GraphWidget({ title: 'Time per stage (ms)', width: 12, left: stageNames.map((s) => stageMetric(s, 'Duration', 'Average')) }),
        ],
        [
          new cloudwatch.GraphWidget({ title: 'Failed stages', width: 12, left: stageNames.map((s) => stageMetric(s, 'Failed', 'Sum')) }),
          new cloudwatch.LogQueryWidget({ title: 'Agent runs', width: 12, logGroupNames: [this.stages.logGroup.logGroupName], queryLines: ['filter ispresent(agentId)', 'fields @timestamp, agentId, status, durationMs, message', 'sort @timestamp desc', 'limit 50'] }),
        ],
      ],
    });
    if (props.alertEmail)
      new budgets.CfnBudget(this, 'Budget', {
        budget: { budgetName: 'honeytrap-ai-v2', budgetType: 'COST', timeUnit: 'MONTHLY', budgetLimit: { amount: props.monthlyBudget, unit: 'USD' } },
        notificationsWithSubscribers: [50, 90].map((threshold) => ({
          notification: { notificationType: 'ACTUAL', comparisonOperator: 'GREATER_THAN', threshold, thresholdType: 'PERCENTAGE' },
          subscribers: [{ subscriptionType: 'EMAIL', address: props.alertEmail }],
        })),
      });

    // What a platform on your own computer needs in its .env to use this stack.
    const output = (name: string, value: string) => new CfnOutput(this, name.replaceAll('_', ''), { value, description: name });
    output('CLOUD_REGION', this.region);
    output('CLOUD_TABLE', this.table.tableName);
    output('CLOUD_BUCKET', this.bucket.bucketName);
    output('CLOUD_BUS', this.bus.eventBusName);
    output('CLOUD_API_URL', this.api.apiEndpoint);
  }
}
