// HONEYTRAP AI v2 on AWS. Nothing here is created until someone runs `cdk deploy`.
//
// Options, given with -c name=value:
//   bedrockModelId   model for the agents; empty means built-in rules at no model cost
//   geminiModelId    a Gemini model instead (free tier); its key is the SSM parameter /honeytrap-ai-v2/gemini-api-key
//   visitors         address range that may reach decoys, such as 203.0.113.7/32
//   site=true        also host the dashboard (costs credits while the server runs)
//   stopAt           when that server switches itself off, in UTC; unset means it stays on until stopped
//   decoyName        the name the decoy is served under, e.g. www or the customer's own app name
//   publicDecoy      true to let anyone reach the decoy, so real attack behaviour can be seen
//   openSite         true to let anyone use the dashboard without a password (an open demo)
//   githubClientId   client ID of the GitHub OAuth App for each person's own GitHub sign-in
//   decoyDomain      a name the customer owns and has pointed here, e.g. shop.their-company.com
//   hostSuffix       nip.io (default) or sslip.io: the free name service for the site's host names
//   liveDecoys       true to let the customer's own application (any stack) run as a decoy in this server's Docker
//   fargateDecoys    true to run decoys for visitors on Fargate (only the visitors range reaches them) instead of behind the decoy's name
//   instanceType     its size
//   knowledgeBase=true, edge=true   the optional Bedrock Knowledge Base, and CloudFront with WAF
//   knowledgeBaseId, knowledgeDataSourceId   what the knowledge stack printed
//   alertEmail, monthlyBudget       a budget warning by email
import { App, Tags } from 'aws-cdk-lib';
import { DecoyStack } from '../lib/decoy-stack.ts';
import { EdgeStack } from '../lib/edge-stack.ts';
import { KnowledgeStack } from '../lib/knowledge-stack.ts';
import { PipelineStack } from '../lib/pipeline-stack.ts';
import { SiteStack } from '../lib/site-stack.ts';

const app = new App();
const option = (name: string, fallback = ''): string => String(app.node.tryGetContext(name) ?? fallback);
const on = (name: string): boolean => option(name) === 'true';
const env = { account: process.env.CDK_DEFAULT_ACCOUNT, region: option('region', process.env.CLOUD_REGION || 'ap-southeast-2') };
const name = 'honeytrap-ai-v2';

const pipeline = new PipelineStack(app, `${name}-pipeline`, { env, bedrockModelId: option('bedrockModelId'), geminiModelId: option('geminiModelId'), alertEmail: option('alertEmail'), monthlyBudget: Number(option('monthlyBudget', '10')), knowledgeBaseId: option('knowledgeBaseId'), knowledgeDataSourceId: option('knowledgeDataSourceId') });
// Nobody can reach a decoy until a range is chosen.
const decoys = new DecoyStack(app, `${name}-decoys`, { env, pipeline, visitors: option('visitors', '127.0.0.1/32') });
if (on('knowledgeBase')) new KnowledgeStack(app, `${name}-knowledge`, { env, pipeline });
if (on('site')) {
  const site = new SiteStack(app, `${name}-site`, { env, pipeline, decoys, bedrockModelId: option('bedrockModelId'), geminiModelId: option('geminiModelId'), instanceType: option('instanceType', 't3.small'), stopAt: option('stopAt', ''), decoyLabel: option('decoyName', 'www'), publicDecoy: on('publicDecoy'), openSite: on('openSite'), githubClientId: option('githubClientId'), decoyDomain: option('decoyDomain'), fargateDecoys: on('fargateDecoys'), liveDecoys: on('liveDecoys'), hostSuffix: option('hostSuffix', 'nip.io'), crossRegionReferences: true });
  if (on('edge')) new EdgeStack(app, `${name}-edge`, { env: { ...env, region: 'us-east-1' }, host: site.host, crossRegionReferences: true });
}
Tags.of(app).add('project', name);
