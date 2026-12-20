// Optional: an Amazon Bedrock Knowledge Base over the security documents, with S3 Vectors as its cheap vector store.
import { Aws, CfnOutput, RemovalPolicy, Stack, type StackProps } from 'aws-cdk-lib';
import * as bedrock from 'aws-cdk-lib/aws-bedrock';
import * as iam from 'aws-cdk-lib/aws-iam';
import * as s3vectors from 'aws-cdk-lib/aws-s3vectors';
import type { Construct } from 'constructs';
import type { PipelineStack } from './pipeline-stack.ts';

const DIMENSION = 256;

export class KnowledgeStack extends Stack {
  constructor(scope: Construct, id: string, props: StackProps & { pipeline: PipelineStack }) {
    super(scope, id, props);
    const { bucket, key, stages, refresh } = props.pipeline;
    const model = `arn:${Aws.PARTITION}:bedrock:${this.region}::foundation-model/amazon.titan-embed-text-v2:0`;

    const vectors = new s3vectors.CfnVectorBucket(this, 'Vectors', { vectorBucketName: `honeytrap-ai-v2-vectors-${this.account}` });
    vectors.applyRemovalPolicy(RemovalPolicy.DESTROY);
    const index = new s3vectors.CfnIndex(this, 'Index', {
      vectorBucketArn: vectors.attrVectorBucketArn, indexName: 'security-documents', dataType: 'float32', dimension: DIMENSION, distanceMetric: 'cosine',
      metadataConfiguration: { nonFilterableMetadataKeys: ['AMAZON_BEDROCK_TEXT', 'AMAZON_BEDROCK_METADATA'] },
    }); // prettier-ignore
    index.applyRemovalPolicy(RemovalPolicy.DESTROY);

    const role = new iam.Role(this, 'Role', { assumedBy: new iam.ServicePrincipal('bedrock.amazonaws.com', { conditions: { StringEquals: { 'aws:SourceAccount': this.account } } }) });
    role.addToPolicy(new iam.PolicyStatement({ actions: ['bedrock:InvokeModel'], resources: [model] }));
    role.addToPolicy(new iam.PolicyStatement({ actions: ['s3vectors:PutVectors', 's3vectors:GetVectors', 's3vectors:DeleteVectors', 's3vectors:QueryVectors', 's3vectors:GetIndex'], resources: [index.attrIndexArn] }));
    role.addToPolicy(new iam.PolicyStatement({ actions: ['s3:GetObject'], resources: [bucket.arnForObjects('knowledge/documents/*')] }));
    role.addToPolicy(new iam.PolicyStatement({ actions: ['s3:ListBucket'], resources: [bucket.bucketArn], conditions: { StringLike: { 's3:prefix': 'knowledge/documents/*' } } }));
    role.addToPolicy(new iam.PolicyStatement({ actions: ['kms:Decrypt'], resources: [key.keyArn] }));

    const base = new bedrock.CfnKnowledgeBase(this, 'Library', {
      name: 'honeytrap-ai-v2',
      description: 'OWASP, MITRE, NIST and NVD documents',
      roleArn: role.roleArn,
      knowledgeBaseConfiguration: {
        type: 'VECTOR',
        vectorKnowledgeBaseConfiguration: { embeddingModelArn: model, embeddingModelConfiguration: { bedrockEmbeddingModelConfiguration: { dimensions: DIMENSION, embeddingDataType: 'FLOAT32' } } },
      },
      storageConfiguration: { type: 'S3_VECTORS', s3VectorsConfiguration: { indexArn: index.attrIndexArn } },
    });
    base.node.addDependency(role);
    const source = new bedrock.CfnDataSource(this, 'Documents', {
      name: 'documents',
      knowledgeBaseId: base.attrKnowledgeBaseId,
      dataSourceConfiguration: { type: 'S3', s3Configuration: { bucketArn: bucket.bucketArn, inclusionPrefixes: ['knowledge/documents/'] } },
      vectorIngestionConfiguration: { chunkingConfiguration: { chunkingStrategy: 'FIXED_SIZE', fixedSizeChunkingConfiguration: { maxTokens: 350, overlapPercentage: 10 } } },
    });

    // The functions belong to the pipeline stack, so their permissions are attached here by role.
    const access = new iam.Policy(this, 'Access', {
      statements: [new iam.PolicyStatement({ actions: ['bedrock:Retrieve', 'bedrock:StartIngestionJob'], resources: [base.attrKnowledgeBaseArn] })],
    });
    for (const fn of [stages, refresh]) if (fn.role) access.attachToRole(iam.Role.fromRoleArn(this, `${fn.node.id}Role`, fn.role.roleArn));

    new CfnOutput(this, 'KNOWLEDGEBASEID', { value: base.attrKnowledgeBaseId, description: 'KNOWLEDGE_BASE_ID' });
    new CfnOutput(this, 'KNOWLEDGEDATASOURCEID', { value: source.attrDataSourceId, description: 'KNOWLEDGE_DATA_SOURCE_ID' });
  }
}
