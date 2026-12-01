/**
 * Test fixtures for the CPL v0.2 record model (src/record.ts), the emitter
 * (src/emitter.ts) and the types (src/types.ts).
 *
 * All helpers build v0.2 wire data; hashes come from the PEL module. Pure
 * ASCII; non-ASCII test data is written with \u escapes.
 */

import { contentHash, EMPTY_HASH, parametersHash } from '../src/pel';
import type {
  Context,
  CPLRecordData,
  Integrity,
  InputRef,
  Origin,
  ProviderRef,
  Signature,
  Transformation,
} from '../src/types';
import { InputRef as InputRefFactory } from '../src/types';
import { CPLRecord } from '../src/record';

/** H of the empty byte string (PEL 3.1). */
export { EMPTY_HASH };

/**
 * Computes the content hash (PEL 3.1) of a string (as UTF-8) or a byte array.
 */
export function computeHash(content: string | Uint8Array): string {
  return contentHash(content);
}

/**
 * Creates a sample Origin object (CPL 3.2).
 */
export function createSampleOrigin(overrides: Partial<Origin> = {}): Origin {
  return {
    producer_type: 'local_llm',
    producer_id: 'qwen3:30b',
    producer_version: '3.0.0',
    execution_environment: 'local',
    ...overrides,
  };
}

/**
 * Creates a sample Transformation object (CPL 3.4) with a consistent
 * parameters_hash for the sample parameters.
 */
export function createSampleTransformation(
  overrides: Partial<Transformation> = {},
): Transformation {
  const parameters: Record<string, unknown> = {
    temperature: 0.7,
    max_tokens: 4096,
  };
  return {
    operation: 'generate',
    parameters,
    parameters_hash: parametersHash(parameters),
    description: 'Generate response to user query',
    ...overrides,
  };
}

/**
 * Creates a sample Context object (CPL 3.5).
 */
export function createSampleContext(overrides: Partial<Context> = {}): Context {
  return {
    models_used: ['qwen3:30b'],
    datasets: ['knowledge-base-v1'],
    planning_docs: ['project-spec.md'],
    memory_sources: ['conversation-history'],
    tools_invoked: ['web_search', 'calculator'],
    provider_refs: [
      {
        provider: 'ollama',
        request_id: 'req_abc123',
      },
    ],
    ...overrides,
  };
}

/**
 * Creates a sample Signature object (CPL 3.6).
 */
export function createSampleSignature(overrides: Partial<Signature> = {}): Signature {
  return {
    algorithm: 'ed25519',
    key_id: 'key:node-01',
    signer_id: 'node:ai-server-01',
    signed_at: '2026-01-15T10:30:00.000Z',
    value: 'base64signaturevalue',
    ...overrides,
  };
}

/**
 * Creates a sample Integrity object (CPL 3.6).
 */
export function createSampleIntegrity(
  content: string = 'Sample content',
  overrides: Partial<Integrity> = {},
): Integrity {
  return {
    content_hash: contentHash(content),
    record_hash: EMPTY_HASH,
    ...overrides,
  };
}

/**
 * Creates a sample InputRef object (CPL 3.3) referencing the given content.
 */
export function createSampleInputRef(
  content: string = 'input data',
  overrides: Partial<InputRef> = {},
): InputRef {
  return {
    ...InputRefFactory.forContent('user_input', 'input:sample-001', content),
    ...overrides,
  };
}

/**
 * Creates a sample ProviderRef object (CPL 3.5).
 */
export function createSampleProviderRef(overrides: Partial<ProviderRef> = {}): ProviderRef {
  return {
    provider: 'ollama',
    request_id: 'req_abc123',
    ...overrides,
  };
}

/**
 * Creates a complete valid CPL v0.2 record.
 */
export function createSampleRecord(
  content: string = 'The capital of France is Paris.',
  overrides: Partial<CPLRecordData> = {},
): CPLRecord {
  const record = CPLRecord.create({
    origin: createSampleOrigin(),
    transformation: createSampleTransformation(),
    content,
    inputRefs: [createSampleInputRef(content)],
    context: createSampleContext(),
    recordId: 'cpl:1f0e8400-e29b-41d4-a716-446655440001',
    timestampUtc: '2026-01-15T10:30:00.000Z',
  });
  if (Object.keys(overrides).length > 0) {
    return CPLRecord.fromDict({ ...record.toJSON(), ...overrides });
  }
  return record;
}

/**
 * Creates a minimal valid CPL v0.2 record with only required members.
 */
export function createMinimalRecord(content: string = 'Minimal content'): CPLRecord {
  const origin: Origin = {
    producer_type: 'local_llm',
    producer_id: 'test-model',
    producer_version: '1.0.0',
    execution_environment: 'local',
  };
  const transformation: Transformation = {
    operation: 'generate',
    parameters_hash: EMPTY_HASH,
  };
  return CPLRecord.create({
    origin,
    transformation,
    content,
    recordId: 'cpl:2f0e8400-e29b-41d4-a716-446655440002',
    timestampUtc: '2026-01-15T10:30:00.000Z',
  });
}

/**
 * Creates an array of 3 linked records forming a chain. Each record
 * references the previous one as a parent (CPL 3.7).
 */
export function createSampleChain(): CPLRecord[] {
  const record1 = CPLRecord.create({
    origin: createSampleOrigin({ producer_type: 'orchestrator', producer_id: 'router-v1' }),
    transformation: {
      operation: 'route',
      parameters_hash: EMPTY_HASH,
      description: 'Route user request to appropriate handler',
    },
    content: 'Initial user query about weather',
    recordId: 'cpl:3f0e8400-e29b-41d4-a716-446655440003',
    timestampUtc: '2026-01-15T10:30:00.000Z',
  });

  const record2 = CPLRecord.create({
    origin: createSampleOrigin({ producer_type: 'tool', producer_id: 'weather-api' }),
    transformation: {
      operation: 'retrieve',
      parameters_hash: EMPTY_HASH,
      description: 'Fetch weather data from external API',
    },
    content: 'Weather data retrieved for location',
    parentRecords: [record1],
    recordId: 'cpl:4f0e8400-e29b-41d4-a716-446655440004',
    timestampUtc: '2026-01-15T10:30:05.000Z',
  });

  const parameters: Record<string, unknown> = { temperature: 0.7, max_tokens: 1024 };
  const record3 = CPLRecord.create({
    origin: createSampleOrigin(),
    transformation: {
      operation: 'generate',
      parameters,
      parameters_hash: parametersHash(parameters),
      description: 'Generate natural language response',
    },
    content: 'The weather today is sunny with a high of 72F.',
    parentRecords: [record2],
    recordId: 'cpl:5f0e8400-e29b-41d4-a716-446655440005',
    timestampUtc: '2026-01-15T10:30:10.000Z',
  });

  return [record1, record2, record3];
}

/**
 * Creates a CPLRecordData object (the plain JSON of a v0.2 record).
 */
export function createSampleRecordData(content: string = 'Sample content'): CPLRecordData {
  return createSampleRecord(content).toDict() as CPLRecordData;
}
