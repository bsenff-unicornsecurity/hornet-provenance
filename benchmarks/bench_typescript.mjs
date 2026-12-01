#!/usr/bin/env node
/**
 * HORNET CPL overhead benchmarks, TypeScript SDK (HCPL-05-6, evidence for
 * claim K6). The same method as bench_python.py:
 *
 * - emit+sign throughput: records/s for `CPLEmitter.emit` with a `Signer`
 *   (record construction, JCS, SHA-256 record hash, Ed25519 signature), and
 *   emit alone without signing for comparison
 * - bytes per record: the JCS (canonical) size of each signed record
 * - bundle size: the JCS size of the bundle `collect` builds for the last record
 * - collect time, and `verifyBundle` time on the bundle bytes (strict parse,
 *   per-record hashes and signatures, chain checks and the artifact)
 *
 * Every record is a realistic model step: a `generate` by a local LLM with
 * parameters, a hashed system prompt and input prompt, a `models_used`
 * entry, one `user_input` reference and one `cpl_record` reference to the
 * previous step. The content is 1 KiB of text (hashed, not stored).
 *
 * The SDK is loaded from the compiled package (`src/typescript/dist`; run
 * `npm --prefix src/typescript run build` first) or from `--sdk DIR`.
 *
 * Usage:
 *
 *   node benchmarks/bench_typescript.mjs [--sizes 1000,10000,100000] [--repeat 3]
 *                                        [--json PATH] [--markdown PATH]
 *                                        [--sdk DIR] [--no-write]
 *
 * The raw results are written as JSON (`--json`, default
 * results-typescript.json) and rendered into the "TypeScript SDK" section of
 * the markdown report (`--markdown`, default RESULTS.md); the rest of that
 * report (written by bench_python.py) is kept.
 */

import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { getHeapStatistics } from 'node:v8';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { cpus, totalmem, release, type as osType, arch } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = dirname(HERE);

const CONTENT = 'The quick brown fox jumps over the lazy dog. '.repeat(24).slice(0, 1024);
const SYSTEM_PROMPT = 'You are a careful assistant. Answer using only the provided context.';
const PARAMETERS = { temperature: 0.2, top_p: 0.95, max_tokens: 1024, seed: 7 };

export const SECTION_START = '<!-- typescript-sdk:start -->';
export const SECTION_END = '<!-- typescript-sdk:end -->';

/** Load the SDK (the compiled CommonJS package) from `dir`. */
export function loadSdk(dir = join(REPO_ROOT, 'src', 'typescript', 'dist')) {
  const entry = join(resolve(dir), 'index.js');
  if (!existsSync(entry)) {
    throw new Error(`${entry} not found; run "npm --prefix src/typescript run build" first`);
  }
  return createRequire(import.meta.url)(entry);
}

function emitOne(sdk, emitter, index, parent, signer) {
  const content = `${index}:${CONTENT}`;
  return emitter.emit({
    producerType: 'local_llm',
    producerId: 'ollama/qwen3:8b',
    producerVersion: '0.9.0',
    operation: 'generate',
    content,
    parameters: PARAMETERS,
    description: 'benchmark step',
    parentRecords: parent === null ? null : [parent],
    inputRefs: [sdk.InputRef.forContent('user_input', `user:msg-${index}`, content)],
    modelsUsed: ['qwen3:8b'],
    systemPrompt: SYSTEM_PROMPT,
    inputPrompt: `step ${index}`,
    signer,
  });
}

/** Emit a linear chain of `size` records; return them and the elapsed seconds. */
export function buildChain(sdk, size, signer) {
  const emitter = new sdk.CPLEmitter();
  const records = [];
  let parent = null;
  globalThis.gc?.();
  const start = performance.now();
  for (let index = 0; index < size; index++) {
    parent = emitOne(sdk, emitter, index, parent, signer);
    records.push(parent);
  }
  const elapsed = (performance.now() - start) / 1000;
  return { records, seconds: elapsed };
}

function keyFile(sdk, signer) {
  return sdk.pel.canonicalize([
    {
      key_id: signer.keyId,
      algorithm: 'ed25519',
      public_key: signer.publicKeyB64url,
      signer_id: signer.signerId,
    },
  ]);
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = sorted.length >> 1;
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

/**
 * Emit the chain, measure record sizes and collect, and return the bundle
 * bytes; the records, the store and the bundle object are garbage once this
 * returns, so verifyBundle runs with only the bundle bytes alive.
 */
function prepareBundle(sdk, size, signer) {
  const { records, seconds: emitSignS } = buildChain(sdk, size, signer);
  let bytesSum = 0;
  let bytesMin = Infinity;
  let bytesMax = 0;
  for (const record of records) {
    const n = sdk.pel.canonicalize(record.toDict()).length;
    bytesSum += n;
    bytesMin = Math.min(bytesMin, n);
    bytesMax = Math.max(bytesMax, n);
  }
  const store = new sdk.MemoryRecordStore(records);
  const start = performance.now();
  const bundle = sdk.collect(records[records.length - 1], store, 'artifact.txt');
  const collectS = (performance.now() - start) / 1000;
  return {
    emitSignS,
    collectS,
    bytesMean: bytesSum / records.length,
    bytesMin,
    bytesMax,
    bundleBytes: sdk.pel.canonicalize(bundle),
  };
}

/** Run every measurement for one chain size. */
export function benchSize(sdk, size, repeat, signer) {
  const prepared = prepareBundle(sdk, size, signer);
  const bundleBytes = prepared.bundleBytes;
  const artifact = Buffer.from(`${size - 1}:${CONTENT}`, 'utf8');
  const keys = keyFile(sdk, signer);

  const verifyTimes = [];
  for (let i = 0; i < repeat; i++) {
    globalThis.gc?.();
    const start = performance.now();
    const report = sdk.verifyBundle(bundleBytes, keys, { artifact });
    verifyTimes.push((performance.now() - start) / 1000);
    if (!report.valid) {
      throw new Error(`benchmark bundle did not verify: ${report.errorCode}`);
    }
  }
  const verifyS = median(verifyTimes);
  return {
    records: size,
    emit_sign_seconds: prepared.emitSignS,
    emit_sign_records_per_s: size / prepared.emitSignS,
    record_bytes_mean: prepared.bytesMean,
    record_bytes_min: prepared.bytesMin,
    record_bytes_max: prepared.bytesMax,
    collect_seconds: prepared.collectS,
    bundle_bytes: bundleBytes.length,
    verify_bundle_seconds_median: verifyS,
    verify_bundle_seconds_all: verifyTimes,
    verify_records_per_s: size / verifyS,
    verify_us_per_record: (1e6 * verifyS) / size,
  };
}

function machineInfo(sdk) {
  let memory = null;
  const total = totalmem();
  if (total) {
    memory = `${(total / 1024 / 1024 / 1024).toFixed(1)} GiB`;
  }
  const cpuList = cpus();
  return {
    date_utc: new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'),
    node: `Node.js ${process.versions.node}`,
    openssl: process.versions.openssl,
    os: `${osType()} ${release()}`,
    machine: arch(),
    cpu: cpuList.length > 0 ? cpuList[0].model.trim() : arch(),
    logical_cpus: cpuList.length,
    memory,
    sdk_version: sdk.CPL_VERSION,
  };
}

/** Run the benchmark for `sizes`; returns the raw results. */
export function run(sdk, sizes, repeat) {
  const { privateKey } = sdk.generateKeypair();
  const signer = new sdk.Signer(privateKey, 'bench-signer');
  // Emit without signing, for comparison (1000 records or the smallest size).
  const unsignedN = Math.min(1000, Math.min(...sizes));
  // Warm up the JIT on a short chain so the first size is not penalised.
  buildChain(sdk, Math.min(200, unsignedN), signer);
  const { seconds: unsignedS } = buildChain(sdk, unsignedN, null);
  const results = {
    machine: machineInfo(sdk),
    method: {
      chain: 'linear; each record references the previous one and one user_input',
      content_bytes: CONTENT.length + 5,
      verify_input: 'bundle as JCS bytes + key file + artifact bytes',
      repeat,
      timer: 'performance.now, single process, single thread',
    },
    emit_only_records_per_s: unsignedN / unsignedS,
    sizes: [],
  };
  for (const size of sizes) {
    process.stderr.write(`  chain of ${size} records ...\n`);
    results.sizes.push(benchSize(sdk, size, repeat, signer));
  }
  return results;
}

function fmtBytes(n) {
  if (n >= 1024 * 1024) {
    return `${(n / 1024 / 1024).toFixed(1)} MiB`;
  }
  if (n >= 1024) {
    return `${(n / 1024).toFixed(1)} KiB`;
  }
  return `${n.toFixed(0)} B`;
}

const int = (n) => Math.round(n).toLocaleString('en-US');

/** The "TypeScript SDK" section of RESULTS.md, between its markers. */
export function renderSection(results) {
  const m = results.machine;
  const sizes = results.sizes;
  const last = sizes[sizes.length - 1];
  const lines = [
    SECTION_START,
    '## TypeScript SDK',
    '',
    'Generated by `node benchmarks/bench_typescript.mjs` (same method as the Python SDK',
    'above). The raw output is [results-typescript.json](results-typescript.json).',
    '',
    `- date: ${m.date_utc}`,
    `- CPU: ${m.cpu} (${m.logical_cpus} logical CPUs), ${m.machine}; memory: ${m.memory}`,
    `- OS: ${m.os}`,
    `- ${m.node}, OpenSSL ${m.openssl}`,
    '',
    `Emit without signing: **${int(results.emit_only_records_per_s)} records/s**.`,
    '',
    '| Chain length | Emit+sign (records/s) | Bytes per record (mean) | Bundle size ' +
      '| collect | verifyBundle | verify per record |',
    '|---:|---:|---:|---:|---:|---:|---:|',
  ];
  for (const s of sizes) {
    lines.push(
      `| ${int(s.records)} | ${int(s.emit_sign_records_per_s)} | ${int(s.record_bytes_mean)} | ` +
        `${fmtBytes(s.bundle_bytes)} | ${s.collect_seconds.toFixed(2)} s | ` +
        `${s.verify_bundle_seconds_median.toFixed(2)} s | ${int(s.verify_us_per_record)} µs |`,
    );
  }
  lines.push(
    '',
    `Per record, emitting and signing took ${(1e3 / last.emit_sign_records_per_s).toFixed(2)} ms ` +
      `and verifying took ${(last.verify_us_per_record / 1e3).toFixed(2)} ms ` +
      `(at ${int(last.records)} records).`,
    `Timer: ${results.method.timer}; verifyBundle is the median of ${results.method.repeat} runs.`,
    SECTION_END,
  );
  return lines.join('\n') + '\n';
}

/**
 * Put `section` into the report text: replace the marked TypeScript section
 * when present, otherwise insert it before "## Other SDKs" (or append it).
 */
export function mergeReport(report, section) {
  const start = report.indexOf(SECTION_START);
  const end = report.indexOf(SECTION_END);
  if (start !== -1 && end !== -1 && end > start) {
    let tail = report.slice(end + SECTION_END.length);
    if (tail.startsWith('\n')) {
      tail = tail.slice(1);
    }
    return report.slice(0, start) + section + tail;
  }
  const other = report.indexOf('## Other SDKs');
  if (other !== -1) {
    return report.slice(0, other) + section + '\n' + report.slice(other);
  }
  return report + (report.endsWith('\n') ? '\n' : '\n\n') + section;
}

function parseArgs(argv) {
  const args = {
    sizes: '1000,10000,100000',
    repeat: 3,
    json: join(HERE, 'results-typescript.json'),
    markdown: join(HERE, 'RESULTS.md'),
    sdk: undefined,
    write: true,
  };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) {
        throw new Error(`${flag} needs a value`);
      }
      return argv[++i];
    };
    if (flag === '--sizes') args.sizes = next();
    else if (flag === '--repeat') args.repeat = Number(next());
    else if (flag === '--json') args.json = next();
    else if (flag === '--markdown') args.markdown = next();
    else if (flag === '--sdk') args.sdk = next();
    else if (flag === '--no-write') args.write = false;
    else if (flag === '--help' || flag === '-h') {
      process.stdout.write(
        'usage: node benchmarks/bench_typescript.mjs [--sizes 1000,10000,100000] ' +
          '[--repeat 3] [--json PATH] [--markdown PATH] [--sdk DIR] [--no-write]\n',
      );
      process.exit(0);
    } else throw new Error(`unknown argument ${flag}`);
  }
  if (!Number.isInteger(args.repeat) || args.repeat < 1) {
    throw new Error('--repeat must be a positive integer');
  }
  return args;
}

/** Heap (MiB) the 100,000-record run needs: chain, store, bundle and the parsed bundle. */
const LARGE_HEAP_MB = 4096;

export function main(argv = process.argv.slice(2)) {
  const args = parseArgs(argv);
  const sizes = args.sizes
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part !== '')
    .map(Number);
  if (
    Math.max(...sizes) > 20000 &&
    getHeapStatistics().heap_size_limit < LARGE_HEAP_MB * 1024 * 1024 * 0.9 &&
    process.env.HCPL_BENCH_CHILD !== '1'
  ) {
    // Large chains do not fit the default heap: run again with a larger one.
    const child = spawnSync(
      process.execPath,
      [`--max-old-space-size=${LARGE_HEAP_MB}`, fileURLToPath(import.meta.url), ...argv],
      { stdio: 'inherit', env: { ...process.env, HCPL_BENCH_CHILD: '1' } },
    );
    return child.status ?? 1;
  }
  const sdk = loadSdk(args.sdk);
  const results = run(sdk, sizes, args.repeat);
  const section = renderSection(results);
  process.stdout.write(section);
  if (args.write) {
    writeFileSync(args.json, JSON.stringify(results, null, 2) + '\n', 'utf8');
    const report = existsSync(args.markdown) ? readFileSync(args.markdown, 'utf8') : '';
    writeFileSync(args.markdown, mergeReport(report, section), 'utf8');
    process.stdout.write(`wrote ${args.json} and ${args.markdown}\n`);
  }
  return 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main();
}
