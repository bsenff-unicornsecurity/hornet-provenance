import { RECORD_ID_PATTERN } from './types';
/**
 * The `hornet-cpl` command-line interface (CPL/PEL v0.2).
 *
 * Commands:
 *
 *     hornet-cpl hash KIND [FILE|-] [--hmac-key-file F]
 *     hornet-cpl keygen --out-private F --out-key-file F [--signer-id S]
 *                       [--not-before T] [--not-after T]
 *     hornet-cpl key-id --public-key PK [--legacy-compat]
 *     hornet-cpl emit --spec F|- [--sign-key F --signer-id S [--signed-at T]]
 *                     [--hmac-key-file F]
 *     hornet-cpl verify RECORD|- [--keys F] [--content F|-] [--require-signature] [--json]
 *     hornet-cpl bundle --subject F|- --store DIR (-o|--out) F [--name N] [--keys F|-]
 *     hornet-cpl verify-chain --bundle F|- --keys F|- [--artifact F|-] [--max-LIMIT N]...
 *                             [--accept-profile chained-only] [--build-info] [--json]
 *
 *     hornet-cpl (--version | version) [--build]
 *
 * Exit status: 0 success (or a valid record or bundle), 1 verification failed, 2 usage,
 * input or I/O error. All output is UTF-8 with LF line ends; JSON output is the
 * JCS (RFC 8785) canonical form, so this CLI and the Python CLI print the same
 * bytes for the same inputs.
 */

import { randomUUID } from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  CollectError,
  DirectoryRecordStore,
  collect,
  verifyBundle,
  verifyScopedBundle,
} from './chain-node';
import { verifyExportInventory } from './export-inventory';
import * as pel from './pel';
import {
  generateKeypair,
  isValidTimestamp,
  keyIdFor,
  legacyKeyId,
  loadPrivateKey,
  PELError,
  signRecord,
} from './signing-node';
import { loadKeyFile } from './trust';
import { buildInfo } from './build';
import { CPL_VERSION, EXT_PATTERN } from './types';
import { parseStrict, validateRecordBytes } from './validator';

/** The help text printed by `-h` / `--help`. */
export const HELP =
  'usage: hornet-cpl <command> [arguments]\n' +
  '\n' +
  'commands:\n' +
  '  hash KIND [FILE|-] [--hmac-key-file F]\n' +
  '      print the PEL hash of FILE (default stdin); KIND is content, parameters, record or prompt\n' +
  '  keygen --out-private F --out-key-file F [--signer-id S] [--not-before T] [--not-after T]\n' +
  '      create an Ed25519 private key file (mode 0600) and a PEL 5.1 key file\n' +
  '  key-id --public-key PK [--legacy-compat]\n' +
  '      print the key_id of a public key (PEL 4.2), and its legacy v0.1 identifier\n' +
  '  emit --spec F|- [--sign-key F --signer-id S [--signed-at T]] [--hmac-key-file F]\n' +
  '      build a CPL record from a JSON spec and print it (JCS) on stdout\n' +
  '  verify RECORD|- [--keys F] [--content F|-] [--require-signature] [--json]\n' +
  '      verify a record (PEL 5.2) and print the PEL 5.3 report\n' +
  '  bundle --subject F|- --store DIR (-o|--out) F [--name N] [--keys F|-]\n' +
  '      collect a record and its ancestry from DIR into a new CPL 5.1 bundle file\n' +
  '  verify-chain --bundle F|- --keys F|- [--artifact F|-] [--max-LIMIT N]...\n' +
  '               [--accept-profile chained-only] [--build-info] [--json]\n' +
  '               [--scope-extension X --scope-field F --scope-value V [--required-signer S]]\n' +
  '               [--expected-terminal-id ID --expected-terminal-hash HASH]\n' +
  '               [--verify-export-inventory] [--include-unchecked-inputs] [--require-checked-content]\n' +
  '      verify a bundle (CPL 5.4) and print the CPL 4.6 report; LIMIT is one of\n' +
  '      bundle-bytes, records, record-bytes, input-refs, nesting-depth (CPL 4.4);\n' +
  '      --accept-profile chained-only accepts unsigned records that declare it (CPL 3.14)\n' +
  '      --require-checked-content requires --artifact and rejects any external input references\n' +
  '  --version (or version) [--build]\n' +
  '      print the SDK version and the CPL version, and with --build the source commit\n' +
  '\n' +
  'exit status: 0 success or valid, 1 verification failed, 2 usage, input or I/O error\n';

/** The line `build: <implementation> <commit or unknown>`. */
function buildLine(): string {
  const info = buildInfo();
  return `build: ${info.implementation} ${info.commit ?? 'unknown'}`;
}

/** The `hornet-cpl <SDK version> (cpl <CPL version>)` line printed by `--version`. */
function versionLine(): string {
  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8')) as {
    version: string;
  };
  return `hornet-cpl ${pkg.version} (cpl ${CPL_VERSION})\n`;
}

/** The streams the CLI reads and writes; injectable for tests. */
export interface CliIO {
  /** Return all bytes of standard input. */
  readStdin(): Buffer;
  /** Write bytes to standard output. */
  stdout(data: Buffer): void;
  /** Write bytes to standard error. */
  stderr(data: Buffer): void;
}

/** The process streams. */
export const processIO: CliIO = {
  readStdin: () => fs.readFileSync(0),
  stdout: (data) => {
    process.stdout.write(data);
  },
  stderr: (data) => {
    process.stderr.write(data);
  },
};

type Command = 'hash' | 'keygen' | 'key-id' | 'emit' | 'verify' | 'bundle' | 'verify-chain';
type Json = Record<string, unknown>;

const KINDS = ['content', 'parameters', 'record', 'prompt'];
const VALUE_OPTIONS: Record<Command, readonly string[]> = {
  hash: ['--hmac-key-file'],
  keygen: ['--out-private', '--out-key-file', '--signer-id', '--not-before', '--not-after'],
  'key-id': ['--public-key'],
  emit: ['--spec', '--sign-key', '--signer-id', '--signed-at', '--hmac-key-file'],
  verify: ['--keys', '--content'],
  bundle: ['--subject', '--store', '--out', '--name', '--keys'],
  'verify-chain': [
    '--bundle',
    '--keys',
    '--artifact',
    '--max-bundle-bytes',
    '--max-records',
    '--max-record-bytes',
    '--max-input-refs',
    '--max-nesting-depth',
    '--accept-profile',
    '--scope-extension',
    '--scope-field',
    '--scope-value',
    '--required-signer',
    '--expected-terminal-id',
    '--expected-terminal-hash',
  ],
};
const FLAG_OPTIONS: Record<Command, readonly string[]> = {
  hash: [],
  keygen: [],
  'key-id': ['--legacy-compat'],
  emit: [],
  verify: ['--require-signature', '--json'],
  bundle: [],
  'verify-chain': [
    '--json',
    '--build-info',
    '--verify-export-inventory',
    '--include-unchecked-inputs',
    '--require-checked-content',
  ],
};
const POSITIONALS: Record<Command, number> = {
  hash: 2,
  keygen: 0,
  'key-id': 0,
  emit: 0,
  verify: 1,
  bundle: 0,
  'verify-chain': 0,
};
const LIMIT_OPTIONS: [string, string][] = [
  ['--max-bundle-bytes', 'max_bundle_bytes'],
  ['--max-records', 'max_records'],
  ['--max-record-bytes', 'max_record_bytes'],
  ['--max-input-refs', 'max_input_refs'],
  ['--max-nesting-depth', 'max_nesting_depth'],
];
const CHAIN_SUMMARY = [
  'valid',
  'error_code',
  'error_path',
  'records',
  'retroactive_records',
  'artifact_checked',
  'limits',
];
const SUFFIX = '.provenance.json';
const SPEC_MEMBERS = new Set([
  'record_id',
  'timestamp_utc',
  'origin',
  'input_refs',
  'transformation',
  'context',
  'extensions',
  'content',
  'content_file',
  'system_prompt',
  'input_prompt',
]);
const REF_SOURCES = ['hash', 'content', 'content_file', 'record_file'];
const REPORT_MEMBERS = [
  'valid',
  'error_code',
  'error_path',
  'record_hash',
  'signed',
  'key_id',
  'warnings',
];

/** An error that ends the command with exit status 2 and one stderr line. */
class Fail extends Error {}

/** Raised when -h or --help is seen: print HELP and exit 0. */
class Help extends Error {}

const has = (obj: object, key: string): boolean => Object.prototype.hasOwnProperty.call(obj, key);
const isObject = (value: unknown): value is Json =>
  typeof value === 'object' && value !== null && !Array.isArray(value);
const jcs = (value: unknown): string => pel.canonicalize(value).toString('utf8');

interface Parsed {
  positionals: string[];
  values: Map<string, string>;
  flags: Set<string>;
}

class Runner {
  constructor(private readonly io: CliIO) {}

  out(data: Buffer | string): void {
    this.io.stdout(typeof data === 'string' ? Buffer.from(data, 'utf8') : data);
  }

  read(path: string): Buffer {
    try {
      return path === '-' ? this.io.readStdin() : fs.readFileSync(path);
    } catch {
      throw new Fail(`cannot read ${path}`);
    }
  }

  hmacKey(path: string): Buffer {
    const key = this.read(path);
    if (key.length < 32) {
      throw new Fail(`hmac key file ${path} holds fewer than 32 bytes`);
    }
    return key;
  }

  hash(p: Parsed): number {
    if (p.positionals.length === 0) {
      throw new Fail('missing argument KIND');
    }
    const kind = p.positionals[0];
    if (!KINDS.includes(kind)) {
      throw new Fail(`unknown hash kind ${kind}`);
    }
    const keyPath = p.values.get('--hmac-key-file');
    if (keyPath !== undefined && kind !== 'prompt') {
      throw new Fail('option --hmac-key-file is valid only with kind prompt');
    }
    const key = keyPath !== undefined ? this.hmacKey(keyPath) : undefined;
    const data = this.read(p.positionals.length > 1 ? p.positionals[1] : '-');
    let result: string;
    if (kind === 'content') {
      result = pel.contentHash(data);
    } else if (kind === 'prompt') {
      result = pel.promptHash(data, key);
    } else {
      const value = parseJson(data, 'invalid JSON: ');
      if (!isObject(value)) {
        throw new Fail('not a JSON object');
      }
      if (kind === 'parameters') {
        result = pel.parametersHash(value);
      } else {
        if (has(value, 'integrity') && !isObject(value.integrity)) {
          throw new Fail('integrity is not an object');
        }
        result = pel.recordHash(value);
      }
    }
    this.out(result + '\n');
    return 0;
  }

  keyId(p: Parsed): number {
    const publicKey = p.values.get('--public-key');
    if (publicKey === undefined) {
      throw new Fail('missing option --public-key');
    }
    let text: string;
    try {
      text = `key_id: ${jcs(keyIdFor(publicKey))}\n`;
      if (p.flags.has('--legacy-compat')) {
        text += `legacy_key_id: ${jcs(legacyKeyId(publicKey))}\n`;
      }
    } catch {
      throw new Fail('invalid value for --public-key');
    }
    this.out(text);
    return 0;
  }

  keygen(p: Parsed): number {
    const v = p.values;
    for (const option of ['--out-private', '--out-key-file']) {
      if (!v.has(option)) {
        throw new Fail(`missing option ${option}`);
      }
    }
    const privatePath = v.get('--out-private') as string;
    const keyPath = v.get('--out-key-file') as string;
    for (const option of ['--out-private', '--out-key-file']) {
      if (v.get(option) === '' || v.get(option) === '-') {
        throw new Fail(`invalid value for ${option}`);
      }
    }
    if (privatePath === keyPath) {
      throw new Fail('--out-private and --out-key-file must differ');
    }
    if (v.get('--signer-id') === '') {
      throw new Fail('invalid value for --signer-id');
    }
    for (const option of ['--not-before', '--not-after']) {
      if (v.has(option) && !isValidTimestamp(v.get(option))) {
        throw new Fail(`invalid value for ${option}`);
      }
    }
    const notBefore = v.get('--not-before');
    const notAfter = v.get('--not-after');
    if (notBefore !== undefined && notAfter !== undefined && notBefore > notAfter) {
      throw new Fail('--not-before is later than --not-after');
    }
    for (const path of [privatePath, keyPath]) {
      if (exists(path)) {
        throw new Fail(`${path} already exists`);
      }
    }
    const { privateKey, publicKey } = generateKeypair();
    const keyId = keyIdFor(publicKey);
    const entry: Record<string, string> = {
      key_id: keyId,
      algorithm: 'ed25519',
      public_key: publicKey,
    };
    const optional: [string, string][] = [
      ['--signer-id', 'signer_id'],
      ['--not-before', 'not_before'],
      ['--not-after', 'not_after'],
    ];
    for (const [option, member] of optional) {
      const value = v.get(option);
      if (value !== undefined) {
        entry[member] = value;
      }
    }
    writeNew(privatePath, Buffer.from(privateKey + '\n', 'ascii'), 0o600);
    try {
      writeNew(keyPath, Buffer.concat([pel.canonicalize([entry]), Buffer.from('\n')]), 0o644);
    } catch (err) {
      fs.unlinkSync(privatePath);
      throw err;
    }
    this.out(
      `key_id: ${jcs(keyId)}\nprivate_key_file: ${jcs(privatePath)}\nkey_file: ${jcs(keyPath)}\n`,
    );
    return 0;
  }

  resolveRef(entry: unknown, index: number): unknown {
    if (!isObject(entry)) {
      return entry;
    }
    if (has(entry, 'content') || has(entry, 'content_file')) {
      const source = has(entry, 'content') ? 'content' : 'content_file';
      const data =
        source === 'content'
          ? Buffer.from(entry.content as string, 'utf8')
          : this.read(entry.content_file as string);
      const resolved = copyObject(entry);
      delete resolved[source];
      resolved.hash = pel.contentHash(data);
      return resolved;
    }
    if (has(entry, 'record_file')) {
      const parent = this.read(entry.record_file as string);
      let value: unknown;
      try {
        value = parseStrict(parent);
      } catch {
        throw new Fail(`invalid spec: input_refs/${index}`);
      }
      const integrity = isObject(value) ? value.integrity : undefined;
      if (
        !isObject(value) ||
        typeof value.record_id !== 'string' ||
        !isObject(integrity) ||
        typeof integrity.record_hash !== 'string' ||
        integrity.record_hash !== pel.recordHash(value)
      ) {
        throw new Fail(`invalid spec: input_refs/${index}`);
      }
      return { ref_type: 'cpl_record', ref_id: value.record_id, hash: integrity.record_hash };
    }
    return entry;
  }

  emit(p: Parsed): number {
    const v = p.values;
    if (!v.has('--spec')) {
      throw new Fail('missing option --spec');
    }
    if (v.has('--sign-key') && !v.has('--signer-id')) {
      throw new Fail('option --sign-key requires --signer-id');
    }
    if (v.has('--signer-id') && !v.has('--sign-key')) {
      throw new Fail('option --signer-id requires --sign-key');
    }
    if (v.has('--signed-at') && !v.has('--sign-key')) {
      throw new Fail('option --signed-at requires --sign-key');
    }
    if (v.get('--signer-id') === '') {
      throw new Fail('invalid value for --signer-id');
    }
    if (v.has('--signed-at') && !isValidTimestamp(v.get('--signed-at'))) {
      throw new Fail('invalid value for --signed-at');
    }
    let seed: string | undefined;
    const signKey = v.get('--sign-key');
    if (signKey !== undefined) {
      try {
        seed = loadPrivateKey(signKey);
      } catch (err) {
        const code = (err as { code?: unknown }).code;
        if (typeof code === 'string' && !(err instanceof PELError)) {
          throw new Fail(`cannot read ${signKey}`);
        }
        throw new Fail(`invalid private key file ${signKey}`);
      }
    }
    const hmacPath = v.get('--hmac-key-file');
    const key = hmacPath !== undefined ? this.hmacKey(hmacPath) : undefined;

    const spec = checkSpec(
      parseJson(this.read(v.get('--spec') as string), 'invalid spec: '),
      key !== undefined,
    );
    const content = has(spec, 'content')
      ? Buffer.from(spec.content as string, 'utf8')
      : this.read(spec.content_file as string);
    const refs = ((spec.input_refs ?? []) as unknown[]).map((entry, index) =>
      this.resolveRef(entry, index),
    );

    const record: Json = { cpl_version: '0.2' };
    record.record_id = has(spec, 'record_id') ? spec.record_id : `cpl:${randomUUID()}`;
    record.timestamp_utc = has(spec, 'timestamp_utc')
      ? spec.timestamp_utc
      : new Date().toISOString();
    if (has(spec, 'origin')) {
      record.origin = spec.origin;
    }
    record.input_refs = refs;
    const transformation = copyObject((spec.transformation ?? {}) as Json);
    transformation.parameters_hash = has(transformation, 'parameters')
      ? pel.parametersHash(transformation.parameters as Json)
      : pel.EMPTY_HASH;
    if (key !== undefined) {
      transformation.hash_alg = 'hmac-sha256';
    }
    if (has(spec, 'system_prompt')) {
      transformation.system_prompt_hash = pel.promptHash(spec.system_prompt as string, key);
    }
    if (has(spec, 'input_prompt')) {
      transformation.input_hash = pel.promptHash(spec.input_prompt as string, key);
    }
    record.transformation = transformation;
    for (const member of ['context', 'extensions']) {
      if (has(spec, member)) {
        record[member] = spec[member];
      }
    }
    const integrity: Json = { content_hash: pel.contentHash(content) };
    record.integrity = integrity;
    integrity.record_hash = pel.recordHash(record);

    const report = validateRecordBytes(pel.canonicalize(record));
    if (!report.valid) {
      throw new Fail(`invalid record: ${report.errorCode} ${jcs(report.errorPath)}`);
    }
    const signed =
      seed !== undefined
        ? signRecord(record, seed, v.get('--signer-id') as string, v.get('--signed-at'))
        : record;
    this.out(Buffer.concat([pel.canonicalize(signed), Buffer.from('\n')]));
    return 0;
  }

  verify(p: Parsed): number {
    if (p.positionals.length === 0) {
      throw new Fail('missing argument RECORD');
    }
    const v = p.values;
    const sources = [p.positionals[0], v.get('--keys'), v.get('--content')];
    if (sources.filter((source) => source === '-').length > 1) {
      throw new Fail('stdin (-) used more than once');
    }
    const record = this.read(p.positionals[0]);
    const keys = v.has('--keys') ? this.read(v.get('--keys') as string) : null;
    const content = v.has('--content') ? this.read(v.get('--content') as string) : null;
    const report = validateRecordBytes(record, keys, {
      content,
      requireSignature: p.flags.has('--require-signature'),
    }).toDict() as unknown as Json;
    if (p.flags.has('--json')) {
      this.out(Buffer.concat([pel.canonicalize(report), Buffer.from('\n')]));
    } else {
      this.out(REPORT_MEMBERS.map((member) => `${member}: ${jcs(report[member])}\n`).join(''));
    }
    if (report.valid === true) {
      return 0;
    }
    if (report.error_code === 'invalid_key_file') {
      throw new Fail(`invalid key file ${v.get('--keys')}`);
    }
    return 1;
  }

  bundle(p: Parsed): number {
    const v = p.values;
    for (const option of ['--subject', '--store', '--out']) {
      if (!v.has(option)) {
        throw new Fail(`missing option ${option}`);
      }
    }
    const out = v.get('--out') as string;
    if (out === '' || out === '-' || out.endsWith('/')) {
      throw new Fail('invalid value for --out');
    }
    if (v.get('--name') === '') {
      throw new Fail('invalid value for --name');
    }
    if (v.get('--subject') === '-' && v.get('--keys') === '-') {
      throw new Fail('stdin (-) used more than once');
    }
    if (exists(out)) {
      throw new Fail(`${out} already exists`);
    }
    const store = v.get('--store') as string;
    if (!isDirectory(store)) {
      throw new Fail(`cannot read ${store}`);
    }
    const subject = parseJson(this.read(v.get('--subject') as string), 'invalid subject: ');
    if (!isObject(subject)) {
      throw new Fail('invalid subject: not an object');
    }
    if (typeof own(subject, 'record_id') !== 'string') {
      throw new Fail('invalid subject: record_id');
    }
    const integrity = own(subject, 'integrity');
    if (!isObject(integrity) || typeof own(integrity, 'content_hash') !== 'string') {
      throw new Fail('invalid subject: integrity');
    }
    let keys: unknown[] | null = null;
    const keysPath = v.get('--keys');
    if (keysPath !== undefined) {
      const data = this.read(keysPath);
      try {
        loadKeyFile(data);
      } catch {
        throw new Fail(`invalid key file ${keysPath}`);
      }
      keys = parseStrict(data) as unknown[];
    }
    let name = v.get('--name');
    if (name === undefined) {
      name = path.basename(out);
      if (name.endsWith(SUFFIX) && name.length > SUFFIX.length) {
        name = name.slice(0, -SUFFIX.length);
      }
    }
    let bundle: Json;
    try {
      bundle = collect(subject, new DirectoryRecordStore(store), name, keys);
    } catch (err) {
      if (err instanceof CollectError) {
        throw new Fail(`cannot collect: ${err.code} ${jcs(err.recordId)}`);
      }
      throw err;
    }
    writeNew(out, Buffer.concat([pel.canonicalize(bundle), Buffer.from('\n')]), 0o644);
    const records = bundle.records as unknown[];
    const contentHash = (bundle.subject as Json).content_hash;
    this.out(
      `bundle_file: ${jcs(out)}\nname: ${jcs(name)}\ncontent_hash: ${jcs(contentHash)}\n` +
        `records: ${records.length}\n`,
    );
    return 0;
  }

  verifyChain(p: Parsed): number {
    const v = p.values;
    for (const option of ['--bundle', '--keys']) {
      if (!v.has(option)) {
        throw new Fail(`missing option ${option}`);
      }
    }
    const limits: Record<string, number> = {};
    let given = false;
    for (const [option, name] of LIMIT_OPTIONS) {
      const text = v.get(option);
      if (text !== undefined) {
        if (!/^[1-9][0-9]{0,14}$/.test(text)) {
          throw new Fail(`invalid value for ${option}`);
        }
        limits[name] = Number(text);
        given = true;
      }
    }
    if ((limits.max_nesting_depth ?? 0) > 256) {
      throw new Fail('--max-nesting-depth must not exceed 256');
    }
    const profileOption = v.get('--accept-profile');
    if (profileOption !== undefined && profileOption !== 'chained-only') {
      throw new Fail('invalid value for --accept-profile');
    }
    const extension = v.get('--scope-extension');
    const field = v.get('--scope-field');
    const expectedValue = v.get('--scope-value');
    const signerId = v.get('--required-signer');
    const extensionRequested = [extension, field, expectedValue].some((item) => item !== undefined);
    if (
      extensionRequested &&
      (extension === undefined || field === undefined || expectedValue === undefined)
    ) {
      throw new Fail('scope policy requires --scope-extension, --scope-field and --scope-value');
    }
    if (
      (extension !== undefined && !EXT_PATTERN.test(extension)) ||
      field === '' ||
      expectedValue === '' ||
      signerId === ''
    ) {
      throw new Fail(
        signerId === '' && !extensionRequested
          ? 'scope policy requires a non-empty signer or extension'
          : 'scope policy requires an extension name and non-empty string values',
      );
    }
    const scopePolicy =
      extensionRequested || signerId !== undefined
        ? { extension, field, expectedValue, signerId }
        : undefined;
    const terminalId = v.get('--expected-terminal-id');
    const terminalHash = v.get('--expected-terminal-hash');
    if ((terminalId === undefined) !== (terminalHash === undefined)) {
      throw new Fail(
        'expected terminal requires --expected-terminal-id and --expected-terminal-hash',
      );
    }
    const expectedTerminal =
      terminalId !== undefined && terminalHash !== undefined
        ? { id: terminalId, hash: terminalHash }
        : undefined;
    if (
      expectedTerminal &&
      (!RECORD_ID_PATTERN.test(expectedTerminal.id) ||
        !/^sha256:[0-9a-f]{64}$/.test(expectedTerminal.hash))
    ) {
      throw new Fail('expected terminal requires a record ID and SHA-256 record hash');
    }
    const inventoryRequested = p.flags.has('--verify-export-inventory');
    if ((inventoryRequested || expectedTerminal) && profileOption !== undefined) {
      throw new Fail('export policy cannot be combined with --accept-profile');
    }
    const strict = p.flags.has('--require-checked-content');
    const includeUncheckedInputs = strict || p.flags.has('--include-unchecked-inputs');
    if (p.flags.has('--build-info')) {
      this.io.stderr(Buffer.from(`hornet-cpl: ${buildLine()}\n`, 'utf8'));
    }
    const sources = [v.get('--bundle'), v.get('--keys'), v.get('--artifact')];
    if (sources.filter((source) => source === '-').length > 1) {
      throw new Fail('stdin (-) used more than once');
    }
    const bundle = this.read(v.get('--bundle') as string);
    const keys = this.read(v.get('--keys') as string);
    const artifactPath = v.get('--artifact');
    const artifact = artifactPath !== undefined ? this.read(artifactPath) : null;
    const options = {
      artifact,
      limits: given ? limits : null,
      acceptProfiles: profileOption !== undefined ? ['chained-only'] : null,
      includeUncheckedInputs,
    };
    const inventoried =
      inventoryRequested || expectedTerminal
        ? verifyExportInventory(bundle, keys, {
            ...options,
            scopePolicy,
            expectedTerminal,
            requireInventory: inventoryRequested,
          })
        : undefined;
    const scoped =
      !inventoried && scopePolicy
        ? verifyScopedBundle(bundle, keys, { ...options, scopePolicy })
        : undefined;
    const chain = inventoried?.chain ?? scoped?.chain ?? verifyBundle(bundle, keys, options);
    const report = chain.toDict();
    const outcome: Json =
      inventoried || scoped
        ? { valid: (inventoried ?? scoped)?.valid, chain: report }
        : { ...report };
    if (inventoried) outcome.inventory = inventoried.inventory;
    if (scopePolicy) outcome.scopePolicy = chain.scopePolicy;
    if (includeUncheckedInputs) {
      outcome.unchecked_inputs =
        chain.uncheckedInputs?.map((input) => ({
          record_id: input.recordId,
          input_index: input.inputIndex,
          ref_type: input.refType,
          ref_id: input.refId,
        })) ?? null;
    }
    if (strict && outcome.valid && (!chain.artifactChecked || chain.uncheckedInputs?.length)) {
      outcome.valid = false;
      outcome.coverage_error = chain.artifactChecked ? 'unchecked_inputs' : 'unchecked_artifact';
      outcome.error_code = outcome.coverage_error;
    }
    if (p.flags.has('--json')) {
      this.out(Buffer.concat([pel.canonicalize(outcome), Buffer.from('\n')]));
    } else {
      const summary = { ...report, records: chain.records.length };
      const display: Json =
        inventoried || scoped
          ? { ...outcome, chain: summary }
          : {
              ...outcome,
              records: chain.records.length,
            };
      const fields =
        inventoried || scoped
          ? Object.keys(display)
          : [
              ...CHAIN_SUMMARY,
              ...['unchecked_inputs', 'coverage_error'].filter((key) => key in display),
            ];
      this.out(fields.map((member) => `${member}: ${jcs(display[member])}\n`).join(''));
    }
    if (outcome.valid === true) return 0;
    if (report.error_code === 'invalid_key_file') {
      throw new Fail(`invalid key file ${v.get('--keys')}`);
    }
    return 1;
  }
}

function parseJson(data: Buffer, prefix: string): unknown {
  try {
    return parseStrict(data);
  } catch (err) {
    const code = err instanceof PELError ? err.code : 'invalid_json';
    throw new Fail(`${prefix}${code}`);
  }
}

/** A shallow copy of `obj` whose members are own data properties (`__proto__` included). */
function copyObject(obj: Json): Json {
  const copy: Json = {};
  for (const [member, value] of Object.entries(obj)) {
    Object.defineProperty(copy, member, {
      value,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return copy;
}

/** The own property `key` of `obj`, or undefined. */
function own(obj: Json, key: string): unknown {
  return has(obj, key) ? obj[key] : undefined;
}

function isDirectory(path: string): boolean {
  try {
    return fs.statSync(path).isDirectory();
  } catch {
    return false;
  }
}

function exists(path: string): boolean {
  try {
    fs.lstatSync(path);
    return true;
  } catch {
    return false;
  }
}

function writeNew(path: string, data: Buffer, mode: number): void {
  let fd: number;
  try {
    fd = fs.openSync(path, 'wx', mode);
  } catch {
    throw new Fail(`cannot write ${path}`);
  }
  try {
    fs.fchmodSync(fd, mode);
    fs.writeSync(fd, data);
  } catch {
    throw new Fail(`cannot write ${path}`);
  } finally {
    fs.closeSync(fd);
  }
}

function checkSpec(spec: unknown, hasHmacKey: boolean): Json {
  if (!isObject(spec)) {
    throw new Fail('invalid spec: not an object');
  }
  if (Object.keys(spec).some((member) => !SPEC_MEMBERS.has(member))) {
    throw new Fail('invalid spec: unknown member');
  }
  const sources = ['content', 'content_file'].filter((member) => has(spec, member));
  if (sources.length !== 1 || typeof spec[sources[0]] !== 'string') {
    throw new Fail('invalid spec: content');
  }
  for (const member of ['system_prompt', 'input_prompt']) {
    if (has(spec, member) && typeof spec[member] !== 'string') {
      throw new Fail(`invalid spec: ${member}`);
    }
  }
  const t = has(spec, 'transformation') ? spec.transformation : {};
  if (
    !isObject(t) ||
    has(t, 'parameters_hash') ||
    (has(t, 'parameters') && !isObject(t.parameters)) ||
    (has(spec, 'system_prompt') && has(t, 'system_prompt_hash')) ||
    (has(spec, 'input_prompt') && has(t, 'input_hash')) ||
    (hasHmacKey && has(t, 'hash_alg'))
  ) {
    throw new Fail('invalid spec: transformation');
  }
  const refs = has(spec, 'input_refs') ? spec.input_refs : [];
  if (!Array.isArray(refs)) {
    throw new Fail('invalid spec: input_refs');
  }
  refs.forEach((entry: unknown, index: number) => {
    let bad = !isObject(entry);
    if (isObject(entry)) {
      const present = REF_SOURCES.filter((member) => has(entry, member));
      bad =
        present.length > 1 ||
        (has(entry, 'record_file') &&
          (Object.keys(entry).length !== 1 || typeof entry.record_file !== 'string'));
      for (const member of ['content', 'content_file']) {
        bad = bad || (has(entry, member) && typeof entry[member] !== 'string');
      }
    }
    if (bad) {
      throw new Fail(`invalid spec: input_refs/${index}`);
    }
  });
  return spec;
}

function scan(command: Command, tokens: readonly string[]): Parsed {
  const parsed: Parsed = { positionals: [], values: new Map(), flags: new Set() };
  let index = 0;
  while (index < tokens.length) {
    const token = command === 'bundle' && tokens[index] === '-o' ? '--out' : tokens[index];
    index += 1;
    if (token === '-h' || token === '--help') {
      throw new Help();
    }
    if (token === '-' || !token.startsWith('-')) {
      if (parsed.positionals.length >= POSITIONALS[command]) {
        throw new Fail(`unexpected argument ${token}`);
      }
      parsed.positionals.push(token);
    } else if (VALUE_OPTIONS[command].includes(token)) {
      if (parsed.values.has(token)) {
        throw new Fail(`option ${token} given twice`);
      }
      if (index >= tokens.length) {
        throw new Fail(`option ${token} requires a value`);
      }
      parsed.values.set(token, tokens[index]);
      index += 1;
    } else if (FLAG_OPTIONS[command].includes(token)) {
      if (parsed.flags.has(token)) {
        throw new Fail(`option ${token} given twice`);
      }
      parsed.flags.add(token);
    } else {
      throw new Fail(`unknown option ${token}`);
    }
  }
  return parsed;
}

/**
 * Run the CLI with `argv` (the arguments after the program name) and return
 * the exit status: 0 success or valid, 1 verification failed, 2 usage, input
 * or I/O error. Never throws.
 *
 * @param argv - the command-line arguments, without `node` and the script
 * @param io - the streams to use (default: the process streams)
 * @returns the exit status
 */
export function main(argv: readonly string[], io: CliIO = processIO): number {
  const runner = new Runner(io);
  try {
    if (argv.length === 0) {
      throw new Fail('missing command');
    }
    const command = argv[0];
    if (command === '-h' || command === '--help') {
      throw new Help();
    }
    if (command === '--version' || command === 'version') {
      const build = argv.length > 1 && argv[1] === '--build';
      if (argv.length > (build ? 2 : 1)) {
        throw new Fail(`unexpected argument ${argv[build ? 2 : 1]}`);
      }
      runner.out(versionLine() + (build ? `${buildLine()}\n` : ''));
      return 0;
    }
    if (!has(POSITIONALS, command)) {
      throw new Fail(`unknown command ${command}`);
    }
    const parsed = scan(command as Command, argv.slice(1));
    if (command === 'hash') {
      return runner.hash(parsed);
    }
    if (command === 'keygen') {
      return runner.keygen(parsed);
    }
    if (command === 'key-id') {
      return runner.keyId(parsed);
    }
    if (command === 'emit') {
      return runner.emit(parsed);
    }
    if (command === 'verify') {
      return runner.verify(parsed);
    }
    if (command === 'bundle') {
      return runner.bundle(parsed);
    }
    return runner.verifyChain(parsed);
  } catch (err) {
    if (err instanceof Help) {
      runner.out(HELP);
      return 0;
    }
    const message = err instanceof Fail ? err.message : 'internal error';
    io.stderr(Buffer.from(`hornet-cpl: error: ${message}\n`, 'utf8'));
    return 2;
  }
}
