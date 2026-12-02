// Regenerate a synthetic stand-in for AISOC's 2026-12-01 probe bundle with the a8d045d TypeScript SDK.
// External signing: signingInput -> WebCrypto Ed25519 (fresh, non-extractable, demo-only key) -> withSignature.
// Usage: node gen-probe.cjs <dir containing the a8d045d hornet-cpl package> <outdir>
const fs = require('node:fs'), path = require('node:path');
const c = require(path.resolve(process.argv[2]));
const OUT = process.argv[3]; fs.mkdirSync(OUT, { recursive: true });
const { subtle } = globalThis.crypto;

const SIGNER = 'x-aisoc-probe-signer';
const PRODUCER = 'x-aisoc-probe';
const SCOPE = { tenant: 't_probe', case_id: 'CASE-PROBE-0001' };
const ARTIFACT = Buffer.from('{"case_id":"CASE-PROBE-0001","disposition":"closed","severity":"low","summary":"synthetic probe case"}\n', 'utf8');
const steps = [
  { id: 'cpl:a15c0000-0000-4000-8000-000000000001', op: 'x-aisoc-case-open', content: Buffer.from('case opened: synthetic probe alert', 'utf8'), at: '2026-12-01T09:00:00.000Z', signedAt: '2026-12-01T09:00:01.000Z' },
  { id: 'cpl:a15c0000-0000-4000-8000-000000000002', op: 'x-aisoc-case-triage', content: Buffer.from('triage: synthetic, severity low', 'utf8'), at: '2026-12-01T09:05:00.000Z', signedAt: '2026-12-01T09:05:01.000Z' },
  { id: 'cpl:a15c0000-0000-4000-8000-000000000003', op: 'x-aisoc-case-close', content: ARTIFACT, at: '2026-12-01T09:30:00.000Z', signedAt: '2026-12-01T09:30:01.000Z' },
];

(async () => {
  const kp = await subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify']);
  if (kp.privateKey.extractable !== false) throw new Error('private key must be non-extractable');
  const pub = c.b64urlEncode(new Uint8Array(await subtle.exportKey('raw', kp.publicKey)));
  const keyId = c.keyIdFor(pub);
  const em = new c.CPLEmitter();
  async function produce(i, prev) {
    const s = steps[i];
    const unsigned = em.emit({
      producerType: 'tool', producerId: PRODUCER, producerVersion: '0.0.0-probe', executionEnvironment: 'remote',
      operation: s.op, content: s.content, recordId: s.id, timestampUtc: s.at,
      parentRecords: prev ? [prev] : [], extensions: { 'x-aisoc-receipt': SCOPE },
    });
    const meta = { algorithm: 'ed25519', key_id: keyId, signer_id: SIGNER, signed_at: s.signedAt };
    const si = c.signingInput(unsigned.withSignature(meta).toDict());
    const value = c.b64urlEncode(new Uint8Array(await subtle.sign({ name: 'Ed25519' }, kp.privateKey, si)));
    return unsigned.withSignature({ ...meta, value });
  }
  const run = async () => { const out = []; for (let i = 0; i < steps.length; i++) out.push(await produce(i, out[i - 1])); return out; };
  const a = await run(), b = await run();
  const canon = (rs) => rs.map((r) => Buffer.from(c.pel.canonicalize(r.toDict())).toString('hex')).join();
  console.log('retry byte-identical:', canon(a) === canon(b));
  const keys = [{ algorithm: 'ed25519', key_id: keyId, public_key: pub, signer_id: SIGNER }];
  for (const r of a) {
    const v = c.validateRecord(r.toDict(), c.loadKeyFile(JSON.stringify(keys)), { requireSignature: true });
    if (!v.valid) throw new Error('record invalid: ' + v.errorCode);
  }
  const bundle = c.collect(a[2].toDict(), new c.MemoryRecordStore(a.map((r) => r.toDict())), 'case-probe-0001', keys);
  fs.writeFileSync(path.join(OUT, 'bundle.json'), JSON.stringify(bundle, null, 2) + '\n');
  fs.writeFileSync(path.join(OUT, 'case-report.json'), ARTIFACT);
  fs.writeFileSync(path.join(OUT, 'public-keys.json'), JSON.stringify(keys, null, 2) + '\n');
  const rep = c.verifyBundle(fs.readFileSync(path.join(OUT, 'bundle.json')), JSON.stringify(keys), { artifact: ARTIFACT });
  console.log('a8d045d SDK verifyBundle:', rep.valid, rep.errorCode, 'artifactChecked', rep.artifactChecked);
  console.log('cpl_version', bundle.records[0].cpl_version, 'bundle_version', bundle.bundle_version, 'key_id', keyId);
})().catch((e) => { console.error('FATAL', e); process.exit(1); });
