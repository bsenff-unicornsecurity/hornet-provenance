import { chain, loadKeyFile, parseStrict } from 'hornet-cpl/core';
import demo from './demo.json';
import publisher from './publisher-policy.json';
import openapi from './openapi.json';

const MAX_BODY = 384 * 1024;
const MAX_ARTIFACT = 64 * 1024;
const limits = Object.freeze({
  max_bundle_bytes: 128 * 1024,
  max_records: 32,
  max_record_bytes: 16 * 1024,
  max_input_refs: 32,
  max_nesting_depth: 32,
});

function profile(policy) {
  return {
    trust: loadKeyFile(JSON.stringify(policy.keys)),
    scope: policy.scope ?? null,
  };
}

const profiles = {
  demo: profile(demo),
  publisher: publisher === null ? null : profile(publisher),
};

const page = `<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>HORNET Provenance verifier</title>
<main><h1>HORNET Provenance verifier</h1>
<p>Check signed receipts against configured public keys and the exact artifact bytes.</p>
<p><a href="/v1/demo/accepted">Verify a synthetic receipt chain</a> or
<a href="/v1/demo/mixed">See a valid chain rejected by tenant policy</a>.</p>
<p><a href="/v1/openapi.json">Read the OpenAPI contract</a>.
Run the SDK offline for private evidence.</p></main></html>`;

function json(value, status = 200, headers = {}) {
  return Response.json(value, {
    status,
    headers: { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...headers },
  });
}

function fail(status, error, headers) {
  return json({ error }, status, headers);
}

class BodyLimitError extends Error {}

async function readBounded(request) {
  const length = request.headers.get('Content-Length');
  if (length !== null && Number(length) > MAX_BODY) throw new BodyLimitError();
  if (!request.body) return new Uint8Array();
  const reader = request.body.getReader();
  const data = new Uint8Array(MAX_BODY);
  let size = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) return data.subarray(0, size);
      if (size + value.byteLength > MAX_BODY) {
        await reader.cancel().catch(() => {});
        throw new BodyLimitError();
      }
      data.set(value, size);
      size += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
}

function decodeArtifact(encoded) {
  if (encoded.length > Math.ceil((MAX_ARTIFACT * 4) / 3)) return { oversized: true };
  if (!/^[A-Za-z0-9_-]*$/.test(encoded) || encoded.length % 4 === 1) return null;
  const base64 = encoded.replace(/-/g, '+').replace(/_/g, '/');
  const bytes = atob(base64);
  if (btoa(bytes).replace(/=+$/, '') !== base64) return null;
  if (bytes.length > MAX_ARTIFACT) return { oversized: true };
  return { bytes: Uint8Array.from(bytes, (byte) => byte.charCodeAt(0)) };
}

function envelope(bundle, artifact) {
  return { profile: 'demo', bundle_json: JSON.stringify(bundle), artifact_b64url: artifact };
}

function verify(input) {
  if (
    input === null || typeof input !== 'object' || Array.isArray(input) ||
    Object.keys(input).length !== 3 ||
    !Object.hasOwn(input, 'profile') ||
    !Object.hasOwn(input, 'bundle_json') ||
    !Object.hasOwn(input, 'artifact_b64url') ||
    (input.profile !== 'demo' && input.profile !== 'publisher') ||
    typeof input.bundle_json !== 'string' ||
    typeof input.artifact_b64url !== 'string'
  ) {
    return fail(400, 'invalid_envelope');
  }
  const selected = profiles[input.profile];
  if (!selected) return fail(503, 'publisher_profile_unavailable');
  const decoded = decodeArtifact(input.artifact_b64url);
  if (decoded === null) return fail(400, 'invalid_artifact_encoding');
  if (decoded.oversized) return fail(413, 'artifact_too_large');

  const options = { artifact: decoded.bytes, limits, includeUncheckedInputs: true };
  const scoped = selected.scope === null
    ? null
    : chain.verifyScopedBundle(input.bundle_json, selected.trust, {
        ...options,
        scopePolicy: selected.scope,
      });
  const report = scoped?.chain ?? chain.verifyBundle(input.bundle_json, selected.trust, options);

  return json({
    api_version: '1',
    profile: input.profile,
    valid: scoped?.valid ?? report.valid,
    chain: report.toDict(),
    scope_policy: report.scopePolicy,
    unchecked_inputs: report.uncheckedInputs,
  });
}

export default {
  async fetch(request) {
    const { pathname } = new URL(request.url);
    if (pathname === '/v1/verify') {
      if (request.method !== 'POST') return fail(405, 'method_not_allowed', { Allow: 'POST' });
      if (request.headers.get('Content-Type')?.split(';', 1)[0].trim().toLowerCase() !== 'application/json') {
        return fail(415, 'json_required');
      }
      let input;
      try {
        input = parseStrict(await readBounded(request), 4);
      } catch (error) {
        return error instanceof BodyLimitError ? fail(413, 'request_too_large') : fail(400, 'invalid_json');
      }
      return verify(input);
    }
    const sample = /^\/v1\/(demo|samples)\/(accepted|mixed)$/.exec(pathname);
    if (!sample && !['/', '/healthz', '/v1/openapi.json', '/provenance/keys.json'].includes(pathname)) return fail(404, 'not_found');
    if (request.method !== 'GET') return fail(405, 'method_not_allowed', { Allow: 'GET' });
    if (sample) {
      const input = envelope(demo[sample[2]].bundle, demo[sample[2]].artifact_b64url);
      return sample[1] === 'demo' ? verify(input) : json(input);
    }
    if (pathname === '/provenance/keys.json') {
      return publisher === null ? fail(503, 'publisher_profile_unavailable') : json(publisher.keys);
    }
    if (pathname === '/v1/openapi.json') return json(openapi);
    if (pathname === '/healthz') return json({ status: 'ok', api_version: '1', publisher_enabled: profiles.publisher !== null });
    return new Response(page, {
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
      },
    });
  },
};
