# Published keys and hosted verification

The [Cloudflare Worker verifier example](../../examples/verification-worker/README.md) implements the bounded submission and trust profiles below. Its trust model uses the PEL 5.1
key file. Publishers serving this API expose the active PEL key file at the fixed path
`/provenance/keys.json` on their HTTPS verifier origin. Each entry carries the key ID,
algorithm, base64url public key, and any signer and validity window. Retain immutable,
versioned copies for historical verification. The relying party obtains and pins the
expected key file or its digest through a separately trusted channel. A submitted
bundle and its hints supply evidence, while the operator supplies the trust policy.

A hosted verifier accepts a bundle and the exact artifact bytes as one bounded
submission. It verifies under the selected pinned keys and requested application
policy and returns the verdict, artifact coverage, and any unchecked inputs. Treat
the inputs as sensitive. Apply size and CPU limits, isolate each request, and retain
only approved operational metadata. Avoid retaining supplied keys or contents in
logs. The service can evaluate a submitted proof without a database of issued IDs or
hashes. A public issued-hash membership lookup is outside the API contract. Artifact
discovery and issuance history require authorized product access because a
membership response can reveal private evidence.

For the pilot, use pinned keys and documented rotation. PEL v0.2 checks key windows
against the claimed `signed_at` and validates timestamp-token syntax. Historical
revocation requires an independently trusted time bound, a policy for timestamp
authority identity and status, and a validated RFC 3161 message imprint for the
specific signature. Set that policy before allowing pre-revocation acceptance.
Re-signing attests the same record hash under a new signer and time and should
preserve the original signed bytes as historical evidence when authorized.

## Revocation and trusted time design for production

A future verifier trust policy should include an independently authenticated
revocation list containing the key ID, effective revocation instant, and the
policy revision. Historical acceptance should require a validated RFC 3161
token whose message imprint binds the exact signature, a pinned timestamp
authority trust policy with certificate and revocation checks, and a trusted
timestamp strictly before the effective revocation instant. Reject at or after
the cutoff. A missing or unverifiable trusted timestamp requires rejection
under historical revocation policy. Treat `signed_at` as a recorder claim
and never use it alone to establish pre-revocation signing. Until that policy
exists, remove compromised keys from the pinned trust store.

Review the deployment policy and negative cases before enabling a public route. Test wrong publisher trust, missing artifact bytes, scope mismatch,
and oversized input. Independent offline verification remains available.
