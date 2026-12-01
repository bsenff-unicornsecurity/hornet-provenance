# Model turns and tool receipts

This synthetic example runs offline. It records a provider timeout, a
second attempt that asks for a tool, the tool request and result, and
the model's reply in a new logical turn.

```sh
python -m pip install './src/python[sign]'
python examples/model-turn/offline.py --out ./model-proof
hornet-cpl verify-chain --bundle model-proof/reply.txt.provenance.json --keys model-proof/public-keys.json --artifact model-proof/reply.txt
```

## Provider attempts

Assign one opaque ID to each logical provider turn. Emit one receipt for
each observed attempt, using the same turn ID and a one-based ordinal
that advances on a provider retry. The example's signed extension uses
the statuses `completed`, `tool_requested`, `timeout`, and
`provider_error`. Re-emitting the receipt after a persistence failure
reuses the existing record ID, timestamp, signing time, and captured
content. A retry of the provider itself produces a new attempt receipt.
Each later attempt can link to the previous attempt.

Capture the rendered system instruction and chronological input seen by
the provider at a defined boundary. Use PEL's keyed prompt hashes for
both. Store the HMAC secret separately from the signing key and pin a
key ID for the scope where the hashes are used. The rendered input
can include prior messages and a tool result when the provider consumes
them. Add a provider request ID only when the provider supplies one.

## Observed bytes

When a client exposes decoded reply text, encode that exact text as
UTF-8. Preserve whitespace, line breaks, and the Unicode character
sequence. A hash of those bytes attests to the observed decoded text.
Provider wire bytes, transport framing, and any structured fields
require their own capture and binding if they matter to the review.

For a stream, collect decoded text chunks in observation order and
encode the final string once. Record the capture rule and store the exact
assembled bytes if they need later verification. If the evidence needs
the stream boundaries, retain a separately specified immutable encoding
of the observed frames or events. A failed attempt that produced no
observed reply can bind a small, typed status document. Mark its content
kind so the reader knows which bytes were hashed.

Emit a separate tool request receipt, followed by a tool result receipt
whose parent is the request. The next model turn can link to whichever
tool results it consumed. Bind the captured structured tool request and
result bytes. Keep any sensitive input outside public receipts, including
low-entropy values that an observer could guess from an unkeyed hash.
