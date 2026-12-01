/** Node entry point for signing operations and the filesystem key loader. */
import { readFileSync, statSync } from 'node:fs';
import { b64urlDecode, InvalidKeyFileError } from './signing';

export * from './signing';

/**
 * Split `text` on line boundaries, mirroring Python's ``str.splitlines``:
 * `\n`, `\r`, `\r\n`, `\v`, `\f`, `\x1c`, `\x1d`, `\x1e`, `\x85`, `\u2028`
 * and `\u2029`. A trailing line break does not yield a final empty line.
 */
function splitLines(text: string): string[] {
  const lines: string[] = [];
  let start = 0;
  let i = 0;
  while (i < text.length) {
    const char = text[i];
    let breakLen = 0;
    if (char === '\n' || char === '\r' || char === '\u000b' || char === '\u000c') {
      breakLen = 1;
    } else if (char === '\u001c' || char === '\u001d' || char === '\u001e') {
      breakLen = 1;
    } else if (char === '\u0085' || char === '\u2028' || char === '\u2029') {
      breakLen = 1;
    }
    if (breakLen > 0) {
      if (char === '\r' && i + 1 < text.length && text[i + 1] === '\n') {
        breakLen = 2;
      }
      lines.push(text.slice(start, i));
      start = i + breakLen;
      i = start;
    } else {
      i += 1;
    }
  }
  lines.push(text.slice(start));
  // A trailing line break does not yield a final empty line.
  if (lines.length > 1 && lines[lines.length - 1] === '') {
    lines.pop();
  }
  return lines;
}

/**
 * Load a raw base64url Ed25519 seed from a one-line file.
 *
 * Enforces file mode 0600 (owner read/write only) unless running on Windows
 * (`process.platform === 'win32'`), where POSIX mode bits are not meaningful
 * and the check is skipped. The content is decoded strictly: exactly one
 * non-empty line, unpadded base64url, 32 bytes.
 *
 * @param path - filesystem path to the key file
 * @returns the base64url-encoded 32-byte seed
 * @throws {InvalidKeyFileError} if the file mode is group/world readable,
 *   the file is not one non-empty line, or the line is not strict
 *   base64url of 32 bytes
 * @throws {Error} (an `fs` error) if the file does not exist or cannot be
 *   read
 */
export function loadPrivateKey(path: string): string {
  if (process.platform !== 'win32') {
    const mode = statSync(path).mode & 0o777;
    if (mode & 0o077) {
      throw new InvalidKeyFileError(
        `private key file ${JSON.stringify(path)} has insecure permissions 0o${mode.toString(
          8,
        )}; expected 0600 (owner-only)`,
      );
    }
  }
  const content = readFileSync(path, 'utf8');
  const lines = splitLines(content);
  if (lines.length !== 1 || lines[0].trim() === '') {
    throw new InvalidKeyFileError(
      `private key file ${JSON.stringify(path)} must contain exactly one non-empty line`,
    );
  }
  const keyText = lines[0].trim();
  try {
    b64urlDecode(keyText, 32);
  } catch (err) {
    throw new InvalidKeyFileError(
      `private key file ${JSON.stringify(path)} does not contain a valid unpadded ` +
        `base64url 32-byte seed (${err instanceof Error ? err.message : String(err)})`,
    );
  }
  return keyText;
}
