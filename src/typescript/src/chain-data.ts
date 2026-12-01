/** Internal JSON record helpers shared by the chain and directory store. */
type JsonObject = Record<string, unknown>;

export function isPlainObject(value: unknown): value is JsonObject {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function has(obj: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

export function own(obj: JsonObject, key: string): unknown {
  return has(obj, key) ? obj[key] : undefined;
}

function defineMember(target: JsonObject, key: string, value: unknown): void {
  if (key in target) {
    // An existing member, `__proto__` or another name inherited from
    // Object.prototype: define it as an own data member (never assign
    // through the prototype).
    Object.defineProperty(target, key, {
      value,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  } else {
    // Same own enumerable, writable, configurable data member, faster.
    target[key] = value;
  }
}

/** Iterative deep copy of arrays and plain objects (other values are shared). */
export function deepCopy<T>(value: T): T {
  const copyOf = (v: unknown): unknown =>
    Array.isArray(v) ? new Array(v.length) : isPlainObject(v) ? {} : v;
  const root = copyOf(value);
  const stack: [unknown, unknown][] = [[value, root]];
  while (stack.length > 0) {
    const [src, dst] = stack.pop() as [unknown, unknown];
    if (Array.isArray(src)) {
      const out = dst as unknown[];
      for (let i = 0; i < src.length; i++) {
        out[i] = copyOf(src[i]);
        if (out[i] !== src[i]) {
          stack.push([src[i], out[i]]);
        }
      }
    } else if (isPlainObject(src)) {
      const out = dst as JsonObject;
      for (const key of Object.keys(src)) {
        const c = copyOf(src[key]);
        defineMember(out, key, c);
        if (c !== src[key]) {
          stack.push([src[key], c]);
        }
      }
    }
  }
  return root as T;
}

/** Compare two strings by Unicode code point (Python's str order). */
export function compareCodePoints(a: string, b: string): number {
  if (a === b) {
    return 0;
  }
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    let x = a.charCodeAt(i);
    let y = b.charCodeAt(i);
    if (x !== y) {
      x = x >= 0xe000 ? x - 0x800 : x >= 0xd800 ? x + 0x2000 : x;
      y = y >= 0xe000 ? y - 0x800 : y >= 0xd800 ? y + 0x2000 : y;
      return x < y ? -1 : 1;
    }
  }
  return a.length - b.length;
}

export function asDict(record: unknown): JsonObject {
  if (isPlainObject(record)) {
    return deepCopy(record);
  }
  const toDict = (record as { toDict?: unknown } | null)?.toDict;
  if (typeof toDict === 'function') {
    const value = toDict.call(record);
    if (isPlainObject(value)) {
      return value;
    }
  }
  throw new TypeError('expected a record object or a CPLRecord');
}
