/**
 * strictJsonParse — JSON.parse that rejects duplicate member names.
 *
 * Why: JSON.parse (like Python's json, jose's jwtVerify, and most stdlib
 * parsers) silently keeps the LAST value when an object repeats a member
 * name. A first-wins parser elsewhere reads the same signed bytes
 * differently, so one signature can carry two meanings. RFC 8785 (JCS)
 * operates on I-JSON (RFC 7493 §2.3), which MUST NOT contain duplicate
 * names, and RFC 7519 §4 permits rejecting them. We reject.
 *
 * Names are compared AFTER escape decoding, so {"a":1,"\u0061":2} is a
 * duplicate. A raw-text duplicate scan would miss that.
 *
 * Test vector: action-state-group/scitt-payload-binding
 *   vectors/jcs/fail/01-duplicate-member-name.json
 */
export class DuplicateMemberNameError extends SyntaxError {
  constructor(public readonly memberName: string, public readonly offset: number) {
    super(`duplicate member name ${JSON.stringify(memberName)} at offset ${offset}`);
    this.name = 'DuplicateMemberNameError';
  }
}

export function strictJsonParse(text: string): unknown {
  // Syntax check first, so the scanner below can assume well-formed JSON.
  const value = JSON.parse(text);
  assertNoDuplicateMemberNames(text);
  return value;
}

type Frame = { kind: 'object'; keys: Set<string>; expectKey: boolean } | { kind: 'array' };

/** Throws DuplicateMemberNameError if any object in well-formed JSON `text` repeats a member name. */
export function assertNoDuplicateMemberNames(text: string): void {
  const stack: Frame[] = [];
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      const start = i;
      i++;
      while (text[i] !== '"') i += text[i] === '\\' ? 2 : 1;
      i++; // past closing quote
      const top = stack[stack.length - 1];
      if (top && top.kind === 'object' && top.expectKey) {
        const name = JSON.parse(text.slice(start, i)) as string; // decodes \uXXXX etc.
        if (top.keys.has(name)) throw new DuplicateMemberNameError(name, start);
        top.keys.add(name);
        top.expectKey = false;
      }
      continue;
    }
    if (c === '{') stack.push({ kind: 'object', keys: new Set(), expectKey: true });
    else if (c === '[') stack.push({ kind: 'array' });
    else if (c === '}' || c === ']') stack.pop();
    else if (c === ',') {
      const top = stack[stack.length - 1];
      if (top && top.kind === 'object') top.expectKey = true;
    }
    i++;
  }
}
