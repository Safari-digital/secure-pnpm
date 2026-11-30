// YAML subset parser: enough for pnpm-lock.yaml and hand-written pnpm-workspace.yaml.
// Anything outside the subset throws YamlError; nothing is guessed.

import { FORBIDDEN_KEYS } from './util.ts';

type Line = { indent: number; text: string; no: number };

export class YamlError extends Error {
    line: number;

    constructor(message: string, line: number) {
        super(`YAML line ${line}: ${message}`);
        this.name = 'YamlError';
        this.line = line;
    }
}

const MAX_DEPTH = 64;

const NUMBER = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?$/;
const INTEGER = /^-?[0-9]+$/;
const HEX = /^[0-9a-fA-F]+$/;
const ESCAPES: Record<string, string> = {
    '0': '\0',
    a: '\x07',
    b: '\b',
    t: '\t',
    n: '\n',
    v: '\v',
    f: '\f',
    r: '\r',
    e: '\x1b',
    ' ': ' ',
    '"': '"',
    '/': '/',
    '\\': '\\',
    N: '\x85',
    _: '\xa0',
    L: '\u2028',
    P: '\u2029',
};
const ESCAPE_WIDTHS: Record<string, number> = { x: 2, u: 4, U: 8 };
const REFUSED_STARTS: Record<string, string> = {
    '&': 'anchors are not supported',
    '*': 'aliases are not supported',
    '!': 'tags are not supported',
    '|': 'block scalars are not supported',
    '>': 'block scalars are not supported',
    '%': 'a plain scalar cannot start with "%"',
    '@': 'a plain scalar cannot start with "@" (quote it)',
    '`': 'a plain scalar cannot start with "`" (quote it)',
    ',': 'unexpected ","',
    '[': 'unexpected "["',
    ']': 'unexpected "]"',
    '{': 'unexpected "{"',
    '}': 'unexpected "}"',
    '#': 'unexpected "#"',
    '"': 'unexpected quote',
    "'": 'unexpected quote',
};

export function parseYaml(text: string): unknown[] {
    if (typeof text !== 'string') throw new YamlError('input is not a string', 0);
    const docs: unknown[] = [];
    const raw = (text.charCodeAt(0) === 0xfeff ? text.slice(1) : text).split('\n');
    let lines: Line[] = [];
    let started = false;
    for (let idx = 0; idx < raw.length; idx++) {
        const no = idx + 1;
        let s = raw[idx] ?? '';
        if (s.endsWith('\r')) s = s.slice(0, -1);
        if (s.startsWith('---') && (s.length === 3 || s[3] === ' ' || s[3] === '\t')) {
            const rest = s.slice(3).trim();
            if (rest !== '' && !rest.startsWith('#')) throw new YamlError('content after "---" is not supported', no);
            if (started || lines.length > 0) docs.push(parseDoc(lines));
            started = true;
            lines = [];
            continue;
        }
        if (s.startsWith('...') && (s.length === 3 || s[3] === ' ' || s[3] === '\t')) {
            throw new YamlError('document end markers are not supported', no);
        }
        if (s[0] === '%') throw new YamlError('directives are not supported', no);
        let indent = 0;
        while (s[indent] === ' ') indent++;
        if (indent === s.length || s[indent] === '#') continue;
        if (s[indent] === '\t') {
            if (s.trim() === '') continue;
            throw new YamlError('tabs are not allowed as indentation', no);
        }
        lines.push({ indent, text: s.slice(indent), no });
    }
    if (started || lines.length > 0) docs.push(parseDoc(lines));
    return docs;
}

function isDash(t: string): boolean {
    return t[0] === '-' && (t.length === 1 || t[1] === ' ');
}

function typed(s: string): unknown {
    switch (s) {
        case 'true':
        case 'True':
        case 'TRUE':
            return true;
        case 'false':
        case 'False':
        case 'FALSE':
            return false;
        case 'null':
        case 'Null':
        case 'NULL':
        case '~':
            return null;
    }
    const c = s.charCodeAt(0);
    if ((c === 45 || (c >= 48 && c <= 57)) && NUMBER.test(s)) {
        const n = Number(s);
        // Integers that cannot be represented exactly stay strings rather than lose digits.
        if (INTEGER.test(s) ? Number.isSafeInteger(n) : Number.isFinite(n)) return n;
    }
    return s;
}

// Index of the ':' ending a plain block key, or -1 when the line is not a mapping entry.
function keyEnd(t: string): number {
    for (let k = t.indexOf(':'); k >= 0; k = t.indexOf(':', k + 1)) {
        if (k + 1 === t.length || t[k + 1] === ' ') {
            const hash = t.indexOf(' #');
            return hash >= 0 && hash < k ? -1 : k;
        }
    }
    return -1;
}

function parseDoc(lines: Line[]): unknown {
    let i = 0;
    let col = 0;
    let flowMin = -1;

    function fail(message: string, no?: number): never {
        const line = lines[i] ?? lines[lines.length - 1];
        throw new YamlError(message, no ?? line?.no ?? 0);
    }

    function checkPlain(s: string, no: number): void {
        const c = s[0] ?? '';
        const refused = REFUSED_STARTS[c];
        if (refused !== undefined) fail(refused, no);
        if ((c === '?' || c === '-' || c === ':') && (s.length === 1 || s[1] === ' ')) {
            fail(c === '?' ? 'complex keys are not supported' : `unexpected "${c}"`, no);
        }
        if (s.includes('\t')) fail('tabs are not allowed in plain scalars', no);
    }

    function put(out: Record<string, unknown>, key: string, value: unknown, no: number): void {
        if (FORBIDDEN_KEYS.includes(key)) fail(`forbidden key "${key}"`, no);
        if (Object.hasOwn(out, key)) fail(`duplicate key "${key}"`, no);
        out[key] = value;
    }

    // Reads the quoted scalar starting at t[pos]; leaves col after the closing quote.
    function quoted(t: string, pos: number, no: number): string {
        const q = t[pos];
        let out = '';
        let k = pos + 1;
        if (q === "'") {
            for (;;) {
                const end = t.indexOf("'", k);
                if (end < 0) fail('unterminated or multi-line quoted scalar', no);
                out += t.slice(k, end);
                if (t[end + 1] !== "'") {
                    col = end + 1;
                    return out;
                }
                out += "'";
                k = end + 2;
            }
        }
        for (;;) {
            if (k >= t.length) fail('unterminated or multi-line quoted scalar', no);
            const ch = t[k] ?? '';
            if (ch === '"') {
                col = k + 1;
                return out;
            }
            if (ch !== '\\') {
                out += ch;
                k++;
                continue;
            }
            const e = t[k + 1] ?? '';
            const simple = ESCAPES[e];
            if (simple !== undefined) {
                out += simple;
                k += 2;
                continue;
            }
            const width = ESCAPE_WIDTHS[e];
            if (width === undefined) fail(`unsupported escape "\\${e}"`, no);
            const hex = t.slice(k + 2, k + 2 + width);
            const code = Number.parseInt(hex, 16);
            if (hex.length !== width || !HEX.test(hex) || code > 0x10ffff) fail('invalid escape sequence', no);
            out += String.fromCodePoint(code);
            k += 2 + width;
        }
    }

    // After a value, only spaces or a comment may remain on the line.
    function endLine(t: string, pos: number, no: number): void {
        let k = pos;
        while (t[k] === ' ') k++;
        if (k < t.length && !(t[k] === '#' && k > pos)) fail('unexpected content after value', no);
        i++;
    }

    function plainBlock(t: string, pos: number, no: number): unknown {
        const hash = t.indexOf(' #', pos);
        const s = (hash < 0 ? t.slice(pos) : t.slice(pos, hash)).trimEnd();
        checkPlain(s, no);
        if (s.includes(': ') || s.endsWith(':')) fail('unexpected ":" in plain scalar (quote it)', no);
        i++;
        return typed(s);
    }

    function inline(t: string, pos: number, parent: number, depth: number, no: number): unknown {
        const c = t[pos];
        if (c === '{' || c === '[') {
            col = pos;
            flowMin = parent;
            const v = flowNode(depth);
            const line = lines[i];
            if (line === undefined) fail('unterminated flow collection');
            endLine(line.text, col, line.no);
            return v;
        }
        if (c === '"' || c === "'") {
            const v = quoted(t, pos, no);
            endLine(t, col, no);
            return v;
        }
        return plainBlock(t, pos, no);
    }

    function block(parent: number, depth: number): unknown {
        if (depth > MAX_DEPTH) fail('nesting too deep');
        const line = lines[i];
        if (line === undefined) fail('unexpected end of document');
        const t = line.text;
        if (isDash(t)) return seq(line.indent, depth);
        const c = t[0];
        if (c === '?' && (t.length === 1 || t[1] === ' ')) return map(line.indent, depth);
        if (c === '"' || c === "'") {
            quoted(t, 0, line.no);
            let k = col;
            while (t[k] === ' ') k++;
            if (t[k] === ':') return map(line.indent, depth);
        } else if (c !== '{' && c !== '[' && keyEnd(t) >= 0) {
            return map(line.indent, depth);
        }
        return inline(t, 0, parent, depth, line.no);
    }

    // `? key` / `: value` pairs: pnpm writes them for keys too long to be implicit. Scalar keys only.
    function explicitKey(t: string, n: number, no: number): string {
        let pos = 1;
        while (t[pos] === ' ') pos++;
        const c = t[pos];
        if (c === undefined || c === '#' || c === '{' || c === '[') fail('complex keys are not supported', no);
        let key: string;
        if (c === '"' || c === "'") {
            key = quoted(t, pos, no);
            endLine(t, col, no);
        } else {
            const hash = t.indexOf(' #', pos);
            key = (hash < 0 ? t.slice(pos) : t.slice(pos, hash)).trimEnd();
            checkPlain(key, no);
            if (key.includes(': ') || key.endsWith(':') || isDash(key)) fail('complex keys are not supported', no);
            if (key === '<<') fail('merge keys are not supported', no);
            i++;
        }
        const next = lines[i];
        if (next === undefined || next.indent !== n || next.text[0] !== ':' || (next.text.length > 1 && next.text[1] !== ' ')) {
            fail('expected ": value" after an explicit key', next?.no ?? no);
        }
        return key;
    }

    function explicitValue(n: number, depth: number, no: number): unknown {
        const line = lines[i];
        if (line === undefined) fail('expected ": value" after an explicit key', no);
        const t = line.text;
        let pos = 1;
        while (t[pos] === ' ') pos++;
        if (pos >= t.length || t[pos] === '#') {
            i++;
            const next = lines[i];
            return next !== undefined && next.indent > n ? block(n, depth + 1) : null;
        }
        lines[i] = { indent: n + pos, text: t.slice(pos), no: line.no };
        return block(n, depth + 1);
    }

    function map(n: number, depth: number): Record<string, unknown> {
        const out: Record<string, unknown> = {};
        let line = lines[i];
        while (line !== undefined && line.indent === n) {
            const t = line.text;
            const no = line.no;
            if (isDash(t)) fail('sequence entry inside a mapping', no);
            let key: string;
            let pos: number;
            if (t[0] === '?' && (t.length === 1 || t[1] === ' ')) {
                put(out, explicitKey(t, n, no), explicitValue(n, depth, no), no);
                line = lines[i];
                continue;
            }
            if (t[0] === '"' || t[0] === "'") {
                key = quoted(t, 0, no);
                pos = col;
                while (t[pos] === ' ') pos++;
                if (t[pos] !== ':' || (pos + 1 < t.length && t[pos + 1] !== ' ')) fail('expected ": " after key', no);
            } else {
                pos = keyEnd(t);
                if (pos < 0) fail('expected a "key: value" entry', no);
                key = t.slice(0, pos).trimEnd();
                if (key === '') fail('empty key', no);
                if (key === '<<') fail('merge keys are not supported', no);
                checkPlain(key, no);
            }
            pos++;
            while (t[pos] === ' ') pos++;
            let value: unknown = null;
            if (pos >= t.length || t[pos] === '#') {
                i++;
                const next = lines[i];
                if (next !== undefined && next.indent > n) value = block(n, depth + 1);
                else if (next !== undefined && next.indent === n && isDash(next.text)) value = seq(n, depth + 1);
            } else {
                value = inline(t, pos, n, depth + 1, no);
            }
            put(out, key, value, no);
            line = lines[i];
        }
        if (line !== undefined && line.indent > n) fail('bad indentation', line.no);
        return out;
    }

    function seq(n: number, depth: number): unknown[] {
        if (depth > MAX_DEPTH) fail('nesting too deep');
        const out: unknown[] = [];
        let line = lines[i];
        while (line !== undefined && line.indent === n && isDash(line.text)) {
            const t = line.text;
            let pos = 1;
            while (t[pos] === ' ') pos++;
            if (pos >= t.length || t[pos] === '#') {
                i++;
                const next = lines[i];
                out.push(next !== undefined && next.indent > n ? block(n, depth + 1) : null);
            } else {
                // The item content behaves like a line indented at its own column.
                lines[i] = { indent: n + pos, text: t.slice(pos), no: line.no };
                out.push(block(n, depth + 1));
            }
            line = lines[i];
        }
        if (line !== undefined && line.indent > n) fail('bad indentation', line.no);
        return out;
    }

    // Skips spaces, comments and line breaks inside a flow collection; returns the next character.
    function flowSkip(): string {
        for (;;) {
            const line = lines[i];
            if (line === undefined) fail('unterminated flow collection');
            const t = line.text;
            while (t[col] === ' ') col++;
            const c = t[col];
            if (c === undefined || (c === '#' && (col === 0 || t[col - 1] === ' '))) {
                i++;
                col = 0;
                const next = lines[i];
                if (next === undefined) fail('unterminated flow collection');
                if (next.indent <= flowMin) fail('bad indentation inside a flow collection', next.no);
                continue;
            }
            if (c === '\t') fail('tabs are not allowed', line.no);
            return c;
        }
    }

    function plainFlow(): string {
        const line = lines[i];
        if (line === undefined) fail('unterminated flow collection');
        const t = line.text;
        const start = col;
        let k = start;
        for (; k < t.length; k++) {
            const ch = t[k];
            if (ch === ',' || ch === ']' || ch === '}') break;
            if (ch === '[' || ch === '{') fail(`unexpected "${ch}" in plain scalar`, line.no);
            if (ch === ':') {
                const nx = t[k + 1];
                if (nx === undefined || nx === ' ' || nx === ',' || nx === ']' || nx === '}') break;
            }
            if (ch === '#' && k > start && t[k - 1] === ' ') break;
        }
        const s = t.slice(start, k).trimEnd();
        if (s === '') fail('empty flow entry', line.no);
        checkPlain(s, line.no);
        col = k;
        return s;
    }

    function flowKey(): string {
        const line = lines[i];
        if (line === undefined) fail('unterminated flow collection');
        const c = line.text[col];
        if (c === '"' || c === "'") return quoted(line.text, col, line.no);
        const key = plainFlow();
        if (key === '<<') fail('merge keys are not supported', line.no);
        return key;
    }

    function flowNode(depth: number): unknown {
        if (depth > MAX_DEPTH) fail('nesting too deep');
        const c = flowSkip();
        const line = lines[i];
        if (line === undefined) fail('unterminated flow collection');
        if (c === '"' || c === "'") return quoted(line.text, col, line.no);
        if (c === '{') {
            col++;
            const out: Record<string, unknown> = {};
            for (;;) {
                if (flowSkip() === '}') break;
                const no = lines[i]?.no ?? 0;
                const key = flowKey();
                if (flowSkip() !== ':') fail('expected ":" after flow mapping key');
                col++;
                const v = flowSkip();
                put(out, key, v === ',' || v === '}' ? null : flowNode(depth + 1), no);
                const sep = flowSkip();
                if (sep === '}') break;
                if (sep !== ',') fail('expected "," or "}" in flow mapping');
                col++;
            }
            col++;
            return out;
        }
        if (c === '[') {
            col++;
            const out: unknown[] = [];
            for (;;) {
                if (flowSkip() === ']') break;
                out.push(flowNode(depth + 1));
                const sep = flowSkip();
                if (sep === ']') break;
                if (sep !== ',') fail('expected "," or "]" in flow sequence');
                col++;
            }
            col++;
            return out;
        }
        return typed(plainFlow());
    }

    if (lines.length === 0) return null;
    const value = block(-1, 0);
    const rest = lines[i];
    if (rest !== undefined) fail('unexpected content', rest.no);
    return value;
}
