import { mask } from '../core/mask.ts';
import type { Violation } from '../core/types.ts';
import { appendCacheFile, readCacheFile, writeAtomic } from './files.ts';

export type JournalEntry = {
    command: string;
    kind: string;
    outcome: 'allowed' | 'refused';
    rules: string[];
    argc: number;
};

const JOURNAL_NAME = 'audit.log';
const DAY = 86_400_000;
const PREFIX = 'secure-pnpm:';
// Control, format (bidi overrides) and line separator characters could rewrite or spoof the terminal output.
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]|\p{Cf}/gu;
const WORD = /^[a-z][a-z0-9-]{0,39}$/;
const RED = '\u001b[31m';
const BOLD = '\u001b[1m';
const DIM = '\u001b[2m';
const RESET = '\u001b[0m';

function clean(text: string): string {
    // The placeholder is not a URL delimiter: a control character cannot split what the mask looks for.
    return mask(text.replace(CONTROL, '\ufffd')).replaceAll('\ufffd', '?');
}

function colours(): boolean {
    return process.stderr.isTTY === true && !process.env.NO_COLOR;
}

function paint(code: string, text: string): string {
    return colours() ? `${code}${text}${RESET}` : text;
}

function stderr(line: string): void {
    process.stderr.write(`${line}\n`);
}

export function info(message: string): void {
    stderr(`${PREFIX} ${clean(message)}`);
}

export function fail(message: string): void {
    stderr(paint(RED, `${PREFIX} ${clean(message)}`));
}

export function report(violations: readonly Violation[], out: (line: string) => void = stderr): void {
    if (violations.length === 0) {
        return;
    }
    const groups = new Map<string, Violation[]>();
    for (const violation of violations) {
        const group = groups.get(violation.rule) ?? [];
        group.push(violation);
        groups.set(violation.rule, group);
    }
    const plural = violations.length === 1 ? 'violation' : 'violations';
    out(paint(RED, `${PREFIX} refused, ${violations.length} ${plural}`));
    for (const [rule, group] of groups) {
        out('');
        out(paint(BOLD, `  ${clean(rule)} (${group.length})`));
        for (const violation of group) {
            out(`    ${clean(violation.subject)}: ${clean(violation.message)}`);
            if (violation.hint !== undefined) {
                out(paint(DIM, `      hint: ${clean(violation.hint)}`));
            }
        }
    }
}

// Free text never reaches the journal: anything that is not a plain identifier is dropped.
function word(value: unknown): string {
    return typeof value === 'string' && WORD.test(value) ? value : 'other';
}

function isCurrent(line: string, oldest: number): boolean {
    try {
        const parsed: unknown = JSON.parse(line);
        if (typeof parsed !== 'object' || parsed === null || !('at' in parsed)) {
            return false;
        }
        const at = typeof parsed.at === 'string' ? Date.parse(parsed.at) : Number.NaN;
        return at >= oldest;
    } catch {
        return false;
    }
}

export function journal(root: string, entry: JournalEntry, now: number, retentionDays: number): void {
    const line = JSON.stringify({
        at: new Date(now).toISOString(),
        command: word(entry.command),
        kind: word(entry.kind),
        outcome: entry.outcome === 'allowed' ? 'allowed' : 'refused',
        rules: Array.isArray(entry.rules) ? [...new Set(entry.rules.map(word))] : [],
        argc: Number.isSafeInteger(entry.argc) && entry.argc >= 0 ? entry.argc : -1,
    });
    const lines = (readCacheFile(root, JOURNAL_NAME) ?? '').split('\n').filter((existing) => existing !== '');
    const kept = lines.filter((existing) => isCurrent(existing, now - retentionDays * DAY));
    if (kept.length === lines.length) {
        appendCacheFile(root, JOURNAL_NAME, `${line}\n`);
        return;
    }
    // Expired or corrupt lines: rewrite the file without them.
    writeAtomic(root, JOURNAL_NAME, [...kept, line, ''].join('\n'));
}
