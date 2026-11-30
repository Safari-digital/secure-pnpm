// Helpers shared by every module. Pure: no I/O, no process access.

import { posix } from 'node:path';

import type { Violation } from './types.ts';

export const WORKSPACE_FILE = 'pnpm-workspace.yaml';
export const LOCKFILE = 'pnpm-lock.yaml';
export const MANIFEST = 'package.json';
// pnpm reads these as manifests too; nothing here does.
export const OTHER_MANIFESTS = ['package.json5', 'package.yaml'];
export const MINUTE = 60_000;
export const NODE_FLOOR = [24, 12] as const;
// Through it the launcher names the workspace root to the hook, which pnpm may run from another directory.
export const ROOT_VARIABLE = 'SECURE_PNPM_ROOT';
export const FORBIDDEN_KEYS = ['__proto__', 'constructor', 'prototype'];
export const NAME_PATTERN = '(?:@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~_-][A-Za-z0-9._~-]*';
export const VERSION_PATTERN = '\\d+\\.\\d+\\.\\d+(?:-[0-9A-Za-z.-]+)?(?:\\+[0-9A-Za-z.-]+)?';
export const PACKAGE_NAME = new RegExp(`^${NAME_PATTERN}$`);
export const EXACT_VERSION = new RegExp(`^${VERSION_PATTERN}$`);
export const CONTROL = /[\x00-\x1f\x7f]/;
export const URL_SCHEME = /^[A-Za-z][A-Za-z0-9+.-]*:/;

export function isNodeSupported(version: string): boolean {
    const [major = 0, minor = 0] = version.split('.').map(Number);
    return major > NODE_FLOOR[0] || (major === NODE_FLOOR[0] && minor >= NODE_FLOOR[1]);
}

export function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function isStrings(value: unknown): value is string[] {
    return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

export function reason(error: unknown): string {
    return error instanceof Error ? error.message : String(error);
}

export function violation(rule: string, subject: string, message: string, hint?: string): Violation {
    return hint === undefined ? { rule, subject, message } : { rule, subject, message, hint };
}

// `<name>@<rest>`; a scoped name starts with `@`.
export function splitNameVersion(text: string): { name: string; rest: string } | null {
    const at = text.indexOf('@', 1);
    const name = at < 1 ? '' : text.slice(0, at);
    const rest = at < 1 ? '' : text.slice(at + 1);
    return PACKAGE_NAME.test(name) && rest !== '' ? { name, rest } : null;
}

// Relative POSIX path that stays below its starting directory.
export function isInside(path: unknown): path is string {
    return typeof path === 'string' && !linkEscapes('.', path);
}

// True when `target`, read from the importer at `importer` (workspace-relative), leaves the workspace.
export function linkEscapes(importer: string, target: string): boolean {
    if (target === '' || CONTROL.test(target) || target.includes('\\')) {
        return true;
    }
    if (target.startsWith('/') || target.startsWith('~') || URL_SCHEME.test(target)) {
        return true;
    }
    const reached = posix.normalize(posix.join(importer, target));
    return reached === '..' || reached.startsWith('../');
}
