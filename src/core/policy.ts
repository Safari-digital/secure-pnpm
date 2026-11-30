import { isRegistryRoot, isSourcePattern, sourceMatches } from './git-url.ts';
import type { BlockedPackage, MaliciousListPolicy, Policy } from './types.ts';
import { FORBIDDEN_KEYS, NAME_PATTERN, PACKAGE_NAME, isRecord } from './util.ts';

export class PolicyError extends Error {}

type Bag = Record<string, unknown>;
type Reader<T> = (value: unknown, at: string) => T;

const PACKAGE_REF = new RegExp(`^${NAME_PATTERN}(?:@[0-9A-Za-z.+-]+)?$`);
const CONFIG_KEY = /^[A-Za-z][A-Za-z0-9]*$/;
const SUBMODULE = /^(?!\.{1,2}(?:\/|$))[A-Za-z0-9_@.-]+(?:\/(?!\.{1,2}(?:\/|$))[A-Za-z0-9_@.-]+)*$/;

function fail(at: string, why: string): never {
    throw new PolicyError(`${at}: ${why}`);
}

function bag(value: unknown, at: string): Bag {
    if (!isRecord(value)) {
        fail(at, 'expected an object');
    }
    return value;
}

function exactKeys(value: Bag, keys: readonly string[], at: string, partial: boolean): void {
    for (const key of Object.keys(value)) {
        if (!keys.includes(key)) {
            fail(at, `unknown key "${key}"`);
        }
    }
    for (const key of keys) {
        if (!partial && !Object.hasOwn(value, key)) {
            fail(at, `missing key "${key}"`);
        }
    }
}

function integer(min: number): Reader<number> {
    return (value, at) => {
        if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < min) {
            fail(at, `expected an integer >= ${min}`);
        }
        return value;
    };
}

function ratio(value: unknown, at: string): number {
    if (typeof value !== 'number' || !Number.isFinite(value) || value < 0 || value > 1) {
        fail(at, 'expected a number between 0 and 1');
    }
    return value;
}

function text(value: unknown, at: string): string {
    if (typeof value !== 'string' || value === '') {
        fail(at, 'expected a non-empty string');
    }
    return value;
}

function list<T>(item: Reader<T>): Reader<T[]> {
    return (value, at) => {
        if (!Array.isArray(value)) {
            fail(at, 'expected a list');
        }
        return value.map((entry: unknown, index) => item(entry, `${at}[${index}]`));
    };
}

function matching(pattern: RegExp, what: string): Reader<string> {
    return (value, at) => {
        const found = text(value, at);
        if (!pattern.test(found)) {
            fail(at, `expected ${what}`);
        }
        return found;
    };
}

function registry(value: unknown, at: string): string {
    const url = text(value, at);
    if (!isRegistryRoot(url)) {
        fail(at, 'expected an https registry URL ending with "/", without credentials, query or fragment');
    }
    return url;
}

function gitEntry(wildcard: boolean): Reader<string> {
    return (value, at) => {
        const entry = text(value, at);
        if (!isSourcePattern(entry, wildcard)) {
            fail(at, `expected lower-case "host/owner/repo"${wildcard ? ' or "host/owner/*"' : ''}`);
        }
        return entry;
    };
}

function blocked(value: unknown, at: string): BlockedPackage {
    const entry = bag(value, at);
    exactKeys(entry, ['pattern', 'reason'], at, false);
    const pattern = text(entry['pattern'], `${at}.pattern`);
    try {
        new RegExp(`^(?:${pattern})$`);
    } catch {
        fail(`${at}.pattern`, 'expected a valid regular expression');
    }
    return { pattern, reason: text(entry['reason'], `${at}.reason`) };
}

function provenance(value: unknown, at: string): Record<string, string> {
    const entries = bag(value, at);
    // Null prototype: looking up an unlisted name must never find an inherited member.
    const result: Record<string, string> = Object.create(null) as Record<string, string>;
    for (const name of Object.keys(entries)) {
        if (FORBIDDEN_KEYS.includes(name) || !PACKAGE_NAME.test(name)) {
            fail(at, `"${name}" is not a package name`);
        }
        result[name] = gitEntry(false)(entries[name], `${at}.${name}`);
    }
    return result;
}

// Reads every key of a table of readers; a missing key fails in its reader.
function readAll<T>(readers: { [K in keyof T]: Reader<T[K]> }, input: Bag, prefix: string): T {
    const result: Partial<T> = {};
    for (const key of Object.keys(readers) as (keyof T & string)[]) {
        result[key] = readers[key](Object.hasOwn(input, key) ? input[key] : undefined, `${prefix}${key}`);
    }
    return result as T;
}

const LIST_READERS: { [K in keyof MaliciousListPolicy]: Reader<MaliciousListPolicy[K]> } = {
    source: (value, at) => {
        const url = text(value, at);
        if (!isRegistryRoot(`${url}/`)) {
            fail(at, 'expected an https URL without credentials, query or fragment');
        }
        return url;
    },
    maxBytes: integer(1),
    minEntries: integer(1),
    maxDropRatio: ratio,
    refreshMinutes: integer(1),
    maxStaleMinutes: integer(1),
};

const LIST_KEYS = Object.keys(LIST_READERS) as (keyof MaliciousListPolicy)[];

function maliciousList(value: unknown, at: string): MaliciousListPolicy {
    const entry = bag(value, at);
    exactKeys(entry, LIST_KEYS, at, false);
    return readAll(LIST_READERS, entry, `${at}.`);
}

const READERS: { [K in keyof Policy]: Reader<Policy[K]> } = {
    minimumReleaseAge: integer(0),
    registries: (value, at) => {
        const found = list(registry)(value, at);
        if (found.length === 0) {
            fail(at, 'expected at least one registry');
        }
        return found;
    },
    allowedGitSources: list(gitEntry(true)),
    blockedPackages: list(blocked),
    blockedPackagesExclude: list(matching(PACKAGE_REF, 'a package "name" or "name@version"')),
    allowedBuilds: list(matching(PACKAGE_NAME, 'a package name')),
    provenance,
    workspaceKeys: list(matching(CONFIG_KEY, 'a configuration key')),
    submodules: list(matching(SUBMODULE, 'a path relative to the workspace root')),
    maliciousList,
    logRetentionDays: integer(1),
};

const KEYS = Object.keys(READERS) as (keyof Policy)[];

export function validatePolicy(raw: unknown, source: string): Policy {
    const input = bag(raw, source);
    exactKeys(input, KEYS, source, false);
    return readAll(READERS, input, `${source}: `);
}

function subset(base: readonly string[], overlay: string[], at: string): string[] {
    for (const entry of overlay) {
        if (!base.includes(entry)) {
            fail(at, `"${entry}" is not in the base policy; an overlay may only remove entries`);
        }
    }
    return overlay;
}

function tightenList(base: MaliciousListPolicy, value: unknown, at: string): MaliciousListPolicy {
    const entry = bag(value, at);
    exactKeys(entry, LIST_KEYS, at, true);
    const next = { ...base };
    const lower = (key: 'maxBytes' | 'maxDropRatio' | 'refreshMinutes' | 'maxStaleMinutes'): void => {
        if (Object.hasOwn(entry, key)) {
            const wanted = LIST_READERS[key](entry[key], `${at}.${key}`);
            if (wanted > base[key]) {
                fail(`${at}.${key}`, `may only be lowered (base ${base[key]})`);
            }
            next[key] = wanted;
        }
    };
    lower('maxBytes');
    lower('maxDropRatio');
    lower('refreshMinutes');
    lower('maxStaleMinutes');
    if (Object.hasOwn(entry, 'minEntries')) {
        const wanted = LIST_READERS.minEntries(entry['minEntries'], `${at}.minEntries`);
        if (wanted < base.minEntries) {
            fail(`${at}.minEntries`, `may only be raised (base ${base.minEntries})`);
        }
        next.minEntries = wanted;
    }
    if (Object.hasOwn(entry, 'source') && entry['source'] !== base.source) {
        fail(`${at}.source`, 'may not be changed');
    }
    return next;
}

export function tightenPolicy(base: Policy, overlayRaw: unknown, source: string): Policy {
    const overlay = bag(overlayRaw, source);
    exactKeys(overlay, KEYS, source, true);
    const has = (key: keyof Policy): boolean => Object.hasOwn(overlay, key);
    const at = (key: keyof Policy): string => `${source}: ${key}`;
    const read = <K extends keyof Policy>(key: K): Policy[K] => READERS[key](overlay[key], at(key));
    const next: Policy = { ...base };

    if (has('minimumReleaseAge')) {
        const wanted = read('minimumReleaseAge');
        if (wanted < base.minimumReleaseAge) {
            fail(at('minimumReleaseAge'), `may only be raised (base ${base.minimumReleaseAge})`);
        }
        next.minimumReleaseAge = wanted;
    }
    if (has('registries')) {
        next.registries = subset(base.registries, read('registries'), at('registries'));
    }
    if (has('allowedGitSources')) {
        const wanted = read('allowedGitSources');
        for (const entry of wanted) {
            // Narrowing `host/owner/*` down to one repository is a removal too.
            const covered = base.allowedGitSources.some((known) => known === entry
                || (!entry.endsWith('/*') && sourceMatches(known, entry)));
            if (!covered) {
                fail(at('allowedGitSources'), `"${entry}" is not allowed by the base policy`);
            }
        }
        next.allowedGitSources = wanted;
    }
    if (has('blockedPackages')) {
        next.blockedPackages = [...base.blockedPackages, ...read('blockedPackages')];
    }
    if (has('blockedPackagesExclude')) {
        next.blockedPackagesExclude = subset(base.blockedPackagesExclude, read('blockedPackagesExclude'), at('blockedPackagesExclude'));
    }
    if (has('allowedBuilds')) {
        next.allowedBuilds = subset(base.allowedBuilds, read('allowedBuilds'), at('allowedBuilds'));
    }
    if (has('provenance')) {
        // A provenance entry is an obligation: an overlay may add some, never drop or change one.
        const wanted = read('provenance');
        for (const name of Object.keys(base.provenance)) {
            if (!Object.hasOwn(wanted, name) || wanted[name] !== base.provenance[name]) {
                fail(at('provenance'), `"${name}" is required by the base policy; an overlay may only add entries`);
            }
        }
        next.provenance = wanted;
    }
    if (has('workspaceKeys')) {
        next.workspaceKeys = subset(base.workspaceKeys, read('workspaceKeys'), at('workspaceKeys'));
    }
    if (has('submodules')) {
        // Not a floor: only the project knows its submodules, and their packages are inspected like any member.
        next.submodules = read('submodules');
    }
    if (has('maliciousList')) {
        next.maliciousList = tightenList(base.maliciousList, overlay['maliciousList'], at('maliciousList'));
    }
    if (has('logRetentionDays') && read('logRetentionDays') !== base.logRetentionDays) {
        fail(at('logRetentionDays'), 'may not be changed by an overlay');
    }
    return next;
}
