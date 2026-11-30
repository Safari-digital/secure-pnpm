import { join } from 'node:path';

import type { MaliciousIndex, MaliciousList, Policy } from '../core/types.ts';
import { MINUTE, isRecord, reason } from '../core/util.ts';
import { cacheDir, readCacheFile, writeAtomic } from './files.ts';
import { get } from './http.ts';
import type { Fetch } from './http.ts';

export type Fetcher = (url: string, maxBytes: number) => Promise<string>;

export class MaliciousListError extends Error {}

const CACHE_NAME = 'malicious.json';
const CACHE_VERSION = 1;

type Cache = { list: MaliciousList; age: number };

export function cacheFile(root: string): string {
    return join(cacheDir(root), CACHE_NAME);
}

function toIndex(body: unknown, policy: Policy): MaliciousIndex {
    if (!isRecord(body)) {
        throw new MaliciousListError('malicious list is not a JSON object');
    }
    const index = new Map<string, readonly string[] | null>();
    for (const [name, value] of Object.entries(body)) {
        if (name === '') {
            throw new MaliciousListError('malicious list holds an empty package name');
        }
        if (value === null) {
            index.set(name, null);
            continue;
        }
        const valid = Array.isArray(value)
            && value.length > 0
            && value.every((version) => typeof version === 'string' && version !== '');
        if (!valid) {
            throw new MaliciousListError(`malicious list entry "${name}" is neither null nor a list of versions`);
        }
        index.set(name, value as string[]);
    }
    const min = policy.maliciousList.minEntries;
    if (index.size < min) {
        throw new MaliciousListError(`malicious list holds ${index.size} entries, at least ${min} expected`);
    }
    return index;
}

export function parseList(text: string, policy: Policy): MaliciousIndex {
    let body: unknown;
    try {
        body = JSON.parse(text);
    } catch {
        throw new MaliciousListError('malicious list is not valid JSON');
    }
    return toIndex(body, policy);
}

function source(policy: Policy): string {
    const url = policy.maliciousList.source;
    let parsed: URL;
    try {
        parsed = new URL(url);
    } catch {
        throw new MaliciousListError('maliciousList.source is not a URL');
    }
    if (parsed.protocol !== 'https:' || parsed.username !== '' || parsed.password !== '') {
        throw new MaliciousListError('maliciousList.source must be a plain https URL');
    }
    return url;
}

// Structurally valid cache of the policy source, whatever its age; throws otherwise.
function readCache(policy: Policy, root: string, now: number): Cache {
    let raw: unknown;
    try {
        raw = JSON.parse(readCacheFile(root, CACHE_NAME) ?? '');
    } catch (error) {
        throw new MaliciousListError(`no readable malicious list cache at ${cacheFile(root)} (${reason(error)})`);
    }
    if (!isRecord(raw) || raw.version !== CACHE_VERSION) {
        throw new MaliciousListError('malicious list cache has an unknown format');
    }
    if (raw.source !== policy.maliciousList.source) {
        throw new MaliciousListError('malicious list cache was written for another source');
    }
    const fetchedAt = raw.fetchedAt;
    if (typeof fetchedAt !== 'number' || !Number.isFinite(fetchedAt) || fetchedAt > now) {
        throw new MaliciousListError('malicious list cache has an invalid date');
    }
    const index = toIndex(raw.packages, policy);
    return { list: { index, fetchedAt }, age: now - fetchedAt };
}

export function readCached(policy: Policy, root: string, now: number): MaliciousList {
    const cache = readCache(policy, root, now);
    if (cache.age >= policy.maliciousList.maxStaleMinutes * MINUTE) {
        throw new MaliciousListError('malicious list cache is too old');
    }
    return cache.list;
}

function writeCache(policy: Policy, root: string, list: MaliciousList): void {
    const text = JSON.stringify({
        version: CACHE_VERSION,
        source: policy.maliciousList.source,
        fetchedAt: list.fetchedAt,
        packages: Object.fromEntries(list.index),
    });
    writeAtomic(root, CACHE_NAME, text);
}

export async function fetchList(url: string, maxBytes: number, fetcher?: Fetch): Promise<string> {
    const reply = await get(url, maxBytes, fetcher);
    if (reply.status < 200 || reply.status > 299 || reply.body === '') {
        throw new MaliciousListError(`malicious list download failed with status ${reply.status}`);
    }
    return reply.body;
}

export async function loadMalicious(
    policy: Policy,
    root: string,
    now: number,
    fetcher: Fetcher = fetchList,
): Promise<MaliciousList> {
    const rules = policy.maliciousList;
    const url = source(policy);
    let cache: Cache | null = null;
    try {
        cache = readCache(policy, root, now);
    } catch {
        cache = null;
    }
    if (cache !== null && cache.age < rules.refreshMinutes * MINUTE) {
        return cache.list;
    }
    let list: MaliciousList;
    try {
        const index = parseList(await fetcher(url, rules.maxBytes), policy);
        if (cache !== null && index.size < cache.list.index.size * (1 - rules.maxDropRatio)) {
            throw new MaliciousListError(
                `malicious list shrank from ${cache.list.index.size} to ${index.size} entries, refusing it`,
            );
        }
        list = { index, fetchedAt: now };
    } catch (error) {
        if (cache !== null && cache.age < rules.maxStaleMinutes * MINUTE) {
            return cache.list;
        }
        throw new MaliciousListError(
            `malicious list unavailable and no recent cache to fall back on: ${reason(error)}`,
            { cause: error },
        );
    }
    // A valid fresh list is still usable by the caller when the cache cannot be written.
    try {
        writeCache(policy, root, list);
    } catch (error) {
        list.unsaved = `the malicious list cache could not be written: ${reason(error)}`;
    }
    return list;
}
