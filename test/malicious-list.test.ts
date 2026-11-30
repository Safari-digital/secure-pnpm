import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import type { Policy } from '../src/core/types.ts';
import type { Fetcher } from '../src/adapters/malicious-list.ts';
import {
    cacheFile,
    fetchList,
    loadMalicious,
    MaliciousListError,
    parseList,
    readCached,
} from '../src/adapters/malicious-list.ts';
import { readCapped } from '../src/adapters/http.ts';

const SOURCE = 'https://lists.example/npm/manifest.json';
const MINUTE = 60_000;
const NOW = Date.UTC(2026, 0, 15);

function policy(overrides: Partial<Policy['maliciousList']> = {}): Policy {
    return {
        minimumReleaseAge: 10080,
        registries: ['https://registry.npmjs.org/'],
        allowedGitSources: [],
        blockedPackages: [],
        blockedPackagesExclude: [],
        allowedBuilds: [],
        provenance: {},
        workspaceKeys: [],
        submodules: [],
        maliciousList: {
            source: SOURCE,
            maxBytes: 1024 * 1024,
            minEntries: 3,
            maxDropRatio: 0.1,
            refreshMinutes: 360,
            maxStaleMinutes: 10080,
            ...overrides,
        },
        logRetentionDays: 90,
    };
}

function body(count: number): string {
    const entries: Record<string, string[] | null> = {};
    for (let i = 0; i < count; i += 1) {
        entries[`bad-package-${i}`] = i % 2 === 0 ? null : ['1.0.0'];
    }
    return JSON.stringify(entries);
}

function project(): string {
    return mkdtempSync(join(tmpdir(), 'secure-pnpm-list-'));
}

function counting(text: string): { fetcher: Fetcher; calls: string[] } {
    const calls: string[] = [];
    return {
        calls,
        fetcher: async (url) => {
            calls.push(url);
            return text;
        },
    };
}

const failing: Fetcher = async () => {
    throw new Error('network down');
};

async function* chunks(sizes: number[]): AsyncGenerator<Uint8Array> {
    for (const size of sizes) {
        yield new Uint8Array(size).fill(0x61);
    }
}

test('SNPM-14 parses the dataset shape (null and version lists)', () => {
    const index = parseList('{ "name": null, "other": ["1.0.0"], "@scope/third": ["1.0.0", "1.0.1"] }', policy());
    assert.equal(index.size, 3);
    assert.equal(index.get('name'), null);
    assert.deepEqual(index.get('other'), ['1.0.0']);
    assert.deepEqual(index.get('@scope/third'), ['1.0.0', '1.0.1']);
    assert.equal(index.has('absent'), false);
});

test('SNPM-14 refuses an empty object body (minimum entries)', () => {
    assert.throws(() => parseList('{}', policy()), /at least 3 expected/);
    assert.throws(() => parseList(body(2), policy()), MaliciousListError);
    assert.equal(parseList(body(3), policy()).size, 3);
});

test('SNPM-14 refuses array, scalar and garbage bodies', () => {
    for (const text of ['[]', '["a", "b", "c"]', 'null', '42', '"text"', '<html></html>', '', '{"a": null']) {
        assert.throws(() => parseList(text, policy()), MaliciousListError, text);
    }
});

test('SNPM-14 refuses entry values that are neither null nor a list of versions', () => {
    const values = ['true', '"1.0.0"', '1', '{}', '[]', '[1]', '[null]', '["1.0.0", ""]', '["1.0.0", ["2.0.0"]]'];
    for (const value of values) {
        const text = `{ "a": null, "b": null, "c": null, "d": ${value} }`;
        assert.throws(() => parseList(text, policy()), /neither null nor a list of versions/, value);
    }
    assert.throws(() => parseList('{ "": null, "b": null, "c": null }', policy()), /empty package name/);
});

test('SNPM-14 keeps a "__proto__" entry as a plain name', () => {
    const index = parseList('{ "__proto__": null, "constructor": ["1.0.0"], "c": null }', policy());
    assert.equal(index.size, 3);
    assert.equal(index.get('__proto__'), null);
    assert.equal(index.has('toString'), false);
});

test('SNPM-14 stops reading a body as soon as it exceeds the byte cap', async () => {
    assert.equal(await readCapped(chunks([4, 4]), 8), 'aaaaaaaa');
    let produced = 0;
    async function* endless(): AsyncGenerator<Uint8Array> {
        for (;;) {
            produced += 1;
            yield new Uint8Array(4);
        }
    }
    await assert.rejects(readCapped(endless(), 10), /exceeds the 10 byte limit/);
    assert.equal(produced, 3);
    await assert.rejects(readCapped(chunks([9]), 8), /exceeds the 8 byte limit/);
});

test('SNPM-14 refuses a body that is not valid UTF-8', async () => {
    async function* invalid(): AsyncGenerator<Uint8Array> {
        yield new Uint8Array([0xff, 0xfe]);
    }
    await assert.rejects(readCapped(invalid(), 8));
});

test('SNPM-14 hands the policy source and byte cap to the fetcher, then caches', async () => {
    const root = project();
    const seen: [string, number][] = [];
    const list = await loadMalicious(policy(), root, NOW, async (url, maxBytes) => {
        seen.push([url, maxBytes]);
        return body(5);
    });
    assert.deepEqual(seen, [[SOURCE, 1024 * 1024]]);
    assert.equal(list.index.size, 5);
    assert.equal(list.fetchedAt, NOW);
    assert.equal(list.index.get('bad-package-0'), null);
    assert.deepEqual(list.index.get('bad-package-1'), ['1.0.0']);
    assert.equal(cacheFile(root), join(root, 'node_modules', '.cache', 'secure-pnpm', 'malicious.json'));
    assert.equal(existsSync(cacheFile(root)), true);
});

test('SNPM-14 does not touch the network while the cache is fresh', async () => {
    const root = project();
    await loadMalicious(policy(), root, NOW, counting(body(5)).fetcher);
    const later = counting(body(9));
    const list = await loadMalicious(policy(), root, NOW + 359 * MINUTE, later.fetcher);
    assert.deepEqual(later.calls, []);
    assert.equal(list.index.size, 5);
    assert.equal(list.fetchedAt, NOW);
});

test('SNPM-14 fetches again once the cache is past the refresh delay', async () => {
    const root = project();
    await loadMalicious(policy(), root, NOW, counting(body(5)).fetcher);
    const later = counting(body(9));
    const at = NOW + 360 * MINUTE;
    const list = await loadMalicious(policy(), root, at, later.fetcher);
    assert.equal(later.calls.length, 1);
    assert.equal(list.index.size, 9);
    assert.equal(readCached(policy(), root, at).fetchedAt, at);
});

test('SNPM-14 falls back on a young cache when the fetch fails', async () => {
    const root = project();
    await loadMalicious(policy(), root, NOW, counting(body(5)).fetcher);
    const list = await loadMalicious(policy(), root, NOW + 10079 * MINUTE, failing);
    assert.equal(list.index.size, 5);
    assert.equal(list.fetchedAt, NOW);
});

test('SNPM-14 fails closed when the fetch fails and the cache is stale or absent', async () => {
    const root = project();
    await assert.rejects(loadMalicious(policy(), root, NOW, failing), /network down/);
    await loadMalicious(policy(), root, NOW, counting(body(5)).fetcher);
    await assert.rejects(loadMalicious(policy(), root, NOW + 10080 * MINUTE, failing), MaliciousListError);
});

test('SNPM-14 fails closed when the fetched body is refused and no cache exists', async () => {
    const root = project();
    for (const text of ['{}', '[]', 'garbage', '{ "a": 1, "b": null, "c": null }']) {
        await assert.rejects(loadMalicious(policy(), root, NOW, counting(text).fetcher), MaliciousListError, text);
    }
    assert.equal(existsSync(cacheFile(root)), false);
});

test('SNPM-14 ignores a cache dated in the future', async () => {
    const root = project();
    await loadMalicious(policy(), root, NOW + 60 * MINUTE, counting(body(5)).fetcher);
    const later = counting(body(4));
    const list = await loadMalicious(policy(), root, NOW, later.fetcher);
    assert.equal(later.calls.length, 1);
    assert.equal(list.index.size, 4);
    const other = project();
    await loadMalicious(policy(), other, NOW + 60 * MINUTE, counting(body(5)).fetcher);
    await assert.rejects(loadMalicious(policy(), other, NOW, failing), MaliciousListError);
    assert.throws(() => readCached(policy(), other, NOW), /invalid date/);
});

test('SNPM-14 ignores a cache written for another source', async () => {
    const root = project();
    const first = policy({ source: 'https://other.example/list.json' });
    await loadMalicious(first, root, NOW, counting(body(5)).fetcher);
    assert.throws(() => readCached(policy(), root, NOW), /another source/);
    await assert.rejects(loadMalicious(policy(), root, NOW, failing), MaliciousListError);
    const later = counting(body(4));
    const list = await loadMalicious(policy(), root, NOW, later.fetcher);
    assert.deepEqual(later.calls, [SOURCE]);
    assert.equal(list.index.size, 4);
});

test('SNPM-14 refuses a list that shrinks beyond maxDropRatio and keeps the old cache', async () => {
    const root = project();
    await loadMalicious(policy(), root, NOW, counting(body(100)).fetcher);
    const before = readFileSync(cacheFile(root), 'utf8');
    const at = NOW + 400 * MINUTE;
    const shrunk = counting(body(89));
    const list = await loadMalicious(policy(), root, at, shrunk.fetcher);
    assert.equal(shrunk.calls.length, 1);
    assert.equal(list.index.size, 100);
    assert.equal(list.fetchedAt, NOW);
    assert.equal(readFileSync(cacheFile(root), 'utf8'), before);
    // Once the old cache is stale nothing is left to trust.
    await assert.rejects(loadMalicious(policy(), root, NOW + 10080 * MINUTE, counting(body(89)).fetcher), /shrank/);
    assert.equal(readFileSync(cacheFile(root), 'utf8'), before);
});

test('SNPM-14 accepts a drop within maxDropRatio', async () => {
    const root = project();
    await loadMalicious(policy(), root, NOW, counting(body(100)).fetcher);
    const list = await loadMalicious(policy(), root, NOW + 400 * MINUTE, counting(body(90)).fetcher);
    assert.equal(list.index.size, 90);
});

test('SNPM-14 refuses a source that is not plain https', async () => {
    const sources = [
        'http://lists.example/npm/manifest.json',
        'file:///etc/passwd',
        'ftp://lists.example/list.json',
        'https://user:secret@lists.example/list.json',
        'not a url',
        '',
    ];
    for (const source of sources) {
        const root = project();
        const spy = counting(body(5));
        await assert.rejects(loadMalicious(policy({ source }), root, NOW, spy.fetcher), MaliciousListError, source);
        assert.deepEqual(spy.calls, []);
        assert.equal(existsSync(join(root, 'node_modules')), false);
    }
});

test('SNPM-14 writes the cache atomically and leaves no temporary file', async () => {
    const root = project();
    await loadMalicious(policy(), root, NOW, counting(body(5)).fetcher);
    await loadMalicious(policy(), root, NOW + 400 * MINUTE, counting(body(6)).fetcher);
    assert.deepEqual(readdirSync(dirname(cacheFile(root))), ['malicious.json']);
    const stored: unknown = JSON.parse(readFileSync(cacheFile(root), 'utf8'));
    assert.deepEqual(Object.keys(stored as object), ['version', 'source', 'fetchedAt', 'packages']);
    assert.deepEqual(readdirSync(root), ['node_modules']);
});

test('SNPM-14 refuses to write when the cache directory resolves outside the project', async () => {
    const root = project();
    const outside = project();
    symlinkSync(outside, join(root, 'node_modules'));
    const list = await loadMalicious(policy(), root, NOW, counting(body(5)).fetcher);
    assert.match(list.unsaved ?? '', /cache could not be written: .*outside the project/);
    assert.deepEqual(readdirSync(outside), []);
});

test('SNPM-2 nothing is created or read behind a symbolic link on the cache path', async () => {
    for (const segments of [['node_modules'], ['node_modules', '.cache'], ['node_modules', '.cache', 'secure-pnpm']]) {
        const root = project();
        const outside = project();
        mkdirSync(join(root, ...segments.slice(0, -1)), { recursive: true });
        symlinkSync(outside, join(root, ...segments));
        const list = await loadMalicious(policy(), root, NOW, counting(body(5)).fetcher);
        assert.match(list.unsaved ?? '', /outside the project/, segments.join('/'));
        // Not even an empty directory appears at the link target.
        assert.deepEqual(readdirSync(outside), [], segments.join('/'));

        // A cache planted behind the link is not trusted either.
        const planted = project();
        await loadMalicious(policy(), planted, NOW, counting(body(5)).fetcher);
        const rest = ['node_modules', '.cache', 'secure-pnpm'].slice(segments.length);
        mkdirSync(join(outside, ...rest), { recursive: true });
        writeFileSync(join(outside, ...rest, 'malicious.json'), readFileSync(cacheFile(planted)));
        assert.throws(() => readCached(policy(), root, NOW), /outside the project/, segments.join('/'));
    }
    const root = project();
    const real = project();
    await loadMalicious(policy(), real, NOW, counting(body(5)).fetcher);
    mkdirSync(dirname(cacheFile(root)), { recursive: true });
    symlinkSync(cacheFile(real), cacheFile(root));
    assert.throws(() => readCached(policy(), root, NOW), MaliciousListError);
});

test('SNPM-14 a fresh list that cannot be stored is returned with the reason, never silently lost', async () => {
    const root = project();
    mkdirSync(join(root, 'node_modules', '.cache'), { recursive: true });
    writeFileSync(join(root, 'node_modules', '.cache', 'secure-pnpm'), 'a file where the directory should be');
    const list = await loadMalicious(policy(), root, NOW, counting(body(5)).fetcher);
    assert.equal(list.index.size, 5);
    assert.match(list.unsaved ?? '', /^the malicious list cache could not be written: /);
    assert.throws(() => readCached(policy(), root, NOW), MaliciousListError);
    const stored = await loadMalicious(policy(), project(), NOW, counting(body(5)).fetcher);
    assert.equal(stored.unsaved, undefined);
});

test('SNPM-14 the download follows no redirect, checks the status and stops at the declared size', async () => {
    const seen: RequestInit[] = [];
    const answering = (response: Response): typeof fetch => async (_url, init) => {
        seen.push(init ?? {});
        return response;
    };
    assert.equal(await fetchList(SOURCE, 100, answering(new Response('{"a":null}'))), '{"a":null}');
    assert.equal(seen[0]?.redirect, 'error');
    assert.ok(seen[0]?.signal instanceof AbortSignal);
    for (const status of [301, 404, 500]) {
        await assert.rejects(fetchList(SOURCE, 100, answering(new Response('x', { status }))), /failed with status/, String(status));
    }
    await assert.rejects(fetchList(SOURCE, 100, answering(new Response(null, { status: 204 }))), MaliciousListError);
    let read = false;
    const huge = new ReadableStream<Uint8Array>({
        pull(controller) {
            read = true;
            controller.enqueue(new Uint8Array(10));
        },
    }, { highWaterMark: 0 });
    const declared = new Response(huge, { headers: { 'content-length': '101' } });
    await assert.rejects(fetchList(SOURCE, 100, answering(declared)), /exceeds the 100 byte limit/);
    assert.equal(read, false);
    await assert.rejects(fetchList(SOURCE, 5, answering(new Response('123456'))), /exceeds the 5 byte limit/);
});

test('SNPM-14 readCached is synchronous and returns the cached list', async () => {
    const root = project();
    await loadMalicious(policy(), root, NOW, counting(body(5)).fetcher);
    const list = readCached(policy(), root, NOW + 10079 * MINUTE);
    assert.equal(list instanceof Promise, false);
    assert.equal(list.index.size, 5);
    assert.equal(list.fetchedAt, NOW);
    assert.deepEqual(list.index.get('bad-package-3'), ['1.0.0']);
    assert.equal(list.index.get('bad-package-4'), null);
});

test('SNPM-14 readCached throws when the cache is missing, stale, corrupt or too small', async () => {
    const root = project();
    assert.throws(() => readCached(policy(), root, NOW), /no readable malicious list cache/);
    await loadMalicious(policy(), root, NOW, counting(body(5)).fetcher);
    assert.throws(() => readCached(policy(), root, NOW + 10080 * MINUTE), /too old/);
    assert.throws(() => readCached(policy({ minEntries: 6 }), root, NOW), /at least 6 expected/);
    writeFileSync(cacheFile(root), '{ "version": 1, "source"');
    assert.throws(() => readCached(policy(), root, NOW), MaliciousListError);
    const shapes = [
        '[]',
        '{}',
        JSON.stringify({ version: 2, source: SOURCE, fetchedAt: NOW, packages: JSON.parse(body(5)) }),
        JSON.stringify({ version: 1, source: SOURCE, fetchedAt: String(NOW), packages: JSON.parse(body(5)) }),
        JSON.stringify({ version: 1, source: SOURCE, fetchedAt: NOW, packages: [] }),
        JSON.stringify({ version: 1, source: SOURCE, fetchedAt: NOW }),
    ];
    for (const shape of shapes) {
        writeFileSync(cacheFile(root), shape);
        assert.throws(() => readCached(policy(), root, NOW), MaliciousListError, shape);
    }
});

test('SNPM-14 replaces a corrupt cache with a fresh download', async () => {
    const root = project();
    mkdirSync(dirname(cacheFile(root)), { recursive: true });
    writeFileSync(cacheFile(root), 'not json');
    const spy = counting(body(5));
    const list = await loadMalicious(policy(), root, NOW, spy.fetcher);
    assert.equal(spy.calls.length, 1);
    assert.equal(list.index.size, 5);
    assert.equal(readCached(policy(), root, NOW).index.size, 5);
});

test('SNPM-14 handles a list of the size of the real dataset', async () => {
    const root = project();
    const real = policy({ minEntries: 20000, maxBytes: 8388608 });
    const list = await loadMalicious(real, root, NOW, counting(body(48600)).fetcher);
    assert.equal(list.index.size, 48600);
    assert.equal(readCached(real, root, NOW).index.size, 48600);
    await assert.rejects(loadMalicious(real, project(), NOW, counting(body(19999)).fetcher), /at least 20000/);
});
