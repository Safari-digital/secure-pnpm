import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { test } from 'node:test';

import { createReadPackage, hooks } from '../hooks/pnpmfile.ts';
import { HOOK_FILE, TOOL_DIR } from '../src/adapters/policy-file.ts';
import type { Manifest } from '../hooks/pnpmfile.ts';
import { validatePolicy } from '../src/core/policy.ts';
import type { MaliciousIndex, Policy } from '../src/core/types.ts';

const BASE = validatePolicy(JSON.parse(readFileSync(join(TOOL_DIR, 'policy.json'), 'utf8')), 'policy.json');
const MALICIOUS: MaliciousIndex = new Map<string, readonly string[] | null>([
    ['evil-pkg', null],
    ['@evil/scoped', null],
    ['once-bad', ['1.2.3']],
]);

function policy(change: Partial<Policy> = {}): Policy {
    return { ...BASE, ...change };
}

function refused(pkg: Manifest, rule: string, mention: string, change: Partial<Policy> = {}): void {
    const readPackage = createReadPackage(policy(change), MALICIOUS);
    assert.throws(() => readPackage(pkg), (error: unknown) => {
        assert.ok(error instanceof Error);
        assert.match(error.message, /^secure-pnpm refused /);
        assert.ok(error.message.includes(`[${rule}]`), error.message);
        assert.ok(error.message.includes(mention), error.message);
        return true;
    });
}

function accepted(pkg: Manifest, change: Partial<Policy> = {}): void {
    const before = structuredClone(pkg);
    const result = createReadPackage(policy(change), MALICIOUS)(pkg);
    assert.equal(result, pkg);
    assert.deepEqual(result, before);
}

test('SNPM-12 a clean package is returned untouched, as the same object', () => {
    accepted({
        name: 'chokidar',
        version: '3.6.0',
        dependencies: { braces: '~3.0.2', readdirp: '~3.6.0' },
        optionalDependencies: { fsevents: '~2.3.2' },
        peerDependencies: { typescript: '>=5' },
        devDependencies: {},
    });
    accepted({ name: 'project', version: '1.0.0', dependencies: { lib: 'workspace:*', shared: 'catalog:' } });
    accepted({ dependencies: {}, optionalDependencies: {}, peerDependencies: {} });
});

for (const group of ['dependencies', 'optionalDependencies', 'peerDependencies']) {
    test(`SNPM-12 a malicious package in ${group} is refused`, () => {
        refused({ name: 'host', version: '1.0.0', [group]: { 'evil-pkg': '^1.0.0' } }, 'malicious-package', 'evil-pkg');
        refused({ name: 'host', version: '1.0.0', [group]: { '@evil/scoped': '2.0.0' } }, 'malicious-package', '@evil/scoped');
        refused({ name: 'host', version: '1.0.0', [group]: { ok: '1.0.0', 'once-bad': '1.2.3' } }, 'malicious-package', 'once-bad');
        accepted({ name: 'host', version: '1.0.0', [group]: { 'once-bad': '1.2.4' } });
    });
}

test('SNPM-12 the package itself is judged by name and version', () => {
    refused({ name: 'evil-pkg', version: '9.9.9' }, 'malicious-package', 'evil-pkg@9.9.9');
    refused({ name: 'once-bad', version: '1.2.3' }, 'malicious-package', 'once-bad@1.2.3');
    accepted({ name: 'once-bad', version: '1.2.4' });
});

test('SNPM-12 an alias to a malicious package is refused', () => {
    refused({ name: 'host', version: '1.0.0', dependencies: { harmless: 'npm:evil-pkg@1.0.0' } }, 'malicious-package', 'evil-pkg');
    refused({ name: 'host', version: '1.0.0', peerDependencies: { harmless: 'npm:@evil/scoped' } }, 'malicious-package', '@evil/scoped');
    accepted({ name: 'host', version: '1.0.0', dependencies: { harmless: 'npm:left-pad@1.3.0' } });
});

test('SNPM-12 blocked names are refused, whether depended on or resolved', () => {
    const blockedPackages = [{ pattern: 'left-pad|@banned/.*', reason: 'not wanted here' }];
    refused({ name: 'host', version: '1.0.0', dependencies: { 'left-pad': '1.3.0' } }, 'blocked-package', 'not wanted here', { blockedPackages });
    refused({ name: 'host', version: '1.0.0', optionalDependencies: { '@banned/x': '*' } }, 'blocked-package', '@banned/x', { blockedPackages });
    refused({ name: 'left-pad', version: '1.3.0' }, 'blocked-package', 'left-pad@1.3.0', { blockedPackages });
    accepted({ name: 'host', version: '1.0.0', dependencies: { 'left-pad-ok': '1.3.0' } }, { blockedPackages });
    accepted({ name: 'left-pad', version: '1.3.0' }, { blockedPackages, blockedPackagesExclude: ['left-pad@1.3.0'] });
});

test('SNPM-12 an exotic source is refused unless the repository is allowlisted', () => {
    const allowedGitSources = ['github.com/acme/tool'];
    for (const specifier of [
        'github:acme/tool',
        'acme/tool#main',
        'git+https://github.com/acme/tool.git#0123456789abcdef0123456789abcdef01234567',
        'git+ssh://git@github.com/acme/tool.git',
    ]) {
        refused({ name: 'host', version: '1.0.0', dependencies: { tool: specifier } }, 'exotic-source', 'tool');
        accepted({ name: 'host', version: '1.0.0', dependencies: { tool: specifier } }, { allowedGitSources });
    }
    for (const specifier of [
        'github:acme/other',
        'https://evil.example/tool-1.0.0.tgz',
        'git+https://github.com#@evil.example/acme/tool.git',
        'file:../tool',
        'git://github.com/acme/tool.git',
    ]) {
        refused({ name: 'host', version: '1.0.0', optionalDependencies: { tool: specifier } }, 'exotic-source', 'tool', { allowedGitSources });
    }
});

test('SNPM-12 every violation of a package is listed in one error', () => {
    const readPackage = createReadPackage(policy(), MALICIOUS);
    assert.throws(
        () => readPackage({
            name: 'host',
            version: '1.0.0',
            dependencies: { 'evil-pkg': '1.0.0' },
            peerDependencies: { tool: 'github:acme/tool' },
        }),
        (error: unknown) => error instanceof Error
            && error.message.startsWith('secure-pnpm refused host@1.0.0:')
            && error.message.includes('[malicious-package]')
            && error.message.includes('[exotic-source]')
            && error.message.split('\n').length === 3,
    );
});

test('SNPM-12 development dependencies of a resolved package are not judged', () => {
    accepted({ name: 'host', version: '1.0.0', devDependencies: { 'evil-pkg': '1.0.0' } });
});

test('SNPM-12 a malformed manifest is refused, never passed through', () => {
    const readPackage = createReadPackage(policy(), MALICIOUS);
    assert.throws(() => readPackage(null as unknown as Manifest), /not an object/);
    assert.throws(() => readPackage({ name: 'host', dependencies: ['evil-pkg'] }), /dependencies is not an object/);
    assert.throws(() => readPackage({ name: 'host', dependencies: { a: 1 } }), /malformed entry "a"/);
});

test('SNPM-12 the entry file exports the hooks object pnpm looks for', async () => {
    process.env['SECURE_PNPM_ROOT'] = TOOL_DIR;
    const entry: unknown = await import(pathToFileURL(HOOK_FILE).href);
    assert.ok(typeof entry === 'object' && entry !== null && 'hooks' in entry);
    assert.equal(entry.hooks, hooks);
    assert.equal(typeof hooks.readPackage, 'function');
    assert.deepEqual(Object.keys(hooks), ['readPackage']);
});
