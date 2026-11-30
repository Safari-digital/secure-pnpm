import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';

import {
    declaredNames, importerPaths, inspectLockfile, inspectManifest, inspectTargets, lockedPackages, splitTarget, withoutDependencies,
} from '../src/core/lockfile.ts';
import type { LockfileContext } from '../src/core/lockfile.ts';
import type { MaliciousIndex, Policy, Violation } from '../src/core/types.ts';
import { parseYaml, YamlError } from '../src/core/yaml.ts';

type Rec = Record<string, unknown>;

const FIXTURES = join(import.meta.dirname, 'fixtures');
const NONE: MaliciousIndex = new Map();
const NO_CONTEXT: LockfileContext = { overrides: undefined, patchedDependencies: undefined };
const YARN_TARBALL = 'https://registry.yarnpkg.com/is-number/-/is-number-7.0.0.tgz';
const INTEGRITY = 'sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==';
const SHA = '98e8ff1da1a89f93d1397a24d7413ed15421c139';

function policy(change: Partial<Policy> = {}): Policy {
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
            source: 'https://lists.example.com/manifest.json',
            maxBytes: 1024,
            minEntries: 1,
            maxDropRatio: 0.1,
            refreshMinutes: 360,
            maxStaleMinutes: 10080,
        },
        logRetentionDays: 90,
        ...change,
    };
}

const STRICT = policy();

function text(name: string, file: string): string {
    return readFileSync(join(FIXTURES, name, file), 'utf8');
}

function lock(name: string): unknown[] {
    return parseYaml(text(name, 'pnpm-lock.yaml'));
}

function manifest(name: string): unknown {
    return JSON.parse(text(name, 'package.json'));
}

// Overrides and patches declared in the fixture's pnpm-workspace.yaml.
function context(name: string): LockfileContext {
    const workspace = rec(parseYaml(text(name, 'pnpm-workspace.yaml'))[0]);
    return { overrides: workspace['overrides'], patchedDependencies: workspace['patchedDependencies'] };
}

function rec(value: unknown): Rec {
    assert.ok(typeof value === 'object' && value !== null && !Array.isArray(value), 'expected a mapping');
    return value as Rec;
}

function at(value: unknown, ...path: string[]): Rec {
    let current = rec(value);
    for (const key of path) {
        current = rec(current[key]);
    }
    return current;
}

function rules(violations: Violation[]): string[] {
    return [...new Set(violations.map((violation) => violation.rule))].sort();
}

function inspect(name: string, change: Partial<Policy> = {}): Violation[] {
    return inspectLockfile(policy(change), NONE, lock(name), context(name));
}

// The `small` lockfile, parsed afresh, for in-memory tampering.
function small(): { docs: unknown[]; doc: Rec } {
    const docs = lock('small');
    return { docs, doc: rec(docs[0]) };
}

function check(docs: unknown[]): string[] {
    return rules(inspectLockfile(STRICT, NONE, docs, NO_CONTEXT));
}

for (const name of ['small', 'workspace', 'alias', 'env-document', 'nuxt', 'overrides', 'pnpmfile', 'scoped-registry', 'include-tarball-url']) {
    test(`SNPM-11 accepts the genuine "${name}" lockfile`, () => {
        assert.deepEqual(inspect(name), []);
    });
}

test('SNPM-11 critical: refuses a direct dependency re-keyed to a foreign URL', () => {
    const found = inspect('tamper-direct-rekeyed-to-url');
    assert.deepEqual(rules(found), ['foreign-tarball', 'specifier-mismatch']);
    assert.ok(found.every((violation) => violation.subject.startsWith('is-number@')));
});

test('SNPM-11 critical: the re-keyed entry is refused even when its host is an approved registry', () => {
    const found = inspect('tamper-direct-rekeyed-to-url', {
        registries: ['https://registry.npmjs.org/', 'https://registry.yarnpkg.com/'],
    });
    assert.deepEqual(rules(found), ['specifier-mismatch']);
    assert.match(found[0]?.message ?? '', /declared as "7\.0\.0" but locked to "https:\/\/registry\.yarnpkg\.com/);
});

test('SNPM-11 critical: a registry range re-keyed to an allowed git repository is refused', () => {
    const docs = lock('git');
    at(docs[0], 'importers', '.', 'dependencies', 'is-number')['specifier'] = '7.0.0';
    const found = inspectLockfile(policy({ allowedGitSources: ['github.com/jonschlinkert/is-number'] }), NONE, docs, NO_CONTEXT);
    assert.deepEqual(rules(found), ['specifier-mismatch']);
});

test('SNPM-11 refuses a registry entry carrying a foreign tarball', () => {
    assert.deepEqual(rules(inspect('tamper-registry-entry-foreign-tarball')), ['foreign-tarball']);
});

test('SNPM-11 refuses a registry entry whose tarball belongs to another package', () => {
    const { docs, doc } = small();
    at(doc, 'packages', 'is-odd@3.0.1', 'resolution')['tarball'] = 'https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz';
    assert.deepEqual(check(docs), ['tarball-mismatch']);
});

test('SNPM-11 refuses an exotic sub-dependency', () => {
    const found = inspect('tamper-exotic-subdep');
    assert.deepEqual(rules(found), ['foreign-tarball']);
    assert.equal(found[0]?.subject, `is-number@${YARN_TARBALL}`);
});

test('SNPM-11 refuses a git dependency when no git source is allowed', () => {
    assert.deepEqual(rules(inspect('git')), ['exotic-source', 'foreign-tarball']);
});

test('SNPM-11 accepts a git dependency from an allowed repository', () => {
    assert.deepEqual(inspect('git', { allowedGitSources: ['github.com/jonschlinkert/is-number'] }), []);
    assert.deepEqual(inspect('git', { allowedGitSources: ['github.com/jonschlinkert/*'] }), []);
    assert.deepEqual(rules(inspect('git', { allowedGitSources: ['github.com/jonschlinkert/is-odd'] })), ['exotic-source', 'foreign-tarball']);
});

test('SNPM-11 refuses a git dependency locked to another repository than the one declared', () => {
    const docs = lock('git');
    at(docs[0], 'importers', '.', 'dependencies', 'is-number')['specifier'] = `github:acme/safe#${SHA}`;
    const found = inspectLockfile(policy({ allowedGitSources: ['github.com/jonschlinkert/*', 'github.com/acme/*'] }), NONE, docs, NO_CONTEXT);
    assert.deepEqual(rules(found), ['specifier-mismatch']);
});

test('SNPM-11 refuses a remote tarball dependency, even from an approved registry host', () => {
    assert.deepEqual(rules(inspect('tarball')), ['exotic-source', 'foreign-tarball']);
    const approved = inspect('tarball', { registries: ['https://registry.npmjs.org/', 'https://registry.yarnpkg.com/'] });
    assert.deepEqual(rules(approved), ['exotic-source']);
});

test('SNPM-11 refuses file: dependencies', () => {
    const found = inspect('file');
    assert.deepEqual(rules(found), ['exotic-source', 'foreign-tarball']);
    assert.ok(found.some((violation) => violation.subject === 'local-dir-pkg@file:./localdir'));
    assert.ok(found.some((violation) => violation.subject === 'local-git-pkg@file:local-tar-pkg-0.1.0.tgz'));
    // link: is a plain symbolic link to a project directory.
    assert.ok(!found.some((violation) => violation.subject.startsWith('linked@')));
});

test('SNPM-11 refuses config dependencies', () => {
    const found = inspect('config-dependencies');
    assert.ok(rules(found).includes('config-dependency'));
    // Their packages do not belong in the package manager document either.
    assert.ok(found.some((violation) => violation.rule === 'lockfile-shape' && violation.subject === 'is-odd@3.0.1'));
});

test('SNPM-11 refuses config dependencies declared in the normal document', () => {
    const { docs, doc } = small();
    at(doc, 'importers', '.')['configDependencies'] = { 'is-odd': { specifier: '3.0.1', version: '3.0.1' } };
    assert.deepEqual(check(docs), ['config-dependency']);
});

test('SNPM-11 refuses the v13 lockfile format', () => {
    // The file itself is outside the supported YAML subset: reading it fails closed.
    assert.throws(() => lock('format-v13'), YamlError);
    const found = inspectLockfile(STRICT, NONE, [{ lockfileVersion: '13.0', settings: {}, projects: {}, packages: {} }], NO_CONTEXT);
    assert.deepEqual(rules(found), ['lockfile-version']);
});

test('SNPM-11 refuses any lockfile version other than the string 9.0', () => {
    for (const version of ['9.1', '6.0', 9, 9.0, null, undefined]) {
        const { docs, doc } = small();
        doc['lockfileVersion'] = version;
        assert.deepEqual(check(docs), ['lockfile-version'], String(version));
    }
});

// The prefix is an opaque name bound to a URL by configuration only: the lockfile alone cannot prove the origin.
test('SNPM-11 refuses packages locked through a named registry prefix', () => {
    const found = inspect('scoped-registry-prefix');
    assert.deepEqual(rules(found), ['registry-prefix', 'specifier-mismatch']);
    assert.ok(found.some((violation) => violation.subject === '@sindresorhus/is@mirror:4.6.0'));
});

test('SNPM-11 refuses overrides that the workspace does not declare', () => {
    const found = inspectLockfile(STRICT, NONE, lock('overrides'), NO_CONTEXT);
    assert.deepEqual(rules(found), ['unexpected-override', 'unexpected-patch']);
    const patchesOnly = { overrides: undefined, patchedDependencies: context('overrides').patchedDependencies };
    assert.deepEqual(rules(inspectLockfile(STRICT, NONE, lock('overrides'), patchesOnly)), ['unexpected-override']);
});

test('SNPM-11 refuses an override whose value differs from the declared one', () => {
    const declared = { overrides: { 'is-number': '6.0.0' }, patchedDependencies: context('overrides').patchedDependencies };
    assert.deepEqual(rules(inspectLockfile(STRICT, NONE, lock('overrides'), declared)), ['unexpected-override']);
});

test('SNPM-11 refuses a patch that the workspace does not declare', () => {
    const declared = { overrides: context('overrides').overrides, patchedDependencies: { 'is-odd@3.0.1': 'patches/x.patch' } };
    assert.deepEqual(rules(inspectLockfile(STRICT, NONE, lock('overrides'), declared)), ['unexpected-patch']);
});

test('SNPM-11 tolerates declared overrides that a stale lockfile does not hold yet', () => {
    const declared = { overrides: { 'is-number': '7.0.0' }, patchedDependencies: { 'left-pad@1.3.0': 'patches/left-pad.patch' } };
    assert.deepEqual(inspectLockfile(STRICT, NONE, lock('small'), declared), []);
});

test('SNPM-11 finds a malicious package inside a large lockfile', () => {
    const listed: MaliciousIndex = new Map<string, readonly string[] | null>([['picomatch', null], ['@vue/shared', ['0.0.1']]]);
    const found = inspectLockfile(STRICT, listed, lock('nuxt'), NO_CONTEXT);
    assert.deepEqual(rules(found), ['malicious-package']);
    assert.ok(found.length >= 1);
    assert.ok(found.every((violation) => violation.subject.startsWith('picomatch@')));
});

test('SNPM-11 finds a malicious version of a direct dependency', () => {
    const listed: MaliciousIndex = new Map<string, readonly string[] | null>([['is-odd', ['3.0.1']]]);
    const found = inspectLockfile(STRICT, listed, lock('small'), NO_CONTEXT);
    assert.deepEqual(rules(found), ['malicious-package']);
    const other: MaliciousIndex = new Map<string, readonly string[] | null>([['is-odd', ['3.0.2']]]);
    assert.deepEqual(inspectLockfile(STRICT, other, lock('small'), NO_CONTEXT), []);
});

test('SNPM-11 a malicious name hidden behind a URL key is found whatever version it claims', () => {
    const listed: MaliciousIndex = new Map<string, readonly string[] | null>([['is-number', ['6.6.6']]]);
    const found = inspectLockfile(STRICT, listed, lock('tamper-exotic-subdep'), NO_CONTEXT);
    assert.ok(rules(found).includes('malicious-package'));
});

test('SNPM-11 finds a blocked package inside a large lockfile', () => {
    const blocking = policy({ blockedPackages: [{ pattern: '@vue/.*', reason: 'not approved here' }] });
    const found = inspectLockfile(blocking, NONE, lock('nuxt'), NO_CONTEXT);
    assert.deepEqual(rules(found), ['blocked-package']);
    assert.ok(found.length > 1);
    assert.ok(found.every((violation) => violation.subject.startsWith('@vue/')));
});

test('SNPM-11 a blocked transitive package can be waived, a direct one cannot', () => {
    const blocking = { blockedPackages: [{ pattern: 'is-number|left-pad', reason: 'no' }], blockedPackagesExclude: ['is-number', 'left-pad'] };
    const found = inspect('small', blocking);
    assert.deepEqual(rules(found), ['blocked-package']);
    assert.ok(found.every((violation) => violation.subject.startsWith('left-pad')));
});

test('SNPM-23 the whole lockfile pass on a 556-package lockfile takes less than 2 seconds', () => {
    const source = text('nuxt', 'pnpm-lock.yaml');
    const started = performance.now();
    const docs = parseYaml(source);
    const found = inspectLockfile(STRICT, NONE, docs, NO_CONTEXT);
    const elapsed = performance.now() - started;
    assert.deepEqual(found, []);
    assert.equal(Object.keys(at(docs[0], 'packages')).length, 556);
    assert.ok(elapsed < 2000, `took ${elapsed.toFixed(0)} ms`);
});

test('SNPM-11 refuses an empty or over-long document stream', () => {
    assert.deepEqual(check([]), ['lockfile-shape']);
    assert.deepEqual(check([small().doc, small().doc, small().doc]), ['lockfile-shape']);
    assert.deepEqual(check(['text']), ['lockfile-shape']);
});

test('SNPM-11 refuses unknown top-level keys and settings', () => {
    for (const key of ['packageExtensionsChecksum', 'projects', 'onlyBuiltDependencies']) {
        const { docs, doc } = small();
        doc[key] = 'x';
        assert.deepEqual(check(docs), ['lockfile-shape'], key);
    }
    const { docs, doc } = small();
    at(doc, 'settings')['trustLockfile'] = true;
    assert.deepEqual(check(docs), ['lockfile-shape']);
    at(doc, 'settings')['trustLockfile'] = undefined;
    delete at(doc, 'settings')['trustLockfile'];
    at(doc, 'settings')['autoInstallPeers'] = 'yes';
    assert.deepEqual(check(docs), ['lockfile-shape']);
});

test('SNPM-11 accepts the documented optional sections when well-formed', () => {
    const { docs, doc } = small();
    doc['catalogs'] = { default: { 'is-odd': { specifier: '^3.0.1', version: '3.0.1' } } };
    doc['time'] = { 'is-odd@3.0.1': '2018-05-31T00:00:00.000Z' };
    doc['ignoredOptionalDependencies'] = ['fsevents'];
    doc['pnpmfileChecksum'] = 'sha256-serXuE8SlsjWslW68TyBv0qJb4m+/Cdu96TWy6fssSY=';
    assert.deepEqual(check(docs), []);
});

test('SNPM-11 refuses an exotic catalog entry and a malformed checksum', () => {
    const { docs, doc } = small();
    doc['catalogs'] = { default: { 'is-odd': { specifier: 'github:acme/is-odd', version: '3.0.1' } } };
    assert.deepEqual(check(docs), ['exotic-source']);
    delete doc['catalogs'];
    doc['pnpmfileChecksum'] = 'md5-abc';
    assert.deepEqual(check(docs), ['lockfile-shape']);
});

test('SNPM-11 refuses an importer reference that has no packages entry', () => {
    const { docs, doc } = small();
    at(doc, 'importers', '.', 'dependencies', 'is-odd')['version'] = YARN_TARBALL;
    assert.deepEqual(check(docs), ['lockfile-shape']);
    at(doc, 'importers', '.', 'dependencies', 'is-odd')['version'] = '9.9.9';
    assert.deepEqual(check(docs), ['lockfile-shape']);
});

test('SNPM-11 refuses malformed importers', () => {
    const cases: [string, (importers: Rec) => void][] = [
        ['outside path', (importers) => { importers['../other'] = { dependencies: {} }; }],
        ['absolute path', (importers) => { importers['/etc'] = {}; }],
        ['unknown section', (importers) => { rec(importers['.'])['dependenciesMeta'] = {}; }],
        ['pin in the normal document', (importers) => { rec(importers['.'])['packageManagerDependencies'] = {}; }],
        ['extra field', (importers) => { at(importers, '.', 'dependencies', 'is-odd')['resolved'] = 'x'; }],
        ['numeric version', (importers) => { at(importers, '.', 'dependencies', 'is-odd')['version'] = 3; }],
        ['invalid name', (importers) => { at(importers, '.', 'dependencies')['../x'] = { specifier: '1.0.0', version: '1.0.0' }; }],
        ['not a mapping', (importers) => { importers['.'] = []; }],
    ];
    for (const [label, tamper] of cases) {
        const { docs, doc } = small();
        tamper(at(doc, 'importers'));
        assert.deepEqual(check(docs), ['lockfile-shape'], label);
    }
    const { docs, doc } = small();
    delete doc['importers'];
    assert.deepEqual(check(docs), ['lockfile-shape']);
});

test('SNPM-11 refuses malformed packages entries', () => {
    const cases: [string, (packages: Rec) => void, string[]][] = [
        ['no resolution', (packages) => { delete rec(packages['is-odd@3.0.1'])['resolution']; }, ['lockfile-shape']],
        ['unknown field', (packages) => { rec(packages['is-odd@3.0.1'])['requiresBuild'] = true; }, ['lockfile-shape']],
        ['key without version', (packages) => { packages['is-odd'] = packages['is-odd@3.0.1']; }, ['lockfile-shape']],
        ['invalid name', (packages) => { packages['../x@1.0.0'] = packages['is-odd@3.0.1']; }, ['lockfile-shape']],
        ['other version field', (packages) => { rec(packages['is-odd@3.0.1'])['version'] = '3.0.2'; }, ['lockfile-shape']],
        ['empty resolution', (packages) => { rec(packages['is-odd@3.0.1'])['resolution'] = {}; }, ['lockfile-shape', 'unknown-resolution']],
        ['unknown resolution key', (packages) => { at(packages, 'is-odd@3.0.1', 'resolution')['path'] = 'x'; }, ['unknown-resolution']],
        [
            'registry key resolved from an allowed-looking directory',
            (packages) => { rec(packages['is-odd@3.0.1'])['resolution'] = { type: 'directory', directory: 'vendor/is-odd' }; },
            ['lockfile-shape'],
        ],
        [
            'range as version',
            (packages) => { packages['is-even@^1.0.0'] = { resolution: { integrity: INTEGRITY } }; },
            ['lockfile-shape'],
        ],
        [
            'URL key that is not its own tarball',
            (packages) => { packages[`is-even@${YARN_TARBALL}`] = { resolution: { integrity: INTEGRITY, tarball: 'https://registry.npmjs.org/is-even/-/is-even-1.0.0.tgz' }, version: '1.0.0' }; },
            ['lockfile-shape'],
        ],
    ];
    for (const [label, tamper, expected] of cases) {
        const { docs, doc } = small();
        tamper(at(doc, 'packages'));
        assert.deepEqual(check(docs), expected, label);
    }
});

test('SNPM-11 a registry key resolved from an allowed git repository is still refused', () => {
    const { docs, doc } = small();
    rec(at(doc, 'packages')['is-odd@3.0.1'])['resolution'] = { type: 'git', repo: 'https://github.com/acme/is-odd.git', commit: SHA };
    const found = inspectLockfile(policy({ allowedGitSources: ['github.com/acme/*'] }), NONE, docs, NO_CONTEXT);
    assert.deepEqual(rules(found), ['lockfile-shape']);
});

test('SNPM-11 refuses malformed snapshots', () => {
    const cases: [string, (snapshots: Rec) => void][] = [
        ['no packages entry', (snapshots) => { snapshots['ghost@1.0.0'] = {}; }],
        ['dangling dependency', (snapshots) => { at(snapshots, 'is-odd@3.0.1', 'dependencies')['is-number'] = '9.9.9'; }],
        ['dangling URL dependency', (snapshots) => { at(snapshots, 'is-odd@3.0.1', 'dependencies')['is-number'] = YARN_TARBALL; }],
        ['unknown field', (snapshots) => { rec(snapshots['is-odd@3.0.1'])['scripts'] = {}; }],
        ['ill-typed flag', (snapshots) => { rec(snapshots['is-odd@3.0.1'])['optional'] = 'true'; }],
        ['not a mapping', (snapshots) => { snapshots['is-odd@3.0.1'] = null; }],
    ];
    for (const [label, tamper] of cases) {
        const { docs, doc } = small();
        tamper(at(doc, 'snapshots'));
        assert.deepEqual(check(docs), ['lockfile-shape'], label);
    }
});

test('SNPM-11 the package manager document may only lock pnpm from the registry', () => {
    const cases: [string, (env: Rec) => void, string[]][] = [
        ['other tool', (env) => { at(env, 'importers', '.', 'packageManagerDependencies')['yarn'] = { specifier: '1.0.0', version: '1.0.0' }; }, ['lockfile-shape']],
        ['range', (env) => { at(env, 'importers', '.', 'packageManagerDependencies', 'pnpm')['specifier'] = '^12.0.0'; }, ['lockfile-shape']],
        ['foreign package', (env) => { at(env, 'packages')['is-odd@3.0.1'] = { resolution: { integrity: INTEGRITY } }; }, ['lockfile-shape']],
        ['other version', (env) => { at(env, 'packages')['pnpm@12.0.0'] = { resolution: { integrity: INTEGRITY } }; }, ['lockfile-shape']],
        [
            'tarball',
            (env) => { at(env, 'packages', 'pnpm@12.23.0', 'resolution')['tarball'] = 'https://registry.npmjs.org/pnpm/-/pnpm-12.23.0.tgz'; },
            ['lockfile-shape'],
        ],
        [
            'foreign tarball',
            (env) => { at(env, 'packages', 'pnpm@12.23.0', 'resolution')['tarball'] = 'https://evil.example.com/pnpm/-/pnpm-12.23.0.tgz'; },
            ['foreign-tarball', 'lockfile-shape'],
        ],
        ['settings', (env) => { env['settings'] = { autoInstallPeers: true }; }, ['lockfile-shape']],
        ['second importer', (env) => { at(env, 'importers')['packages/a'] = {}; }, ['lockfile-shape']],
        ['dependencies', (env) => { at(env, 'importers', '.')['dependencies'] = {}; }, ['lockfile-shape']],
        ['old version', (env) => { env['lockfileVersion'] = '6.0'; }, ['lockfile-version']],
    ];
    for (const [label, tamper, expected] of cases) {
        const docs = lock('env-document');
        tamper(rec(docs[0]));
        assert.deepEqual(check(docs), expected, label);
    }
});

test('SNPM-11 a malicious name is found in the package manager document too', () => {
    const listed: MaliciousIndex = new Map<string, readonly string[] | null>([['@pnpm/exe.linux-x64', null]]);
    assert.deepEqual(rules(inspectLockfile(STRICT, listed, lock('env-document'), NO_CONTEXT)), ['malicious-package']);
});

test('SNPM-11 alias entries must lock the aliased package', () => {
    const docs = lock('alias');
    at(docs[0], 'importers', '.', 'dependencies', 'num')['version'] = 'is-odd@3.0.1';
    assert.deepEqual(check(docs), ['specifier-mismatch']);
    const listed: MaliciousIndex = new Map<string, readonly string[] | null>([['is-number', ['7.0.0']]]);
    const found = inspectLockfile(STRICT, listed, lock('alias'), NO_CONTEXT);
    assert.deepEqual(rules(found), ['malicious-package']);
    assert.ok(found.some((violation) => /alias num/.test(violation.message)));
});

test('SNPM-11 link: is only accepted for registry and workspace specifiers', () => {
    const docs = lock('workspace');
    at(docs[0], 'importers', 'packages/b', 'dependencies', 'is-odd')['version'] = 'link:../a';
    assert.deepEqual(check(docs), []);
    at(docs[0], 'importers', 'packages/b', 'dependencies', 'is-odd')['specifier'] = 'npm:is-number@7.0.0';
    assert.deepEqual(check(docs), ['specifier-mismatch']);
});

test('SNPM-13 importerPaths lists the importers of the normal document', () => {
    assert.deepEqual(importerPaths(lock('workspace')), ['.', 'packages/a', 'packages/b']);
    assert.deepEqual(importerPaths(lock('env-document')), ['.']);
    assert.deepEqual(importerPaths([]), []);
    assert.deepEqual(importerPaths([{ importers: [] }]), []);
});

test('SNPM-17 splitTarget separates the name from the specifier', () => {
    const table: [string, string, string | null][] = [
        ['left-pad', 'left-pad', null],
        ['left-pad@1.3.0', 'left-pad', '1.3.0'],
        ['left-pad@latest', 'left-pad', 'latest'],
        ['@scope/n', '@scope/n', null],
        ['@scope/n@^1', '@scope/n', '^1'],
        ['a@npm:b@1', 'a', 'npm:b@1'],
        ['npm:b@1', 'b', 'npm:b@1'],
        ['npm:@scope/b@1', '@scope/b', 'npm:@scope/b@1'],
        ['github:o/r', '', 'github:o/r'],
        ['o/r', '', 'o/r'],
        ['https://host/x.tgz', '', 'https://host/x.tgz'],
        ['git+ssh://git@host/o/r.git', '', 'git+ssh://git@host/o/r.git'],
        ['a@github:o/r#ref', 'a', 'github:o/r#ref'],
        ['a@https://user@host/x.tgz', 'a', 'https://user@host/x.tgz'],
        ['./local', '', './local'],
        ['../local', '', '../local'],
        ['left-pad@', 'left-pad', ''],
        ['', '', ''],
    ];
    for (const [target, name, specifier] of table) {
        assert.deepEqual(splitTarget(target), { name, specifier }, target);
    }
});

test('SNPM-17 inspectTargets judges command line targets', () => {
    const none: string[] = [];
    assert.deepEqual(inspectTargets(STRICT, NONE, ['left-pad', 'left-pad@1.3.0', '@scope/n@^1', 'a@npm:b@1', 'npm:b@1']), []);
    for (const target of ['github:o/r', 'o/r', 'https://host/x.tgz', 'a@github:o/r#ref', './local', 'a@file:../x', 'left-pad@', '']) {
        assert.deepEqual(rules(inspectTargets(STRICT, NONE, [target])), ['exotic-source'], target);
    }
    const allowing = policy({ allowedGitSources: ['github.com/o/r'] });
    assert.deepEqual(inspectTargets(allowing, NONE, ['github:o/r', 'o/r', 'a@github:o/r#ref']), []);
    assert.deepEqual(rules(inspectTargets(allowing, NONE, ['./local', 'github:o/other'])), ['exotic-source']);
    assert.deepEqual(inspectTargets(STRICT, NONE, none), []);
});

test('SNPM-17 inspectTargets finds malicious and blocked targets, alias targets included', () => {
    const listed: MaliciousIndex = new Map<string, readonly string[] | null>([['evil', null], ['partly', ['1.0.1']]]);
    assert.deepEqual(rules(inspectTargets(STRICT, listed, ['evil'])), ['malicious-package']);
    assert.deepEqual(rules(inspectTargets(STRICT, listed, ['safe@npm:evil@1.0.0'])), ['malicious-package']);
    assert.deepEqual(rules(inspectTargets(STRICT, listed, ['npm:evil'])), ['malicious-package']);
    assert.deepEqual(rules(inspectTargets(STRICT, listed, ['partly@1.0.1'])), ['malicious-package']);
    assert.deepEqual(inspectTargets(STRICT, listed, ['partly@1.0.2']), []);
    const blocking = policy({ blockedPackages: [{ pattern: 'left-pad', reason: 'no' }], blockedPackagesExclude: ['left-pad'] });
    assert.deepEqual(rules(inspectTargets(blocking, NONE, ['left-pad@1.3.0'])), ['blocked-package']);
});

test('SNPM-12 inspectManifest judges every dependency group', () => {
    for (const group of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
        const found = inspectManifest(STRICT, NONE, { name: 'x', [group]: { ok: '^1.0.0', bad: 'github:acme/bad' } }, 'packages/a');
        assert.deepEqual(rules(found), ['exotic-source'], group);
        assert.equal(found.length, 1, group);
        assert.equal(found[0]?.subject, 'bad@github:acme/bad', group);
        assert.match(found[0]?.message ?? '', new RegExp(`${group} of packages/a`), group);
    }
    const listed: MaliciousIndex = new Map<string, readonly string[] | null>([['evil', null]]);
    for (const group of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
        assert.deepEqual(rules(inspectManifest(STRICT, listed, { [group]: { evil: '1.0.0' } }, '.')), ['malicious-package'], group);
        assert.deepEqual(rules(inspectManifest(STRICT, listed, { [group]: { fine: 'npm:evil@1.0.0' } }, '.')), ['malicious-package'], group);
    }
    // Other groups are not installed by the package manager.
    assert.deepEqual(inspectManifest(STRICT, listed, { bundledDependencies: ['evil'], scripts: { evil: 'x' } }, '.'), []);
});

test('SNPM-12 inspectManifest accepts the genuine fixture manifests and refuses the exotic ones', () => {
    for (const name of ['small', 'workspace', 'alias', 'env-document', 'nuxt', 'overrides']) {
        assert.deepEqual(inspectManifest(STRICT, NONE, manifest(name), '.'), [], name);
    }
    assert.deepEqual(rules(inspectManifest(STRICT, NONE, manifest('git'), '.')), ['exotic-source']);
    assert.deepEqual(rules(inspectManifest(STRICT, NONE, manifest('tarball'), '.')), ['exotic-source']);
    const files = inspectManifest(STRICT, NONE, manifest('file'), '.');
    assert.deepEqual(files.map((violation) => violation.subject).sort(), ['local-dir-pkg@file:./localdir', 'local-tar@file:./local-tar-pkg-0.1.0.tgz']);
    const allowing = policy({ allowedGitSources: ['github.com/jonschlinkert/is-number'] });
    assert.deepEqual(inspectManifest(allowing, NONE, manifest('git'), '.'), []);
    assert.deepEqual(inspectManifest(STRICT, NONE, { dependencies: { a: 'workspace:*', b: 'catalog:', c: 'link:../c' } }, 'packages/b'), []);
});

test('SNPM-12 inspectManifest refuses a pnpm field and malformed manifests', () => {
    assert.deepEqual(rules(inspectManifest(STRICT, NONE, { name: 'x', pnpm: {} }, '.')), ['manifest-pnpm-field']);
    assert.deepEqual(rules(inspectManifest(STRICT, NONE, { pnpm: { overrides: { a: 'github:acme/a' } } }, '.')), ['manifest-pnpm-field']);
    for (const bad of [null, [], 'text', 3, { dependencies: [] }, { dependencies: { a: 1 } }, { devDependencies: 'x' }, { dependencies: { '../x': '1.0.0' } }]) {
        assert.deepEqual(rules(inspectManifest(STRICT, NONE, bad, '.')), ['manifest-shape'], JSON.stringify(bad));
    }
    assert.deepEqual(inspectManifest(STRICT, NONE, {}, '.'), []);
});

test('SNPM-11 a link: that leaves the workspace is refused in manifests, importers and snapshots', () => {
    const manifests: [string, string, boolean][] = [
        ['link:../../outside-pkg', '.', true], ['link:/opt/attacker', '.', true], ['link:../x', '.', true],
        ['link:../../../../tmp/x', 'packages/b', true], ['link:../a', 'packages/b', false], ['link:localdir', '.', false],
    ];
    for (const [specifier, importer, escapes] of manifests) {
        const found = inspectManifest(STRICT, NONE, { dependencies: { evil: specifier } }, importer);
        assert.deepEqual(rules(found), escapes ? ['exotic-source'] : [], `${specifier} from ${importer}`);
    }
    const entry = (importer: string, specifier: string, version: string): string[] => {
        const docs = lock('workspace');
        at(docs[0], 'importers', importer, importer === '.' ? 'devDependencies' : 'dependencies')['evil'] = { specifier, version };
        return check(docs);
    };
    assert.deepEqual(entry('.', 'link:../../outside', 'link:../../outside'), ['exotic-source']);
    assert.deepEqual(entry('.', 'workspace:*', 'link:../outside'), ['exotic-source']);
    assert.deepEqual(entry('.', '^1.0.0', 'link:../outside'), ['exotic-source']);
    assert.deepEqual(entry('packages/b', 'workspace:*', 'link:../../../outside'), ['exotic-source']);
    // pnpm normalises an absolute link specifier into a relative version: both fields are judged.
    assert.deepEqual(entry('packages/b', 'link:/abs/outside', 'link:../a'), ['exotic-source']);
    assert.deepEqual(entry('packages/b', 'link:../a', 'link:../a'), []);
    assert.deepEqual(entry('.', 'workspace:*', 'link:packages/a'), []);

    const docs = lock('workspace');
    at(docs[0], 'snapshots', 'is-odd@3.0.1', 'dependencies')['foo'] = 'link:../../x';
    assert.deepEqual(check(docs), ['exotic-source']);
    at(docs[0], 'snapshots', 'is-odd@3.0.1', 'dependencies')['foo'] = 'link:packages/a';
    assert.deepEqual(check(docs), []);
});

test('SNPM-11 a packages key must match the source its resolution names', () => {
    const allowing = policy({ allowedGitSources: ['github.com/a/b', 'github.com/a/c'] });
    const tamper = (key: string, entry: Rec, base = allowing): string[] => {
        const { docs, doc } = small();
        at(doc, 'packages')[key] = entry;
        at(doc, 'snapshots')[key] = {};
        return rules(inspectLockfile(base, NONE, docs, NO_CONTEXT));
    };
    const git = { type: 'git', repo: 'https://github.com/a/b.git', commit: SHA };
    // A registry key may carry nothing but a registry resolution, even from an allowed repository.
    assert.deepEqual(tamper('extra@1.0.0', { resolution: { integrity: INTEGRITY, ...git } }), ['lockfile-shape']);
    assert.deepEqual(tamper('extra@1.0.0', { resolution: { integrity: INTEGRITY, gitHosted: true, tarball: `https://codeload.github.com/a/b/tar.gz/${SHA}` } }).includes('lockfile-shape'), true);
    assert.deepEqual(tamper('extra@1.0.0', { resolution: { integrity: INTEGRITY, type: 'directory', directory: 'vendor/x' } }), ['lockfile-shape']);
    // A git or directory entry is keyed by its own repository, commit and directory.
    assert.deepEqual(tamper(`extra@https://github.com/a/b.git#${SHA}`, { resolution: git, version: '1.0.0' }), []);
    assert.deepEqual(tamper(`extra@https://github.com/a/c.git#${SHA}`, { resolution: git, version: '1.0.0' }), ['lockfile-shape']);
    assert.deepEqual(tamper(`extra@https://github.com/a/b.git#${'0'.repeat(40)}`, { resolution: git, version: '1.0.0' }), ['lockfile-shape']);
    assert.deepEqual(tamper('extra@file:vendor/x', { resolution: { type: 'directory', directory: 'vendor/x' } }), []);
    assert.deepEqual(tamper('extra@file:vendor/y', { resolution: { type: 'directory', directory: 'vendor/x' } }), ['lockfile-shape']);
});

test('SNPM-11 patch hashes and the time section must be well-formed', () => {
    const patched = (hash: unknown): string[] => {
        const { docs, doc } = small();
        doc['patchedDependencies'] = { 'is-odd@3.0.1': hash };
        return rules(inspectLockfile(STRICT, NONE, docs, { overrides: undefined, patchedDependencies: { 'is-odd@3.0.1': 'patches/is-odd.patch' } }));
    };
    assert.deepEqual(patched('a'.repeat(64)), []);
    for (const hash of ['A'.repeat(64), 'a'.repeat(63), 'sha256-xyz', 7, null, { hash: 'x' }]) {
        assert.deepEqual(patched(hash), ['lockfile-shape'], JSON.stringify(hash));
    }
    const timed = (time: unknown): string[] => {
        const { docs, doc } = small();
        doc['time'] = time;
        return check(docs);
    };
    assert.deepEqual(timed({ 'is-odd@3.0.1': '2020-01-01T00:00:00.000Z' }), []);
    for (const time of [{ 'is-odd@3.0.1': 7 }, { 'is-odd@3.0.1': null }, ['2020'], 'now']) {
        assert.deepEqual(timed(time), ['lockfile-shape'], JSON.stringify(time));
    }
});

test('SNPM-11 a command that resolves again may drop a blocked or malicious entry no manifest reaches', () => {
    const blocking = policy({ blockedPackages: [{ pattern: 'is-number', reason: 'house rule' }] });
    const listed: MaliciousIndex = new Map<string, readonly string[] | null>([['is-odd', null]]);
    const all = new Map([['.', new Set(['is-odd', 'left-pad', 'micromatch'])]]);
    const pass = (base: Policy, index: MaliciousIndex, declared?: Map<string, Set<string>>): Violation[] => inspectLockfile(
        base, index, lock('small'), declared === undefined ? NO_CONTEXT : { ...NO_CONTEXT, declared },
    );
    // Without the list of declared names (frozen installs, run, check) nothing is tolerated.
    assert.deepEqual(rules(pass(blocking, NONE)), ['blocked-package']);
    assert.deepEqual(rules(pass(STRICT, listed)), ['malicious-package']);
    // Still reached by a manifest: refused.
    assert.deepEqual(rules(pass(blocking, NONE, all)), ['blocked-package']);
    assert.deepEqual(rules(pass(STRICT, listed, all)), ['malicious-package']);
    // is-number@6.0.0 hangs off is-odd, is-number@7.0.0 off micromatch: both parents must go.
    assert.deepEqual(pass(blocking, NONE, new Map([['.', new Set(['left-pad', 'micromatch'])]])).map((item) => item.subject), ['is-number@7.0.0']);
    assert.deepEqual(pass(blocking, NONE, new Map([['.', new Set(['left-pad'])]])), []);
    assert.deepEqual(pass(STRICT, listed, new Map([['.', new Set(['left-pad', 'micromatch'])]])), []);
    // Only the name rules are tolerated: a tampered entry stays refused.
    const { docs, doc } = small();
    at(doc, 'packages', 'is-odd@3.0.1', 'resolution')['tarball'] = 'https://evil.example/is-odd-3.0.1.tgz';
    const found = inspectLockfile(STRICT, listed, docs, { ...NO_CONTEXT, declared: new Map([['.', new Set(['left-pad'])]]) });
    assert.deepEqual(rules(found), ['foreign-tarball', 'tarball-mismatch']);
});

test('SNPM-11 declaredNames, withoutDependencies and lockedPackages', () => {
    const manifest = { dependencies: { a: '1', b: '2' }, devDependencies: { c: '3' }, peerDependencies: { d: '4' }, scripts: { e: 'x' } };
    assert.deepEqual([...declaredNames(manifest)].sort(), ['a', 'b', 'c', 'd']);
    assert.deepEqual([...declaredNames(null)], []);
    const pruned = withoutDependencies(manifest, ['a', 'c', 'e']);
    assert.deepEqual(pruned, { dependencies: { b: '2' }, devDependencies: {}, peerDependencies: { d: '4' }, scripts: { e: 'x' } });
    assert.deepEqual(manifest.dependencies, { a: '1', b: '2' });
    assert.equal(withoutDependencies('x', ['a']), 'x');
    const lockedNames = lockedPackages(lock('env-document')).map(({ name, version }) => `${name}@${version}`);
    assert.ok(lockedNames.includes('pnpm@12.23.0') || lockedNames.some((entry) => entry.startsWith('pnpm@')));
    assert.deepEqual(lockedPackages(lock('tamper-direct-rekeyed-to-url')).filter(({ name }) => name === 'is-number'), []);
    assert.deepEqual(lockedPackages([null, {}, { packages: [] }]), []);
});
