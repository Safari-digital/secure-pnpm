import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { PolicyError, tightenPolicy, validatePolicy } from '../src/core/policy.ts';
import type { Policy } from '../src/core/types.ts';

const SHIPPED = new URL('../policy.json', import.meta.url);

function raw(): Record<string, unknown> {
    return {
        minimumReleaseAge: 10080,
        registries: ['https://registry.npmjs.org/', 'https://npm.example.com/'],
        allowedGitSources: ['github.com/acme/*', 'gitlab.com/acme/tool'],
        blockedPackages: [{ pattern: 'left-.*', reason: 'not approved' }],
        blockedPackagesExclude: ['left-pad', 'left-pad@1.3.0'],
        allowedBuilds: ['esbuild', '@acme/native'],
        provenance: { esbuild: 'github.com/evanw/esbuild', '@acme/tool': 'github.com/acme/tool' },
        workspaceKeys: ['packages', 'catalog', 'registries'],
        submodules: [],
        maliciousList: {
            source: 'https://lists.example.com/npm/manifest.json',
            maxBytes: 8388608,
            minEntries: 20000,
            maxDropRatio: 0.1,
            refreshMinutes: 360,
            maxStaleMinutes: 10080,
        },
        logRetentionDays: 90,
    };
}

function base(): Policy {
    return validatePolicy(raw(), 'policy.json');
}

function refusesPolicy(value: unknown, label: string): void {
    assert.throws(() => validatePolicy(value, 'policy.json'), PolicyError, label);
}

function refusesOverlay(value: unknown, label: string): void {
    assert.throws(() => tightenPolicy(base(), value, 'secure-pnpm.json'), PolicyError, label);
}

// Per key: values of the wrong type or outside the accepted domain.
const ILL_TYPED: Record<keyof Policy, unknown[]> = {
    minimumReleaseAge: ['10080', -1, 1.5, null, Number.NaN, Number.POSITIVE_INFINITY, [], true],
    registries: [
        'https://registry.npmjs.org/',
        [],
        [1],
        ['http://registry.npmjs.org/'],
        ['https://registry.npmjs.org'],
        ['https://user:pw@registry.npmjs.org/'],
        ['https://registry.npmjs.org/?x=1'],
        ['https://registry.npmjs.org/../'],
        ['registry.npmjs.org/'],
        null,
        {},
    ],
    allowedGitSources: [
        'github.com/acme/*',
        [1],
        ['*'],
        ['github.com/*'],
        ['github.com/*/x'],
        ['github.com/acme'],
        ['github.com/acme/x/y'],
        ['github.com/acme/x*'],
        ['GitHub.com/acme/x'],
        ['github.com/Acme/x'],
        ['github.com/acme/x.git'],
        ['https://github.com/acme/x'],
        ['github:acme/x'],
        ['github.com/acme/..'],
        [''],
        null,
        {},
    ],
    blockedPackages: [
        ['left-pad'],
        [{ pattern: 'x' }],
        [{ reason: 'x' }],
        [{ pattern: 'x', reason: 'y', extra: 1 }],
        [{ pattern: '(', reason: 'broken expression' }],
        [{ pattern: 1, reason: 'y' }],
        [{ pattern: 'x', reason: '' }],
        [null],
        {},
        null,
    ],
    blockedPackagesExclude: ['left-pad', [1], [''], ['left pad'], ['left-pad@'], ['../x'], null, {}],
    allowedBuilds: ['esbuild', [1], [''], ['esbuild@1.0.0'], ['a b'], null, {}],
    provenance: [
        [],
        null,
        'x',
        { esbuild: 1 },
        { esbuild: 'github.com/evanw/*' },
        { esbuild: 'https://github.com/evanw/esbuild' },
        { esbuild: 'github.com/evanw' },
        { 'bad name': 'github.com/acme/x' },
        JSON.parse('{"__proto__": "github.com/acme/x"}'),
    ],
    submodules: ['packages/x', [1], [''], ['/abs'], ['../x'], ['a/../b'], ['.'], ['a/'], ['a b'], ['a/*'], null, {}],
    workspaceKeys: ['packages', [1], [''], ['trust-lockfile'], ['a.b'], null, {}],
    maliciousList: [
        null,
        [],
        'x',
        {},
        { ...(raw()['maliciousList'] as object), extra: 1 },
        { ...(raw()['maliciousList'] as object), source: 'http://lists.example.com/manifest.json' },
        { ...(raw()['maliciousList'] as object), source: 'https://user:pw@lists.example.com/manifest.json' },
        { ...(raw()['maliciousList'] as object), source: 1 },
        { ...(raw()['maliciousList'] as object), maxBytes: 0 },
        { ...(raw()['maliciousList'] as object), maxBytes: '1' },
        { ...(raw()['maliciousList'] as object), minEntries: 0 },
        { ...(raw()['maliciousList'] as object), minEntries: 1.5 },
        { ...(raw()['maliciousList'] as object), maxDropRatio: 1.5 },
        { ...(raw()['maliciousList'] as object), maxDropRatio: -0.1 },
        { ...(raw()['maliciousList'] as object), maxDropRatio: '0.1' },
        { ...(raw()['maliciousList'] as object), refreshMinutes: 0 },
        { ...(raw()['maliciousList'] as object), maxStaleMinutes: null },
    ],
    logRetentionDays: ['90', 0, -1, 1.5, null, []],
};

const KEYS = Object.keys(ILL_TYPED) as (keyof Policy)[];
const LIST_KEYS = ['source', 'maxBytes', 'minEntries', 'maxDropRatio', 'refreshMinutes', 'maxStaleMinutes'];

test('SNPM-15 a complete policy is accepted and copied', () => {
    const input = raw();
    const policy = validatePolicy(input, 'policy.json');
    assert.deepEqual(Object.keys(policy).sort(), [...KEYS].sort());
    assert.deepEqual({ ...policy, provenance: { ...policy.provenance } }, input);
    assert.notEqual(policy.registries, input['registries']);
});

test('SNPM-15 the shipped policy.json is valid and holds the documented floor', () => {
    const policy = validatePolicy(JSON.parse(readFileSync(SHIPPED, 'utf8')), 'policy.json');
    assert.equal(policy.minimumReleaseAge, 10080);
    assert.deepEqual(policy.registries, ['https://registry.npmjs.org/']);
    assert.deepEqual(policy.allowedGitSources, []);
    assert.deepEqual(policy.blockedPackages, []);
    assert.deepEqual(policy.blockedPackagesExclude, []);
    assert.deepEqual(policy.allowedBuilds, []);
    assert.deepEqual(policy.submodules, []);
    assert.deepEqual(Object.entries(policy.provenance), [['esbuild', 'github.com/evanw/esbuild']]);
    assert.equal(policy.maliciousList.minEntries, 20000);
    assert.equal(policy.maliciousList.maxBytes, 8388608);
    assert.equal(policy.logRetentionDays, 90);
    for (const key of ['pnpmfile', 'registries', 'minimumReleaseAge', 'trustPolicy', 'allowBuilds', 'overrides']) {
        assert.ok(policy.workspaceKeys.includes(key), key);
    }
    for (const key of ['trustLockfile', 'ignorePnpmfile', 'ignoreScripts', 'dangerouslyAllowAllBuilds', 'globalPnpmfile', 'configDependencies']) {
        assert.ok(!policy.workspaceKeys.includes(key), key);
    }
});

test('SNPM-15 a policy with any key missing is refused', () => {
    for (const key of KEYS) {
        const input = raw();
        delete input[key];
        assert.throws(() => validatePolicy(input, 'policy.json'), (error: unknown) => {
            assert.ok(error instanceof PolicyError);
            assert.equal(error.message, `policy.json: missing key "${key}"`);
            return true;
        }, key);
    }
    for (const key of LIST_KEYS) {
        const input = raw();
        const list = { ...(input['maliciousList'] as Record<string, unknown>) };
        delete list[key];
        refusesPolicy({ ...input, maliciousList: list }, `maliciousList.${key}`);
    }
});

test('SNPM-15 a policy with an unknown key is refused', () => {
    for (const key of ['allowExoticSources', 'trustLockfile', 'registry', '$comment', 'MinimumReleaseAge', 'constructor']) {
        refusesPolicy({ ...raw(), [key]: true }, key);
    }
    refusesPolicy(JSON.parse(JSON.stringify(raw()).replace('{', '{"__proto__": {"x": 1},')), '__proto__');
});

test('SNPM-15 a policy with any ill-typed key is refused', () => {
    for (const key of KEYS) {
        for (const value of ILL_TYPED[key]) {
            refusesPolicy({ ...raw(), [key]: value }, `${key} = ${JSON.stringify(value)}`);
        }
        refusesPolicy({ ...raw(), [key]: undefined }, `${key} = undefined`);
    }
});

test('SNPM-15 a policy that is not an object is refused', () => {
    for (const value of [null, undefined, [], 'x', 1, true]) {
        refusesPolicy(value, JSON.stringify(value));
    }
});

test('SNPM-15 provenance lookups never reach inherited members', () => {
    const policy = base();
    assert.equal(policy.provenance['constructor'], undefined);
    assert.equal(policy.provenance['toString'], undefined);
    assert.equal(policy.provenance['esbuild'], 'github.com/evanw/esbuild');
});

test('SNPM-15 an empty overlay changes nothing', () => {
    assert.deepEqual(tightenPolicy(base(), {}, 'secure-pnpm.json'), base());
});

test('SNPM-15 an overlay repeating the base is accepted', () => {
    assert.deepEqual(tightenPolicy(base(), { ...raw(), blockedPackages: [] }, 'secure-pnpm.json'), base());
});

test('SNPM-15 each tightening is applied', () => {
    const start = base();
    const tighten = (overlay: unknown): Policy => tightenPolicy(base(), overlay, 'secure-pnpm.json');

    assert.equal(tighten({ minimumReleaseAge: 20160 }).minimumReleaseAge, 20160);
    assert.deepEqual(tighten({ registries: ['https://registry.npmjs.org/'] }).registries, ['https://registry.npmjs.org/']);
    assert.deepEqual(tighten({ allowedGitSources: [] }).allowedGitSources, []);
    assert.deepEqual(tighten({ allowedGitSources: ['gitlab.com/acme/tool'] }).allowedGitSources, ['gitlab.com/acme/tool']);
    assert.deepEqual(tighten({ allowedGitSources: ['github.com/acme/x'] }).allowedGitSources, ['github.com/acme/x']);
    assert.deepEqual(
        tighten({ blockedPackages: [{ pattern: 'right-pad', reason: 'house rule' }] }).blockedPackages,
        [...start.blockedPackages, { pattern: 'right-pad', reason: 'house rule' }],
    );
    assert.deepEqual(tighten({ blockedPackagesExclude: [] }).blockedPackagesExclude, []);
    assert.deepEqual(tighten({ blockedPackagesExclude: ['left-pad@1.3.0'] }).blockedPackagesExclude, ['left-pad@1.3.0']);
    assert.deepEqual(tighten({ allowedBuilds: ['esbuild'] }).allowedBuilds, ['esbuild']);
    assert.deepEqual(tighten({ allowedBuilds: [] }).allowedBuilds, []);
    assert.deepEqual(
        Object.entries(tighten({ provenance: { ...start.provenance, sharp: 'github.com/lovell/sharp' } }).provenance),
        [...Object.entries(start.provenance), ['sharp', 'github.com/lovell/sharp']],
    );
    assert.deepEqual(tighten({ workspaceKeys: ['packages'] }).workspaceKeys, ['packages']);
    assert.deepEqual(tighten({ submodules: ['packages/lib', '.lib/x'] }).submodules, ['packages/lib', '.lib/x']);
    assert.equal(tighten({ maliciousList: { maxBytes: 1024 } }).maliciousList.maxBytes, 1024);
    assert.equal(tighten({ maliciousList: { minEntries: 30000 } }).maliciousList.minEntries, 30000);
    assert.equal(tighten({ maliciousList: { maxDropRatio: 0.05 } }).maliciousList.maxDropRatio, 0.05);
    assert.equal(tighten({ maliciousList: { refreshMinutes: 60 } }).maliciousList.refreshMinutes, 60);
    assert.equal(tighten({ maliciousList: { maxStaleMinutes: 1440 } }).maliciousList.maxStaleMinutes, 1440);
    assert.deepEqual(tighten({ maliciousList: { source: start.maliciousList.source } }).maliciousList, start.maliciousList);
    assert.equal(tighten({ logRetentionDays: 90 }).logRetentionDays, 90);

    // Untouched keys keep the base value, and the base itself is not modified.
    const partial = tighten({ maliciousList: { maxBytes: 1024 }, minimumReleaseAge: 20160 });
    assert.equal(partial.maliciousList.minEntries, start.maliciousList.minEntries);
    assert.deepEqual(partial.registries, start.registries);
    const kept = base();
    tightenPolicy(kept, { blockedPackages: [{ pattern: 'x', reason: 'y' }], allowedBuilds: [] }, 'secure-pnpm.json');
    assert.deepEqual(kept, start);
});

test('SNPM-15 an overlay that loosens anything is refused', () => {
    const loosening: [string, unknown][] = [
        ['lower release age', { minimumReleaseAge: 10079 }],
        ['zero release age', { minimumReleaseAge: 0 }],
        ['extra registry', { registries: ['https://registry.npmjs.org/', 'https://npm.evil.example/'] }],
        ['other registry', { registries: ['https://npm.evil.example/'] }],
        ['no registry', { registries: [] }],
        ['extra git source', { allowedGitSources: ['github.com/acme/*', 'github.com/other/x'] }],
        ['wider git source', { allowedGitSources: ['gitlab.com/acme/*'] }],
        ['other owner wildcard', { allowedGitSources: ['github.com/other/*'] }],
        ['look-alike owner', { allowedGitSources: ['github.com/acme-evil/x'] }],
        ['extra exclusion', { blockedPackagesExclude: ['left-pad', 'right-pad'] }],
        ['wider exclusion', { blockedPackagesExclude: ['left-pad@2.0.0'] }],
        ['extra build', { allowedBuilds: ['esbuild', 'sharp'] }],
        ['other build', { allowedBuilds: ['sharp'] }],
        ['no provenance', { provenance: {} }],
        ['dropped provenance', { provenance: { sharp: 'github.com/acme/sharp' } }],
        ['one provenance entry dropped', { provenance: { esbuild: 'github.com/evanw/esbuild' } }],
        ['changed provenance', { provenance: { esbuild: 'github.com/acme/esbuild', '@acme/tool': 'github.com/acme/tool' } }],
        ['extra workspace key', { workspaceKeys: ['packages', 'trustLockfile'] }],
        ['higher maxBytes', { maliciousList: { maxBytes: 8388609 } }],
        ['lower minEntries', { maliciousList: { minEntries: 19999 } }],
        ['higher maxDropRatio', { maliciousList: { maxDropRatio: 0.2 } }],
        ['higher refreshMinutes', { maliciousList: { refreshMinutes: 361 } }],
        ['higher maxStaleMinutes', { maliciousList: { maxStaleMinutes: 10081 } }],
        ['other list source', { maliciousList: { source: 'https://lists.evil.example/manifest.json' } }],
        ['shorter log retention', { logRetentionDays: 1 }],
        ['longer log retention', { logRetentionDays: 365 }],
    ];
    for (const [label, overlay] of loosening) {
        refusesOverlay(overlay, label);
    }
});

test('SNPM-15 a malformed overlay is refused', () => {
    const malformed: [string, unknown][] = [
        ['null', null],
        ['list', []],
        ['string', 'x'],
        ['unknown key', { trustLockfile: true }],
        ['unknown list key', { maliciousList: { extra: 1 } }],
        ['ill-typed release age', { minimumReleaseAge: '20160' }],
        ['ill-typed registries', { registries: 'https://registry.npmjs.org/' }],
        ['ill-typed git sources', { allowedGitSources: 'github.com/acme/x' }],
        ['ill-typed blocked package', { blockedPackages: [{ pattern: '(', reason: 'x' }] }],
        ['ill-typed exclusion', { blockedPackagesExclude: [1] }],
        ['ill-typed builds', { allowedBuilds: {} }],
        ['ill-typed provenance', { provenance: [] }],
        ['ill-typed workspace keys', { workspaceKeys: [1] }],
        ['ill-typed list', { maliciousList: [] }],
        ['ill-typed list number', { maliciousList: { maxBytes: '1' } }],
        ['ill-typed retention', { logRetentionDays: '90' }],
        ['proto key', JSON.parse('{"__proto__": {"minimumReleaseAge": 0}}')],
    ];
    for (const [label, overlay] of malformed) {
        refusesOverlay(overlay, label);
    }
});

test('SNPM-15 errors name the file and the key', () => {
    assert.throws(
        () => tightenPolicy(base(), { minimumReleaseAge: 1 }, 'secure-pnpm.json'),
        /secure-pnpm\.json: minimumReleaseAge/,
    );
    assert.throws(
        () => validatePolicy({ ...raw(), registries: ['http://registry.npmjs.org/'] }, 'policy.json'),
        /policy\.json: registries\[0\]/,
    );
});

test('SNPM-15 a provenance entry is an obligation: an overlay adds some, never drops or changes one', () => {
    const tighten = (provenance: unknown): Policy => tightenPolicy(base(), { provenance }, 'secure-pnpm.json');
    assert.throws(() => tighten({}), PolicyError);
    assert.throws(() => tighten({ '@acme/tool': 'github.com/acme/tool' }), /"esbuild" is required by the base policy/);
    assert.throws(() => tighten({ ...base().provenance, esbuild: 'github.com/evil/esbuild' }), PolicyError);
    assert.throws(() => tighten({ ...base().provenance, sharp: 'not a repository' }), PolicyError);
    const added = tighten({ ...base().provenance, sharp: 'github.com/lovell/sharp' });
    assert.equal(added.provenance['esbuild'], 'github.com/evanw/esbuild');
    assert.equal(added.provenance['@acme/tool'], 'github.com/acme/tool');
    assert.equal(added.provenance['sharp'], 'github.com/lovell/sharp');
    assert.equal(added.provenance['constructor'], undefined);
});
