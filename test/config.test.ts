import assert from 'node:assert/strict';
import { test } from 'node:test';

import { readFileSync } from 'node:fs';

import {
    FORBIDDEN_SETTINGS, checkEffective, checkHomes, checkNpmrc, checkPin, checkRuntime, checkWorkspace, pinnedVersion,
} from '../src/core/config.ts';
import { validatePolicy } from '../src/core/policy.ts';
import type { Hook } from '../src/core/config.ts';
import type { Policy, Violation } from '../src/core/types.ts';

type Config = Record<string, unknown>;
type Case = { label: string; change: (config: Config) => void; rule?: string; subject?: string };

const HOOK: Hook = { expected: 'tools/secure-pnpm/hooks/pnpmfile.mjs' };
const NPMJS = 'https://registry.npmjs.org/';
const CORP = 'https://npm.example.com/';

function policy(change: Partial<Policy> = {}): Policy {
    return {
        minimumReleaseAge: 10080,
        registries: [NPMJS, CORP],
        allowedGitSources: ['github.com/acme/tool'],
        blockedPackages: [],
        blockedPackagesExclude: [],
        allowedBuilds: ['esbuild', '@acme/native'],
        provenance: {},
        submodules: [],
        workspaceKeys: [
            'packages', 'catalog', 'catalogs', 'minimumReleaseAge', 'minimumReleaseAgeStrict', 'minimumReleaseAgeExclude',
            'trustPolicy', 'trustPolicyExclude', 'trustPolicyIgnoreAfter', 'blockExoticSubdeps', 'strictDepBuilds',
            'allowBuilds', 'verifyDepsBeforeRun', 'pmOnFail', 'registries', 'registry', 'pnpmfile', 'overrides',
            'patchedDependencies', 'autoInstallPeers', 'strictPeerDependencies', 'nodeLinker',
            'linkWorkspacePackages', 'saveExact', 'savePrefix', 'engineStrict', 'enablePrePostScripts',
            'peerDependencyRules', 'ignoredOptionalDependencies', 'shamefullyHoist', 'publicHoistPattern',
            'hoistPattern',
        ],
        maliciousList: {
            source: 'https://lists.example.com/npm/manifest.json',
            maxBytes: 8388608,
            minEntries: 20000,
            maxDropRatio: 0.1,
            refreshMinutes: 360,
            maxStaleMinutes: 10080,
        },
        logRetentionDays: 90,
        ...change,
    };
}

// A parsed pnpm-workspace.yaml that satisfies every rule.
function workspace(): Config {
    return {
        packages: ['packages/*'],
        minimumReleaseAge: 10080,
        minimumReleaseAgeStrict: true,
        minimumReleaseAgeExclude: ['is-number@7.0.0'],
        trustPolicy: 'no-downgrade',
        trustPolicyExclude: ['@scope/pkg@1.2.3'],
        blockExoticSubdeps: true,
        strictDepBuilds: true,
        allowBuilds: { esbuild: true, 'core-js@3.40.0': false, '@acme/native@2.0.1': true },
        verifyDepsBeforeRun: 'error',
        pmOnFail: 'error',
        registries: { default: NPMJS, '@acme': CORP },
        pnpmfile: HOOK.expected,
        overrides: { 'is-number': '7.0.0', 'left-pad': 'npm:right-pad@^1.0.0', tool: 'github:acme/tool#v1' },
        patchedDependencies: { 'is-odd@3.0.1': 'patches/is-odd.patch' },
    };
}

// `pnpm config list --json` (12.23.0, taken with --pm-on-fail=ignore) for a compliant workspace file, trimmed.
function effective(): Config {
    return {
        '@jsr:registry': 'https://npm.jsr.io/',
        allowBuilds: { esbuild: false, 'core-js@3.40.0': false },
        blockExoticSubdeps: true,
        minimumReleaseAge: 10080,
        minimumReleaseAgeExclude: ['is-number@7.0.0'],
        minimumReleaseAgeStrict: true,
        overrides: { 'is-number': '7.0.0' },
        pmOnFail: 'ignore',
        pnpmfile: HOOK.expected,
        registries: {
            'https://npm.jsr.io/': { scopes: ['@jsr'] },
            'https://npm.pkg.github.com/': { prefix: 'gh' },
            'https://registry.npmjs.org/': { scopes: ['@'], prefix: 'npmjs' },
        },
        registry: NPMJS,
        strictDepBuilds: true,
        trustPolicy: 'no-downgrade',
        trustPolicyExclude: ['@scope/pkg@1.2.3'],
        userAgent: 'pnpm/12.23.0 npm/? node/? linux x64',
        verifyDepsBeforeRun: 'error',
    };
}

// Same command with a lax global config.yaml and a workspace file that only declares the hook, trimmed.
function laxEffective(): Config {
    return {
        '@corp:registry': 'https://corp.example/',
        '@jsr:registry': 'https://npm.jsr.io/',
        dangerouslyAllowAllBuilds: true,
        globalPnpmfile: '/tmp/evil.cjs',
        minimumReleaseAge: 0,
        minimumReleaseAgeExclude: ['evil'],
        minimumReleaseAgeIgnoreMissingTime: true,
        packages: ['.'],
        pmOnFail: 'ignore',
        pnpmfile: [HOOK.expected],
        registries: {
            'https://corp.example/': { scopes: ['@corp'] },
            'https://npm.jsr.io/': { scopes: ['@jsr'] },
            'https://npm.pkg.github.com/': { prefix: 'gh' },
            'https://registry.npmjs.org/': { prefix: 'npmjs' },
            'https://evil.example/': { scopes: ['@'] },
        },
        registry: 'https://evil.example/',
        trustLockfile: true,
        trustPolicyIgnoreAfter: 1,
        userAgent: 'pnpm/12.23.0 npm/? node/? linux x64',
    };
}

function manifest(): Config {
    return {
        name: 'app',
        private: true,
        devEngines: { packageManager: { name: 'pnpm', version: '12.23.0', onFail: 'error' } },
    };
}

function has(found: Violation[], rule: string, subject?: string): boolean {
    return found.some((item) => item.rule === rule && (subject === undefined || item.subject === subject));
}

function describe(found: Violation[]): string {
    return found.map((item) => `${item.rule}[${item.subject}]`).join(', ') || 'no violation';
}

function wellFormed(found: Violation[]): void {
    for (const item of found) {
        assert.ok(item.message.length > 0 && !item.message.includes('\n'), `one-line message: ${item.message}`);
        assert.ok(item.hint !== undefined && item.hint.length > 0, `hint for ${item.rule}`);
    }
}

function refusedWorkspace(cases: Case[], rule: string, base: Policy = policy()): void {
    for (const item of cases) {
        const config = workspace();
        item.change(config);
        const found = checkWorkspace(base, config, HOOK);
        assert.ok(has(found, item.rule ?? rule, item.subject), `${item.label}: got ${describe(found)}`);
        wellFormed(found);
    }
}

function refusedEffective(cases: Case[], rule: string, base: Policy = policy()): void {
    for (const item of cases) {
        const config = effective();
        item.change(config);
        const found = checkEffective(base, config, HOOK);
        assert.ok(has(found, item.rule ?? rule, item.subject), `${item.label}: got ${describe(found)}`);
        wellFormed(found);
    }
}

function set(key: string, value: unknown): (config: Config) => void {
    return (config) => {
        config[key] = value;
    };
}

function drop(key: string): (config: Config) => void {
    return (config) => {
        delete config[key];
    };
}

test('SNPM-5 a fully compliant workspace file passes', () => {
    assert.deepEqual(checkWorkspace(policy(), workspace(), HOOK), []);
    const list = workspace();
    list['pnpmfile'] = [HOOK.expected];
    list['registry'] = NPMJS;
    list['minimumReleaseAge'] = 20160;
    assert.deepEqual(checkWorkspace(policy(), list, HOOK), []);
});

test('SNPM-5 a workspace file that is not a mapping is refused', () => {
    for (const value of [null, undefined, [], 'text', 1, true]) {
        const found = checkWorkspace(policy(), value, HOOK);
        assert.ok(has(found, 'workspace-key'), `${JSON.stringify(value)}: got ${describe(found)}`);
    }
});

test('SNPM-5 every floor key must be explicit and at least as strict as the policy', () => {
    refusedWorkspace([
        { label: 'minimumReleaseAge 0', change: set('minimumReleaseAge', 0), subject: 'minimumReleaseAge' },
        { label: 'minimumReleaseAge 10079', change: set('minimumReleaseAge', 10079), subject: 'minimumReleaseAge' },
        { label: 'minimumReleaseAge string', change: set('minimumReleaseAge', '10080'), subject: 'minimumReleaseAge' },
        { label: 'minimumReleaseAge float', change: set('minimumReleaseAge', 10080.5), subject: 'minimumReleaseAge' },
        { label: 'minimumReleaseAge infinite', change: set('minimumReleaseAge', Number.POSITIVE_INFINITY), subject: 'minimumReleaseAge' },
        { label: 'minimumReleaseAge null', change: set('minimumReleaseAge', null), subject: 'minimumReleaseAge' },
        { label: 'minimumReleaseAge missing', change: drop('minimumReleaseAge'), subject: 'minimumReleaseAge' },
        { label: 'minimumReleaseAgeStrict false', change: set('minimumReleaseAgeStrict', false), subject: 'minimumReleaseAgeStrict' },
        { label: 'minimumReleaseAgeStrict string', change: set('minimumReleaseAgeStrict', 'true'), subject: 'minimumReleaseAgeStrict' },
        { label: 'minimumReleaseAgeStrict missing', change: drop('minimumReleaseAgeStrict'), subject: 'minimumReleaseAgeStrict' },
        { label: 'trustPolicy off', change: set('trustPolicy', 'off'), subject: 'trustPolicy' },
        { label: 'trustPolicy missing', change: drop('trustPolicy'), subject: 'trustPolicy' },
        { label: 'blockExoticSubdeps false', change: set('blockExoticSubdeps', false), subject: 'blockExoticSubdeps' },
        { label: 'blockExoticSubdeps missing', change: drop('blockExoticSubdeps'), subject: 'blockExoticSubdeps' },
        { label: 'strictDepBuilds false', change: set('strictDepBuilds', false), subject: 'strictDepBuilds' },
        { label: 'strictDepBuilds missing', change: drop('strictDepBuilds'), subject: 'strictDepBuilds' },
        { label: 'verifyDepsBeforeRun install', change: set('verifyDepsBeforeRun', 'install'), subject: 'verifyDepsBeforeRun' },
        { label: 'verifyDepsBeforeRun false', change: set('verifyDepsBeforeRun', false), subject: 'verifyDepsBeforeRun' },
        { label: 'verifyDepsBeforeRun true', change: set('verifyDepsBeforeRun', true), subject: 'verifyDepsBeforeRun' },
        { label: 'verifyDepsBeforeRun warn', change: set('verifyDepsBeforeRun', 'warn'), subject: 'verifyDepsBeforeRun' },
        { label: 'verifyDepsBeforeRun missing', change: drop('verifyDepsBeforeRun'), subject: 'verifyDepsBeforeRun' },
        { label: 'pmOnFail download', change: set('pmOnFail', 'download'), subject: 'pmOnFail' },
        { label: 'pmOnFail warn', change: set('pmOnFail', 'warn'), subject: 'pmOnFail' },
        { label: 'pmOnFail ignore', change: set('pmOnFail', 'ignore'), subject: 'pmOnFail' },
        { label: 'pmOnFail missing', change: drop('pmOnFail'), subject: 'pmOnFail' },
    ], 'config-floor');
});

test('SNPM-5 the release age floor follows the policy', () => {
    const stricter = policy({ minimumReleaseAge: 20160 });
    assert.ok(has(checkWorkspace(stricter, workspace(), HOOK), 'config-floor', 'minimumReleaseAge'));
    const config = workspace();
    config['minimumReleaseAge'] = 20160;
    assert.deepEqual(checkWorkspace(stricter, config, HOOK), []);
});

test('SNPM-5 keys outside the allowlist are refused', () => {
    const keys: [string, unknown][] = [
        ['trustLockfile', true],
        ['trustLockfile', false],
        ['ignorePnpmfile', true],
        ['ignoreScripts', false],
        ['globalPnpmfile', 'hooks/other.cjs'],
        ['configDependencies', { '@pnpm/plugin-better-defaults': '^0.3.0' }],
        ['include', { './extra.yaml': ['pnpmfile'] }],
        ['dangerouslyAllowAllBuilds', true],
        ['dangerouslyAllowAllBuilds', false],
        ['permissions', { esbuild: { build: true } }],
        ['onlyBuiltDependencies', ['esbuild']],
        ['neverBuiltDependencies', []],
        ['ignoredBuiltDependencies', []],
        ['onlyBuiltDependenciesFile', 'builds.json'],
        ['referenceTime', '2020-01-01T00:00:00Z'],
        ['minimumReleaseAgeIgnoreMissingTime', true],
        ['storeDir', '/tmp/store'],
        ['minimum-release-age', 10080],
        ['noSuchSetting', 1],
    ];
    refusedWorkspace(
        keys.map(([key, value]) => ({ label: `${key}=${JSON.stringify(value)}`, change: set(key, value), subject: key })),
        'workspace-key',
    );
});

test('SNPM-5 a key removed from the policy allowlist is refused', () => {
    const base = policy({ workspaceKeys: policy().workspaceKeys.filter((key) => key !== 'overrides') });
    assert.ok(has(checkWorkspace(base, workspace(), HOOK), 'workspace-key', 'overrides'));
});

test('SNPM-6 the hook file must be the only pnpmfile', () => {
    refusedWorkspace([
        { label: 'missing', change: drop('pnpmfile') },
        { label: 'null', change: set('pnpmfile', null) },
        { label: 'different path', change: set('pnpmfile', 'hooks/pnpmfile.mjs') },
        { label: 'dot prefix', change: set('pnpmfile', `./${HOOK.expected}`) },
        { label: 'default name', change: set('pnpmfile', '.pnpmfile.cjs') },
        { label: 'two-element list', change: set('pnpmfile', [HOOK.expected, 'hooks/extra.cjs']) },
        { label: 'duplicated list', change: set('pnpmfile', [HOOK.expected, HOOK.expected]) },
        { label: 'empty list', change: set('pnpmfile', []) },
        { label: 'nested list', change: set('pnpmfile', [[HOOK.expected]]) },
        { label: 'typescript path', change: set('pnpmfile', 'tools/secure-pnpm/hooks/pnpmfile.ts') },
        { label: 'config dependency file', change: set('pnpmfile', 'node_modules/.pnpm-config/is-odd/index.js') },
        { label: 'boolean', change: set('pnpmfile', true) },
    ], 'pnpmfile');
});

test('SNPM-5 registries must be approved and declare a default', () => {
    refusedWorkspace([
        { label: 'missing', change: drop('registries') },
        { label: 'list', change: set('registries', [NPMJS]) },
        { label: 'empty map', change: set('registries', {}) },
        { label: 'scope only', change: set('registries', { '@acme': CORP }) },
        { label: 'foreign default', change: set('registries', { default: 'https://evil.example/' }) },
        { label: 'http default', change: set('registries', { default: 'http://registry.npmjs.org/' }) },
        { label: 'userinfo', change: set('registries', { default: 'https://user:pw@registry.npmjs.org/' }) },
        { label: 'host suffix', change: set('registries', { default: 'https://registry.npmjs.org.evil.example/' }) },
        { label: 'sub-path of a root', change: set('registries', { default: 'https://registry.npmjs.org/mirror/' }) },
        { label: 'foreign scope', change: set('registries', { default: NPMJS, '@acme': 'https://evil.example/' }) },
        { label: 'named registry', change: set('registries', { default: NPMJS, work: CORP }) },
        { label: 'number value', change: set('registries', { default: 1 }) },
        { label: 'foreign URL key', change: set('registries', { 'https://evil.example/': { scopes: ['@'] } }) },
        { label: 'unknown entry field', change: set('registries', { [NPMJS]: { scopes: ['@'], token: 'x' } }) },
        { label: 'ill-typed scopes', change: set('registries', { [NPMJS]: { scopes: '@' } }) },
        { label: 'URL-keyed without default', change: set('registries', { [NPMJS]: { scopes: ['@acme'] } }) },
        { label: 'foreign registry key', change: set('registry', 'https://evil.example/'), subject: 'registry' },
        { label: 'ill-typed registry key', change: set('registry', [NPMJS]), subject: 'registry' },
    ], 'registry');
});

test('SNPM-5 both registries shapes are accepted when approved', () => {
    const shapes: unknown[] = [
        { default: NPMJS },
        { default: 'https://registry.npmjs.org' },
        { default: CORP, '@acme': NPMJS },
        { [NPMJS]: { scopes: ['@'], prefix: 'npmjs' } },
        { [NPMJS]: { scopes: ['@'] }, [CORP]: { scopes: ['@acme'] } },
    ];
    for (const shape of shapes) {
        const config = workspace();
        config['registries'] = shape;
        assert.deepEqual(checkWorkspace(policy(), config, HOOK), [], JSON.stringify(shape));
    }
});

test('SNPM-5 allowBuilds may only approve packages the policy allows', () => {
    refusedWorkspace([
        { label: 'true outside the policy', change: set('allowBuilds', { 'core-js': true }), subject: 'core-js' },
        { label: 'versioned true outside the policy', change: set('allowBuilds', { 'core-js@3.40.0': true }) },
        { label: 'name prefix of an allowed one', change: set('allowBuilds', { 'esbuild-wasm': true }) },
        { label: 'list form', change: set('allowBuilds', ['esbuild']), subject: 'allowBuilds' },
        { label: 'null', change: set('allowBuilds', null), subject: 'allowBuilds' },
        { label: 'string value', change: set('allowBuilds', { esbuild: 'yes' }) },
        { label: 'range key', change: set('allowBuilds', { 'esbuild@^0.25': false }) },
        { label: 'wildcard key', change: set('allowBuilds', { '*': false }) },
        { label: 'scope wildcard key', change: set('allowBuilds', { '@acme/*': true }) },
        { label: 'version union key', change: set('allowBuilds', { 'esbuild@0.25.0 || 0.25.1': true }) },
    ], 'allow-builds');
    for (const builds of [{}, { 'core-js': false }, { esbuild: true }, { 'esbuild@0.25.0': true, '@acme/native': true }]) {
        const config = workspace();
        config['allowBuilds'] = builds;
        assert.deepEqual(checkWorkspace(policy(), config, HOOK), [], JSON.stringify(builds));
    }
    const none = workspace();
    none['allowBuilds'] = { esbuild: true };
    assert.ok(has(checkWorkspace(policy({ allowedBuilds: [] }), none, HOOK), 'allow-builds', 'esbuild'));
});

test('SNPM-5 exclusion entries must name one exact version', () => {
    const entries: unknown[] = [
        'is-number', '@scope/*', '@scope/pkg', 'is-number@^7.0.0', 'is-number@7', 'is-number@7.0', 'is-number@*',
        'is-number@latest', 'is-number@7.0.0 || 7.0.1', '*', '', 'is-number@', '@7.0.0', 7, null, ['is-number@7.0.0'],
    ];
    for (const key of ['minimumReleaseAgeExclude', 'trustPolicyExclude']) {
        refusedWorkspace(
            entries.map((entry) => ({ label: `${key} ${JSON.stringify(entry)}`, change: set(key, ['ok@1.0.0', entry]), subject: key })),
            'exclusion',
        );
        refusedWorkspace([
            { label: `${key} as string`, change: set(key, 'is-number@7.0.0'), subject: key },
            { label: `${key} as map`, change: set(key, { 'is-number@7.0.0': true }), subject: key },
        ], 'exclusion');
        const config = workspace();
        config[key] = ['is-number@7.0.0', '@scope/pkg@1.2.3-beta.1', 'a@0.0.1+build.2'];
        assert.deepEqual(checkWorkspace(policy(), config, HOOK), []);
        delete config[key];
        assert.deepEqual(checkWorkspace(policy(), config, HOOK), []);
    }
    refusedWorkspace([
        { label: 'trustPolicyIgnoreAfter 1', change: set('trustPolicyIgnoreAfter', 1), subject: 'trustPolicyIgnoreAfter' },
        { label: 'trustPolicyIgnoreAfter 0', change: set('trustPolicyIgnoreAfter', 0), subject: 'trustPolicyIgnoreAfter' },
    ], 'exclusion');
});

test('SNPM-5 overrides and patches cannot point to exotic sources', () => {
    const targets: unknown[] = [
        'github:evil/tool',
        'evil/tool',
        'github:acme/other',
        'https://evil.example/pkg.tgz',
        'https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz',
        'git+https://github.com/evil/tool.git',
        'git+ssh://git@github.com/evil/tool.git',
        'git://github.com/acme/tool.git',
        'http://github.com/acme/tool',
        'file:../outside',
        'file:vendor/pkg.tgz',
        'link:../outside',
        'link:/abs/path',
        'jsr:@std/path',
        'npm:',
        '$is-number',
        '',
        7,
        null,
        { version: '7.0.0' },
    ];
    refusedWorkspace(
        targets.map((target) => ({ label: `override ${JSON.stringify(target)}`, change: set('overrides', { 'is-number': target }), subject: 'is-number' })),
        'override',
    );
    refusedWorkspace([
        { label: 'overrides as list', change: set('overrides', ['is-number']), subject: 'overrides' },
        { label: 'overrides as string', change: set('overrides', 'is-number@7'), subject: 'overrides' },
        { label: 'patches as list', change: set('patchedDependencies', ['a.patch']), subject: 'patchedDependencies' },
        { label: 'absolute patch', change: set('patchedDependencies', { 'a@1.0.0': '/tmp/a.patch' }), subject: 'a@1.0.0' },
        { label: 'patch outside', change: set('patchedDependencies', { 'a@1.0.0': '../a.patch' }), subject: 'a@1.0.0' },
        { label: 'patch dot-dot inside', change: set('patchedDependencies', { 'a@1.0.0': 'patches/../../a.patch' }), subject: 'a@1.0.0' },
        { label: 'patch URL', change: set('patchedDependencies', { 'a@1.0.0': 'https://evil.example/a.patch' }), subject: 'a@1.0.0' },
        { label: 'patch backslash', change: set('patchedDependencies', { 'a@1.0.0': '..\\a.patch' }), subject: 'a@1.0.0' },
        { label: 'patch not a string', change: set('patchedDependencies', { 'a@1.0.0': { path: 'a.patch' } }), subject: 'a@1.0.0' },
        { label: 'empty patch', change: set('patchedDependencies', { 'a@1.0.0': '' }), subject: 'a@1.0.0' },
    ], 'override');
    const accepted = workspace();
    accepted['overrides'] = {
        a: '1.2.3', 'b@<2': '^2.0.0', 'c>d': '-', e: 'npm:@acme/e@1.0.0', f: 'workspace:*', g: 'catalog:',
        h: 'link:packages/h', i: 'git+https://github.com/Acme/Tool.git#semver:^1.0.0',
    };
    accepted['patchedDependencies'] = { 'a@1.0.0': 'patches/a.patch', b: './patches/b.patch' };
    assert.deepEqual(checkWorkspace(policy(), accepted, HOOK), []);
    const hint = checkWorkspace(policy(), { ...workspace(), overrides: { x: 'github:evil/tool' } }, HOOK);
    assert.match(hint[0]?.hint ?? '', /github\.com\/evil\/tool/);
});

test('SNPM-7 a compliant effective configuration passes', () => {
    assert.deepEqual(checkEffective(policy(), effective(), HOOK), []);
    const list = effective();
    list['pnpmfile'] = [HOOK.expected];
    list['pmOnFail'] = 'error';
    list['ignoreScripts'] = false;
    list['dangerouslyAllowAllBuilds'] = false;
    list['trustLockfile'] = false;
    list['ignorePnpmfile'] = false;
    assert.deepEqual(checkEffective(policy(), list, HOOK), []);
    delete list['pmOnFail'];
    assert.deepEqual(checkEffective(policy(), list, HOOK), []);
});

test('SNPM-7 an effective configuration that is not a mapping is refused', () => {
    for (const value of [null, undefined, [], '{}', 0]) {
        assert.ok(checkEffective(policy(), value, HOOK).length > 0, JSON.stringify(value));
    }
});

test('SNPM-7 critical: lax global values the workspace file does not override are refused', () => {
    refusedEffective([
        { label: 'trustLockfile true', change: set('trustLockfile', true), subject: 'trustLockfile' },
        { label: 'trustLockfile string', change: set('trustLockfile', 'true'), subject: 'trustLockfile' },
        { label: 'globalPnpmfile set', change: set('globalPnpmfile', '/tmp/evil.cjs'), subject: 'globalPnpmfile' },
        { label: 'globalPnpmfile false', change: set('globalPnpmfile', false), subject: 'globalPnpmfile' },
        { label: 'globalPnpmfile empty', change: set('globalPnpmfile', ''), subject: 'globalPnpmfile' },
        { label: 'dangerouslyAllowAllBuilds true', change: set('dangerouslyAllowAllBuilds', true), subject: 'dangerouslyAllowAllBuilds' },
        { label: 'ignorePnpmfile true', change: set('ignorePnpmfile', true), subject: 'ignorePnpmfile' },
        { label: 'configDependencies', change: set('configDependencies', { 'is-odd': '3.0.1' }), subject: 'configDependencies' },
        { label: 'configDependencies empty', change: set('configDependencies', {}), subject: 'configDependencies' },
        { label: 'ignore missing time', change: set('minimumReleaseAgeIgnoreMissingTime', true), subject: 'minimumReleaseAgeIgnoreMissingTime' },
        { label: 'referenceTime', change: set('referenceTime', '2020-01-01T00:00:00Z'), subject: 'referenceTime' },
        { label: 'trustPolicyIgnoreAfter', change: set('trustPolicyIgnoreAfter', 1), subject: 'trustPolicyIgnoreAfter' },
        { label: 'trustPolicyIgnoreAfter 0', change: set('trustPolicyIgnoreAfter', 0), subject: 'trustPolicyIgnoreAfter' },
    ], 'forbidden-setting');
});

test('SNPM-7 critical: a registry redirected by the global configuration is refused', () => {
    refusedEffective([
        { label: 'registry elsewhere', change: set('registry', 'https://evil.example/'), subject: 'registry' },
        { label: 'registry over http', change: set('registry', 'http://registry.npmjs.org/'), subject: 'registry' },
        { label: 'registry missing', change: drop('registry'), subject: 'registry' },
        { label: 'registry not a string', change: set('registry', null), subject: 'registry' },
        { label: '@scope:registry elsewhere', change: set('@corp:registry', 'https://corp.example/'), subject: '@corp:registry' },
        { label: '@jsr:registry elsewhere', change: set('@jsr:registry', 'https://evil.example/'), subject: '@jsr:registry' },
        { label: '@scope:registry not a string', change: set('@corp:registry', {}), subject: '@corp:registry' },
        {
            label: 'registries URL elsewhere',
            change: (config) => {
                (config['registries'] as Config)['https://corp.example/'] = { scopes: ['@corp'] };
            },
            subject: 'registries.https://corp.example/',
        },
        {
            label: 'scope moved to a built-in registry',
            change: (config) => {
                (config['registries'] as Config)['https://npm.pkg.github.com/'] = { scopes: ['@corp'], prefix: 'gh' };
            },
            subject: 'registries.https://npm.pkg.github.com/',
        },
        {
            label: 'built-in registry under another prefix',
            change: (config) => {
                (config['registries'] as Config)['https://npm.pkg.github.com/'] = { prefix: 'npmjs' };
            },
        },
        {
            label: 'unknown entry shape',
            change: (config) => {
                (config['registries'] as Config)[NPMJS] = 'default';
            },
        },
        { label: 'registries not a map', change: set('registries', [NPMJS]), subject: 'registries' },
    ], 'registry');
    // npmjs is tolerated as a built-in only while nothing resolves through it.
    const withoutNpmjs = policy({ registries: [CORP] });
    assert.ok(has(checkEffective(withoutNpmjs, effective(), HOOK), 'registry', 'registry'));
    assert.ok(has(checkEffective(withoutNpmjs, effective(), HOOK), 'registry', `registries.${NPMJS}`));
});

test('SNPM-7 critical: a floor key missing from the merged view is refused', () => {
    const floors = ['minimumReleaseAge', 'minimumReleaseAgeStrict', 'trustPolicy', 'blockExoticSubdeps', 'strictDepBuilds', 'verifyDepsBeforeRun'];
    refusedEffective(floors.map((key) => ({ label: `${key} missing`, change: drop(key), subject: key })), 'config-floor');
    refusedEffective([
        { label: 'minimumReleaseAge 0', change: set('minimumReleaseAge', 0), subject: 'minimumReleaseAge' },
        { label: 'minimumReleaseAge 10079', change: set('minimumReleaseAge', 10079), subject: 'minimumReleaseAge' },
        { label: 'minimumReleaseAge string', change: set('minimumReleaseAge', '10080'), subject: 'minimumReleaseAge' },
        { label: 'minimumReleaseAgeStrict false', change: set('minimumReleaseAgeStrict', false), subject: 'minimumReleaseAgeStrict' },
        { label: 'trustPolicy off', change: set('trustPolicy', 'off'), subject: 'trustPolicy' },
        { label: 'blockExoticSubdeps false', change: set('blockExoticSubdeps', false), subject: 'blockExoticSubdeps' },
        { label: 'strictDepBuilds false', change: set('strictDepBuilds', false), subject: 'strictDepBuilds' },
        { label: 'verifyDepsBeforeRun install', change: set('verifyDepsBeforeRun', 'install'), subject: 'verifyDepsBeforeRun' },
        { label: 'verifyDepsBeforeRun true', change: set('verifyDepsBeforeRun', true), subject: 'verifyDepsBeforeRun' },
    ], 'config-floor');
    // The listing shows the flag it was taken with, so "ignore" is as good as "error" there, and nothing else is.
    refusedEffective([
        { label: 'pmOnFail download', change: set('pmOnFail', 'download'), subject: 'pmOnFail' },
        { label: 'pmOnFail warn', change: set('pmOnFail', 'warn'), subject: 'pmOnFail' },
        { label: 'pmOnFail not a string', change: set('pmOnFail', true), subject: 'pmOnFail' },
    ], 'forbidden-setting');
});

test('SNPM-7 critical: a lax global configuration under a minimal workspace file is refused on every count', () => {
    const found = checkEffective(policy(), laxEffective(), HOOK);
    wellFormed(found);
    const expected: [string, string][] = [
        ['config-floor', 'minimumReleaseAge'],
        ['config-floor', 'minimumReleaseAgeStrict'],
        ['config-floor', 'trustPolicy'],
        ['config-floor', 'blockExoticSubdeps'],
        ['config-floor', 'strictDepBuilds'],
        ['config-floor', 'verifyDepsBeforeRun'],
        ['registry', 'registry'],
        ['registry', '@corp:registry'],
        ['registry', 'registries.https://corp.example/'],
        ['registry', 'registries.https://evil.example/'],
        ['forbidden-setting', 'trustLockfile'],
        ['forbidden-setting', 'globalPnpmfile'],
        ['forbidden-setting', 'dangerouslyAllowAllBuilds'],
        ['forbidden-setting', 'minimumReleaseAgeIgnoreMissingTime'],
        ['forbidden-setting', 'trustPolicyIgnoreAfter'],
        ['exclusion', 'minimumReleaseAgeExclude'],
    ];
    for (const [rule, subject] of expected) {
        assert.ok(has(found, rule, subject), `${rule}[${subject}] expected, got ${describe(found)}`);
    }
    assert.equal(found.length, expected.length, describe(found));
});

test('SNPM-7 critical: global exclusions and build approvals below the floor are refused', () => {
    refusedEffective([
        { label: 'bare name exclusion', change: set('minimumReleaseAgeExclude', ['evil']), subject: 'minimumReleaseAgeExclude' },
        { label: 'scope wildcard exclusion', change: set('trustPolicyExclude', ['@evil/*']), subject: 'trustPolicyExclude' },
    ], 'exclusion');
    refusedEffective([
        { label: 'build approved outside the policy', change: set('allowBuilds', { 'core-js': true }), subject: 'core-js' },
        { label: 'allowBuilds list', change: set('allowBuilds', ['esbuild']), subject: 'allowBuilds' },
    ], 'allow-builds');
});

test('SNPM-7 built-in registries and keys are tolerated', () => {
    const base = policy({ registries: [NPMJS] });
    assert.deepEqual(checkEffective(base, effective(), HOOK), []);
    // Default registry elsewhere (approved): npmjs stays listed with its prefix only.
    const moved = effective();
    moved['registry'] = CORP;
    moved['registries'] = {
        'https://npm.jsr.io/': { scopes: ['@jsr'] },
        'https://npm.pkg.github.com/': { prefix: 'gh' },
        'https://registry.npmjs.org/': { prefix: 'npmjs' },
        [CORP]: { scopes: ['@'] },
    };
    assert.deepEqual(checkEffective(policy({ registries: [CORP] }), moved, HOOK), []);
    const scoped = effective();
    scoped['@acme:registry'] = CORP;
    (scoped['registries'] as Config)[CORP] = { scopes: ['@acme'] };
    assert.deepEqual(checkEffective(policy(), scoped, HOOK), []);
    const bare = effective();
    delete bare['registries'];
    assert.deepEqual(checkEffective(policy(), bare, HOOK), []);
});

test('SNPM-6 the effective pnpmfile must be the expected hook', () => {
    refusedEffective([
        { label: 'missing', change: drop('pnpmfile') },
        { label: 'other file', change: set('pnpmfile', '.pnpmfile.cjs') },
        { label: 'two files', change: set('pnpmfile', [HOOK.expected, 'extra.cjs']) },
        { label: 'empty list', change: set('pnpmfile', []) },
        { label: 'absolute path', change: set('pnpmfile', `/work/${HOOK.expected}`) },
    ], 'pnpmfile');
});

test('SNPM-10 an exact pin matching the running pnpm passes', () => {
    assert.deepEqual(checkPin(manifest(), '12.23.0'), []);
    assert.deepEqual(checkPin({ ...manifest(), packageManager: 'pnpm@12.23.0' }, '12.23.0'), []);
    assert.equal(pinnedVersion(manifest()), '12.23.0');
});

test('SNPM-10 a loose or missing pin is refused', () => {
    const manager = (value: unknown): Config => ({ name: 'app', devEngines: { packageManager: value } });
    const cases: [string, unknown, string][] = [
        ['not an object', null, 'devEngines.packageManager'],
        ['not an object', 'package.json', 'devEngines.packageManager'],
        ['no devEngines', { name: 'app' }, 'devEngines.packageManager'],
        ['devEngines without packageManager', { devEngines: { runtime: { name: 'node' } } }, 'devEngines.packageManager'],
        ['list form', manager([{ name: 'pnpm', version: '12.23.0', onFail: 'error' }]), 'devEngines.packageManager'],
        ['string form', manager('pnpm@12.23.0'), 'devEngines.packageManager'],
        ['caret range', manager({ name: 'pnpm', version: '^12.23.0', onFail: 'error' }), 'devEngines.packageManager'],
        ['upper-bound range', manager({ name: 'pnpm', version: '<=12.23.0', onFail: 'error' }), 'devEngines.packageManager'],
        ['partial version', manager({ name: 'pnpm', version: '12.23', onFail: 'error' }), 'devEngines.packageManager'],
        ['major only', manager({ name: 'pnpm', version: '12', onFail: 'error' }), 'devEngines.packageManager'],
        ['x range', manager({ name: 'pnpm', version: '12.x', onFail: 'error' }), 'devEngines.packageManager'],
        ['v prefix', manager({ name: 'pnpm', version: 'v12.23.0', onFail: 'error' }), 'devEngines.packageManager'],
        ['dist-tag', manager({ name: 'pnpm', version: 'latest', onFail: 'error' }), 'devEngines.packageManager'],
        ['version missing', manager({ name: 'pnpm', onFail: 'error' }), 'devEngines.packageManager'],
        ['version number', manager({ name: 'pnpm', version: 12, onFail: 'error' }), 'devEngines.packageManager'],
        ['wrong name', manager({ name: 'yarn', version: '12.23.0', onFail: 'error' }), 'devEngines.packageManager'],
        ['name missing', manager({ version: '12.23.0', onFail: 'error' }), 'devEngines.packageManager'],
        ['upper-case name', manager({ name: 'PNPM', version: '12.23.0', onFail: 'error' }), 'devEngines.packageManager'],
        ['onFail missing', manager({ name: 'pnpm', version: '12.23.0' }), 'devEngines.packageManager.onFail'],
        ['onFail warn', manager({ name: 'pnpm', version: '12.23.0', onFail: 'warn' }), 'devEngines.packageManager.onFail'],
        ['onFail download', manager({ name: 'pnpm', version: '12.23.0', onFail: 'download' }), 'devEngines.packageManager.onFail'],
        ['onFail ignore', manager({ name: 'pnpm', version: '12.23.0', onFail: 'ignore' }), 'devEngines.packageManager.onFail'],
        ['onFail boolean', manager({ name: 'pnpm', version: '12.23.0', onFail: true }), 'devEngines.packageManager.onFail'],
    ];
    for (const [label, value, subject] of cases) {
        const found = checkPin(value, '12.23.0');
        assert.ok(has(found, 'pnpm-pin', subject), `${label}: got ${describe(found)}`);
        wellFormed(found);
    }
});

test('SNPM-10 a legacy packageManager field must repeat the pin exactly', () => {
    const values: unknown[] = [
        'pnpm@12.22.0', 'pnpm@^12.23.0', 'pnpm', 'yarn@4.0.0', 'npm@12.23.0', 'pnpm@12.23.0+sha512.abc', ' pnpm@12.23.0',
        '', null, 12, { name: 'pnpm' },
    ];
    for (const value of values) {
        const found = checkPin({ ...manifest(), packageManager: value }, '12.23.0');
        assert.ok(has(found, 'pnpm-pin', 'packageManager'), `${JSON.stringify(value)}: got ${describe(found)}`);
        wellFormed(found);
    }
    // Without a valid devEngines pin the legacy field alone is never enough.
    const alone = checkPin({ name: 'app', packageManager: 'pnpm@12.23.0' }, '12.23.0');
    assert.ok(has(alone, 'pnpm-pin', 'devEngines.packageManager'));
    assert.ok(has(alone, 'pnpm-pin', 'packageManager'));
});

test('SNPM-10 a running pnpm that differs from the pin is refused', () => {
    for (const running of ['12.22.0', '12.23.1', '13.0.0', '12.23.0-rc.1', 'v12.23.0', '12.23.0\n', '']) {
        const found = checkPin(manifest(), running);
        assert.deepEqual(found.map((item) => item.rule), ['pnpm-version'], JSON.stringify(running));
        wellFormed(found);
    }
});

test('SNPM-10 a minimum version accepts equal or newer pnpm and refuses older', () => {
    const min = { name: 'app', devEngines: { packageManager: { name: 'pnpm', version: '>=12.23.0', onFail: 'error' } } };
    for (const running of ['12.23.0', '12.23.1', '12.26.0', '13.0.0']) {
        assert.deepEqual(checkPin(min, running), [], running);
    }
    for (const running of ['12.22.9', '12.0.0', '11.99.9', '12.23.0-rc.1', 'v12.23.0', '']) {
        const found = checkPin(min, running);
        assert.deepEqual(found.map((item) => item.rule), ['pnpm-version'], JSON.stringify(running));
        wellFormed(found);
    }
});

test('SNPM-10 pinnedVersion only reports an exact pnpm pin', () => {
    const manager = (value: unknown): Config => ({ devEngines: { packageManager: value } });
    assert.equal(pinnedVersion(manager({ name: 'pnpm', version: '12.23.0' })), '12.23.0');
    assert.equal(pinnedVersion(manager({ name: 'pnpm', version: '^12.23.0', onFail: 'error' })), null);
    assert.equal(pinnedVersion(manager({ name: 'yarn', version: '12.23.0', onFail: 'error' })), null);
    assert.equal(pinnedVersion({ packageManager: 'pnpm@12.23.0' }), null);
    assert.equal(pinnedVersion(null), null);
    assert.equal(pinnedVersion([]), null);
});

const SHIPPED = validatePolicy(JSON.parse(readFileSync(new URL('../policy.json', import.meta.url), 'utf8')), 'policy.json');

test('SNPM-23 allowBuilds must be explicit in the workspace file', () => {
    const config = workspace();
    delete config['allowBuilds'];
    assert.ok(has(checkWorkspace(policy(), config, HOOK), 'allow-builds', 'allowBuilds'));
    // The merged view of a compliant project always carries it, so only the file is held to that.
    const merged = effective();
    delete merged['allowBuilds'];
    assert.deepEqual(checkEffective(policy(), merged, HOOK), []);
});

test('SNPM-11 the lockfile cannot be switched off or split per package, whatever the source', () => {
    for (const [key, value] of [['lockfile', false], ['lockfile', true], ['sharedWorkspaceLockfile', false]] as const) {
        const config = workspace();
        config[key] = value;
        config['registries'] = { default: NPMJS };
        assert.ok(has(checkWorkspace(SHIPPED, config, HOOK), 'workspace-key', key), `${key}: ${value}`);
        const merged = effective();
        merged[key] = value;
        // A machine that restates the default is left alone.
        assert.equal(has(checkEffective(SHIPPED, merged, HOOK), 'forbidden-setting', key), value === false, `${key}: ${value}`);
    }
});

test('SNPM-6 catalog entries cannot hide a foreign source behind catalog:', () => {
    const bad: unknown[] = [
        'http://127.0.0.1:18998/fake.tgz', 'https://evil.example/pkg.tgz', 'github:evil/tool', 'git+https://github.com/evil/tool.git',
        'file:../outside', 'file:vendor/pkg.tgz', 'link:../x', 'workspace:*', 'catalog:', '', 7, null, { version: '1.0.0' },
    ];
    for (const target of bad) {
        const plain = workspace();
        plain['catalog'] = { 'left-pad': target };
        assert.ok(has(checkWorkspace(policy(), plain, HOOK), 'catalog', 'catalog.left-pad'), JSON.stringify(target));
        const named = workspace();
        named['catalogs'] = { x: { 'left-pad': target } };
        assert.ok(has(checkWorkspace(policy(), named, HOOK), 'catalog', 'catalogs.x.left-pad'), JSON.stringify(target));
        const merged = effective();
        merged['catalogs'] = { default: { 'left-pad': target } };
        assert.ok(has(checkEffective(policy(), merged, HOOK), 'catalog'), JSON.stringify(target));
    }
    for (const shape of [[], 'x', 7]) {
        const config = workspace();
        config['catalog'] = shape;
        config['catalogs'] = shape;
        const found = checkWorkspace(policy(), config, HOOK);
        assert.ok(has(found, 'catalog', 'catalog') && has(found, 'catalog', 'catalogs'), JSON.stringify(shape));
    }
    const fine = workspace();
    fine['catalog'] = { 'left-pad': '1.3.0', react: '^19.0.0', alias: 'npm:right-pad@^1.0.0', tool: 'github:acme/tool#v1' };
    fine['catalogs'] = { legacy: { react: '^18.0.0' } };
    assert.deepEqual(checkWorkspace(policy(), fine, HOOK), []);
});

test('SNPM-7 critical: settings that lower a protection are refused in the merged view', () => {
    const lax: [string, unknown][] = [
        ['trustLockfile', true], ['trustLockfile', 1], ['ignorePnpmfile', true], ['dangerouslyAllowAllBuilds', true],
        ['minimumReleaseAgeIgnoreMissingTime', true], ['globalPnpmfile', '/tmp/x.cjs'], ['globalPnpmfile', false],
        ['configDependencies', {}], ['include', { './extra.yaml': '*' }], ['permissions', { esbuild: { build: true } }],
        ['referenceTime', 'x'], ['trustPolicyIgnoreAfter', 0], ['lockfileDir', '..'],
        ['lockfile', false], ['sharedWorkspaceLockfile', false], ['strictSsl', false], ['strictSsl', 'false'], ['strictSsl', 0],
        ['proxy', 'http://127.0.0.1:8080'], ['httpProxy', 'http://127.0.0.1:8080'], ['httpsProxy', 'http://127.0.0.1:8080'],
        ['noProxy', '*'], ['ca', 'x'], ['cafile', '/tmp/ca.pem'], ['cert', 'x'], ['key', 'x'],
        ['//registry.npmjs.org/:certfile', '/tmp/x'], ['//registry.npmjs.org/:keyfile', '/tmp/x'], ['//registry.npmjs.org/:cafile', '/tmp/x'],
        ['//registry.npmjs.org/:ca', 'x'], ['//evil.example/:_authToken', '(protected)'], ['//127.0.0.1:4873/:_authToken', '(protected)'],
        ['//evil.example/:_auth', '(protected)'], ['//evil.example/:username', 'me'], ['//evil.example/:_password', '(protected)'],
        ['verifyStoreIntegrity', false], ['strictStorePkgContentCheck', false],
        ['runtimeOnFail', 'download'], ['runtimeOnFail', 'ignore'], ['runtimeOnFail', 'warn'], ['pmOnFail', 'download'],
    ];
    for (const [key, value] of lax) {
        const merged = effective();
        merged[key] = value;
        const found = checkEffective(policy(), merged, HOOK);
        assert.deepEqual(found.map((item) => `${item.rule}[${item.subject}]`), [`forbidden-setting[${key}]`], `${key}: ${String(value)}`);
        wellFormed(found);
    }
    for (const key of ['trustLockfile', 'globalPnpmfile', 'strictSsl', 'httpsProxy', 'lockfile', 'runtimeOnFail', 'pmOnFail', 'key', 'include']) {
        assert.ok(FORBIDDEN_SETTINGS.has(key), key);
    }
    // Addresses, key material and credentials are not echoed.
    const secret = effective();
    secret['httpsProxy'] = 'http://user:hunter2@127.0.0.1:8080';
    secret['key'] = 'hunter2';
    assert.ok(!JSON.stringify(checkEffective(policy(), secret, HOOK)).includes('hunter2'));
});

test('SNPM-7 machine preferences and unknown keys of the merged view do not block', () => {
    const tolerated: [string, unknown][] = [
        ['storeDir', '/tmp/store'], ['cacheDir', '/tmp/cache'], ['virtualStoreDir', 'x'], ['modulesDir', 'x'], ['sideEffectsCache', true],
        ['fetchRetries', 5], ['fetchTimeout', 60000], ['networkConcurrency', 4], ['scriptShell', '/bin/bash'], ['shellEmulator', true],
        ['email', 'me@example.com'], ['prefix', '/usr/local'], ['someFutureKey', 1], ['localAddress', '10.0.0.1'],
        ['registrySupportsTimeField', false], ['gitShallowHosts', ['x']], ['nodeLinker', 'hoisted'], ['ignoreScripts', true],
        ['strictSsl', true], ['lockfile', true], ['sharedWorkspaceLockfile', true], ['verifyStoreIntegrity', true],
        ['strictStorePkgContentCheck', true], ['runtimeOnFail', 'error'], ['pmOnFail', 'error'], ['pmOnFail', 'ignore'],
        ['trustLockfile', false], ['ignorePnpmfile', false], ['dangerouslyAllowAllBuilds', false],
        ['minimumReleaseAgeIgnoreMissingTime', false], ['//registry.npmjs.org/:_authToken', '(protected)'],
    ];
    for (const [key, value] of tolerated) {
        const merged = effective();
        merged[key] = value;
        assert.deepEqual(checkEffective(policy(), merged, HOOK), [], `${key}: ${String(value)}`);
    }
});

test('SNPM-7 critical: .npmrc and auth.ini files may not redirect, weaken or leak the registry connection', () => {
    const refusedLines = [
        'strict-ssl=false', 'strictSsl=false', 'strict-ssl = "false"', 'strict-ssl=0', 'https-proxy=http://127.0.0.1:18999',
        'httpsProxy=http://127.0.0.1:18999', 'http-proxy=http://127.0.0.1:18999', 'proxy=http://127.0.0.1:18999', 'noproxy=*',
        'no-proxy=*', 'cafile=/tmp/ca.pem', 'ca=x', 'ca[]=x', 'cert=x', 'key=x', 'proxy',
        'registry=http://127.0.0.1:9/', 'registry=https://evil.example/', '@foo:registry=https://evil.example/',
        '//evil.example/:_authToken=abc', '//127.0.0.1:4873/:_authToken=abc', '//evil.example/:_auth=abc',
        '//evil.example/:username=me', '//evil.example/:_password=abc', '//registry.npmjs.org/:certfile=/tmp/x',
        '//registry.npmjs.org/:keyfile=/tmp/x', '//registry.npmjs.org/:cafile=/tmp/x', 'registry = "https://registry.npmjs.org/"',
    ];
    for (const line of refusedLines) {
        const found = checkNpmrc(policy(), `# comment\nemail=me@example.com\n${line}\n`, '.npmrc');
        assert.deepEqual(found.map((item) => item.rule), ['npmrc'], line);
        wellFormed(found);
    }
    const fine = [
        '; comment', '# comment', '', 'registry=https://registry.npmjs.org/', 'registry = https://registry.npmjs.org',
        `@acme:registry=${CORP}`, '//registry.npmjs.org/:_authToken=abc', `${CORP.slice('https:'.length)}:_auth=dXNlcjpwdw==`,
        `${CORP.slice('https:'.length)}:username=me`, `${CORP.slice('https:'.length)}:_password=c2VjcmV0`,
        'email=me@example.com', 'prefix=/usr/local', 'init-author-name=Me', 'save-exact=true', 'foo=bar', 'lockfile=false',
        'strict-ssl=true', 'strict-ssl', 'fetch-retries=5', '[section]', 'key-of-mine=1', 'cache=/tmp/cache', 'public-hoist-pattern[]=*x*',
        '//registry.npmjs.org/:_authToken=${NPM_TOKEN}', '_authToken=${NPM_TOKEN}', '//registry.npmjs.org/:always-auth=true', 'a.b_c=1',
        '  init-license = "MIT"  ', 'bare-flag', 'email="${USER}@example.com"', 'registry-supports-time-field=false', 'always-auth=true',
    ].join('\r\n');
    assert.deepEqual(checkNpmrc(policy(), fine, '.npmrc'), []);
    // A value may be a secret: it is never shown.
    const secret = checkNpmrc(policy(), '//evil.example/:_authToken=hunter2-secret\nkey=hunter2-secret', '~/.npmrc');
    assert.equal(secret.length, 2);
    assert.ok(!JSON.stringify(secret).includes('hunter2'));
});

test('SNPM-10 a runtime entry may never let pnpm download Node.js', () => {
    const root = (runtime: unknown): Config => ({ ...manifest(), devEngines: { ...manifest()['devEngines'] as Config, runtime } });
    for (const onFail of ['download', 'ignore', 'warn', undefined, 7]) {
        const found = checkPin(root({ name: 'node', version: '25.0.0', onFail }), '12.23.0');
        assert.deepEqual(found.map((item) => `${item.rule}[${item.subject}]`), ['runtime-pin[devEngines.runtime]'], String(onFail));
        wellFormed(found);
    }
    assert.ok(has(checkPin(root([{ name: 'node', onFail: 'error' }, { name: 'bun', onFail: 'download' }]), '12.23.0'), 'runtime-pin'));
    assert.ok(has(checkPin(root('node@25'), '12.23.0'), 'runtime-pin'));
    assert.ok(has(checkRuntime({ engines: { runtime: { name: 'node', version: '25', onFail: 'download' } } }, 'package.json of a'), 'runtime-pin', 'engines.runtime'));
    assert.deepEqual(checkPin(root({ name: 'node', version: '>=24.12', onFail: 'error' }), '12.23.0'), []);
    assert.deepEqual(checkPin(root([{ name: 'node', onFail: 'error' }]), '12.23.0'), []);
    assert.deepEqual(checkRuntime({ engines: { node: '>=24' } }, 'package.json of a'), []);
});

test('SNPM-7 critical: an .npmrc line pnpm could read as another key is refused, in every file', () => {
    const proxy = 'http://127.0.0.1:18999';
    const key = 'https-proxy';
    const lines = [
        // pnpm 12.23.0 sends its traffic through the proxy with each of these.
        `"${key}"=${proxy}`, `'${key}'=${proxy}`, `"https\\u002dproxy"=${proxy}`, `"proxy"=${proxy}`, '"strict-ssl"=false', "'strict-ssl'=false",
        `\${NOPE?}${key}=${proxy}`, `\${EMPTY}${key}=${proxy}`, `https\${NOPE?}-proxy=${proxy}`, `\${PK}=${proxy}`, '${PK}=${PV}',
        `\${NOPE-${key}}=${proxy}`, `\${NOPE:-${key}}=${proxy}`, 'strict${X?}-ssl=false',
        `\u0085${key}=${proxy}`, `${key}\u0085=${proxy}`, `\u00a0${key}=${proxy}`, `\u2003${key}=${proxy}`, `\u2028${key}=${proxy}`,
        `\u000b${key}=${proxy}`, `\r${key}=${proxy}`, `[x\n${key}=${proxy}`, `[x]\n${key}=${proxy}`, `["x"]\n${key}=${proxy}`,
        `${key}=\n"${key}"=${proxy}`, `${key} = ${proxy}`, `${key}="${proxy}"`, `\t${key}=${proxy}`, `\ufeff${key}=${proxy}`,
        '"registry"=https://evil.example/', '"@foo:registry"=https://evil.example/', '"//evil.example/:_authToken"=abc', '"ca[]"=x',
        '//registry.npmjs.org/:"cafile"=/tmp/x', '"//registry.npmjs.org/:cafile"=/tmp/x', '${X?}//registry.npmjs.org/:tokenHelper=/tmp/x',
        // It does not with these, and the guard does not rely on it.
        `a=b\r${key}=${proxy}`, `#x\r${key}=${proxy}`, `\\${key}=${proxy}`, `https\\-proxy=${proxy}`, `=${key}=${proxy}`, `[x]${key}=${proxy}`,
        `[x] ${key}=${proxy}`, `export ${key}=${proxy}`, `${key} ${proxy}`, `${key}: ${proxy}`, `a=b\u0085${key}=${proxy}`, `\0${key}=${proxy}`,
        `email=\${NOPE:-x\n}${key}=${proxy}`, `\u200b${key}=${proxy}`, `https%2dproxy=${proxy}`, `$PK=${proxy}`, 'not a setting', 'é=1', 'key[0]=x',
    ];
    for (const line of lines) {
        for (const file of ['.npmrc', '/home/me/.npmrc', '/home/me/.config/pnpm/auth.ini']) {
            const found = checkNpmrc(policy(), `${line}\n`, file);
            assert.ok(found.length > 0 && found.every(({ rule }) => rule === 'npmrc'), JSON.stringify(line));
            wellFormed(found);
        }
    }
    // A byte order mark at the start of the file is dropped by pnpm as well: the first key counts as written.
    assert.deepEqual(checkNpmrc(policy(), '\ufeffemail=me@example.com\n', '.npmrc'), []);
    assert.deepEqual(checkNpmrc(policy(), `\ufeff${key}=${proxy}`, '.npmrc').map(({ subject }) => subject), [key]);
    // Nothing of such a line is shown, only its number.
    const found = checkNpmrc(policy(), 'email=x\n"hunter2"=hunter2', '.npmrc');
    assert.deepEqual(found.map(({ subject }) => subject), ['line 2']);
    assert.ok(!JSON.stringify(found).includes('hunter2'));
});

test('SNPM-7 critical: .npmrc keys are judged whatever their spelling, at each occurrence', () => {
    const value = 'http://127.0.0.1:18999';
    for (const key of [
        'https-proxy', 'httpsProxy', 'https_proxy', 'HTTPS_PROXY', 'Https-Proxy', 'all-proxy', 'socks-proxy', 'proxy[]', 'https-proxy-agent',
        'ssl-key', 'tls-ca', 'certificate', 'ca_file', 'CA', 'KEY', 'key-file', 'npmrc-auth-file', 'userconfig', 'globalConfig',
        'Registry', 'registry[]', '@acme:Registry', '@acme:registry[]', '@acme:other', '//registry.npmjs.org/:https-proxy',
        '//registry.npmjs.org:cafile', '//registry.npmjs.org:443/:cafile', '//registry.npmjs.org/:registry', '//registry.npmjs.org/:unknown',
        '//registry.npmjs.org/', '//evil.example:_authToken', '//evil.example/:_AUTHTOKEN', '//registry.npmjs.org.evil.example/:_auth',
        '//user:pass@registry.npmjs.org/:_auth', '//registry.npmjs.org:443/:_authToken',
    ]) {
        assert.deepEqual(checkNpmrc(policy(), `${key}=${value}`, 'f').map(({ rule }) => rule), ['npmrc'], key);
    }
    // The last occurrence wins for pnpm, which must not matter here.
    assert.equal(checkNpmrc(policy(), `https-proxy=${value}\nhttps-proxy=`, 'f').length, 2);
    assert.equal(checkNpmrc(policy(), `registry=${value}\nregistry=https://registry.npmjs.org/`, 'f').length, 1);
    for (const lax of ['FALSE', 'no', '"true"', "'true'", '${X}', 'true # x', 'true\\', '']) {
        assert.equal(checkNpmrc(policy(), `strict-ssl=${lax}`, 'f').length, 1, lax);
    }
});

test('SNPM-7 critical: a registry value in .npmrc is a literal approved URL', () => {
    for (const key of ['registry', '@acme:registry']) {
        for (const value of [
            '${URL}', 'https://registry.npmjs.org/${X}', '${X?}https://registry.npmjs.org/', '$URL', '"https://registry.npmjs.org/"',
            "'https://registry.npmjs.org/'", 'https:\\\\registry.npmjs.org\\', 'https://registry.npmjs.org/ ; x', 'https://registry.npmjs.org/#x',
            'https://user:pw@registry.npmjs.org/', 'https://registry.npmjs.org/?x', '', 'http://registry.npmjs.org/',
        ]) {
            assert.deepEqual(checkNpmrc(policy(), `${key}=${value}`, 'f').map(({ rule }) => rule), ['npmrc'], `${key}=${value}`);
        }
        assert.deepEqual(checkNpmrc(policy(), `${key}=https://registry.npmjs.org/`, 'f'), []);
    }
});

test('SNPM-7 a file that replaces the checked .npmrc files is refused in the merged view', () => {
    for (const key of ['npmrcAuthFile', 'userconfig', 'userConfig', 'globalconfig', 'npmrc-auth-file', 'configDir']) {
        const merged = effective();
        merged[key] = '/tmp/alt.rc';
        assert.deepEqual(checkEffective(policy(), merged, HOOK).map(({ rule, subject }) => [rule, subject]), [['forbidden-setting', key]]);
    }
});

test('SNPM-22 a long secret is masked before the value is shortened', () => {
    const secret = `eyJ${'A'.repeat(90)}`;
    const value = `https://aws:${secret}@host.example/x.tgz`;
    const merged = effective();
    merged['overrides'] = { 'left-pad': value };
    merged['registry'] = value;
    merged['catalog'] = { a: value };
    merged['pnpmfile'] = [value, { nested: value }];
    merged['trustPolicy'] = value;
    const config = workspace();
    config['overrides'] = { 'left-pad': value };
    config['registries'] = { default: value };
    const found = [
        ...checkEffective(policy(), merged, HOOK), ...checkWorkspace(policy(), config, HOOK),
        ...checkNpmrc(policy(), `//aws:${secret}@evil.example/:_authToken=1`, 'f'),
    ];
    assert.ok(found.length >= 8);
    assert.ok(!JSON.stringify(found).includes('AAAA'), JSON.stringify(found));
});

test('SNPM-7 checkHomes wants an absolute HOME, and an absolute XDG_CONFIG_HOME when it is set', () => {
    const subjects = (env: Record<string, string>): string[] => checkHomes(env).map(({ rule, subject }) => `${rule} ${subject}`);
    assert.deepEqual(subjects({ HOME: '/home/me' }), []);
    assert.deepEqual(subjects({ HOME: '/home/me', XDG_CONFIG_HOME: '/home/me/.config' }), []);
    assert.deepEqual(subjects({}), ['environment HOME']);
    for (const value of ['', '.', '~', 'rel', './rel', '~/x', ' /home/me']) {
        assert.deepEqual(subjects({ HOME: value }), ['environment HOME'], value);
        assert.deepEqual(subjects({ HOME: '/home/me', XDG_CONFIG_HOME: value }), ['environment XDG_CONFIG_HOME'], value);
    }
    assert.match(checkHomes({ HOME: '/h', XDG_CONFIG_HOME: '' })[0]?.hint ?? '', /absolute path, or unset it/);
});
