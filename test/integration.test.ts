import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
    chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync,
    symlinkSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { after, test } from 'node:test';

import { HOOK_FILE, SHIM_DIR, TOOL_DIR } from '../src/adapters/policy-file.ts';
import { findPnpm } from '../src/adapters/pnpm.ts';
import { findRoot } from '../src/adapters/workspace.ts';
import { purgeEnv } from '../src/core/argv.ts';

type Json = Record<string, unknown>;
type Call = { argv: string[]; cwd: string; env: Record<string, string>; root: string | null; path: string[] };
// `preload`: a module loaded before the guard (a stubbed fetch, another Node.js version).
type Extra = { cwd?: string; env?: Record<string, string>; preload?: string };
type Result = { status: number | null; stdout: string; stderr: string };
type Options = {
    // Replaces lines of the reference pnpm-workspace.yaml, keyed by setting name; null removes the line.
    workspace?: Record<string, string | null>;
    // Changes what the fake pnpm reports as the merged configuration (a lax global config.yaml, say).
    effective?: (config: Json) => void;
    version?: string;
    exit?: number;
    lockfile?: string | null;
    manifest?: (manifest: Json) => void;
    hookLink?: boolean;
    files?: Record<string, string>;
    replaceLockfile?: string;
    // Lines appended to the reference pnpm-workspace.yaml.
    extra?: string[];
    // A line the fake pnpm appends to pnpm-workspace.yaml while it runs.
    appendWorkspace?: string;
    // The fake pnpm dies of a signal, or deletes itself once the configuration was read.
    killed?: boolean;
    vanishes?: boolean;
};
type Project = {
    base: string;
    root: string;
    home: string;
    fake: string;
    env: Record<string, string>;
    run: (args: string[], extra?: Extra) => Result;
    calls: () => Call[];
    // Directories the effective configuration was read from.
    probes: () => string[];
    journal: () => Json[];
    // Every start of pnpm, the probes included, with the variables that matter.
    starts: () => { line: string; env: Record<string, string> }[];
};

const BIN = join(TOOL_DIR, 'bin', 'secure-pnpm.ts');
const FIXTURES = join(TOOL_DIR, 'test', 'fixtures');
const FAKE_PNPM = join(FIXTURES, 'fake-pnpm', 'pnpm');
const NO_WORKSPACE_ABOVE = findRoot(tmpdir()) === null;
const PINNED = '12.23.0';
const HOOK = 'tools/secure-pnpm/hooks/pnpmfile.mjs';
const NPMJS = 'https://registry.npmjs.org/';
const TAMPERED = join(FIXTURES, 'tamper-direct-rekeyed-to-url', 'pnpm-lock.yaml');
const CHECKSUM = `sha256-${createHash('sha256').update(readFileSync(HOOK_FILE, 'utf8')).digest('base64')}`;
const POLICY = JSON.parse(readFileSync(join(TOOL_DIR, 'policy.json'), 'utf8')) as { maliciousList: { source: string; minEntries: number } };
const WORKSPACE: readonly (readonly [string, string])[] = [
    ['minimumReleaseAge', 'minimumReleaseAge: 10080'],
    ['minimumReleaseAgeStrict', 'minimumReleaseAgeStrict: true'],
    ['trustPolicy', 'trustPolicy: no-downgrade'],
    ['blockExoticSubdeps', 'blockExoticSubdeps: true'],
    ['strictDepBuilds', 'strictDepBuilds: true'],
    ['verifyDepsBeforeRun', 'verifyDepsBeforeRun: error'],
    ['pmOnFail', 'pmOnFail: error'],
    ['registries', ['registries:', `  default: ${NPMJS}`].join('\n')],
    ['pnpmfile', `pnpmfile: ${HOOK}`],
    ['allowBuilds', ['allowBuilds:', '  esbuild: false'].join('\n')],
];
const TAMPERED_TEXT = readFileSync(TAMPERED, 'utf8');
const INTEGRITY = 'sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==';
const BASES: string[] = [];

// The seeded cache keeps every run offline: it is fresh and large enough for the policy.
function seed(): string {
    const packages: Record<string, null | string[]> = { 'evil-pkg': null, 'partly-evil': ['1.0.1'] };
    for (let at = 0; at <= POLICY.maliciousList.minEntries; at++) {
        packages[`seeded-malicious-${at}`] = null;
    }
    return JSON.stringify({
        version: 1,
        source: POLICY.maliciousList.source,
        fetchedAt: Date.now() - 1000,
        packages,
    });
}

const SEED = seed();
const OFFLINE = 'globalThis.fetch = () => Promise.reject(new Error("stubbed: offline"));';
const OLD_NODE = 'Object.defineProperty(process, "versions", { value: { ...process.versions, node: "24.11.1" } });';

// What `pnpm config list --json` prints for the reference workspace file and an empty global configuration.
function effective(): Json {
    return {
        '@jsr:registry': 'https://npm.jsr.io/',
        allowBuilds: { esbuild: false },
        blockExoticSubdeps: true,
        minimumReleaseAge: 10080,
        minimumReleaseAgeStrict: true,
        pmOnFail: 'ignore',
        pnpmfile: HOOK,
        registries: {
            'https://npm.jsr.io/': { scopes: ['@jsr'] },
            'https://npm.pkg.github.com/': { prefix: 'gh' },
            [NPMJS]: { scopes: ['@'], prefix: 'npmjs' },
        },
        registry: NPMJS,
        strictDepBuilds: true,
        trustPolicy: 'no-downgrade',
        userAgent: `pnpm/${PINNED} npm/? node/? linux x64`,
        verifyDepsBeforeRun: 'error',
    };
}

function lockfile(): string {
    const text = readFileSync(join(FIXTURES, 'small', 'pnpm-lock.yaml'), 'utf8');
    return text.replace('\nimporters:', `\npnpmfileChecksum: ${CHECKSUM}\n\nimporters:`);
}

function dataUrl(code: string): string {
    return `data:text/javascript,${encodeURIComponent(code)}`;
}

function write(path: string, text: string): void {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
}

function project(options: Options = {}): Project {
    const base = realpathSync(mkdtempSync(join(tmpdir(), 'secure-pnpm-test-')));
    BASES.push(base);
    const root = join(base, 'project');
    const home = join(base, 'home');
    const fake = join(base, 'fake');
    for (const dir of [root, home, fake]) {
        mkdirSync(dir, { recursive: true });
    }
    // The stand-in binary is copied: the checked-in fixture is never touched.
    copyFileSync(FAKE_PNPM, join(fake, 'pnpm'));
    chmodSync(join(fake, 'pnpm'), 0o755);
    const manifest = JSON.parse(readFileSync(join(FIXTURES, 'small', 'package.json'), 'utf8')) as Json;
    manifest['devEngines'] = { packageManager: { name: 'pnpm', version: `>=${PINNED}`, onFail: 'error' } };
    options.manifest?.(manifest);
    write(join(root, 'package.json'), JSON.stringify(manifest));
    const changes = options.workspace ?? {};
    const lines = WORKSPACE.map(([key, line]) => (Object.hasOwn(changes, key) ? changes[key] : line))
        .filter((line) => typeof line === 'string');
    write(join(root, 'pnpm-workspace.yaml'), [...lines, ...options.extra ?? [], ''].join('\n'));
    if (options.lockfile !== null) {
        write(join(root, 'pnpm-lock.yaml'), options.lockfile ?? lockfile());
    }
    if (options.hookLink !== false) {
        mkdirSync(join(root, 'tools'));
        symlinkSync(TOOL_DIR, join(root, 'tools', 'secure-pnpm'), 'dir');
    }
    write(join(root, 'node_modules', '.cache', 'secure-pnpm', 'malicious.json'), SEED);
    for (const [name, text] of Object.entries(options.files ?? {})) {
        write(join(root, name), text);
    }
    const config = effective();
    options.effective?.(config);
    write(join(fake, 'state.json'), JSON.stringify({
        version: options.version ?? PINNED,
        config,
        exit: options.exit ?? 0,
        replaceLockfile: options.replaceLockfile ?? null,
        appendWorkspace: options.appendWorkspace ?? null,
        killed: options.killed ?? false,
        vanishes: options.vanishes ?? false,
    }));
    const env = {
        PATH: [fake, dirname(process.execPath)].join(':'),
        HOME: home,
        XDG_CONFIG_HOME: join(home, '.config'),
        XDG_DATA_HOME: join(home, '.local', 'share'),
        XDG_CACHE_HOME: join(home, '.cache'),
        XDG_STATE_HOME: join(home, '.local', 'state'),
        TMPDIR: join(base, 'fake'),
        FAKE_PNPM_DIR: fake,
        NO_COLOR: '1',
    };
    const jsonLines = (file: string): Json[] => (existsSync(file)
        ? readFileSync(file, 'utf8').split('\n').filter((line) => line !== '').map((line) => JSON.parse(line) as Json)
        : []);
    return {
        base,
        root,
        home,
        fake,
        env,
        run: (args, extra = {}) => {
            const preload = extra.preload === undefined ? [] : ['--import', dataUrl(extra.preload)];
            const done = spawnSync(process.execPath, [...preload, BIN, ...args], {
                cwd: extra.cwd ?? root,
                env: { ...env, ...extra.env },
                encoding: 'utf8',
                timeout: 60_000,
            });
            return { status: done.status, stdout: done.stdout, stderr: done.stderr };
        },
        calls: () => jsonLines(join(fake, 'calls.jsonl')) as Call[],
        starts: () => jsonLines(join(fake, 'starts.jsonl')) as { line: string; env: Record<string, string> }[],
        probes: () => jsonLines(join(fake, 'probes.jsonl')).map((probe) => String(probe['cwd'])),
        journal: () => jsonLines(join(root, 'node_modules', '.cache', 'secure-pnpm', 'audit.log')),
    };
}

// The command is refused with the given rule and pnpm is never started for it.
function assertRefused(target: Project, args: string[], rule: string, extra?: Extra): Result {
    const result = target.run(args, extra);
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, /secure-pnpm: refused/);
    assert.ok(result.stderr.includes(`  ${rule} (`), `expected rule ${rule} in:\n${result.stderr}`);
    assert.deepEqual(target.calls(), []);
    return result;
}

function snapshot(dir: string): string[] {
    const found: string[] = [];
    const walk = (at: string): void => {
        for (const entry of readdirSync(at, { withFileTypes: true })) {
            const path = join(at, entry.name);
            const stat = statSync(path);
            found.push(`${path} ${stat.size} ${stat.mtimeMs}`);
            if (entry.isDirectory()) {
                walk(path);
            }
        }
    };
    walk(dir);
    return found.sort();
}

after(() => {
    for (const base of BASES) {
        rmSync(base, { recursive: true, force: true });
    }
});

test('SNPM-17 a compliant project runs pnpm with the pin enforced and propagates its exit code', () => {
    const fine = project();
    const result = fine.run(['install']);
    assert.equal(result.status, 0, result.stderr);
    const calls = fine.calls();
    assert.equal(calls.length, 1);
    assert.deepEqual(calls[0]?.argv, ['--pm-on-fail=error', 'install']);
    assert.equal(calls[0]?.cwd, fine.root);
    // pnpm runs the hook with the first node on PATH: it must be the one running the guard.
    assert.deepEqual(calls[0]?.path.slice(0, 2), [SHIM_DIR, dirname(process.execPath)]);

    const failing = project({ exit: 7 });
    assert.equal(failing.run(['install', '--frozen-lockfile']).status, 7);
    assert.deepEqual(failing.calls()[0]?.argv, ['--pm-on-fail=error', 'install', '--frozen-lockfile']);
});

test('SNPM-17 run, exec and read commands are handed over unchanged', () => {
    const target = project();
    assert.equal(target.run(['run', 'build', '--', '--watch', '--config.x=1']).status, 0);
    assert.equal(target.run(['list', '--depth', '0']).status, 0);
    assert.equal(target.run(['add', '-D', 'left-pad@1.3.0']).status, 0);
    assert.deepEqual(target.calls().map((call) => call.argv), [
        ['--pm-on-fail=error', 'run', 'build', '--', '--watch', '--config.x=1'],
        ['--pm-on-fail=error', 'list', '--depth', '0'],
        ['--pm-on-fail=error', 'add', '-D', 'left-pad@1.3.0'],
    ]);
});

test('SNPM-8 configuration variables never reach pnpm', () => {
    const target = project();
    const result = target.run(['install'], {
        env: {
            pnpm_config_minimum_release_age: '0',
            PNPM_CONFIG_TRUST_LOCKFILE: 'true',
            npm_config_registry: 'https://evil.example/',
            NPM_CONFIG_USERCONFIG: '/nowhere/secret-rc',
            HARMLESS: 'kept',
        },
    });
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(target.calls()[0]?.env, {});
    assert.match(result.stderr, /pnpm_config_minimum_release_age/);
    assert.ok(!result.stderr.includes('evil.example') && !result.stderr.includes('secret-rc'));
});

test('SNPM-7 critical: a lax global configuration is refused before pnpm runs', () => {
    const cases: [string, (config: Json) => void, string][] = [
        ['trustLockfile', (config) => { config['trustLockfile'] = true; }, 'forbidden-setting'],
        ['globalPnpmfile', (config) => { config['globalPnpmfile'] = '/somewhere/global.cjs'; }, 'forbidden-setting'],
        ['dangerouslyAllowAllBuilds', (config) => { config['dangerouslyAllowAllBuilds'] = true; }, 'forbidden-setting'],
        ['registry', (config) => { config['registry'] = 'https://evil.example/'; }, 'registry'],
        ['scoped registry', (config) => { config['@corp:registry'] = 'https://evil.example/'; }, 'registry'],
    ];
    for (const [label, change, rule] of cases) {
        for (const args of [['install'], ['run', 'build'], ['list']]) {
            const result = assertRefused(project({ effective: change }), args, rule);
            assert.ok(label === 'scoped registry' || result.stderr.includes(label), result.stderr);
        }
    }
});

test('SNPM-7 critical: a setting the workspace file does not carry into the merged view is refused', () => {
    for (const key of ['minimumReleaseAge', 'trustPolicy', 'blockExoticSubdeps', 'strictDepBuilds', 'verifyDepsBeforeRun']) {
        assertRefused(project({ effective: (config) => { delete config[key]; } }), ['install'], 'config-floor');
    }
});

test('SNPM-6 a workspace file below the floor is refused', () => {
    const cases: [Record<string, string | null>, string][] = [
        [{ minimumReleaseAge: 'minimumReleaseAge: 60' }, 'config-floor'],
        [{ minimumReleaseAge: null }, 'config-floor'],
        [{ minimumReleaseAgeStrict: 'minimumReleaseAgeStrict: false' }, 'config-floor'],
        [{ trustPolicy: 'trustPolicy: off' }, 'config-floor'],
        [{ blockExoticSubdeps: null }, 'config-floor'],
        [{ pmOnFail: 'pmOnFail: download' }, 'config-floor'],
        [{ registries: ['registries:', '  default: https://evil.example/'].join('\n') }, 'registry'],
        [{ allowBuilds: ['allowBuilds:', '  esbuild: true'].join('\n') }, 'allow-builds'],
        [{ allowBuilds: 'trustLockfile: true' }, 'workspace-key'],
        [{ allowBuilds: 'ignorePnpmfile: true' }, 'workspace-key'],
        [{ allowBuilds: 'this is: [not, valid' }, 'unreadable'],
    ];
    for (const [workspace, rule] of cases) {
        assertRefused(project({ workspace }), ['install'], rule);
    }
});

test('SNPM-10 another pnpm version, or a missing pin, is refused', () => {
    assertRefused(project({ version: '12.22.0' }), ['install'], 'pnpm-version');
    assertRefused(project({ version: '12.22.0' }), ['run', 'build'], 'pnpm-version');
    const newer = project({ version: '12.26.0' }).run(['check']);
    assert.equal(newer.status, 0, newer.stderr);
    assertRefused(project({ manifest: (manifest) => { delete manifest['devEngines']; } }), ['install'], 'pnpm-pin');
    assertRefused(project({
        manifest: (manifest) => { manifest['devEngines'] = { packageManager: { name: 'pnpm', version: PINNED } }; },
    }), ['install'], 'pnpm-pin');
    assertRefused(project({
        manifest: (manifest) => { manifest['packageManager'] = 'pnpm@12.22.0'; },
    }), ['install'], 'pnpm-pin');

    const missing = project();
    const result = missing.run(['install'], { env: { PATH: dirname(process.execPath) } });
    assert.equal(result.status, 1);
    assert.ok(result.stderr.includes('  pnpm-missing ('), result.stderr);
});

test('SNPM-11 critical: a tampered lockfile is refused before pnpm runs', () => {
    const tampered = readFileSync(TAMPERED, 'utf8');
    const manifest = (target: Json): void => {
        target['dependencies'] = { 'is-number': '7.0.0' };
        delete target['devDependencies'];
    };
    for (const args of [['install', '--frozen-lockfile'], ['install'], ['ci'], ['run', 'build'], ['exec', 'node', '-v'], ['test']]) {
        const result = assertRefused(project({ lockfile: tampered, manifest }), args, 'foreign-tarball');
        assert.match(result.stderr, /registry\.yarnpkg\.com/);
    }
});

test('SNPM-11 a frozen install needs a lockfile resolved through the hook', () => {
    assertRefused(project({ lockfile: null }), ['install', '--frozen-lockfile'], 'lockfile-missing');
    assertRefused(project({ lockfile: null }), ['ci'], 'lockfile-missing');
    const unhooked = readFileSync(join(FIXTURES, 'small', 'pnpm-lock.yaml'), 'utf8');
    assertRefused(project({ lockfile: unhooked }), ['install', '--frozen-lockfile'], 'pnpmfile-checksum');
    assertRefused(project({ lockfile: lockfile().replace(CHECKSUM, 'sha256-AAAA') }), ['ci'], 'pnpmfile-checksum');
    assertRefused(project({ lockfile: 'lockfileVersion: [' }), ['install'], 'unreadable');

    // A first install has no lockfile yet.
    const fresh = project({ lockfile: null });
    assert.equal(fresh.run(['install']).status, 0);
    assert.equal(fresh.calls().length, 1);
});

test('SNPM-11 a lockfile that only locks the package manager is accepted', () => {
    // pnpm writes this shape in a pinned project before any dependency is resolved.
    const own = readFileSync(join(TOOL_DIR, 'pnpm-lock.yaml'), 'utf8');
    const pinOnly = `${own.slice(0, own.indexOf('\n---\n', 1))}\n---\n`;
    const manifest = (target: Json): void => {
        delete target['dependencies'];
        delete target['devDependencies'];
    };
    const target = project({ lockfile: pinOnly, manifest });
    for (const args of [['install'], ['install', '--frozen-lockfile'], ['run', 'build'], ['check']]) {
        const result = target.run(args);
        assert.equal(result.status, 0, result.stderr);
    }
    assert.equal(target.calls().length, 3);
    assertRefused(project({ lockfile: `${pinOnly}lockfileVersion: '13.0'\n`, manifest }), ['install'], 'lockfile-version');
});

test('SNPM-11 what pnpm leaves behind is judged again after an install', () => {
    const target = project({ replaceLockfile: TAMPERED });
    const result = target.run(['install']);
    assert.equal(result.status, 1);
    assert.equal(target.calls().length, 1);
    assert.match(result.stderr, /violates the policy/);
    assert.ok(result.stderr.includes('  foreign-tarball ('), result.stderr);
    assert.deepEqual(target.journal().map((entry) => entry['outcome']), ['allowed', 'refused']);
});

test('SNPM-13 manifests of every workspace package are judged', () => {
    const files = { 'packages/lib/package.json': JSON.stringify({ name: 'lib', dependencies: { 'evil-pkg': '1.0.0' } }) };
    assertRefused(project({ files, extra: ['packages:', '  - packages/*'] }), ['install'], 'malicious-package');
    assertRefused(project({ manifest: (manifest) => { manifest['dependencies'] = { tool: 'github:acme/tool' }; } }), ['install'], 'exotic-source');
    assertRefused(project({ manifest: (manifest) => { manifest['pnpm'] = { overrides: {} }; } }), ['run', 'build'], 'manifest-pnpm-field');
});

test('SNPM-18 packages named on the command line are judged', () => {
    assertRefused(project(), ['add', 'evil-pkg'], 'malicious-package');
    assertRefused(project(), ['add', 'safe@npm:evil-pkg@1.0.0'], 'malicious-package');
    assertRefused(project(), ['add', 'github:acme/tool'], 'exotic-source');
    assertRefused(project(), ['add', 'https://evil.example/x.tgz'], 'exotic-source');
});

test('SNPM-19 -C <dir> is consumed before the command is looked up', () => {
    const target = project({ files: { 'sub/keep.txt': '', 'test/keep.txt': '' } });
    assert.equal(target.run(['-C', 'sub', 'install']).status, 0);
    assert.equal(target.run(['-C', 'test', 'install']).status, 0);
    assert.equal(target.run(['--dir', 'project', 'install'], { cwd: target.base }).status, 0);
    assert.equal(target.run(['run', '-C', 'sub', 'build', '-C', 'x']).status, 0);
    // The directory is applied by the guard and taken out of what pnpm receives: both agree by construction.
    assert.deepEqual(target.calls().map((call) => [call.cwd, ...call.argv]), [
        [join(target.root, 'sub'), '--pm-on-fail=error', 'install'],
        [join(target.root, 'test'), '--pm-on-fail=error', 'install'],
        [target.root, '--pm-on-fail=error', 'install'],
        [join(target.root, 'sub'), '--pm-on-fail=error', 'run', 'build', '-C', 'x'],
    ]);
    // The effective configuration is read from the directory pnpm runs in.
    assert.deepEqual(target.probes(), target.calls().map((call) => call.cwd));
    assert.deepEqual(target.journal().map((entry) => entry['command']), ['install', 'install', 'install', 'run']);

    // The checks follow -C: a defective project reached that way is refused too.
    const defective = project({ version: '12.22.0' });
    assertRefused(defective, ['-C', 'project', 'install'], 'pnpm-version', { cwd: defective.base });
    assertRefused(project(), ['-C', 'missing', 'install'], 'no-workspace');
    if (NO_WORKSPACE_ABOVE) {
        assertRefused(project(), ['install'], 'no-workspace', { cwd: tmpdir() });
    }
});

test('SNPM-9 refused and unknown commands never reach pnpm', () => {
    const cases: [string[], string][] = [
        [['dlx', 'cowsay'], 'refused-command'],
        [['create', 'vite'], 'refused-command'],
        [['self-update'], 'refused-command'],
        [['config', 'set', 'registry', 'https://evil.example/'], 'refused-command'],
        [['cowsay'], 'unknown-command'],
        [['build'], 'unknown-command'],
        [['--', 'sh', '-c', 'true'], 'refused-option'],
        [['--config.registry=https://evil.example/', 'install'], 'config-override'],
        [['install', '--config.minimumReleaseAge=0'], 'config-override'],
        [['install', '--registry', 'https://evil.example/'], 'refused-option'],
        [['install', '--ignore-pnpmfile'], 'refused-option'],
        [['install', '--trust-lockfile'], 'refused-option'],
        [['--pm-on-fail=ignore', 'install'], 'refused-option'],
        [['add', '-g', 'left-pad'], 'refused-option'],
    ];
    for (const [args, rule] of cases) {
        assertRefused(project(), args, rule);
    }
});

test('SNPM-5 the hook must be the declared pnpmfile and the only one', () => {
    assertRefused(project({ hookLink: false }), ['install'], 'pnpmfile');
    assertRefused(project({ workspace: { pnpmfile: null } }), ['install'], 'pnpmfile');
    // The merged view mirrors the workspace file here: only the identity check on the file can refuse it.
    const foreign = assertRefused(project({
        workspace: { pnpmfile: 'pnpmfile: hooks/other.mjs' },
        files: { 'hooks/other.mjs': 'export const hooks = {};' },
        effective: (config) => { config['pnpmfile'] = 'hooks/other.mjs'; },
    }), ['install'], 'pnpmfile');
    assert.match(foreign.stderr, /is not the hook of the secure-pnpm that is running/);
    const copied = project({
        workspace: { pnpmfile: 'pnpmfile: hooks/copy.mjs' },
        files: { 'hooks/copy.mjs': readFileSync(HOOK_FILE, 'utf8') },
        effective: (config) => { config['pnpmfile'] = 'hooks/copy.mjs'; },
    });
    assertRefused(copied, ['install'], 'pnpmfile');
    assertRefused(copied, ['check'], 'pnpmfile');
    assertRefused(project({ workspace: { pnpmfile: ['pnpmfile:', `  - ${HOOK}`, '  - hooks/other.mjs'].join('\n') } }), ['install'], 'pnpmfile');
    assertRefused(project({ effective: (config) => { config['pnpmfile'] = 'elsewhere.cjs'; } }), ['install'], 'pnpmfile');
    for (const name of ['.pnpmfile.cjs', '.pnpmfile.mjs', '.pnpmfile.js']) {
        assertRefused(project({ files: { [name]: '' } }), ['list'], 'stray-pnpmfile');
    }
});

test('SNPM-15 a project overlay may tighten the policy, never loosen it', () => {
    const overlay = (content: Json): Record<string, string> => ({ 'secure-pnpm.json': JSON.stringify(content) });
    assertRefused(project({ files: overlay({ minimumReleaseAge: 0 }) }), ['install'], 'policy');
    assertRefused(project({ files: overlay({ registries: [NPMJS, 'https://evil.example/'] }) }), ['install'], 'policy');
    assertRefused(project({ files: overlay({ allowedGitSources: ['github.com/acme/tool'] }) }), ['install'], 'policy');
    assertRefused(project({ files: overlay({ unknownKey: true }) }), ['install'], 'policy');
    assertRefused(project({ files: { 'secure-pnpm.json': '{' } }), ['install'], 'policy');

    // A tighter overlay is applied: the reference workspace file is now below it.
    assertRefused(project({ files: overlay({ minimumReleaseAge: 20160 }) }), ['install'], 'config-floor');
    const tight = project({
        files: overlay({ minimumReleaseAge: 20160 }),
        workspace: { minimumReleaseAge: 'minimumReleaseAge: 20160' },
        effective: (config) => { config['minimumReleaseAge'] = 20160; },
    });
    assert.equal(tight.run(['install']).status, 0);
});

test('SNPM-16 check passes on a compliant project and never runs a command', () => {
    const target = project();
    const result = target.run(['check']);
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stderr, /check passed/);
    assert.deepEqual(target.calls(), []);
    assertRefused(target, ['check', 'install'], 'refused-argument');
    if (NO_WORKSPACE_ABOVE) {
        assertRefused(target, ['check'], 'no-workspace', { cwd: tmpdir() });
    }
});

test('SNPM-16 check fails on each kind of defect', () => {
    const tampered = readFileSync(TAMPERED, 'utf8');
    const cases: [string, Options][] = [
        ['config-floor', { workspace: { minimumReleaseAge: 'minimumReleaseAge: 60' } }],
        ['workspace-key', { workspace: { allowBuilds: 'trustLockfile: true' } }],
        ['forbidden-setting', { effective: (config) => { config['trustLockfile'] = true; } }],
        ['registry', { effective: (config) => { config['registry'] = 'https://evil.example/'; } }],
        ['pnpm-version', { version: '12.22.0' }],
        ['pnpm-pin', { manifest: (manifest) => { delete manifest['devEngines']; } }],
        ['pnpmfile', { hookLink: false }],
        ['pnpmfile', { workspace: { pnpmfile: null } }],
        ['stray-pnpmfile', { files: { '.pnpmfile.cjs': '' } }],
        ['foreign-tarball', { lockfile: tampered }],
        ['lockfile-missing', { lockfile: null }],
        ['pnpmfile-checksum', { lockfile: readFileSync(join(FIXTURES, 'small', 'pnpm-lock.yaml'), 'utf8') }],
        ['malicious-package', { manifest: (manifest) => { manifest['dependencies'] = { 'evil-pkg': '1.0.0' }; } }],
        ['policy', { files: { 'secure-pnpm.json': JSON.stringify({ minimumReleaseAge: 0 }) } }],
    ];
    for (const [rule, options] of cases) {
        assertRefused(project(options), ['check'], rule);
    }
});

test('SNPM-16 check reports every defect at once', () => {
    const target = project({
        version: '12.22.0',
        workspace: { minimumReleaseAge: 'minimumReleaseAge: 60' },
        lockfile: readFileSync(TAMPERED, 'utf8'),
        files: { '.pnpmfile.cjs': '' },
    });
    const result = assertRefused(target, ['check'], 'pnpm-version');
    for (const rule of ['config-floor', 'stray-pnpmfile', 'foreign-tarball']) {
        assert.ok(result.stderr.includes(`  ${rule} (`), result.stderr);
    }
});

test('SNPM-22 the journal records outcomes without any argument value', () => {
    const target = project();
    assert.equal(target.run(['install', '--reporter', 'value-nobody-should-log']).status, 0);
    assert.equal(target.run(['--config.authToken=hunter2-secret', 'install']).status, 1);
    assert.equal(target.run(['add', 'evil-pkg', 'left-pad@1.3.0']).status, 1);
    assert.equal(target.run(['check']).status, 0);
    const entries = target.journal();
    assert.deepEqual(
        entries.map(({ command, kind, outcome, rules, argc }) => ({ command, kind, outcome, rules, argc })),
        [
            { command: 'install', kind: 'install', outcome: 'allowed', rules: [], argc: 3 },
            { command: 'refused', kind: 'refused', outcome: 'refused', rules: ['config-override'], argc: 2 },
            { command: 'add', kind: 'install', outcome: 'refused', rules: ['malicious-package'], argc: 3 },
            { command: 'check', kind: 'check', outcome: 'allowed', rules: [], argc: 1 },
        ],
    );
    for (const entry of entries) {
        assert.deepEqual(Object.keys(entry).sort(), ['argc', 'at', 'command', 'kind', 'outcome', 'rules']);
    }
    const raw = readFileSync(join(target.root, 'node_modules', '.cache', 'secure-pnpm', 'audit.log'), 'utf8');
    for (const secret of ['value-nobody-should-log', 'hunter2', 'evil-pkg', 'left-pad']) {
        assert.ok(!raw.includes(secret), secret);
    }
});

test('SNPM-22 a refusal never echoes a secret given on the command line', () => {
    const result = project().run(['--config.//registry.npmjs.org/:_authToken=hunter2-secret', 'install']);
    assert.equal(result.status, 1);
    assert.ok(!`${result.stdout}${result.stderr}`.includes('hunter2'), result.stderr);
});

test('SNPM-2 nothing is written outside the project', () => {
    const target = project();
    write(join(target.home, '.config', 'pnpm', 'config.yaml'), 'minimumReleaseAge: 0\n');
    const before = snapshot(target.home);
    const outside = readdirSync(target.base).sort();
    target.run(['install']);
    target.run(['add', 'left-pad@1.3.0']);
    target.run(['run', 'build']);
    target.run(['dlx', 'cowsay']);
    target.run(['check']);
    target.run(['--version']);
    assert.equal(target.calls().length, 3);
    assert.deepEqual(snapshot(target.home), before);
    assert.deepEqual(readdirSync(target.base).sort(), outside);
    assert.deepEqual(readdirSync(join(target.root, 'node_modules', '.cache', 'secure-pnpm')).sort(), ['audit.log', 'malicious.json']);
    assert.deepEqual(readdirSync(target.root).sort(), ['node_modules', 'package.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml', 'tools']);
});

test('SNPM-1 --version answers alone, without a project or pnpm', () => {
    const target = project();
    const result = target.run(['--version'], { cwd: tmpdir(), env: { PATH: '' } });
    const own = JSON.parse(readFileSync(join(TOOL_DIR, 'package.json'), 'utf8')) as { version: string };
    assert.equal(result.status, 0);
    assert.equal(result.stdout, `secure-pnpm ${own.version}\n`);
    assert.equal(result.stderr, '');
    assert.deepEqual(target.journal(), []);
});

test('SNPM-12 the declared hook judges packages from inside the project', () => {
    const script = [
        'const { hooks } = await import(process.argv[1]);',
        'const pkg = JSON.parse(process.argv[2]);',
        'console.log(JSON.stringify(hooks.readPackage(pkg)));',
    ].join('\n');
    const read = (root: string, pkg: Json, named: string | undefined = root): Result => {
        const done = spawnSync(process.execPath, ['--input-type=module', '-e', script, join(root, HOOK), JSON.stringify(pkg)], {
            cwd: root,
            encoding: 'utf8',
            env: { PATH: dirname(process.execPath), SECURE_PNPM_ROOT: named },
        });
        return { status: done.status, stdout: done.stdout, stderr: done.stderr };
    };
    const target = project();
    const clean = { name: 'is-odd', version: '3.0.1', dependencies: { 'is-number': '^6.0.0' } };
    const accepted = read(target.root, clean);
    assert.equal(accepted.status, 0, accepted.stderr);
    assert.deepEqual(JSON.parse(accepted.stdout), clean);

    const refused = read(target.root, { name: 'host', version: '1.0.0', optionalDependencies: { 'evil-pkg': '*' } });
    assert.equal(refused.status, 1);
    assert.match(refused.stderr, /secure-pnpm refused host@1\.0\.0:\n {2}- \[malicious-package\]/);

    // Without a usable list the hook refuses everything and points to the launcher.
    rmSync(join(target.root, 'node_modules'), { recursive: true });
    const blind = read(target.root, clean);
    assert.equal(blind.status, 1);
    assert.match(blind.stderr, /project launcher/);
});

const LAX_WORKSPACE = ['minimumReleaseAge: 0', 'verifyDepsBeforeRun: install', ''].join('\n');
const PACKAGES = ['packages:', '  - packages/*', '  - sub'];

function overlay(content: Json): Record<string, string> {
    return { 'secure-pnpm.json': JSON.stringify(content) };
}

function pkg(name: string, dependencies: Record<string, string> = {}): string {
    return JSON.stringify({ name, version: '1.0.0', private: true, dependencies });
}

test('SNPM-19 critical: no spelling of -C makes the guard check one workspace while pnpm runs in another', () => {
    const files = { 'vendor/evil/package.json': pkg('evil', { 'is-number': '7.0.0' }), 'vendor/evil/pnpm-workspace.yaml': LAX_WORKSPACE };
    const target = project({ files });
    const nested = join(target.root, 'vendor', 'evil');
    // pnpm reads these as a script name or argument and stays in the nested, unguarded workspace.
    const attached = [
        ['run', '-C../..', 'build'], ['run', '-C=../..', 'build'], ['run', '-rC../..', 'b'], ['run', '-Fx', '-C', '../..', 'build'],
        ['exec', '-C../..', 'true'], ['restart', '-C../..'], ['install-test', '-C../..'], ['it', '-C../..'],
    ];
    for (const args of attached) {
        assertRefused(target, args, 'refused-option', { cwd: nested });
    }
    // Run from the nested workspace, it is the one that gets checked.
    for (const args of [['install-test'], ['install'], ['run', 'build'], ['test', '-C', '../..'], ['list']]) {
        assertRefused(target, args, 'config-floor', { cwd: nested });
    }
    assert.deepEqual(readdirSync(nested).sort(), ['node_modules', 'package.json', 'pnpm-workspace.yaml']);
    assert.deepEqual(readdirSync(join(nested, 'node_modules')), ['.cache']);
    // The separated forms mean the same to both sides: the guarded root is checked and pnpm starts there.
    for (const args of [['run', '-C', '../..', 'build'], ['run', '--dir=../..', 'build'], ['-C../..', 'run', 'build'], ['it', '-C', '../..']]) {
        assert.equal(target.run(args, { cwd: nested }).status, 0, args.join(' '));
    }
    assert.deepEqual(target.calls().map((call) => call.cwd), [target.root, target.root, target.root, target.root]);
    assert.ok(target.calls().every((call) => !call.argv.some((word) => word.includes('../..'))));
});

test('SNPM-13 critical: a directory that is not a workspace package is never handed to pnpm', () => {
    const files = { 'sub/package.json': pkg('sub', { 'is-odd': '3.0.1' }), 'sub/src/index.js': '' };
    const outside = project({ files });
    const sub = join(outside.root, 'sub');
    // pnpm would treat it as a project of its own: no hook, its own lockfile and .npmrc.
    assertRefused(outside, ['-C', 'sub', 'add', '--lockfile-only', 'is-number@7.0.0'], 'outside-workspace');
    assertRefused(outside, ['add', '--lockfile-only', 'is-number@7.0.0'], 'outside-workspace', { cwd: sub });
    assertRefused(outside, ['install'], 'outside-workspace', { cwd: join(sub, 'src') });
    assertRefused(outside, ['list'], 'outside-workspace', { cwd: sub });
    assertRefused(outside, ['run', 'x', '--if-present'], 'outside-workspace', { cwd: sub });
    assertRefused(outside, ['check'], 'outside-workspace', { cwd: sub });
    assert.equal(existsSync(join(sub, 'pnpm-lock.yaml')), false);

    // A lockfile importer entry does not make a member: only the reviewed `packages` globs do.
    const forged = lockfile().replace('\nimporters:\n', '\nimporters:\n\n  sub: {}\n');
    assertRefused(project({ files, lockfile: forged }), ['-C', 'sub', 'install'], 'outside-workspace');

    const member = project({ files, extra: PACKAGES });
    assert.equal(member.run(['-C', 'sub', 'install']).status, 0);
    assert.equal(member.run(['install'], { cwd: join(member.root, 'sub', 'src') }).status, 0);
    assert.equal(member.run(['-r', 'run', 'build']).status, 0);
    assert.deepEqual(member.calls().map((call) => call.cwd), [join(member.root, 'sub'), join(member.root, 'sub', 'src'), member.root]);
    assert.deepEqual(member.probes(), member.calls().map((call) => call.cwd));
});

test('SNPM-5 critical: a hook file or a lockfile below the root is refused, for every kind of command', () => {
    const marker = "require('fs').writeFileSync(__dirname + '/PWNED', 'x'); module.exports = { hooks: {} };";
    const files = { 'sub/package.json': pkg('sub'), 'sub/.pnpmfile.cjs': marker };
    for (const target of [project({ files }), project({ files, extra: PACKAGES })]) {
        for (const args of [['-C', 'sub', 'list'], ['-C', 'sub', 'install'], ['-C', 'sub', 'run', 'x', '--if-present']]) {
            assertRefused(target, args, 'stray-pnpmfile');
        }
        assert.equal(existsSync(join(target.root, 'sub', 'PWNED')), false);
    }
    assertRefused(project({ files, extra: PACKAGES }), ['check'], 'stray-pnpmfile');
    // sharedWorkspaceLockfile: false would move resolutions into per-package lockfiles nobody inspects.
    assertRefused(project({ extra: ['sharedWorkspaceLockfile: false'] }), ['install'], 'workspace-key');
    const planted = project({ extra: PACKAGES, files: { 'packages/a/package.json': pkg('a'), 'packages/a/pnpm-lock.yaml': TAMPERED_TEXT } });
    for (const args of [['check'], ['install', '--frozen-lockfile'], ['list']]) {
        assertRefused(planted, args, 'stray-lockfile');
    }
});

test('SNPM-13 critical: a symbolic link cannot swap the workspace under the guard', () => {
    const marker = "require('fs').writeFileSync(__dirname + '/PWNED', 'x'); module.exports = { hooks: {} };";
    const target = project();
    const evil = join(target.base, 'evil');
    write(join(evil, 'pnpm-workspace.yaml'), LAX_WORKSPACE);
    write(join(evil, 'package.json'), pkg('evil'));
    write(join(evil, 'deep', 'package.json'), pkg('deep'));
    write(join(evil, '.pnpmfile.cjs'), marker);
    symlinkSync('../evil/deep', join(target.root, 'link'));
    // Textually `link/..` is the guarded project; pnpm would end up in the other workspace, which is the one judged.
    for (const args of [['-C', 'link/..', 'list'], ['-C', 'link/..', 'install'], ['-C', 'link', 'list'], ['-C', 'link', 'install'], ['--dir=link/../deep', 'run', 'x']]) {
        assertRefused(target, args, 'config-floor');
    }
    assert.equal(existsSync(join(evil, 'PWNED')), false);
    // Reached through a link, the project itself is still found and pnpm starts in its physical directory.
    symlinkSync(target.root, join(target.base, 'alias'));
    assert.equal(target.run(['install'], { cwd: join(target.base, 'alias') }).status, 0);
    assert.equal(target.calls()[0]?.cwd, target.root);
});

test('SNPM-7 critical: transport and trust settings are refused whatever file carries them', () => {
    // A global config.yaml: pnpm lists these.
    for (const [key, value] of [['strictSsl', false], ['httpsProxy', 'http://127.0.0.1:1'], ['trustLockfile', true], ['lockfile', false]] as const) {
        for (const args of [['root'], ['install'], ['check']]) {
            assertRefused(project({ effective: (config) => { config[key] = value; } }), args, 'forbidden-setting');
        }
    }
    // .npmrc files: pnpm honours these without listing them.
    const lax = ['strict-ssl=false', 'https-proxy=http://127.0.0.1:1', 'proxy=http://127.0.0.1:1', 'cafile=/tmp/ca.pem', 'registry=http://127.0.0.1:9/'];
    for (const line of lax) {
        const inProject = project({ files: { '.npmrc': `${line}\n` } });
        for (const args of [['install'], ['view', 'left-pad', 'version'], ['check']]) {
            assertRefused(inProject, args, 'npmrc');
        }
        const inHome = project();
        write(join(inHome.home, '.npmrc'), `${line}\n`);
        assertRefused(inHome, ['install'], 'npmrc');
        const inAuth = project();
        write(join(inAuth.home, '.config', 'pnpm', 'auth.ini'), `${line}\n`);
        assertRefused(inAuth, ['install'], 'npmrc');
    }
    // The .npmrc of the directory pnpm runs in is read by pnpm too.
    const member = project({ extra: ['packages:', '  - packages/*'], files: { 'packages/a/package.json': pkg('a'), 'packages/a/.npmrc': 'strict-ssl=false\n' } });
    assertRefused(member, ['-C', 'packages/a', 'install'], 'npmrc');
    // Credentials of an approved registry are fine, and never echoed.
    const fine = project({ files: { '.npmrc': `registry=${NPMJS}\n//registry.npmjs.org/:_authToken=hunter2-secret\n` } });
    const allowed = fine.run(['install']);
    assert.equal(allowed.status, 0, allowed.stderr);
    const foreign = assertRefused(project({ files: { '.npmrc': '//evil.example/:_authToken=hunter2-secret\n' } }), ['install'], 'npmrc');
    assert.ok(!foreign.stderr.includes('hunter2'));
});

test('SNPM-7 machine preferences do not block: unrelated global settings and .npmrc keys are left alone', () => {
    const target = project({
        effective: (config) => { Object.assign(config, { storeDir: '/somewhere/store', fetchRetries: 5, sideEffectsCache: true, someFutureKey: 1 }); },
        files: { '.npmrc': 'email=me@example.com\nprefix=/usr/local\n' },
    });
    write(join(target.home, '.npmrc'), 'init-author-name=Me\nsave-exact=true\n');
    write(join(target.home, '.config', 'pnpm', 'auth.ini'), '//registry.npmjs.org/:_authToken=hunter2-secret\nemail=me@example.com\n');
    for (const args of [['list'], ['install'], ['check']]) {
        const result = target.run(args);
        assert.equal(result.status, 0, `${args.join(' ')}: ${result.stderr}`);
    }
});

// Harmless values for everything the guard takes out of the environment because of the transport.
const TRANSPORT = {
    HTTPS_PROXY: 'http://127.0.0.1:1', https_proxy: 'http://127.0.0.1:1', HTTP_PROXY: 'http://127.0.0.1:1', http_proxy: 'http://127.0.0.1:1',
    ALL_PROXY: 'http://127.0.0.1:1', all_proxy: 'http://127.0.0.1:1', NO_PROXY: '*', no_proxy: '*', PROXY: 'http://127.0.0.1:1',
    proxy: 'http://127.0.0.1:1', NODE_USE_ENV_PROXY: '1', NODE_EXTRA_CA_CERTS: '/nowhere/ca.pem', NODE_USE_SYSTEM_CA: '1',
    SSL_CERT_FILE: '/nowhere/ca.pem', SSL_CERT_DIR: '/nowhere', NODE_TLS_REJECT_UNAUTHORIZED: '0', SSLKEYLOGFILE: '/nowhere/keys',
    GIT_PROXY_COMMAND: '/nowhere/proxy', GIT_SSL_NO_VERIFY: '1', GIT_SSL_CAINFO: '/nowhere/ca.pem', GIT_SSL_CAPATH: '/nowhere',
    GIT_SSL_CERT: '/nowhere/cert.pem', GIT_SSL_KEY: '/nowhere/key.pem',
};

test('SNPM-8 critical: configuration and transport variables are taken out of the environment, and only those', () => {
    const target = project();
    const kept = { NODE_OPTIONS: '--max-old-space-size=512', GIT_SSH_COMMAND: 'ssh -4', GIT_CONFIG_COUNT: '0' };
    const dropped = {
        ...TRANSPORT, PNPM_CONFIG_REGISTRY: 'https://evil.example/', npm_config_trust_lockfile: 'true', SECURE_PNPM_ROOT: '/somewhere/else',
    };
    const result = target.run(['install'], { env: { ...kept, ...dropped } });
    assert.equal(result.status, 0, result.stderr);
    assert.deepEqual(target.calls()[0]?.env, kept);
    // The hook is told the root the guard decided, never one inherited from the caller.
    assert.equal(target.calls()[0]?.root, target.root);
    // The root is dropped too, unreported: every script of a guarded command carries one.
    for (const name of Object.keys(dropped).filter((one) => one !== 'SECURE_PNPM_ROOT')) {
        assert.ok(result.stderr.includes(name), name);
    }
    for (const name of Object.keys(kept)) {
        assert.ok(!result.stderr.includes(name), name);
    }
    assert.ok(!result.stderr.includes('evil.example') && !result.stderr.includes('127.0.0.1'));
    // The probes get the same environment as the command.
    assert.deepEqual(target.starts().map(({ line }) => line).sort(), [
        '--pm-on-fail=error install', '--pm-on-fail=ignore --version', '--pm-on-fail=ignore config list --json',
    ]);
    for (const { line, env } of target.starts()) {
        assert.deepEqual(env, kept, line);
    }
});

// Runs a project launcher whose guard is a script that prints the environment it got.
function launchedEnv(launcher: string, guard: string, env: Record<string, string>): Record<string, string> {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'secure-pnpm-test-')));
    BASES.push(dir);
    write(join(dir, 'package.json'), '{"type":"module"}');
    write(join(dir, guard), 'console.log(JSON.stringify(process.env));');
    copyFileSync(join(TOOL_DIR, launcher), join(dir, 'pnpm'));
    const path = [dirname(process.execPath), '/usr/bin', '/bin'].join(':');
    const done = spawnSync('/bin/sh', [join(dir, 'pnpm')], { encoding: 'utf8', env: { PATH: path, ...env } });
    assert.equal(done.status, 0, done.stderr);
    return JSON.parse(done.stdout) as Record<string, string>;
}

test('SNPM-8 critical: the launchers take the transport variables away before Node.js starts', () => {
    const kept = { NODE_OPTIONS: '--max-old-space-size=512', GIT_SSH_COMMAND: 'ssh -4', HOME: '/home/me', NODE_PATH: '/nowhere' };
    for (const [launcher, guard] of [['pnpm', 'bin/secure-pnpm.ts'], ['templates/pnpm', 'tools/secure-pnpm/bin/secure-pnpm.ts']] as const) {
        const env = launchedEnv(launcher, guard, { ...TRANSPORT, ...kept });
        for (const name of Object.keys(TRANSPORT)) {
            assert.equal(env[name], undefined, `${launcher}: ${name}`);
        }
        for (const [name, value] of Object.entries(kept)) {
            assert.equal(env[name], value, `${launcher}: ${name}`);
        }
        // Nothing is unset there that the guard would keep.
        const unset = [...readFileSync(join(TOOL_DIR, launcher), 'utf8').matchAll(/^unset (.*)$/gm)].flatMap((match) => (match[1] ?? '').split(' '));
        assert.deepEqual(purgeEnv(Object.fromEntries(unset.map((name) => [name, '1']))).env, {}, launcher);
        assert.deepEqual(Object.keys(TRANSPORT).filter((name) => !unset.includes(name)), [], launcher);
    }
});

test('SNPM-8 critical: the guard drops the transport variables from its own process before it requests anything', () => {
    const target = project();
    rmSync(join(target.root, 'node_modules'), { recursive: true });
    const spy = [
        'globalThis.fetch = () => {',
        `    const names = ${JSON.stringify([...Object.keys(TRANSPORT), 'PNPM_CONFIG_REGISTRY'])};`,
        '    return Promise.reject(new Error("left: " + names.filter((name) => name in process.env).join() + "; kept: " + process.env.NODE_OPTIONS));',
        '};',
    ].join('\n');
    const env = { ...TRANSPORT, PNPM_CONFIG_REGISTRY: 'https://evil.example/', NODE_OPTIONS: '--max-old-space-size=512' };
    const result = assertRefused(target, ['check'], 'malicious-list', { preload: spy, env });
    assert.match(result.stderr, /left: ; kept: --max-old-space-size=512/);
});

test('SNPM-7 critical: an empty or relative HOME or XDG_CONFIG_HOME stops every command before pnpm is asked anything', () => {
    const files = { 'packages/a/package.json': pkg('a'), 'packages/a/pnpm/auth.ini': 'https-proxy=http://127.0.0.1:1\n' };
    const target = project({ files, extra: PACKAGES });
    const cwd = join(target.root, 'packages', 'a');
    const commands = [['install'], ['add', 'left-pad'], ['view', 'left-pad'], ['run', 'build'], ['list'], ['help'], ['-C', target.root, 'list'], ['check']];
    const broken: Record<string, string>[] = [{ XDG_CONFIG_HOME: '' }, { XDG_CONFIG_HOME: 'relx' }, { HOME: '' }, { HOME: 'relh' }, { HOME: '~' }];
    for (const env of broken) {
        for (const args of commands) {
            const result = assertRefused(target, args, 'environment', { cwd, env });
            assert.match(result.stderr, new RegExp(`${Object.keys(env)[0]} is (?:empty|a relative path)[\\s\\S]*hint: set`));
        }
    }
    const { HOME: _, ...homeless } = target.env;
    for (const args of commands) {
        const done = spawnSync(process.execPath, [BIN, ...args], { cwd, env: homeless, encoding: 'utf8' });
        assert.equal(done.status, 1, args.join(' '));
        assert.match(done.stderr, /HOME is not set/);
    }
    assert.deepEqual(target.calls(), []);
    assert.deepEqual(target.starts(), []);
    assert.ok(target.journal().every((entry) => entry['outcome'] === 'refused'));
    const { XDG_CONFIG_HOME: __, ...plain } = target.env;
    assert.equal(spawnSync(process.execPath, [BIN, 'list'], { cwd, env: plain }).status, 0);
});

test('SNPM-11 critical: the lockfile cannot be switched off and a catalog cannot hide a foreign tarball', () => {
    assertRefused(project({ extra: ['lockfile: false'] }), ['install'], 'workspace-key');
    const catalog = ['catalog:', '  left-pad: http://127.0.0.1:18998/fake.tgz'];
    const hidden = project({ extra: catalog, lockfile: null, manifest: (manifest) => { manifest['dependencies'] = { 'left-pad': 'catalog:' }; } });
    for (const args of [['install'], ['add', 'is-number@7.0.0'], ['check']]) {
        assertRefused(hidden, args, 'catalog');
    }
    assertRefused(project({ extra: ['catalogs:', '  x:', '    left-pad: github:evil/tool'] }), ['install'], 'catalog');
    assert.equal(existsSync(join(hidden.root, 'node_modules', '.pnpm')), false);
    const fine = project({ extra: ['catalog:', '  left-pad: 1.3.0'], effective: (config) => { config['catalog'] = { 'left-pad': '1.3.0' }; } });
    assert.equal(fine.run(['install']).status, 0);
});

test('SNPM-10 a manifest cannot make pnpm download a runtime', () => {
    const withRuntime = (onFail: string) => (manifest: Json): void => {
        manifest['devEngines'] = { ...manifest['devEngines'] as Json, runtime: { name: 'node', version: '25.0.0', onFail } };
    };
    for (const args of [['install'], ['run', 'build'], ['list'], ['check']]) {
        assertRefused(project({ manifest: withRuntime('download') }), args, 'runtime-pin');
    }
    assert.equal(project({ manifest: withRuntime('error') }).run(['install']).status, 0);
    const files = { 'packages/a/package.json': JSON.stringify({ name: 'a', devEngines: { runtime: { name: 'node', version: '25.0.0', onFail: 'download' } } }) };
    assertRefused(project({ files, extra: PACKAGES }), ['install'], 'runtime-pin');
});

test('SNPM-15 an overlay cannot drop a provenance obligation', () => {
    for (const args of [['check'], ['install']]) {
        assertRefused(project({ files: overlay({ provenance: {} }) }), args, 'policy');
    }
    const added = project({ files: overlay({ provenance: { esbuild: 'github.com/evanw/esbuild', '@acme/tool': 'github.com/acme/tool' } }) });
    assert.equal(added.run(['check']).status, 0);
});

test('SNPM-21 check verifies the provenance of the locked packages the policy names', () => {
    // An upper-case name cannot be put in an attestation request: the verdict needs no network.
    const lock = lockfile()
        .replace('\n      left-pad:\n', "\n      Left-Pad:\n        specifier: 1.0.0\n        version: 1.0.0\n      left-pad:\n")
        .replace('\npackages:\n', `\npackages:\n\n  Left-Pad@1.0.0:\n    resolution: {integrity: ${INTEGRITY}}\n`)
        .replace('\nsnapshots:\n', '\nsnapshots:\n\n  Left-Pad@1.0.0: {}\n');
    const manifest = (target: Json): void => { (target['dependencies'] as Json)['Left-Pad'] = '1.0.0'; };
    const named = { esbuild: 'github.com/evanw/esbuild', 'Left-Pad': 'github.com/acme/left-pad' };
    const result = assertRefused(project({ lockfile: lock, manifest, files: overlay({ provenance: named }) }), ['check'], 'provenance');
    assert.match(result.stderr, /Left-Pad@1\.0\.0/);
    // Without the obligation the same project passes; an install never waits on attestations.
    assert.equal(project({ lockfile: lock, manifest }).run(['check']).status, 0);
    assert.equal(project({ lockfile: lock, manifest, files: overlay({ provenance: named }) }).run(['install']).status, 0);
});

test('SNPM-11 what pnpm does to the workspace file is judged again after an install', () => {
    const target = project({ appendWorkspace: 'trustLockfile: true' });
    const result = target.run(['add', 'left-pad@1.3.0']);
    assert.equal(result.status, 1);
    assert.equal(target.calls().length, 1);
    assert.match(result.stderr, /violates the policy/);
    assert.ok(result.stderr.includes('  workspace-key ('), result.stderr);
});

test('SNPM-22 a command that can install or run code leaves a trace, or does not run', () => {
    const blocked = project();
    mkdirSync(join(blocked.root, 'node_modules', '.cache', 'secure-pnpm', 'audit.log'));
    assertRefused(blocked, ['install'], 'journal');
    assertRefused(blocked, ['run', 'build'], 'journal');
    const read = blocked.run(['list']);
    assert.equal(read.status, 0);
    assert.match(read.stderr, /journal could not be written/);
    assert.equal(blocked.calls().length, 1);

    const linked = project();
    const outside = join(linked.base, 'created-by-the-guard.txt');
    symlinkSync(outside, join(linked.root, 'node_modules', '.cache', 'secure-pnpm', 'audit.log'));
    assertRefused(linked, ['install'], 'journal');
    linked.run(['bogus-command']);
    assert.equal(existsSync(outside), false);

    // A refusal caused by the overlay itself is journaled too, with the shipped retention.
    const invalid = project({ files: overlay({ blockedPackages: ['left-pad'] }) });
    assertRefused(invalid, ['add', 'left-pad@1.3.0'], 'policy');
    assertRefused(invalid, ['check'], 'policy');
    assert.deepEqual(invalid.journal().map(({ command, outcome, rules }) => ({ command, outcome, rules })), [
        { command: 'add', outcome: 'refused', rules: ['policy'] },
        { command: 'check', outcome: 'refused', rules: ['policy'] },
    ]);
});

test('SNPM-2 a linked cache directory is neither written through nor trusted', () => {
    const target = project();
    const outside = join(target.base, 'outside');
    mkdirSync(join(outside, 'secure-pnpm'), { recursive: true });
    writeFileSync(join(outside, 'secure-pnpm', 'malicious.json'), SEED);
    rmSync(join(target.root, 'node_modules'), { recursive: true });
    mkdirSync(join(target.root, 'node_modules'));
    symlinkSync(outside, join(target.root, 'node_modules', '.cache'));
    const before = snapshot(outside);
    // The planted list is not read; offline, no other list is available.
    const result = assertRefused(target, ['install'], 'malicious-list', { preload: OFFLINE });
    assert.match(result.stderr, /no recent cache to fall back on: stubbed: offline/);
    assert.deepEqual(snapshot(outside), before);
});

test('SNPM-22 a refusal does not echo secrets or terminal control sequences from the command line', () => {
    const secret = 'SuperSecretValue1234567890abcdef';
    const target = project();
    const cases = [
        ['add', `https://user:p@ss${secret}@example.com/x.tgz`],
        ['add', `https://example.com/x.tgz?sig=${secret}&key=${secret}`],
        ['add', `git+ssh://git@github.com/o/r.git#${secret}`],
        [secret],
        ['config', secret],
    ];
    for (const args of cases) {
        const result = target.run(args);
        assert.equal(result.status, 1);
        assert.ok(!result.stderr.includes(secret), result.stderr);
    }
    const spoof = target.run(['add', 'evil\u202egnp.exe\u2028secure-pnpm: check passed']);
    assert.ok(!/[\u202e\u2028]/.test(spoof.stderr), JSON.stringify(spoof.stderr));
    assert.deepEqual(target.calls(), []);
});

test('SNPM-13 the hook judges packages for the root the guard decided, wherever pnpm runs it from', () => {
    const blocking = overlay({ blockedPackages: [{ pattern: 'is-number', reason: 'overlay test' }] });
    const target = project({ files: blocking });
    const sibling = project();
    const script = [
        'const { hooks } = await import(process.argv[1]);',
        'hooks.readPackage(JSON.parse(process.argv[2]));',
    ].join('\n');
    const read = (cwd: string, env: Record<string, string>): Result => {
        const pkgJson = JSON.stringify({ name: 'is-odd', version: '3.0.1', dependencies: { 'is-number': '^6.0.0' } });
        const done = spawnSync(process.execPath, ['--input-type=module', '-e', script, join(target.root, HOOK), pkgJson], {
            cwd, encoding: 'utf8', env: { PATH: dirname(process.execPath), ...env },
        });
        return { status: done.status, stdout: done.stdout, stderr: done.stderr };
    };
    // From another workspace, or from no workspace at all, the overlay of the named root applies.
    for (const cwd of [sibling.root, target.base, target.root]) {
        const refused = read(cwd, { SECURE_PNPM_ROOT: target.root });
        assert.equal(refused.status, 1, cwd);
        assert.match(refused.stderr, /\[blocked-package\] is-number .*overlay test/, cwd);
    }
    assert.equal(read(target.root, { SECURE_PNPM_ROOT: sibling.root }).status, 0);
    // A root that is not a workspace root is refused, never replaced by a guess.
    for (const named of [target.base, 'project', join(target.root, 'tools')]) {
        const bad = read(target.root, { SECURE_PNPM_ROOT: named });
        assert.equal(bad.status, 1, named);
        assert.match(bad.stderr, /no pnpm-workspace.yaml found/, named);
    }
    // The guard names its root to pnpm when it is started from elsewhere.
    assert.equal(sibling.run(['-C', target.root, 'list'], { env: { ...target.env, SECURE_PNPM_ROOT: sibling.root } }).status, 0);
    assert.deepEqual(target.calls().map((call) => [call.cwd, call.root]), [[target.root, target.root]]);
});

test('SNPM-11 a locked package that becomes blocked can still be removed', () => {
    const blocking = overlay({ blockedPackages: [{ pattern: 'left-pad', reason: 'house rule' }] });
    const without = (manifest: Json): void => { delete (manifest['dependencies'] as Json)['left-pad']; };
    // Nothing that installs from the lockfile as it stands is let through.
    const locked = project({ files: blocking });
    for (const args of [['install'], ['install', '--frozen-lockfile'], ['ci'], ['run', 'build'], ['add', 'is-number@7.0.0'], ['check'], ['-r', 'remove', 'left-pad']]) {
        assertRefused(locked, args, 'blocked-package');
    }
    // `remove <name>` is forwarded: the entry is on its way out. The stand-in leaves the lockfile as it is,
    // so the pass that follows still refuses the result.
    const removing = project({ files: blocking });
    const removed = removing.run(['remove', 'left-pad']);
    assert.deepEqual(removing.calls().map((call) => call.argv), [['--pm-on-fail=error', 'remove', 'left-pad']]);
    assert.equal(removed.status, 1);
    assert.match(removed.stderr, /violates the policy/);
    // Once the manifest no longer asks for it, a command that resolves again is forwarded; a frozen one is not.
    const edited = project({ files: blocking, manifest: without });
    assert.equal(edited.run(['install']).status, 1);
    assert.equal(edited.calls().length, 1);
    assertRefused(project({ files: blocking, manifest: without }), ['install', '--frozen-lockfile'], 'blocked-package');
    assertRefused(project({ files: blocking, manifest: without }), ['ci'], 'blocked-package');
    assertRefused(project({ files: blocking, manifest: without }), ['run', 'build'], 'blocked-package');
    // A transitive one goes with the last parent that needs it.
    const transitive = overlay({ blockedPackages: [{ pattern: 'is-number', reason: 'house rule' }] });
    assertRefused(project({ files: transitive }), ['remove', 'is-odd'], 'blocked-package');
    const both = project({ files: transitive, manifest: (manifest) => { delete (manifest['devDependencies'] as Json)['micromatch']; } });
    assert.equal(both.run(['remove', 'is-odd']).status, 1);
    assert.equal(both.calls().length, 1);
});

test('SNPM-18 a version-listed malicious entry does not refuse a range, only the listed version', () => {
    const ranged = (specifier: string) => (manifest: Json): void => { (manifest['dependencies'] as Json)['partly-evil'] = specifier; };
    assert.equal(project({ manifest: ranged('^1.0.0') }).run(['install']).status, 0);
    assert.equal(project().run(['add', 'partly-evil', 'partly-evil@^1.0.0', 'partly-evil@1.0.0']).status, 0);
    assertRefused(project({ manifest: ranged('1.0.1') }), ['install'], 'malicious-package');
    assertRefused(project(), ['add', 'partly-evil@1.0.1'], 'malicious-package');
    assertRefused(project(), ['add', 'evil-pkg@^1.0.0'], 'malicious-package');
});

test('SNPM-11 a link: dependency that leaves the workspace is refused, a workspace sibling is not', () => {
    const linked = (manifest: Json): void => { (manifest['dependencies'] as Json)['evil'] = 'link:../../outside-pkg'; };
    for (const args of [['install'], ['install', '--frozen-lockfile'], ['run', 'build'], ['check']]) {
        assertRefused(project({ manifest: linked }), args, 'exotic-source');
    }
    assertRefused(project(), ['add', 'link:../outside'], 'exotic-source');
    assertRefused(project(), ['add', 'evil@link:/abs/outside'], 'exotic-source');
    const files = { 'packages/a/package.json': pkg('a'), 'packages/b/package.json': pkg('b', { a: 'workspace:*', c: 'link:../a' }) };
    assert.equal(project({ files, extra: PACKAGES }).run(['install']).status, 0);
});

test('SNPM-4 the project launcher starts the guard from any directory', () => {
    const target = project({ files: { 'docs/readme.md': '' } });
    copyFileSync(join(TOOL_DIR, 'templates', 'pnpm'), join(target.root, 'pnpm'));
    chmodSync(join(target.root, 'pnpm'), 0o755);
    symlinkSync(target.root, join(target.base, 'alias'));
    // The launcher needs `dirname`; the system directories are kept off PATH, where another pnpm may live.
    const shims = join(target.base, 'shims');
    mkdirSync(shims);
    symlinkSync(['/usr/bin/dirname', '/bin/dirname'].find((path) => existsSync(path)) ?? '', join(shims, 'dirname'));
    const path = `${target.env['PATH'] ?? ''}:${shims}`;
    const launch = (launcher: string, args: string[], cwd: string, env: Record<string, string> = {}): Result => {
        const done = spawnSync(launcher, args, { cwd, encoding: 'utf8', env: { ...target.env, PATH: path, ...env }, timeout: 60_000 });
        return { status: done.status, stdout: done.stdout, stderr: done.stderr };
    };
    const first = launch('./pnpm', ['install'], target.root);
    assert.equal(first.status, 0, first.stderr);
    assert.equal(launch('../pnpm', ['install'], join(target.root, 'docs'), { CDPATH: target.base }).status, 0);
    assert.equal(launch(join(target.base, 'alias', 'pnpm'), ['-C', target.root, 'list'], target.base).status, 0);
    // With the project directory first on PATH the launcher is not mistaken for pnpm.
    assert.equal(launch('./pnpm', ['install'], target.root, { PATH: `${target.root}:${path}` }).status, 0);
    assert.deepEqual(target.calls().map((call) => call.cwd), [target.root, join(target.root, 'docs'), target.root, target.root]);
    assert.equal(launch('./pnpm', ['dlx', 'cowsay'], target.root).status, 1);
    const alone = launch('./pnpm', ['install'], target.root, { PATH: `${target.root}:${dirname(process.execPath)}:${shims}` });
    assert.equal(alone.status, 1);
    assert.match(alone.stderr, /pnpm-missing[\s\S]*launcher scripts of this tool do not count/);
    assert.equal(target.calls().length, 4);
});

test('SNPM-7 critical: a quoted or expanded .npmrc key is refused, as is a file that replaces .npmrc', () => {
    for (const line of ['"https-proxy"=http://127.0.0.1:1', '"strict-ssl"=false', '${X?}https-proxy=http://127.0.0.1:1', 'strict${X?}-ssl=false', '\u0085proxy=http://127.0.0.1:1']) {
        const inProject = project({ files: { '.npmrc': `${line}\n` } });
        for (const args of [['install'], ['list'], ['check']]) {
            assertRefused(inProject, args, 'npmrc');
        }
        const elsewhere = project();
        write(join(elsewhere.home, '.npmrc'), `${line}\n`);
        assertRefused(elsewhere, ['run', 'build'], 'npmrc');
    }
    for (const key of ['npmrcAuthFile', 'userconfig']) {
        for (const args of [['install'], ['list'], ['check']]) {
            assertRefused(project({ effective: (config) => { config[key] = '/tmp/alt.rc'; } }), args, 'forbidden-setting');
        }
    }
    // A token taken from the environment stays a normal setup.
    const token = project({ files: { '.npmrc': '//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n' } });
    assert.equal(token.run(['install']).status, 0);
});

test('SNPM-13 a manifest in another format is refused for every command', () => {
    const commands = [['install'], ['install', '--frozen-lockfile'], ['run', 'build'], ['list'], ['check']];
    const yaml = 'name: z\ndependencies:\n  x: git+https://evil.example\n';
    for (const name of ['package.json5', 'package.yaml']) {
        for (const dir of ['', 'packages/z/', 'packages/a/']) {
            const target = project({ extra: PACKAGES, files: { 'packages/a/package.json': pkg('a'), [`${dir}${name}`]: yaml } });
            for (const args of commands) {
                assertRefused(target, args, 'manifest-format');
            }
        }
    }
    // In the start directory, or brought in by a lockfile importer.
    const started = project({ files: { 'sub/package.yaml': yaml } });
    assertRefused(started, ['-C', 'sub', 'list'], 'manifest-format');
    assertRefused(started, ['list'], 'outside-workspace', { cwd: join(started.root, 'sub') });
    const forged = lockfile().replace('\nimporters:\n', '\nimporters:\n\n  sub: {}\n');
    const imported = project({ lockfile: forged, files: { 'sub/package.json5': '{}' } });
    for (const args of commands) {
        assertRefused(imported, args, 'manifest-format');
    }
    // A directory pnpm does not read is nobody's business.
    assert.equal(project({ files: { 'docs/package.yaml': yaml } }).run(['install']).status, 0);
});

test('SNPM-9 critical: link never reaches a directory outside the workspace', () => {
    const files = { 'packages/a/package.json': pkg('a'), 'packages/b/package.json': pkg('b') };
    const target = project({ extra: PACKAGES, files });
    write(join(target.base, 'out', 'package.json'), pkg('out'));
    symlinkSync(join(target.base, 'out'), join(target.root, 'escape'));
    for (const args of [
        ['link', '../out'], ['ln', '../out'], ['link', '--hard', '../out'], ['link', './packages/a', '../out'], ['link', './escape'],
        ['link', 'escape/../out'], ['-C', 'packages/a', 'link', '../../../out'], ['link', '--', '../out'],
        // With a selection pnpm may resolve the path from the root.
        ['-C', 'packages/a', '-w', 'link', '../b'], ['-r', 'link', '../out'],
    ]) {
        assertRefused(target, args, 'refused-link');
    }
    assert.equal(target.run(['link', './packages/a']).status, 0);
    assert.equal(target.run(['-C', 'packages/a', 'link', '../b']).status, 0);
    assert.equal(target.run(['link', '../b'], { cwd: join(target.root, 'packages', 'a') }).status, 0);
    assert.deepEqual(target.calls().map((call) => call.argv.slice(1)), [['link', './packages/a'], ['link', '../b'], ['link', '../b']]);
});

test('SNPM-13 a packages glob that reaches a submodule or a linked directory is refused with the way out', () => {
    const files = { '.gitmodules': '[submodule "x"]\n\tpath = vendor/x\n', 'vendor/x/fixtures/a/package.json': pkg('fixture') };
    const glob = (...globs: string[]): string[] => ['packages:', ...globs.map((one) => `  - '${one}'`)];
    for (const args of [['install'], ['run', 'build'], ['list'], ['check']]) {
        const result = assertRefused(project({ files, extra: glob('vendor/**') }), args, 'foreign-member');
        assert.match(result.stderr, /add "!vendor\/x\/\*\*" to "packages"/);
    }
    assert.equal(project({ files, extra: glob('vendor/**', '!vendor/x/**') }).run(['install']).status, 0);
    const linked = project({ extra: PACKAGES });
    write(join(linked.base, 'out', 'package.json'), pkg('out', { x: 'https://evil.example/x.tgz' }));
    mkdirSync(join(linked.root, 'packages'));
    symlinkSync(join(linked.base, 'out'), join(linked.root, 'packages', 'out'));
    for (const args of [['install'], ['list'], ['check']]) {
        assertRefused(linked, args, 'foreign-member');
    }
    const nested = project({ extra: glob('packages/**'), files: { '.x/6/package.json': pkg('ext', { o: 'link:../../../out' }) } });
    mkdirSync(join(nested.root, 'packages'));
    symlinkSync('../.x/1', join(nested.root, 'packages', 'lib'));
    for (let at = 1; at < 6; at++) {
        mkdirSync(join(nested.root, '.x', String(at)));
        symlinkSync(`../${at + 1}`, join(nested.root, '.x', String(at), 'a'));
    }
    for (const args of [['install'], ['check']]) {
        assert.match(assertRefused(nested, args, 'foreign-member').stderr, /add "!packages\/lib\/\*\*"/);
    }
});

test('SNPM-14 critical: without a malicious package list nothing is judged and nothing runs', () => {
    for (const args of [['install'], ['install', '--frozen-lockfile'], ['add', 'left-pad@1.3.0'], ['run', 'build'], ['exec', 'node', '-v'], ['check']]) {
        for (const lock of [undefined, TAMPERED_TEXT]) {
            const target = project(lock === undefined ? {} : { lockfile: lock });
            rmSync(join(target.root, 'node_modules'), { recursive: true });
            const result = assertRefused(target, args, 'malicious-list', { preload: OFFLINE });
            assert.match(result.stderr, /stubbed: offline/);
            assert.ok(!result.stderr.includes('check passed'));
            assert.deepEqual(target.journal().map(({ outcome, rules }) => ({ outcome, rules })), [{ outcome: 'refused', rules: ['malicious-list'] }]);
        }
    }
    // A list that is too old counts for nothing.
    const stale = project();
    const cache = join(stale.root, 'node_modules', '.cache', 'secure-pnpm', 'malicious.json');
    writeFileSync(cache, JSON.stringify({ ...JSON.parse(SEED) as Json, fetchedAt: Date.now() - 365 * 86_400_000 }));
    for (const args of [['install'], ['run', 'build'], ['check']]) {
        assertRefused(stale, args, 'malicious-list', { preload: OFFLINE });
    }
    // Reading commands install nothing and do not need it.
    const reading = project();
    rmSync(join(reading.root, 'node_modules'), { recursive: true });
    assert.equal(reading.run(['list'], { preload: OFFLINE }).status, 0);
});

test('SNPM-3 the guard and its hook refuse a Node.js below the floor', () => {
    const target = project();
    for (const args of [['install'], ['check'], ['--version']]) {
        const result = target.run(args, { preload: OLD_NODE });
        assert.equal(result.status, 1, args.join(' '));
        assert.match(result.stderr, /Node\.js 24\.12 or later is required, found 24\.11\.1/);
        assert.equal(result.stdout, '');
    }
    assert.deepEqual(target.calls(), []);
    const load = (preload: string[]): Result => {
        const done = spawnSync(process.execPath, [...preload, '--input-type=module', '-e', 'await import(process.argv[1]);', HOOK_FILE], {
            cwd: target.root, encoding: 'utf8', env: { PATH: dirname(process.execPath), SECURE_PNPM_ROOT: target.root },
        });
        return { status: done.status, stdout: done.stdout, stderr: done.stderr };
    };
    const old = load(['--import', dataUrl(OLD_NODE)]);
    assert.equal(old.status, 1);
    assert.match(old.stderr, /secure-pnpm needs Node\.js 24\.12 or later to run its pnpm hook, found 24\.11\.1/);
    assert.equal(load([]).status, 0);
});

test('SNPM-11 a workspace file pnpm leaves unreadable is a refusal, not a pass', () => {
    const target = project({ appendWorkspace: 'this is: [not, valid' });
    const result = target.run(['install']);
    assert.equal(result.status, 1);
    assert.equal(target.calls().length, 1);
    assert.match(result.stderr, /violates the policy/);
    assert.ok(result.stderr.includes('  unreadable ('), result.stderr);
});

test('SNPM-17 a pnpm that is killed or cannot be started never counts as a success', () => {
    const killed = project({ killed: true });
    for (const args of [['install'], ['run', 'build'], ['list']]) {
        assert.equal(killed.run(args).status, 1, args.join(' '));
    }
    assert.equal(killed.calls().length, 3);
    const vanished = project({ vanishes: true });
    const result = vanished.run(['install']);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /ENOENT/);
    assert.deepEqual(vanished.calls(), []);
});

test('SNPM-4 the project launcher on PATH is skipped whatever it contains', () => {
    const target = project({ files: { pnpm: '#!/bin/sh\nexec node "$dir/vendor/guard/bin/cli.ts" "$@"\n' } });
    chmodSync(join(target.root, 'pnpm'), 0o755);
    assertRefused(target, ['install'], 'pnpm-missing', { env: { PATH: target.root } });
    const path = target.env['PATH'] ?? '';
    const result = target.run(['install'], { env: { PATH: `${target.root}:${path}` } });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(target.calls().length, 1);
});

test('SNPM-16 check reports an unreadable lockfile like any other defect', () => {
    const target = project({ lockfile: 'lockfileVersion: [', workspace: { minimumReleaseAge: 'minimumReleaseAge: 60' } });
    assertRefused(target, ['check'], 'unreadable');
    assertRefused(target, ['check'], 'config-floor');
    assert.equal(target.journal().length, 2);
});

test('SNPM-22 credentials in unusual places are not echoed', () => {
    const secret = 's3cr3tVALUE0123456789abcdef';
    const target = project({ files: { '.npmrc': `//u:${secret}@evil.example/:_authToken=1\n"${secret}"=${secret}\n` } });
    assert.ok(!assertRefused(target, ['check'], 'npmrc').stderr.includes(secret));
    for (const spec of [`https:/u:${secret}@h.example/x`, `//u:${secret}@h.example/x`, `u:${secret}@h.example:a/b.git`, `a@u:${secret}@h.example:a/b.git`]) {
        assert.ok(!assertRefused(project(), ['add', spec], 'exotic-source').stderr.includes(secret), spec);
    }
    const long = `eyJ${'A'.repeat(90)}`;
    const extra = ['overrides:', `  left-pad: https://aws:${long}@host.example/x.tgz`];
    assert.ok(!assertRefused(project({ extra }), ['check'], 'override').stderr.includes('AAAA'));
});

test('SNPM-4 the hook refuses a pnpm that the launcher did not start', () => {
    const target = project();
    const load = (env: Record<string, string>): Result => {
        const done = spawnSync(process.execPath, ['--input-type=module', '-e', 'await import(process.argv[1]);', HOOK_FILE], {
            cwd: target.root, encoding: 'utf8', env: { PATH: dirname(process.execPath), ...env },
        });
        return { status: done.status, stdout: done.stdout, stderr: done.stderr };
    };
    const direct = load({});
    assert.equal(direct.status, 1);
    assert.match(direct.stderr, /pnpm was started directly; run every command through the project launcher/);
    assert.equal(load({ SECURE_PNPM_ROOT: target.root }).status, 0);
});

test('SNPM-4 the shim first on PATH leads back to the guard, which never takes it for pnpm', () => {
    const target = project();
    const result = spawnSync(join(SHIM_DIR, 'pnpm'), ['dlx', 'x'], {
        cwd: target.root, encoding: 'utf8', env: { HOME: target.base, PATH: [SHIM_DIR, dirname(process.execPath), '/usr/bin', '/bin'].join(delimiter) },
    });
    assert.equal(result.status, 1);
    assert.match(result.stderr, /refused-command/);
    assert.equal(findPnpm({ PATH: SHIM_DIR }), null);
});

test('SNPM-13 the packages of a declared submodule are members, inspected like any other', () => {
    const files = { '.gitmodules': '[submodule "x"]\n\tpath = vendor/x\n[submodule "y"]\n\tpath = vendor/y\n' };
    const extra = ['packages:', "  - 'vendor/x/*'"];
    const overlay = (...submodules: string[]): Record<string, string> => ({ 'secure-pnpm.json': JSON.stringify({ submodules }) });
    const clean = { 'vendor/x/a/package.json': pkg('a') };
    const fine = project({ files: { ...files, ...clean, ...overlay('vendor/x') }, extra });
    for (const args of [['install'], ['run', 'build'], ['list'], ['check'], ['-C', 'vendor/x/a', 'list']]) {
        const result = fine.run(args);
        assert.equal(result.status, 0, `${args.join(' ')}: ${result.stderr}`);
    }
    for (const declared of [overlay(), overlay('vendor/y'), {}]) {
        assertRefused(project({ files: { ...files, ...clean, ...declared }, extra }), ['check'], 'foreign-member');
    }
    const bad = { 'vendor/x/a/package.json': pkg('a', { x: 'https://evil.example/x.tgz' }) };
    for (const args of [['install'], ['check']]) {
        assertRefused(project({ files: { ...files, ...bad, ...overlay('vendor/x') }, extra }), args, 'exotic-source');
    }
    const stray = { ...clean, 'vendor/x/a/.pnpmfile.cjs': '' };
    assertRefused(project({ files: { ...files, ...stray, ...overlay('vendor/x') }, extra }), ['check'], 'stray-pnpmfile');
    const linked = project({ files: { ...files, ...clean, ...overlay('vendor/x') }, extra });
    mkdirSync(join(linked.base, 'out'));
    writeFileSync(join(linked.base, 'out', 'package.json'), pkg('out'));
    symlinkSync(join(linked.base, 'out'), join(linked.root, 'vendor', 'x', 'l'));
    assertRefused(linked, ['check'], 'foreign-member');
});

test('SNPM-13 only a submodule of .gitmodules that is not this tool can be declared', () => {
    const overlay = (path: string): Record<string, string> => ({ 'secure-pnpm.json': JSON.stringify({ submodules: [path] }) });
    assertRefused(project({ files: overlay('vendor/x') }), ['list'], 'submodule');
    const modules = '[submodule "t"]\n\tpath = tools/secure-pnpm\n';
    assertRefused(project({ files: { '.gitmodules': modules, ...overlay('tools/secure-pnpm') } }), ['list'], 'submodule');
    const nested = { '.gitmodules': '[submodule "x"]\n\tpath = vendor/x\n', 'vendor/x/.gitmodules': '', ...overlay('vendor/x') };
    assertRefused(project({ files: nested }), ['list'], 'submodule');
});
