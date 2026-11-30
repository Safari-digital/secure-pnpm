import assert from 'node:assert/strict';
import { test } from 'node:test';

import { normalizeKey, parseArgv, purgeEnv } from '../src/core/argv.ts';
import { COMMANDS, GLOBAL_OPTIONS, REFUSED } from '../src/core/commands.ts';
import type { ParsedArgv } from '../src/core/types.ts';

function words(line: string): string[] {
    return line.split(' ').filter((word) => word !== '');
}

function allowed(line: string | string[]): ParsedArgv {
    const argv = typeof line === 'string' ? words(line) : line;
    const result = parseArgv(argv);
    if (!result.ok) assert.fail(`expected "${argv.join(' ')}" to be allowed: ${JSON.stringify(result.violations)}`);
    // Only -C/--dir is taken out of what pnpm receives.
    if (result.dir === null) assert.deepEqual(result.argv, argv);
    return result;
}

function refused(line: string | string[], rule?: string): string {
    const argv = typeof line === 'string' ? words(line) : line;
    const result = parseArgv(argv);
    if (result.ok) assert.fail(`expected "${argv.join(' ')}" to be refused`);
    assert.equal(result.violations.length, 1);
    const violation = result.violations[0];
    assert.ok(violation);
    assert.ok(violation.message.length > 0 && !violation.message.includes('\n'));
    assert.ok(violation.hint);
    if (rule !== undefined) assert.equal(violation.rule, rule, argv.join(' '));
    return violation.rule;
}

function camel(kebab: string): string {
    return kebab.replace(/-([a-z])/g, (_, letter: string) => letter.toUpperCase());
}

test('SNPM-19 -C <dir> is consumed before the command lookup', () => {
    const result = allowed('-C test install');
    assert.equal(result.command, 'install');
    assert.equal(result.kind, 'install');
    assert.equal(result.dir, 'test');
    assert.deepEqual(result.targets, []);
});

test('SNPM-19 --filter <value> never becomes the command', () => {
    const result = allowed('--filter run add left-pad');
    assert.equal(result.command, 'add');
    assert.deepEqual(result.targets, ['left-pad']);
    assert.equal(result.dir, null);
});

test('SNPM-19 every --dir spelling yields the same dir', () => {
    for (const line of ['-Ctest install', '-C=test install', '--dir=test install', '--dir test install']) {
        assert.equal(allowed(line).dir, 'test', line);
    }
    assert.equal(allowed('install --dir test').dir, 'test');
    assert.equal(allowed('run -C test build').dir, 'test');
});

test('SNPM-19 combined short flags are expanded', () => {
    assert.equal(allowed('-rw install').command, 'install');
    const result = allowed('-rFfoo run build');
    assert.equal(result.command, 'run');
    assert.equal(result.kind, 'run');
    assert.equal(allowed('-rF foo run build').command, 'run');
    assert.equal(allowed('-rCtest install').dir, 'test');
});

test('SNPM-19 combined shorts with an unlisted or protected letter are refused', () => {
    refused('-rx install', 'refused-option');
    refused('-rg add left-pad', 'refused-option');
    refused('-r=false install', 'refused-option');
    refused('-ry install', 'refused-option');
});

test('SNPM-19 option values are validated', () => {
    refused('-C', 'refused-option');
    refused('--dir', 'refused-option');
    refused('--dir= install', 'refused-option');
    refused('-C= install', 'refused-option');
    refused('--reporter --stream root', 'refused-option');
    refused('-C a -C b install', 'refused-option');
    refused('--dir a install --dir b', 'refused-option');
    refused('--recursive=false install', 'refused-option');
    refused('install --lockfile-only=false', 'refused-option');
});

test('SNPM-19 --color only takes a value with =', () => {
    assert.equal(allowed('--color=never install').command, 'install');
    assert.equal(allowed('--color install').command, 'install');
    refused('--color never install', 'unknown-command');
});

test('SNPM-9 an unknown first word is refused', () => {
    for (const word of ['foo', 'npx', 'echo', 'npm', 'build', 'inst', 'INSTALL', 'constructor', '__proto__', 'toString']) {
        refused([word], 'unknown-command');
        refused(['-r', word, 'x'], 'unknown-command');
    }
    refused([''], 'unknown-command');
    refused('-r', 'unknown-command');
    refused('-C test', 'unknown-command');
});

test('SNPM-9 dangerous commands are refused with a reason', () => {
    const named = [
        'dlx', 'create', 'pnpx', 'pnx', 'self-update', 'env', 'approve-builds', 'approve', 'permissions',
        'patch-commit', 'runtime', 'rt', 'with', 'setup', 'shim', 'set', 'get', 'import', 'deploy', 'pipeline',
        'clean', 'purge', 'tasks', 'publish', 'init', 'pkg', 'set-script', 'cache', 'catalog', 'change',
        'version', 'lane', 'edit', 'pack-app', 'recursive', 'multi', 'm', 'pm', 'completion', 'login', 'logout',
        'unpublish', 'deprecate', 'dist-tag', 'owner', 'token', 'stage',
    ];
    for (const word of named) {
        assert.ok(REFUSED.has(word), word);
        refused([word], 'refused-command');
        refused(['-C', 'x', word, 'left-pad'], 'refused-command');
    }
    for (const [word, reason] of REFUSED) {
        assert.ok(reason.length > 0);
        assert.ok(!COMMANDS.has(word), `${word} is both allowed and refused`);
        refused([word, '--help'], 'refused-command');
    }
});

test('SNPM-9 command aliases resolve to their command', () => {
    const cases: [string, string, string][] = [
        ['i', 'install', 'install'], ['up', 'update', 'install'], ['upgrade', 'update', 'install'],
        ['rm', 'remove', 'install'], ['uninstall', 'remove', 'install'], ['un', 'remove', 'install'],
        ['uni', 'remove', 'install'], ['clean-install', 'ci', 'install'], ['ic', 'ci', 'install'],
        ['install-clean', 'ci', 'install'], ['it', 'install-test', 'install'], ['ln', 'link', 'install'],
        ['rb', 'rb', 'install'], ['rebuild', 'rebuild', 'install'], ['dedupe', 'dedupe', 'install'],
        ['prune', 'prune', 'install'], ['fetch', 'fetch', 'install'], ['unlink', 'unlink', 'install'],
        ['patch', 'patch', 'install'], ['patch-remove', 'patch-remove', 'install'],
        ['run-script', 'run', 'run'], ['t', 'test', 'run'], ['tst', 'test', 'run'], ['start', 'start', 'run'],
        ['stop', 'stop', 'run'], ['restart', 'restart', 'run'], ['exec', 'exec', 'run'],
        ['ls', 'list', 'read'], ['la', 'll', 'read'], ['why', 'why', 'read'], ['outdated', 'outdated', 'read'],
        ['audit', 'audit', 'read'], ['licenses', 'licenses', 'read'], ['peers', 'peers', 'read'],
        ['root', 'root', 'read'], ['bin', 'bin', 'read'], ['info', 'view', 'read'], ['show', 'view', 'read'],
        ['v', 'view', 'read'], ['sbom', 'sbom', 'read'], ['ignored-builds', 'ignored-builds', 'read'],
        ['find-hash', 'find-hash', 'read'], ['help', 'help', 'read'], ['doctor', 'doctor', 'read'],
    ];
    for (const [word, command, kind] of cases) {
        const result = allowed([word]);
        assert.equal(result.command, command, word);
        assert.equal(result.kind, kind, word);
    }
});

test('SNPM-9 config and store are limited to their read-only subcommands', () => {
    assert.equal(allowed('config get registry').kind, 'read');
    assert.equal(allowed('config list --json').command, 'config');
    assert.equal(allowed('c get registry').command, 'config');
    assert.equal(allowed('store path').kind, 'read');
    assert.equal(allowed('store status').command, 'store');
    refused('config set registry https://evil.example/', 'refused-command');
    refused('config delete registry', 'refused-command');
    refused('config', 'refused-command');
    refused('config --json', 'refused-command');
    refused('config get registry --location global', 'refused-option');
    refused('config get -g registry', 'refused-option');
    refused('store add left-pad', 'refused-command');
    refused('store prune', 'refused-command');
    refused('store', 'refused-command');
});

test('SNPM-9 audit --fix and other write options of read commands are refused', () => {
    assert.equal(allowed('audit --json --prod').kind, 'read');
    refused('audit --fix', 'refused-option');
    refused('audit --fix=update', 'refused-option');
    refused('sbom --out file.json', 'refused-option');
    refused('list --find-by finder', 'refused-option');
    refused('patch -d /tmp/x left-pad', 'refused-option');
});

test('SNPM-9 link accepts relative paths only', () => {
    for (const path of ['./lib', '../lib', '../../packages/lib', 'packages/lib', '.', '..']) {
        const result = allowed(['link', path]);
        assert.equal(result.kind, 'install');
        assert.deepEqual(result.targets, []);
        // The caller resolves them: it knows the directory pnpm runs in.
        assert.deepEqual(result.links, [path]);
    }
    assert.deepEqual(allowed('link ./a ../b').links, ['./a', '../b']);
    assert.deepEqual(allowed('add left-pad').links, []);
    assert.equal(allowed('ln --hard ./lib').command, 'link');
    const bad = [
        '/abs/lib', '~/lib', '~', 'mylib', '@scope/lib', 'https://example.com/lib.tgz', 'file:../lib',
        'file:///abs/lib', 'git+ssh://git@example.com/o/r.git', 'github:o/r', 'C:\\lib', '..\\lib', 'link:../lib',
    ];
    for (const path of bad) {
        refused(['link', path], 'refused-link');
        refused(['link', './ok', path], 'refused-link');
        refused(['link', '--', path], 'refused-link');
    }
    for (const path of ['./a\u0000b', './a\u001b[2J', './a\nb', './a\u007f']) {
        refused(['link', path], 'refused-link');
    }
    refused('link -g', 'refused-option');
    refused('link --global', 'refused-option');
});

test('SNPM-9 a short option is a flag or takes a value, never an optional one', () => {
    // pnpm would have to guess whether the next word belongs to it.
    for (const options of [GLOBAL_OPTIONS, ...[...COMMANDS.values()].map((spec) => spec.options)]) {
        for (const [name, spec] of options) {
            assert.ok(name.startsWith('--') || spec.value !== 'optional', name);
        }
    }
    // Should one ever be listed, the next word stays a word of its own.
    GLOBAL_OPTIONS.set('-z', { names: ['-z'], value: 'optional' });
    try {
        assert.equal(allowed('-z install').command, 'install');
    } finally {
        GLOBAL_OPTIONS.delete('-z');
    }
});

test('SNPM-9 the hint of a refused command names a list that does not hold it', () => {
    const result = parseArgv(['dlx', 'x']);
    assert.ok(!result.ok);
    assert.match(result.violations[0]?.hint ?? '', /src\/core\/commands\.ts/);
    assert.doesNotMatch(result.violations[0]?.hint ?? '', /"help"/);
});

// Options that weaken a protection or move state out of the project: no table may ever list one.
const PROTECTED_OPTIONS = [
    'registry', 'ignore-pnpmfile', 'pnpmfile', 'global-pnpmfile', 'trust-lockfile', 'allow-build',
    'dangerously-allow-all-builds', 'strict-dep-builds', 'block-exotic-subdeps', 'verify-deps-before-run', 'pm-on-fail',
    'runtime-on-fail', 'env-file', 'ignore-workspace', 'npmrc-auth-file', 'userconfig', 'pnpr-server', 'lockfile-dir',
    'store-dir', 'store', 'cache-dir', 'state-dir', 'modules-dir', 'virtual-store-dir', 'node-linker', 'prefix', 'global',
    'config', 'force', 'update-checksums', 'shim',
];
const PROTECTED_PREFIXES = ['trust-policy', 'minimum-release-age'];

const PROTECTED_CASES = [
    '--config.registry=https://evil.example/',
    '--config.minimumReleaseAge=0',
    '--config.minimum_release_age=0',
    '--config.minimum-release-age=0',
    '--CONFIG.x=1',
    '--config.x',
    '--no-config.x=1',
    '--no-ignore-scripts',
    '--ignore-scripts=false',
    '--ignore_scripts=false',
    '--ignore-scripts=true',
    '--ignoreScripts=false',
    '--trust-lockfile',
    '--no-trust-lockfile',
    '--ignore-pnpmfile',
    '--registry x',
    '--registry=x',
    '--pm-on-fail=download',
    '--pm-on-fail ignore',
    '--runtime-on-fail=ignore',
    '--env-file x',
    '--ignore-workspace',
    '--userconfig x',
    '--npmrc-auth-file x',
    '--allow-build=esbuild',
    '--dangerously-allow-all-builds',
    '--minimum-release-age-exclude left-pad',
    '--trust-policy-exclude left-pad',
    '--trust-policy=off',
    '--store-dir /tmp/s',
    '--cache-dir /tmp/c',
    '--state-dir /tmp/s',
    '--modules-dir nm',
    '--virtual-store-dir vs',
    '--lockfile-dir ..',
    '--node-linker hoisted',
    '--prefix /tmp',
    '--force',
    '--update-checksums',
    '--config',
    '-g',
    '--global',
    '--GLOBAL',
];

test('SNPM-8 protected options are refused before and after the command', () => {
    for (const option of PROTECTED_CASES) {
        const expected = normalizeKey(option).startsWith('config.') ? 'config-override' : 'refused-option';
        for (const command of ['install', 'add left-pad', 'update', 'ci', 'list', 'root', 'config get registry']) {
            refused(`${option} ${command}`, expected);
            refused(`${command} ${option}`, expected);
            refused(`-r ${option} ${command}`, expected);
        }
        refused(`run ${option} build`, expected);
        refused(`exec ${option} tsc`, expected);
        refused(`restart ${option}`, expected);
    }
});

test('SNPM-8 command options placed before the command are refused', () => {
    refused('--node-linker hoisted install', 'refused-option');
    refused('--lockfile-dir install install', 'refused-option');
    refused('--frozen-lockfile install', 'refused-option');
    refused('--depth 0 list', 'refused-option');
    refused('--save-dev add left-pad', 'refused-option');
    refused('-D add left-pad', 'refused-option');
    refused('--if-present run build', 'refused-option');
    refused('--version', 'refused-option');
    refused('-v', 'refused-option');
    refused('--yes install', 'refused-option');
});

test('SNPM-8 a bare -- before the command is refused', () => {
    refused('-- run build', 'refused-option');
    refused('-C . -- run build', 'refused-option');
    refused('-- install', 'refused-option');
});

test('SNPM-8 unknown options are refused on every command', () => {
    for (const spec of new Set(COMMANDS.values())) {
        if (spec.args === 'verbatim') continue;
        refused([spec.name, '--bogus'], 'refused-option');
        refused([spec.name, '--bogus=1'], 'refused-option');
        refused([spec.name, '-Z'], 'refused-option');
    }
});

test('SNPM-8 no listed option is a protected one', () => {
    const tables = [GLOBAL_OPTIONS, ...[...COMMANDS.values()].map((spec) => spec.options)];
    const protectedKeys = new Set(PROTECTED_OPTIONS.map(normalizeKey));
    for (const table of tables) {
        for (const name of table.keys()) {
            const key = normalizeKey(name);
            assert.ok(!protectedKeys.has(key), name);
            assert.ok(!PROTECTED_PREFIXES.some((prefix) => key.startsWith(normalizeKey(prefix))), name);
            assert.notEqual(name, '-g');
            assert.match(name, /^(--[a-z][a-z-]*|-[A-Za-z])$/);
        }
    }
});

test('SNPM-8 every spelling of every protected key is refused on install', () => {
    const keys = [...PROTECTED_OPTIONS, ...PROTECTED_PREFIXES, ...PROTECTED_PREFIXES.map((prefix) => `${prefix}-exclude`)];
    let checked = 0;
    for (const kebab of keys) {
        const snake = kebab.replaceAll('-', '_');
        const camelCase = camel(kebab);
        const pascal = camelCase.charAt(0).toUpperCase() + camelCase.slice(1);
        const spellings = [
            kebab, snake, camelCase, kebab.toUpperCase(), snake.toUpperCase(),
            `no-${kebab}`, `no_${snake}`, `no-${camelCase}`, `no${pascal}`, `NO-${kebab.toUpperCase()}`,
            `NO_${snake.toUpperCase()}`,
        ];
        for (const spelling of spellings) {
            for (const suffix of ['', '=true', '=false', '=0']) {
                const option = `--${spelling}${suffix}`;
                refused(['install', option], 'refused-option');
                refused([option, 'install'], 'refused-option');
                refused(['install', option, 'left-pad'], 'refused-option');
                refused(['install', `--config.${spelling}${suffix}`], 'config-override');
                refused([`--config.${spelling}${suffix}`, 'install'], 'config-override');
                checked += 5;
            }
        }
    }
    assert.ok(checked > 5000);
});

test('SNPM-8 every non-bare spelling of ignore-scripts is refused on install', () => {
    assert.equal(allowed('install --ignore-scripts').command, 'install');
    assert.equal(allowed('add --ignore-scripts left-pad').command, 'add');
    const spellings = [
        'ignore-scripts', 'ignore_scripts', 'ignoreScripts', 'IGNORE-SCRIPTS', 'IGNORE_SCRIPTS',
        'no-ignore-scripts', 'no_ignore_scripts', 'noIgnoreScripts', 'no-ignoreScripts', 'NO-IGNORE-SCRIPTS',
    ];
    for (const spelling of spellings) {
        for (const suffix of ['', '=true', '=false', '=0']) {
            const option = `--${spelling}${suffix}`;
            if (option === '--ignore-scripts') continue;
            refused(['install', option], 'refused-option');
            refused([option, 'install'], 'refused-option');
            refused(['install', `--config.${spelling}${suffix}`], 'config-override');
        }
    }
    // Before the command even the bare form is not a global option.
    refused('--ignore-scripts install', 'refused-option');
    // A separate "false" would be installed as a package by pnpm: it is a target for the caller to judge.
    assert.deepEqual(allowed('install --ignore-scripts false').targets, ['false']);
    refused('list --ignore-scripts', 'refused-option');
});

test('SNPM-8 violations never echo option values', () => {
    const result = parseArgv(['install', '--config.//registry.example/:_authToken=s3cr3t']);
    assert.equal(result.ok, false);
    assert.ok(!JSON.stringify(result).includes('s3cr3t'));
    const other = parseArgv(['install', '--registry=https://user:s3cr3t@evil.example/']);
    assert.ok(!JSON.stringify(other).includes('s3cr3t'));
});

test('SNPM-8 script arguments are forwarded verbatim and not inspected', () => {
    const run = allowed('run build --config.x=1');
    assert.equal(run.command, 'run');
    assert.equal(run.kind, 'run');
    assert.deepEqual(run.targets, []);
    const exec = allowed('exec tsc --registry x');
    assert.equal(exec.command, 'exec');
    assert.equal(exec.kind, 'run');
    // After the script name -C belongs to the script.
    assert.equal(allowed('run build -C sub').dir, null);
    assert.equal(allowed('run --if-present -C sub build -g --frozen-lockfile').dir, 'sub');
    assert.equal(allowed('run build --frozen-lockfile').frozen, false);
    assert.equal(allowed('run -- build --global').command, 'run');
    assert.equal(allowed('exec -- node -g').command, 'exec');
    assert.equal(allowed('exec -c echo --registry x').command, 'exec');
    // test/start/stop hand everything over, restart parses options up to the first word.
    assert.equal(allowed('test --config.x=1 -C sub').dir, null);
    assert.equal(allowed('t --watch').command, 'test');
    assert.equal(allowed('start -g').command, 'start');
    assert.equal(allowed('stop --registry x').command, 'stop');
    assert.equal(allowed('restart --if-present -C sub').dir, 'sub');
    assert.equal(allowed('restart x -C sub').dir, null);
    assert.equal(allowed('restart -- -C sub').dir, null);
    refused('restart --config.x=1', 'config-override');
});

test('SNPM-9 run alone and help forms are read or run without a script', () => {
    const run = allowed('run');
    assert.equal(run.command, 'run');
    assert.equal(run.kind, 'run');
    for (const line of ['--help', '-h', '', '-C sub --help', '-rh']) {
        const help = allowed(line);
        assert.equal(help.command, 'help', line);
        assert.equal(help.kind, 'read', line);
        assert.equal(help.frozen, false);
    }
    assert.equal(allowed('help install').kind, 'read');
    // With a command, --help does not downgrade the kind.
    assert.equal(allowed('install --help').kind, 'install');
    assert.equal(allowed('--help install').kind, 'install');
    assert.equal(allowed('config --help').command, 'config');
    assert.equal(allowed('test --help').kind, 'run');
});

test('SNPM-11 frozen installs are detected', () => {
    assert.equal(allowed('install --frozen-lockfile').frozen, true);
    assert.equal(allowed('i --prod --frozen-lockfile').frozen, true);
    assert.equal(allowed('ci').frozen, true);
    assert.equal(allowed('clean-install').frozen, true);
    assert.equal(allowed('install-test --frozen-lockfile').frozen, true);
    assert.equal(allowed('install').frozen, false);
    assert.equal(allowed('install --no-frozen-lockfile').frozen, false);
    assert.equal(allowed('install --prefer-frozen-lockfile').frozen, false);
    assert.equal(allowed('add left-pad').frozen, false);
    refused('install --frozen-lockfile=false', 'refused-option');
    refused('install --frozen-lockfile=true', 'refused-option');
    refused('add --frozen-lockfile left-pad', 'refused-option');
});

test('SNPM-9 package specs are returned as targets', () => {
    assert.deepEqual(allowed('install left-pad').targets, ['left-pad']);
    assert.deepEqual(allowed('i -P left-pad@1.3.0 @scope/pkg').targets, ['left-pad@1.3.0', '@scope/pkg']);
    assert.deepEqual(allowed('add -D left-pad -E github:o/r').targets, ['left-pad', 'github:o/r']);
    assert.deepEqual(allowed('-w add --save-peer a@npm:b@1').targets, ['a@npm:b@1']);
    assert.deepEqual(allowed('update --latest left-pad').targets, ['left-pad']);
    assert.deepEqual(allowed('up -L --depth 2 left-pad').targets, ['left-pad']);
    assert.deepEqual(allowed('remove left-pad').targets, ['left-pad']);
    assert.deepEqual(allowed('add -- --weird').targets, ['--weird']);
    assert.deepEqual(allowed('list left-pad').targets, []);
    assert.deepEqual(allowed('why --depth 3 left-pad').targets, []);
    assert.equal(allowed('add --workspace -O left-pad').kind, 'install');
});

test('SNPM-9 commands without arguments refuse positionals', () => {
    for (const line of ['ci left-pad', 'dedupe x', 'prune x', 'fetch x', 'root x', 'bin x', 'ci -- x', 'install -']) {
        refused(line, 'refused-argument');
    }
});

test('SNPM-9 listed options of allowed commands pass', () => {
    const lines = [
        'install --prod --no-optional --offline', 'install --lockfile-only', 'install --fix-lockfile',
        'install --prefer-offline --prefer-frozen-lockfile', 'ci --ignore-scripts', 'dedupe --check',
        'rebuild --pending esbuild', 'update -i', 'update --interactive --latest', 'list --depth 0 --json',
        'list --depth=0 --long --parseable', 'outdated --format json', 'licenses --json --long',
        'run --if-present build', 'run --resume-from pkg build', 'run --no-bail -r build', '--no-bail -r run build',
        '-s run build', 'run -s build', '--silent --stream --parallel --reverse --no-sort run build',
        '--reporter append-only --loglevel warn --workspace-concurrency 2 --aggregate-output install',
        '--filter-prod foo --fail-if-no-match --include-workspace-root --no-progress --no-color --bail install',
        '-F foo -F bar install', '--filter=!foo install', 'patch left-pad@1.3.0', 'patch-remove left-pad@1.3.0',
        'unlink mylib', 'view left-pad versions --json', 'sbom --sbom-format cyclonedx', 'doctor --offline',
        'find-hash sha512-abc', 'peers --json', 'pack --dry-run',
    ];
    for (const line of lines) allowed(line);
});

test('SNPM-8 normalizeKey folds every spelling', () => {
    const table: [string, string][] = [
        ['--ignore-scripts', 'ignorescripts'],
        ['--ignoreScripts', 'ignorescripts'],
        ['--ignore_scripts', 'ignorescripts'],
        ['--IGNORE-SCRIPTS', 'ignorescripts'],
        ['--IGNORE_SCRIPTS', 'ignorescripts'],
        ['--no-ignore-scripts', 'ignorescripts'],
        ['--no_ignore_scripts', 'ignorescripts'],
        ['--NO-IGNORE-SCRIPTS', 'ignorescripts'],
        ['--no-Ignore_scripts=false', 'ignorescripts'],
        ['--ignore-scripts=false', 'ignorescripts'],
        ['--registry=https://example.com/a=b', 'registry'],
        ['--registry', 'registry'],
        ['registry', 'registry'],
        ['-g', 'g'],
        ['--node-linker', 'nodelinker'],
        ['--minimum-release-age-exclude=x', 'minimumreleaseageexclude'],
        ['--config.minimumReleaseAge=0', 'config.minimumreleaseage'],
        ['--config.minimum_release_age=0', 'config.minimumreleaseage'],
        ['--CONFIG.x=1', 'config.x'],
        ['', ''],
    ];
    for (const [option, key] of table) assert.equal(normalizeKey(option), key, option);
});

test('SNPM-8 purgeEnv removes every pnpm and npm configuration variable', () => {
    const env = {
        PATH: '/usr/bin',
        HOME: '/home/user',
        CI: 'true',
        PNPM_HOME: '/home/user/.pnpm',
        npm_package_name: 'x',
        MY_NPM_CONFIG_X: 'kept',
        GONE: undefined,
        pnpm_config_x: 'secret-a',
        PNPM_CONFIG_X: 'secret-b',
        npm_config_x: 'secret-c',
        NPM_CONFIG_USERCONFIG: '/tmp/secret-d',
        Pnpm_Config_Registry: 'secret-e',
        nPm_CoNfIg_y: 'secret-f',
        PNPM_CONFIG_HOME: 'secret-g',
        PNPM_CONFIG_PM_ON_FAIL: 'ignore',
        npm_config_: 'secret-h',
    };
    const before = JSON.stringify(env);
    const result = purgeEnv(env);
    assert.equal(JSON.stringify(env), before);
    assert.deepEqual(result.env, {
        PATH: '/usr/bin',
        HOME: '/home/user',
        CI: 'true',
        PNPM_HOME: '/home/user/.pnpm',
        npm_package_name: 'x',
        MY_NPM_CONFIG_X: 'kept',
    });
    assert.deepEqual([...result.removed].sort(), [
        'NPM_CONFIG_USERCONFIG', 'PNPM_CONFIG_HOME', 'PNPM_CONFIG_PM_ON_FAIL', 'PNPM_CONFIG_X',
        'Pnpm_Config_Registry', 'nPm_CoNfIg_y', 'npm_config_', 'npm_config_x', 'pnpm_config_x',
    ].sort());
    assert.ok(!JSON.stringify(result.removed).includes('secret'));
    assert.deepEqual(purgeEnv({}), { env: {}, removed: [] });
});

test('SNPM-9 command tables are consistent', () => {
    for (const [word, spec] of COMMANDS) {
        assert.equal(COMMANDS.get(spec.name), spec, word);
        assert.ok(['install', 'run', 'read'].includes(spec.kind));
    }
    assert.equal(COMMANDS.get('rebuild')?.kind, 'install');
    assert.equal(COMMANDS.get('rb')?.kind, 'install');
});

test('SNPM-19 the directory option is taken out of the forwarded arguments, whatever its spelling', () => {
    const table: [string, string][] = [
        ['-C sub install', 'install'],
        ['-Csub install', 'install'],
        ['-C=sub install', 'install'],
        ['--dir sub install', 'install'],
        ['--dir=sub install', 'install'],
        ['install --dir sub --frozen-lockfile', 'install --frozen-lockfile'],
        ['-rCsub install', '-r install'],
        ['-rC sub install', '-r install'],
        ['run -C sub build -C other', 'run build -C other'],
        ['run --dir=sub -- build --dir x', 'run -- build --dir x'],
        ['-C sub test -C other', 'test -C other'],
        ['-C sub --help', '--help'],
    ];
    for (const [line, forwarded] of table) {
        const result = allowed(line);
        assert.equal(result.dir, 'sub', line);
        assert.deepEqual(result.argv, words(forwarded), line);
    }
    refused('-C a -C b install', 'refused-option');
});

test('SNPM-19 critical: after run, exec, restart and install-test only single-letter shorts are options', () => {
    // pnpm hands these tokens to the script and stays in the current directory.
    const lines = [
        'run -C../.. build', 'run -C=../.. build', 'run -rC../.. b', 'run -Fx build', 'run-script -Cx b',
        'exec -C../.. true', 'exec -rc true', 'restart -C../..', 'install-test -C../..', 'it -Cx', 'it -rw',
    ];
    for (const line of lines) {
        refused(line, 'refused-option');
    }
    for (const line of ['run -C ../.. build', 'run --dir=../.. build', '-C../.. run build', 'it -C ../..', 'exec -C ../.. true']) {
        assert.equal(allowed(line).dir, '../..', line);
    }
    assert.equal(allowed('run -r build').command, 'run');
    assert.equal(allowed('install -Csub').dir, 'sub');
    // After the script name nothing is inspected any more.
    assert.equal(allowed('run build -Cx').dir, null);
});

test('SNPM-8 purgeEnv removes proxy, certificate and TLS variables in any case, even empty', () => {
    const names = [
        'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'PROXY', 'NODE_USE_ENV_PROXY', 'NODE_EXTRA_CA_CERTS',
        'NODE_USE_SYSTEM_CA', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'NODE_TLS_REJECT_UNAUTHORIZED', 'SSLKEYLOGFILE',
        'GIT_SSL_NO_VERIFY', 'GIT_SSL_CAINFO', 'GIT_SSL_CAPATH', 'GIT_SSL_CERT', 'GIT_SSL_KEY', 'GIT_SSL_ANYTHING_NEW', 'GIT_PROXY_COMMAND',
    ].flatMap((name) => [name, name.toLowerCase(), `${name.charAt(0)}${name.slice(1).toLowerCase()}`]);
    for (const value of ['hunter2', '']) {
        const purged = purgeEnv({ PATH: '/usr/bin', ...Object.fromEntries(names.map((name) => [name, value])) });
        assert.deepEqual(purged.env, { PATH: '/usr/bin' });
        assert.deepEqual(purged.removed, names);
    }
});

test('SNPM-8 purgeEnv leaves everything else to whoever owns the environment', () => {
    const kept = [
        'NODE_OPTIONS', 'NODE_PATH', 'NODE_ENV', 'OPENSSL_CONF', 'LD_PRELOAD', 'LD_LIBRARY_PATH', 'PATH', 'HOME', 'XDG_CONFIG_HOME',
        'GIT_SSH_COMMAND', 'GIT_SSH', 'GIT_CONFIG_COUNT', 'GIT_CONFIG_GLOBAL', 'GIT_ASKPASS', 'GIT_AUTHOR_NAME', 'GIT_SSL',
        'MY_HTTP_PROXY', 'HTTP_PROXY_X', 'FTP_PROXY', 'PROXY_HOST', 'MY_SSL_CERT_FILE', 'SSL_CERT_FILE_X', 'SSL_CERT',
        'NODE_EXTRA_CA_CERTS_X', 'SSLKEYLOGFILE_X', 'SECURE_PNPM_ROOT_X', 'MY_SECURE_PNPM_ROOT',
    ];
    const env: Record<string, string> = { SECURE_PNPM_ROOT: '/elsewhere', secure_pnpm_root: '/elsewhere' };
    for (const name of kept) {
        env[name] = `value-of-${name}`;
    }
    const purged = purgeEnv(env);
    assert.deepEqual(purged.removed.sort(), ['SECURE_PNPM_ROOT', 'secure_pnpm_root']);
    assert.deepEqual(Object.keys(purged.env).sort(), [...kept].sort());
});

test('SNPM-8 only the bare --ignore-scripts is an option, on install commands', () => {
    for (const command of ['install', 'ci', 'add left-pad', 'update', 'dedupe', 'prune', 'install-test']) {
        assert.deepEqual(allowed(`${command} --ignore-scripts`).argv, words(`${command} --ignore-scripts`));
    }
    for (const option of ['--ignore-scripts=true', '--ignore-scripts=false', '--ignore-scripts=', '--no-ignore-scripts', '--ignore-script']) {
        const result = parseArgv(['install', option]);
        assert.ok(!result.ok, option);
        assert.deepEqual(result.violations.map(({ rule, subject }) => `${rule}[${subject}]`), [`refused-option[${option.split('=')[0]}]`]);
    }
    for (const command of ['remove left-pad', 'fetch', 'list', 'run', 'exec', 'pack']) {
        refused(`${command} --ignore-scripts`, 'refused-option');
    }
});

test('SNPM-8 camelCase negations of protected options are refused like any unlisted option', () => {
    for (const option of ['--noIgnoreScripts', '--noTrustLockfile', '--noFrozenLockfile', '--noColor', '--noBail', '--noOptional']) {
        for (const line of [`install ${option}`, `${option} install`, `run ${option} build`]) {
            const result = parseArgv(words(line));
            assert.ok(!result.ok, line);
            assert.deepEqual(result.violations.map(({ rule, subject }) => `${rule}[${subject}]`), ['refused-option[<option>]'], line);
        }
    }
});

test('SNPM-8 combined shorts: every letter must be a listed flag, a value-taking one ends the group', () => {
    assert.deepEqual(allowed('-rw install').argv, ['-rw', 'install']);
    assert.equal(allowed('-rw install').selects, true);
    assert.equal(allowed('install -PD').command, 'install');
    assert.deepEqual(allowed('add -DE left-pad').targets, ['left-pad']);
    assert.deepEqual(allowed('-rFapp install').argv, ['-rFapp', 'install']);
    assert.deepEqual(allowed('-rF app install').argv, ['-rF', 'app', 'install']);
    assert.deepEqual(allowed('-rF=app install').argv, ['-rF=app', 'install']);
    assert.equal(allowed('-sC sub install').dir, 'sub');
    for (const line of ['-rg install', '-gr install', 'install -rg', 'add -Dg left-pad', '-rD install', 'install -Pz', '-rF= install', '-rF', '-rC']) {
        refused(line, 'refused-option');
    }
    // A flag that takes no value does not swallow the next word.
    assert.deepEqual(allowed('add -D left-pad').targets, ['left-pad']);
});

test('SNPM-22 a refused option is echoed by name only, and only when the name is a plain one', () => {
    const table: [string[], string][] = [
        [['install', '--bogus'], '--bogus'],
        [['install', '--bogus=s3cr3t'], '--bogus'],
        [['install', '--registry=https://user:s3cr3t@evil.example/?t=s3cr3t#s3cr3t'], '--registry'],
        [['--token', 's3cr3t', 'install'], '--token'],
        [['install', '-z'], '-z'],
        [['install', '--s3cr3t_In.Name'], '<option>'],
        [['install', '--S3CR3T'], '<option>'],
        [['install', '--//registry.example/:_authToken=s3cr3t'], '<option>'],
        [['install', '--a\u001b[2Jb'], '<option>'],
        [['install', '-Z'], '<option>'],
        [['install', '--config.//registry.example/:_authToken=s3cr3t'], '--config.<key>'],
        [['install', '--config.s3cr3t=1'], '--config.<key>'],
    ];
    for (const [argv, subject] of table) {
        const result = parseArgv(argv);
        assert.ok(!result.ok, argv.join(' '));
        assert.deepEqual(result.violations.map((found) => found.subject), [subject], argv.join(' '));
        assert.ok(!/s3cr3t/i.test(JSON.stringify(result)), argv.join(' '));
    }
});

test('SNPM-22 an unknown command word is only echoed when it is a plain identifier', () => {
    const plain = parseArgv(['cowsay']);
    assert.ok(!plain.ok && plain.violations[0]?.subject === 'cowsay');
    for (const word of ['SuperSecretValue1234567890abcdef', 'a\u202eb', 'https://user:pw@host/x', 'x'.repeat(41)]) {
        const result = parseArgv([word]);
        assert.ok(!result.ok);
        assert.ok(!JSON.stringify(result).includes(word), word);
    }
});
