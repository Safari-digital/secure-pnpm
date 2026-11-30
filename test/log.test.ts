import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import type { Violation } from '../src/core/types.ts';
import type { JournalEntry } from '../src/adapters/log.ts';
import { journal, report } from '../src/adapters/log.ts';

const DAY = 86_400_000;
const NOW = Date.UTC(2026, 0, 15, 12);

const ENTRY: JournalEntry = { command: 'install', kind: 'install', outcome: 'allowed', rules: [], argc: 2 };

function project(): string {
    return mkdtempSync(join(tmpdir(), 'secure-pnpm-log-'));
}

function journalFile(root: string): string {
    return join(root, 'node_modules', '.cache', 'secure-pnpm', 'audit.log');
}

function lines(root: string): Record<string, unknown>[] {
    return readFileSync(journalFile(root), 'utf8')
        .split('\n')
        .filter((line) => line !== '')
        .map((line) => JSON.parse(line) as Record<string, unknown>);
}

// What the terminal shows for a message.
function shown(message: string): string {
    const out: string[] = [];
    report([{ rule: 'r', subject: 's', message }], (line) => out.push(line));
    return (out[3] ?? '').replace('    s: ', '');
}

test('SNPM-22 masks secrets in what is printed', () => {
    const table: [string, string][] = [
        ['//registry.npmjs.org/:_authToken=abc', '//registry.npmjs.org/:_authToken=***'],
        ['--//registry.npmjs.org/:_authToken=abc', '--//registry.npmjs.org/:_authToken=***'],
        ['--token=abc', '--token=***'],
        ['_password=c2VjcmV0', '_password=***'],
        ['//host.example/:_password=c2VjcmV0', '//host.example/:_password=***'],
        ['_auth=dXNlcjpwdw==', '_auth=***'],
        ['--_auth=dXNlcjpwdw==', '--_auth=***'],
        ['NPM_TOKEN=abc', 'NPM_TOKEN=***'],
        ['NODE_AUTH_TOKEN=abc', 'NODE_AUTH_TOKEN=***'],
        ['--otp=123456', '--otp=***'],
        ['otp=123456', 'otp=***'],
        ['--config.token=abc', '--config.token=***'],
        ['--TOKEN=abc', '--TOKEN=***'],
        ['--token="a b"', '--token=***'],
        ['Bearer abc', 'Bearer ***'],
        ['Authorization: Bearer abc.def', 'Authorization: Bearer ***'],
        ['authorization: basic dXNlcjpwdw==', 'authorization: basic ***'],
        ['-H Bearer abc', '-H Bearer ***'],
        ['https://user:pw@host.example/pkg.tgz', 'https://***@host.example/pkg.tgz'],
        ['git+https://token@host.example/owner/repo.git', 'git+https://***@host.example/owner/repo.git'],
        ['pkg@https://user:pw@host.example/pkg.tgz', 'pkg@https://***@host.example/pkg.tgz'],
        ['npm_abcdefghijklmnopqrstuvwxyz0123456789', '***'],
        ['ghp_abcdefghijklmnopqrstuvwxyz0123456789', '***'],
        ['github_pat_abcdefghij_klmnopqrstuvwxyz0123456789', '***'],
        ['glpat-abcdefghij-klmnopqrst', '***'],
        ['//user:pw@host.example/:_authToken', '//***@host.example/:_authToken'],
        ['//token@host.example/x', '//***@host.example/x'],
        ['https:/user:pw@host.example/x', 'https:/***@host.example/x'],
        ['https:\\user:pw@host.example/x', 'https:\\***@host.example/x'],
        ['_https://user:pw@host.example/x', '_https://***@host.example/x'],
        ['user:pw@host.example', '***@host.example'],
        ['add user:p@w@host.example:a/b.git', 'add ***@host.example:a/b.git'],
        ['pkg@user:pw@host.example:a/b.git', 'pkg@***@host.example:a/b.git'],
        ['"user:pw@localhost" is refused', '"***@localhost" is refused'],
        // Passwords with an unescaped slash, and forms without a scheme.
        ['https://user:pa/pw@host.example/x.tgz', 'https://***@host.example/x.tgz'],
        ['pkg@git+ssh://user:/pw/@host/o/r.git', 'pkg@git+ssh://***@host/o/r.git'],
        ['https://me@corp.example:pa/pw==@host.example/x', 'https://***@host.example/x'],
        ['https://user:12/pw@host.example/x', 'https://***@host.example/x'],
        ['https://user:12/pw/@host.example/x', 'https://***@host.example/x'],
        ['https://user:pa?pw@host/x', 'https://***@host/x'],
        ['https://user:pa#pw@host/x', 'https://***@host/x'],
        ['https://to/ken@host.example/x', 'https://***@host.example/x'],
        ['//user:pa/pw@host/x', '//***@host/x'],
        ['user:pa/pw@host/x', '***@host/x'],
        ['pkg@user:pa/p*w@host/x', 'pkg@***@host/x'],
        ['npm:user:pa/pw@host/x', 'npm:***@host/x'],
        ['"user:pa/pw@host" is refused', '"***@host" is refused'],
        ['@acme:registry=https://user:pa/pw@host/', '@acme:registry=https://***@host/'],
        ['//host/x?sig=secret', '//host/x?***'],
        ['host/x?sig=secret&n=1', 'host/x?***'],
        ['github:secret@acme/x', 'github:***@acme/x'],
        ['pkg@GitHub:user:pa/pw@acme/x#main', 'pkg@GitHub:***@acme/x#***'],
        ['gitlab:secret/more@acme/x', 'gitlab:***@acme/x'],
        ['https://user:p\u0007w@host.example/x', 'https://***@host.example/x'],
        // Masking twice changes nothing.
        ['https://***@host.example/x?***#***', 'https://***@host.example/x?***#***'],
    ];
    for (const [input, expected] of table) {
        assert.equal(shown(input), expected, input);
    }
});

test('SNPM-22 a git ref is hidden unless it is a commit hash', () => {
    const table: [string, string][] = [
        ['github:owner/repo#main', 'github:owner/repo#***'],
        ['owner/repo#semver:^1.0.0', 'owner/repo#***'],
        ['"github:owner/repo#private-branch" is refused', '"github:owner/repo#***" is refused'],
        ['git+ssh://git@host.example/owner/repo.git#v1.0.0', 'git+ssh://***@host.example/owner/repo.git#***'],
        ['https://host.example/x.tgz?sig=abc#frag', 'https://host.example/x.tgz?***#***'],
        ['(tool@github:owner/repo#feature/x), next', '(tool@github:owner/repo#***), next'],
        ['github:owner/repo#abc1234', 'github:owner/repo#abc1234'],
        [`"github:owner/repo#${'a'.repeat(40)}" is refused`, `"github:owner/repo#${'a'.repeat(40)}" is refused`],
        [`owner/repo#${'0f'.repeat(32)}`, `owner/repo#${'0f'.repeat(32)}`],
        ['owner/repo#abc123', 'owner/repo#***'],
        [`owner/repo#${'a'.repeat(65)}`, 'owner/repo#***'],
        ['owner/repo#ABC1234', 'owner/repo#***'],
        ['owner/repo#abc1234"x', 'owner/repo#***'],
    ];
    for (const [input, expected] of table) {
        assert.equal(shown(input), expected, input);
    }
});

test('SNPM-22 leaves ordinary text untouched', () => {
    const texts = [
        'add @scope/name@^1.2.3 --filter=./packages/* --author=someone',
        'https://registry.npmjs.org/pkg/-/pkg-1.0.0.tgz',
        '--reporter append-only',
        'item # 3 of the list',
        'safe@npm:evil-pkg@1.0.0 and npm:@scope/name@^1.2.3',
        'a@workspace:b@^1, node@runtime:24.0.0',
        'https://registry.npmjs.org/@scope/name and http://127.0.0.1:4873/@scope/name',
        'node_modules/@scope/name/package.json',
        '//registry.npmjs.org/:_authToken in .npmrc',
        '@scope/name@^1.0.0, npm:a@1, x@npm:@scope/name@~1.2.3',
        'https://registry.npmjs.org/@scope/name/-/name-1.0.0.tgz and is-number@https://host.example/x.tgz',
        'http://localhost:4873/a@1.0.0, http://[::1]:4873/@scope/name, https://host.example/a@1.0.0/x.tgz',
        'github:owner/repo, git@github.com:owner/repo.git, link:../a, jsr:@scope/name@1',
        'minimumReleaseAgeExclude:@scope/name@1.0.0',
        'a(@types/node@24.1.0)(typescript@6.0.3), patches/@scope__name@1.0.0.patch',
        'add "!packages/l/**" to "packages"? yes',
    ];
    for (const text of texts) {
        assert.equal(shown(text), text);
    }
});

test('SNPM-22 report groups violations by rule, masks secrets and strips control characters', () => {
    const violations: Violation[] = [
        { rule: 'exotic-source', subject: 'left', message: 'left comes from https://user:pw@host.example/x.tgz' },
        { rule: 'malicious-package', subject: 'evil\u001b[2J', message: 'evil is listed', hint: 'remove it' },
        { rule: 'exotic-source', subject: 'right', message: 'right uses --token=abc', hint: 'use the registry' },
    ];
    const out: string[] = [];
    report(violations, (line) => out.push(line));
    const text = out.join('\n');
    assert.match(out[0] ?? '', /secure-pnpm: refused, 3 violations/);
    assert.equal(out.filter((line) => line.includes('exotic-source')).length, 1);
    assert.ok(text.indexOf('left:') < text.indexOf('right:'));
    assert.ok(text.indexOf('right:') < text.indexOf('malicious-package'));
    assert.match(text, /exotic-source \(2\)/);
    assert.match(text, /hint: remove it/);
    assert.match(text, /https:\/\/\*\*\*@host\.example/);
    assert.equal(text.includes('pw@'), false);
    assert.equal(text.includes('abc'), false);
    assert.equal(text.includes('\u001b'), false);
    assert.match(text, /evil\?\[2J/);
});

test('SNPM-22 report prints nothing without violations', () => {
    const out: string[] = [];
    report([], (line) => out.push(line));
    assert.deepEqual(out, []);
});

test('SNPM-22 journal stores command, kind, outcome, rules and argument count only', () => {
    const root = project();
    journal(root, { ...ENTRY, outcome: 'refused', rules: ['refused-option', 'refused-option', 'config-floor'] }, NOW, 90);
    assert.deepEqual(lines(root), [{
        at: '2026-01-15T12:00:00.000Z',
        command: 'install',
        kind: 'install',
        outcome: 'refused',
        rules: ['refused-option', 'config-floor'],
        argc: 2,
    }]);
});

test('SNPM-22 journal never contains argv values', () => {
    const root = project();
    const argv = ['add', 'left-pad@1.3.0', '--token=hunter2', '//registry.npmjs.org/:_authToken=abc'];
    const sloppy = { ...ENTRY, command: 'add', argc: argv.length, argv, env: { NPM_TOKEN: 'hunter2' } };
    journal(root, sloppy, NOW, 90);
    // Free text slipped into the named fields is dropped as well.
    journal(root, { ...ENTRY, command: 'npm_secretvalue --token=hunter2', kind: 'left-pad@1.3.0', rules: ['a b', 'x=hunter2'] }, NOW, 90);
    const text = readFileSync(journalFile(root), 'utf8');
    for (const secret of ['hunter2', 'left-pad', '_authToken', 'abc', 'secretvalue']) {
        assert.equal(text.includes(secret), false, secret);
    }
    const [first, second] = lines(root);
    assert.deepEqual(Object.keys(first ?? {}), ['at', 'command', 'kind', 'outcome', 'rules', 'argc']);
    assert.equal(first?.argc, 4);
    assert.equal(second?.command, 'other');
    assert.equal(second?.kind, 'other');
    assert.deepEqual(second?.rules, ['other']);
});

test('SNPM-22 journal appends one JSON line per call', () => {
    const root = project();
    journal(root, ENTRY, NOW, 90);
    journal(root, { ...ENTRY, command: 'run', kind: 'run' }, NOW + 1000, 90);
    journal(root, { ...ENTRY, command: 'list', kind: 'read' }, NOW + 2000, 90);
    assert.deepEqual(lines(root).map((line) => line.command), ['install', 'run', 'list']);
    assert.equal(readFileSync(journalFile(root), 'utf8').endsWith('\n'), true);
});

test('SNPM-22 journal tolerates corrupt lines and drops them', () => {
    const root = project();
    journal(root, ENTRY, NOW, 90);
    const file = journalFile(root);
    const corrupt = ['{"at": "2026-01-15T', 'garbage', '[]', '42', '{"at": 5}', '{"command": "x"}', '{"at": "never"}'];
    writeFileSync(file, [readFileSync(file, 'utf8').trimEnd(), ...corrupt, ''].join('\n'));
    assert.doesNotThrow(() => journal(root, { ...ENTRY, command: 'add' }, NOW + 1000, 90));
    assert.deepEqual(lines(root).map((line) => line.command), ['install', 'add']);
    assert.deepEqual(readdirSync(dirname(file)), ['audit.log']);
});

test('SNPM-22 journal prunes entries older than the retention period', () => {
    const root = project();
    journal(root, { ...ENTRY, command: 'add' }, NOW - 91 * DAY, 90);
    journal(root, { ...ENTRY, command: 'update' }, NOW - 90 * DAY - 1, 90);
    journal(root, { ...ENTRY, command: 'remove' }, NOW - 90 * DAY, 90);
    journal(root, { ...ENTRY, command: 'run' }, NOW - DAY, 90);
    journal(root, ENTRY, NOW, 90);
    assert.deepEqual(lines(root).map((line) => line.command), ['remove', 'run', 'install']);
    journal(root, { ...ENTRY, command: 'list' }, NOW, 0);
    assert.deepEqual(lines(root).map((line) => line.command), ['install', 'list']);
});

test('SNPM-2 journal writes only under node_modules/.cache/secure-pnpm', () => {
    const root = project();
    journal(root, ENTRY, NOW, 90);
    journal(root, ENTRY, NOW + 100 * DAY, 90);
    assert.deepEqual(readdirSync(root), ['node_modules']);
    assert.deepEqual(readdirSync(join(root, 'node_modules')), ['.cache']);
    assert.deepEqual(readdirSync(join(root, 'node_modules', '.cache')), ['secure-pnpm']);
    assert.deepEqual(readdirSync(join(root, 'node_modules', '.cache', 'secure-pnpm')), ['audit.log']);
});

test('SNPM-2 journal refuses a cache directory that resolves outside the project', () => {
    const root = project();
    const outside = project();
    mkdirSync(join(root, 'node_modules'));
    symlinkSync(outside, join(root, 'node_modules', '.cache'));
    assert.throws(() => journal(root, ENTRY, NOW, 90), /outside the project/);
    assert.equal(existsSync(join(outside, 'secure-pnpm', 'audit.log')), false);
});

test('SNPM-2 journal never writes through a symbolic link, dangling or not', () => {
    for (const existing of [false, true]) {
        const root = project();
        const outside = join(project(), 'created-by-the-guard.txt');
        if (existing) {
            writeFileSync(outside, '');
        }
        mkdirSync(dirname(journalFile(root)), { recursive: true });
        symlinkSync(outside, journalFile(root));
        assert.throws(() => journal(root, ENTRY, NOW, 90));
        assert.equal(existsSync(outside), existing);
        assert.equal(existing ? readFileSync(outside, 'utf8') : '', '');
    }
    // No directory is created at the target of a linked cache directory either.
    const root = project();
    const outside = project();
    mkdirSync(join(root, 'node_modules'));
    symlinkSync(outside, join(root, 'node_modules', '.cache'));
    assert.throws(() => journal(root, ENTRY, NOW, 90), /outside the project/);
    assert.deepEqual(readdirSync(outside), []);
});

test('SNPM-22 report masks URL credentials, query strings and fragments', () => {
    const secret = 'SuperSecretValue1234567890abcdef';
    const sha = 'a'.repeat(40);
    const subjects = [
        `https://user:p@ss${secret}@example.com/x.tgz`,
        `https://example.com/x.tgz?sig=${secret}&X-Amz-Signature=${secret}&key=${secret}`,
        `git+ssh://git@github.com/o/r.git#${secret}`,
        `https://example.com/x.tgz?a=1#${secret}`,
    ];
    const out: string[] = [];
    report(subjects.map((subject) => ({ rule: 'exotic-source', subject, message: `uses ${subject}`, hint: `see ${subject}` })), (line) => out.push(line));
    const text = out.join('\n');
    assert.ok(!text.includes(secret) && !text.includes('p@ss'), text);
    assert.ok(text.includes('https://***@example.com/x.tgz') && text.includes('x.tgz?***') && text.includes('r.git#***'), text);
    const kept: string[] = [];
    report([{ rule: 'r', subject: `git+https://github.com/o/r.git#${sha}`, message: 'm' }], (line) => kept.push(line));
    assert.ok(kept.join('\n').includes(`r.git#${sha}`));
});

test('SNPM-22 report neutralises bidi overrides, line separators and other format characters', () => {
    const out: string[] = [];
    const hostile = 'evil\u202egnp.exe\u2028secure-pnpm: check passed\u2029x\u2066y\u200bz\ufeff\u001b[2J';
    report([{ rule: 'malicious-package', subject: hostile, message: hostile, hint: hostile }], (line) => out.push(line));
    assert.ok(!/[\u0000-\u001f\u007f-\u009f\u2028\u2029]|\p{Cf}/u.test(out.join('')), JSON.stringify(out));
    assert.ok(out.join('').includes('evil?gnp.exe?secure-pnpm'));
});
