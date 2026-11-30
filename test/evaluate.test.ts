import assert from 'node:assert/strict';
import { test } from 'node:test';

import { aliasTarget, evaluate } from '../src/core/evaluate.ts';
import type { Dependency, MaliciousIndex, Policy, Resolution, Violation } from '../src/core/types.ts';

const SHA = '98e8ff1da1a89f93d1397a24d7413ed15421c139';
const INTEGRITY = 'sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==';
const CODELOAD = `https://codeload.github.com/acme/x/tar.gz/${SHA}`;

const MALICIOUS: MaliciousIndex = new Map<string, readonly string[] | null>([
    ['evil', null],
    ['partly-evil', ['1.0.1', '1.0.2']],
    ['@evil/scoped', null],
]);

const NONE: MaliciousIndex = new Map();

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
const WITH_ACME = policy({ allowedGitSources: ['github.com/acme/*'] });
const BLOCKING = policy({
    blockedPackages: [
        { pattern: 'left-pad', reason: 'not approved' },
        { pattern: '@banned/.*', reason: 'banned scope' },
    ],
});

function dep(name: string, change: Partial<Dependency> = {}): Dependency {
    return { name, direct: true, ...change };
}

function locked(name: string, version: string, resolution: unknown, direct = false): Dependency {
    return { name, version, direct, resolution: resolution as Resolution };
}

function rules(violations: Violation[]): string[] {
    return violations.map((violation) => violation.rule);
}

function wellFormed(violations: Violation[]): void {
    for (const violation of violations) {
        assert.ok(violation.subject.length > 0);
        assert.ok(violation.message.length > 0 && !violation.message.includes('\n'), violation.message);
        assert.ok(violation.hint !== undefined && violation.hint.length > 0 && !violation.hint.includes('\n'));
    }
}

test('SNPM-18 a plain registry dependency passes', () => {
    for (const specifier of ['1.2.3', '^1.2.3', '~1', '>=1 <2', '*', 'latest', 'workspace:*', 'catalog:', 'link:../a']) {
        assert.deepEqual(evaluate(STRICT, MALICIOUS, dep('is-number', { specifier })), [], specifier);
    }
    assert.deepEqual(evaluate(STRICT, MALICIOUS, dep('is-number')), []);
    assert.deepEqual(evaluate(STRICT, MALICIOUS, locked('is-number', '7.0.0', { integrity: INTEGRITY })), []);
});

test('SNPM-18 malicious-package: an entry covering every version always fires', () => {
    for (const subject of [
        dep('evil'),
        dep('evil', { specifier: '^1.0.0' }),
        dep('evil', { version: '1.0.0', specifier: '1.0.0' }),
        dep('@evil/scoped', { version: '9.9.9', direct: false }),
        locked('evil', '1.0.0', { integrity: INTEGRITY }),
    ]) {
        const found = evaluate(STRICT, MALICIOUS, subject);
        assert.deepEqual(rules(found), ['malicious-package'], JSON.stringify(subject));
        wellFormed(found);
    }
});

test('SNPM-18 malicious-package: a version-listed entry fires on a listed exact version only', () => {
    assert.deepEqual(rules(evaluate(STRICT, MALICIOUS, dep('partly-evil', { version: '1.0.1' }))), ['malicious-package']);
    assert.deepEqual(rules(evaluate(STRICT, MALICIOUS, dep('partly-evil', { specifier: '1.0.2' }))), ['malicious-package']);
    // A version that is not a plain one (URL key, registry prefix) cannot be trusted to be an unlisted one.
    assert.deepEqual(rules(evaluate(STRICT, MALICIOUS, dep('partly-evil', { version: 'mirror:1.0.0' }))), ['malicious-package']);
    assert.deepEqual(rules(evaluate(STRICT, MALICIOUS, dep('partly-evil', { version: 'https://evil.example/x.tgz' }))), ['malicious-package']);
    // Regression: a range, a tag or no version at all says nothing about the listed versions; the hook
    // and the lockfile pass judge the resolved one.
    for (const specifier of ['^1.0.0', '~1.0.1', '>=1.0.1', '1.x', '*', 'latest']) {
        assert.deepEqual(evaluate(STRICT, MALICIOUS, dep('partly-evil', { specifier })), [], specifier);
    }
    assert.deepEqual(evaluate(STRICT, MALICIOUS, dep('partly-evil')), []);
    assert.deepEqual(rules(evaluate(STRICT, MALICIOUS, dep('evil', { specifier: '^1.0.0' }))), ['malicious-package']);

    assert.deepEqual(evaluate(STRICT, MALICIOUS, dep('partly-evil', { version: '1.0.0' })), []);
    assert.deepEqual(evaluate(STRICT, MALICIOUS, dep('partly-evil', { specifier: '1.0.3' })), []);
    assert.deepEqual(evaluate(STRICT, MALICIOUS, locked('partly-evil', '2.0.0', { integrity: INTEGRITY })), []);
    assert.deepEqual(evaluate(STRICT, NONE, dep('evil')), []);
    // Names are compared exactly.
    assert.deepEqual(evaluate(STRICT, MALICIOUS, dep('evil-twin')), []);
    assert.deepEqual(evaluate(STRICT, MALICIOUS, dep('toString')), []);
});

test('SNPM-18 malicious-package: the alias target is judged', () => {
    const found = evaluate(STRICT, MALICIOUS, dep('harmless', { specifier: 'npm:evil@1' }));
    assert.deepEqual(rules(found), ['malicious-package']);
    assert.equal(found[0]?.subject, 'evil');
    assert.match(found[0]?.message ?? '', /harmless/);
    wellFormed(found);

    assert.deepEqual(rules(evaluate(STRICT, MALICIOUS, dep('harmless', { specifier: 'npm:evil' }))), ['malicious-package']);
    assert.deepEqual(rules(evaluate(STRICT, MALICIOUS, dep('harmless', { specifier: 'npm:@evil/scoped@^2' }))), ['malicious-package']);
    assert.deepEqual(rules(evaluate(STRICT, MALICIOUS, dep('harmless', { specifier: 'npm:partly-evil@1.0.1' }))), ['malicious-package']);
    assert.deepEqual(evaluate(STRICT, MALICIOUS, dep('harmless', { specifier: 'npm:partly-evil@^1' })), []);
    assert.deepEqual(evaluate(STRICT, MALICIOUS, dep('harmless', { specifier: 'npm:partly-evil@1.0.0' })), []);
    assert.deepEqual(evaluate(STRICT, MALICIOUS, dep('harmless', { specifier: 'npm:is-number@7.0.0' })), []);
    // The alias name itself is judged too.
    assert.deepEqual(rules(evaluate(STRICT, MALICIOUS, dep('evil', { specifier: 'npm:is-number@7.0.0' }))), ['malicious-package']);
});

test('SNPM-18 a malformed alias is refused as an exotic source', () => {
    for (const specifier of ['npm:', 'npm:evil@github:acme/x', 'npm:x@npm:evil@1', 'npm:../x', 'NPM:evil@1']) {
        assert.deepEqual(rules(evaluate(WITH_ACME, NONE, dep('harmless', { specifier }))), ['exotic-source'], specifier);
    }
});

test('SNPM-18 aliasTarget', () => {
    assert.deepEqual(aliasTarget('npm:evil@1'), { name: 'evil', range: '1' });
    assert.deepEqual(aliasTarget('npm:is-number'), { name: 'is-number', range: null });
    assert.deepEqual(aliasTarget('npm:@acme/tool@^1.2.0'), { name: '@acme/tool', range: '^1.2.0' });
    assert.deepEqual(aliasTarget('npm:is-number@>=1 <2'), { name: 'is-number', range: '>=1 <2' });
    for (const specifier of ['1.0.0', 'evil@1', 'npm:', 'npm:@acme', 'npm:evil@', 'npm:evil@github:acme/x', 'NPM:evil', 'github:acme/x', '']) {
        assert.equal(aliasTarget(specifier), null, specifier);
    }
});

test('SNPM-18 blocked-package: the pattern is anchored', () => {
    const found = evaluate(BLOCKING, NONE, dep('left-pad', { specifier: '^1.3.0' }));
    assert.deepEqual(rules(found), ['blocked-package']);
    assert.match(found[0]?.message ?? '', /not approved/);
    wellFormed(found);

    assert.deepEqual(rules(evaluate(BLOCKING, NONE, dep('@banned/tool'))), ['blocked-package']);
    assert.deepEqual(rules(evaluate(BLOCKING, NONE, locked('left-pad', '1.3.0', { integrity: INTEGRITY }))), ['blocked-package']);
    assert.deepEqual(evaluate(BLOCKING, NONE, dep('left-pad-extra')), []);
    assert.deepEqual(evaluate(BLOCKING, NONE, dep('my-left-pad')), []);
    assert.deepEqual(evaluate(BLOCKING, NONE, dep('banned')), []);
    assert.deepEqual(evaluate(STRICT, NONE, dep('left-pad')), []);
});

test('SNPM-18 blocked-package: an alternation cannot escape the anchors', () => {
    const loose = policy({ blockedPackages: [{ pattern: 'yarn|bun', reason: 'other package manager' }] });
    assert.deepEqual(rules(evaluate(loose, NONE, dep('yarn'))), ['blocked-package']);
    assert.deepEqual(rules(evaluate(loose, NONE, dep('bun'))), ['blocked-package']);
    assert.deepEqual(evaluate(loose, NONE, dep('bunyan')), []);
    assert.deepEqual(evaluate(loose, NONE, dep('yarn-tools')), []);
});

test('SNPM-18 blocked-package: the exclusion only waives transitive dependencies', () => {
    const byName = policy({ ...BLOCKING, blockedPackagesExclude: ['left-pad'] });
    const byVersion = policy({ ...BLOCKING, blockedPackagesExclude: ['left-pad@1.3.0'] });
    const transitive = dep('left-pad', { version: '1.3.0', direct: false });
    const other = dep('left-pad', { version: '1.2.0', direct: false });
    const unversioned = dep('left-pad', { specifier: '^1.3.0', direct: false });

    assert.deepEqual(evaluate(byName, NONE, transitive), []);
    assert.deepEqual(evaluate(byName, NONE, other), []);
    assert.deepEqual(evaluate(byName, NONE, unversioned), []);
    assert.deepEqual(evaluate(byVersion, NONE, transitive), []);
    assert.deepEqual(rules(evaluate(byVersion, NONE, other)), ['blocked-package']);
    assert.deepEqual(rules(evaluate(byVersion, NONE, unversioned)), ['blocked-package']);

    // Asked for by name: never waived.
    const direct = dep('left-pad', { version: '1.3.0', direct: true });
    assert.deepEqual(rules(evaluate(byName, NONE, direct)), ['blocked-package']);
    assert.deepEqual(rules(evaluate(byVersion, NONE, direct)), ['blocked-package']);
    // The exclusion never waives the malicious list.
    const both = policy({ blockedPackagesExclude: ['evil'] });
    assert.deepEqual(rules(evaluate(both, MALICIOUS, dep('evil', { direct: false }))), ['malicious-package']);
});

test('SNPM-18 blocked-package: the alias target is judged, exclusion only when transitive', () => {
    const excluded = policy({ ...BLOCKING, blockedPackagesExclude: ['left-pad'] });
    assert.deepEqual(rules(evaluate(BLOCKING, NONE, dep('pad', { specifier: 'npm:left-pad@1.3.0' }))), ['blocked-package']);
    assert.deepEqual(rules(evaluate(excluded, NONE, dep('pad', { specifier: 'npm:left-pad@1.3.0' }))), ['blocked-package']);
    assert.deepEqual(evaluate(excluded, NONE, dep('pad', { specifier: 'npm:left-pad@1.3.0', direct: false })), []);
});

test('SNPM-18 exotic-source: refused without an allowlist entry', () => {
    for (const specifier of [
        'github:acme/x',
        'acme/x',
        `github:acme/x#${SHA}`,
        'git+https://github.com/acme/x.git',
        'git+ssh://git@github.com/acme/x.git#semver:^1',
        'git@github.com:acme/x.git',
        'https://github.com/acme/x',
        'https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz',
        'https://example.com/x.tgz',
        'http://example.com/x.tgz',
        'git://github.com/acme/x.git',
        'jsr:@acme/tool@1',
        'portal:../x',
        'unknown:thing',
        '',
    ]) {
        const found = evaluate(STRICT, NONE, dep('x', { specifier }));
        assert.deepEqual(rules(found), ['exotic-source'], specifier);
        wellFormed(found);
    }
    const hinted = evaluate(STRICT, NONE, dep('x', { specifier: 'github:acme/x' }));
    assert.match(hinted[0]?.hint ?? '', /github\.com\/acme\/x.*allowedGitSources/);
});

test('SNPM-18 exotic-source: an allowlisted git source passes, anything else stays refused', () => {
    for (const specifier of [
        'github:acme/x',
        'acme/x',
        `GitHub:Acme/X#${SHA}`,
        'git+https://github.com/acme/x.git#semver:^1',
        'git+ssh://git@github.com/acme/x.git',
        'git@github.com:acme/x.git',
        'https://github.com/acme/x.git',
    ]) {
        assert.deepEqual(evaluate(WITH_ACME, NONE, dep('x', { specifier })), [], specifier);
    }
    for (const specifier of [
        'github:acme-evil/x',
        'github:acme/x/y',
        'https://evil.com#@github.com/acme/x',
        'https://evil.com?@github.com/acme/x',
        'https://evil.com\\@github.com/acme/x',
        'https://github.com@evil.com/acme/x',
        'https://github.com.evil.com/acme/x',
        'git://github.com/acme/x.git',
        'git+http://github.com/acme/x.git',
        'ssh://git@github.com/acme/x.git',
        'git+file:///srv/acme/x',
        'https://example.com/x.tgz',
        'gitlab:acme/x',
    ]) {
        assert.deepEqual(rules(evaluate(WITH_ACME, NONE, dep('x', { specifier }))), ['exotic-source'], specifier);
    }
});

test('SNPM-18 exotic-source: file: is refused whatever the allowlist says', () => {
    const wide = policy({ allowedGitSources: ['github.com/acme/*'] });
    for (const specifier of ['file:../x', 'file:x.tgz', 'file:///srv/x', 'FILE:../x', 'file:acme/x']) {
        const found = evaluate(wide, NONE, dep('x', { specifier }));
        assert.deepEqual(rules(found), ['exotic-source'], specifier);
        wellFormed(found);
    }
});

test('SNPM-18 resolution shapes written by the package manager: clean cases pass', () => {
    const clean: [string, Policy, unknown][] = [
        ['integrity only', STRICT, { integrity: INTEGRITY }],
        ['registry tarball', STRICT, { integrity: INTEGRITY, tarball: 'https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz' }],
        ['scoped registry tarball', STRICT, { integrity: INTEGRITY, tarball: 'https://registry.npmjs.org/@acme/tool/-/tool-1.0.0.tgz' }],
        ['allowed hosted git', WITH_ACME, { gitHosted: true, integrity: INTEGRITY, tarball: CODELOAD }],
        ['allowed git repository', WITH_ACME, { type: 'git', repo: 'https://github.com/acme/x.git', commit: SHA }],
        ['allowed git over ssh', WITH_ACME, { type: 'git', repo: 'git+ssh://git@github.com/acme/x.git', commit: SHA }],
        ['directory inside', STRICT, { type: 'directory', directory: 'localdir' }],
        ['nested directory', STRICT, { type: 'directory', directory: 'packages/a' }],
        ['current directory', STRICT, { type: 'directory', directory: '.' }],
    ];
    for (const [label, rule, resolution] of clean) {
        assert.deepEqual(evaluate(rule, MALICIOUS, locked('x', '1.0.0', resolution)), [], label);
    }
});

test('SNPM-18 foreign-tarball fires', () => {
    const foreign: [string, Policy, unknown][] = [
        ['other registry', WITH_ACME, { integrity: INTEGRITY, tarball: 'https://registry.yarnpkg.com/is-number/-/is-number-7.0.0.tgz' }],
        ['look-alike registry', WITH_ACME, { integrity: INTEGRITY, tarball: 'https://registry.npmjs.org.evil.com/x/-/x-1.0.0.tgz' }],
        ['plain http', WITH_ACME, { integrity: INTEGRITY, tarball: 'http://registry.npmjs.org/x/-/x-1.0.0.tgz' }],
        ['local server', WITH_ACME, { integrity: INTEGRITY, tarball: 'http://127.0.0.1:18777/x/-/x-1.0.0.tgz' }],
        ['userinfo', WITH_ACME, { integrity: INTEGRITY, tarball: 'https://registry.npmjs.org@evil.com/x-1.0.0.tgz' }],
        ['path traversal', WITH_ACME, { integrity: INTEGRITY, tarball: 'https://registry.npmjs.org/../x-1.0.0.tgz' }],
        ['other port', WITH_ACME, { integrity: INTEGRITY, tarball: 'https://registry.npmjs.org:8443/x-1.0.0.tgz' }],
        ['local tarball', WITH_ACME, { integrity: INTEGRITY, tarball: 'file:local-tar-pkg-0.1.0.tgz' }],
        ['hosted git not allowed', STRICT, { gitHosted: true, integrity: INTEGRITY, tarball: CODELOAD }],
        ['codeload without the flag', STRICT, { integrity: INTEGRITY, tarball: CODELOAD }],
        ['hosted git, other owner', WITH_ACME, { gitHosted: true, integrity: INTEGRITY, tarball: `https://codeload.github.com/acme-evil/x/tar.gz/${SHA}` }],
        ['hosted git flag on a foreign host', WITH_ACME, { gitHosted: true, integrity: INTEGRITY, tarball: 'https://evil.com/acme/x/tar.gz/abc' }],
        ['hosted git flag on a registry URL', WITH_ACME, { gitHosted: true, integrity: INTEGRITY, tarball: 'https://registry.npmjs.org/x/-/x-1.0.0.tgz' }],
        ['git repository page as tarball', WITH_ACME, { integrity: INTEGRITY, tarball: 'https://github.com/acme/x/archive/main.tar.gz' }],
        ['spoofed host', WITH_ACME, { gitHosted: true, integrity: INTEGRITY, tarball: `https://evil.com#@codeload.github.com/acme/x/tar.gz/${SHA}` }],
    ];
    for (const [label, rule, resolution] of foreign) {
        const found = evaluate(rule, NONE, locked('x', '1.0.0', resolution, true));
        assert.deepEqual(rules(found), ['foreign-tarball'], label);
        assert.equal(found[0]?.subject, 'x@1.0.0');
        wellFormed(found);
    }
});

test('SNPM-18 git-resolution fires', () => {
    const refused: [string, Policy, unknown][] = [
        ['not allowed', STRICT, { type: 'git', repo: 'https://github.com/acme/x.git', commit: SHA }],
        ['local repository', WITH_ACME, { type: 'git', repo: 'file:///srv/git/x', commit: SHA }],
        ['other owner', WITH_ACME, { type: 'git', repo: 'https://github.com/acme-evil/x.git', commit: SHA }],
        ['insecure transport', WITH_ACME, { type: 'git', repo: 'git://github.com/acme/x.git', commit: SHA }],
        ['spoofed host', WITH_ACME, { type: 'git', repo: 'https://evil.com#@github.com/acme/x', commit: SHA }],
        ['no repository', WITH_ACME, { type: 'git', commit: SHA }],
        ['no commit', WITH_ACME, { type: 'git', repo: 'https://github.com/acme/x.git' }],
        ['branch instead of commit', WITH_ACME, { type: 'git', repo: 'https://github.com/acme/x.git', commit: 'main' }],
        ['repository without the type', WITH_ACME, { repo: 'https://github.com/acme/x.git', commit: SHA }],
        ['repository next to an integrity', STRICT, { integrity: INTEGRITY, repo: 'https://github.com/acme/x.git', commit: SHA }],
    ];
    for (const [label, rule, resolution] of refused) {
        const found = evaluate(rule, NONE, locked('x', '1.0.0', resolution));
        assert.deepEqual(rules(found), ['git-resolution'], label);
        wellFormed(found);
    }
});

test('SNPM-18 directory-resolution fires on every escape', () => {
    for (const directory of [
        '..',
        '../x',
        'a/../../x',
        'a/..',
        '/etc',
        '/',
        '~/x',
        'C:\\x',
        'C:/x',
        '..\\x',
        'a\\..\\..\\x',
        '\\\\server\\share',
        'file:///etc',
    ]) {
        const found = evaluate(STRICT, NONE, locked('x', '1.0.0', { type: 'directory', directory }));
        assert.deepEqual(rules(found), ['directory-resolution'], directory);
        wellFormed(found);
    }
    assert.deepEqual(rules(evaluate(STRICT, NONE, locked('x', '1.0.0', { type: 'directory' }))), ['directory-resolution']);
});

test('SNPM-18 unknown-resolution fires on anything not understood', () => {
    const unknown: [string, unknown][] = [
        ['empty', {}],
        ['commit only', { commit: SHA }],
        ['unknown type', { type: 'binary', integrity: INTEGRITY }],
        ['unknown type alone', { type: 'tarball' }],
        ['upper-case type', { type: 'Git', repo: 'https://github.com/acme/x.git', commit: SHA }],
        ['unknown key', { integrity: INTEGRITY, url: 'https://evil.com/x.tgz' }],
        ['ill-typed tarball', { integrity: INTEGRITY, tarball: ['https://evil.com/x.tgz'] }],
        ['ill-typed integrity', { integrity: 1 }],
        ['empty integrity', { integrity: '' }],
        ['ill-typed flag', { integrity: INTEGRITY, gitHosted: 'true' }],
        ['null', null],
        ['list', [INTEGRITY]],
        ['string', INTEGRITY],
        ['hosted flag without tarball', { gitHosted: true, integrity: INTEGRITY }],
        ['registry tarball without integrity', { tarball: 'https://registry.npmjs.org/x/-/x-1.0.0.tgz' }],
        ['directory without type', { integrity: INTEGRITY, directory: 'localdir' }],
    ];
    for (const [label, resolution] of unknown) {
        const found = evaluate(WITH_ACME, NONE, locked('x', '1.0.0', resolution));
        assert.ok(rules(found).includes('unknown-resolution'), `${label}: ${rules(found).join(',')}`);
        wellFormed(found);
    }
});

test('SNPM-18 independent rules add up', () => {
    const found = evaluate(BLOCKING, MALICIOUS, {
        name: 'left-pad',
        direct: true,
        version: '1.3.0',
        specifier: 'npm:evil@1',
        resolution: { integrity: INTEGRITY, tarball: 'https://evil.com/left-pad-1.3.0.tgz' },
        via: 'packages/a',
    });
    assert.deepEqual(rules(found).sort(), ['blocked-package', 'foreign-tarball', 'malicious-package']);
    for (const violation of found) {
        assert.match(violation.message, /packages\/a/);
    }
    wellFormed(found);
});

test('SNPM-18 evaluate does not modify its inputs', () => {
    const rule = policy({ ...BLOCKING, blockedPackagesExclude: ['left-pad'] });
    const before = JSON.stringify(rule);
    const subject = locked('left-pad', '1.3.0', { integrity: INTEGRITY, tarball: 'https://evil.com/x.tgz' });
    const snapshot = JSON.stringify(subject);
    evaluate(rule, MALICIOUS, subject);
    assert.equal(JSON.stringify(rule), before);
    assert.equal(JSON.stringify(subject), snapshot);
});

test('SNPM-18 a link: specifier must stay inside the workspace, seen from its importer', () => {
    const link = (specifier: string, importer: string): string[] => rules(evaluate(STRICT, NONE, dep('local', { specifier, importer })));
    for (const [specifier, importer] of [
        ['link:../x', '.'], ['link:../../../x', 'packages/b'], ['link:/abs/x', 'packages/b'], ['link:~/x', '.'],
        ['link:a/../../x', '.'], ['link:..', '.'], ['link:', '.'], ['link:C:/x', '.'], ['link:..\\x', 'packages/b'],
    ] as const) {
        assert.deepEqual(link(specifier, importer), ['exotic-source'], `${specifier} from ${importer}`);
    }
    for (const [specifier, importer] of [['link:../a', 'packages/b'], ['link:localdir', '.'], ['link:./a/b', '.'], ['link:../..', 'a/b']] as const) {
        assert.deepEqual(link(specifier, importer), [], `${specifier} from ${importer}`);
    }
    wellFormed(evaluate(STRICT, NONE, dep('local', { specifier: 'link:../x', importer: '.' })));
});

test('SNPM-18 unknown-resolution: an unexpected key fails whatever its type', () => {
    for (const extra of [{ foo: true }, { foo: 'x' }, { gitHosted: 'yes' }, { integrity: 7 }]) {
        const found = evaluate(STRICT, NONE, locked('is-number', '7.0.0', { integrity: INTEGRITY, ...extra }));
        assert.deepEqual(rules(found), ['unknown-resolution'], JSON.stringify(extra));
    }
    const control = evaluate(STRICT, NONE, locked('x', 'file:a', { type: 'directory', directory: 'a\u0000b' }));
    assert.deepEqual(rules(control), ['directory-resolution']);
});
