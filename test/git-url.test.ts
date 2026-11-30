import assert from 'node:assert/strict';
import { test } from 'node:test';

import { classifySpecifier, gitSource, isGitAllowed, isRegistryUrl } from '../src/core/git-url.ts';
import type { Policy } from '../src/core/types.ts';

const SHA = '98e8ff1da1a89f93d1397a24d7413ed15421c139';

function policy(allowedGitSources: string[], registries: string[] = ['https://registry.npmjs.org/']): Policy {
    return {
        minimumReleaseAge: 10080,
        registries,
        allowedGitSources,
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
    };
}

const ACME = policy(['github.com/acme/*']);
const ACME_X = policy(['github.com/acme/x']);

// Every spelling that must resolve to github.com/acme/x.
const ACCEPTED: string[] = [
    'github:acme/x',
    'github:acme/x.git',
    'GitHub:Acme/X',
    'GITHUB:ACME/X#main',
    'acme/x',
    'Acme/X#v1.0.0',
    'https://github.com/acme/x',
    'https://github.com/acme/x.git',
    'HTTPS://GITHUB.COM/acme/x',
    'https://GitHub.com/Acme/X.git#abc123',
    'https://github.com:443/acme/x',
    'git+https://github.com/acme/x.git',
    'git+https://github.com/acme/x.git#semver:^1',
    `git+https://github.com/acme/x.git#${SHA}`,
    'git+ssh://git@github.com/acme/x.git',
    'git+ssh://github.com/acme/x.git',
    'git+ssh://git@github.com:22/acme/x.git#abc123',
    'GIT+SSH://git@GITHUB.COM/ACME/X.GIT',
    'git@github.com:acme/x.git',
    'git@github.com:acme/x',
    'git@GitHub.com:Acme/X.git#semver:^1',
    `https://codeload.github.com/acme/x/tar.gz/${SHA}`,
    `https://codeload.github.com/Acme/X/tar.gz/${SHA}`,
];

// Hostile or unsupported spellings: no identity at all.
const REFUSED: string[] = [
    'https://evil.com#@github.com/acme/x',
    'https://evil.com?@github.com/acme/x',
    'https://evil.com\\@github.com/acme/x',
    'https://github.com\\@evil.com/acme/x',
    'https://github.com@evil.com/acme/x',
    'https://github.com:pw@evil.com/acme/x',
    'https://git@github.com/acme/x',
    'https://user:pw@github.com/acme/x',
    'git+https://git@github.com/acme/x.git',
    'git+ssh://root@github.com/acme/x.git',
    'git+ssh://git:pw@github.com/acme/x.git',
    'git+ssh://git@git@github.com/acme/x.git',
    'git+ssh://git@github.com:acme/x.git',
    'https://github.com/acme/%2e%2e/evil/x',
    'https://github.com/acme%2Fx',
    'https://github.com/acme/x%2Fy',
    'https://github%2ecom/acme/x',
    'https://github.com/acme/../evil/x',
    'https://github.com/acme/./x',
    'https://github.com/../acme/x',
    'https://github.com/acme/x/..',
    'https://github.com//acme/x',
    'https://github.com/acme//x',
    'https://github.com/acme/x/',
    'https://github.com/acme',
    'https://github.com/',
    'https://github.com',
    'https://github.com./acme/x',
    'https://github.com../acme/x',
    'https://.github.com/acme/x',
    'https://github.com:8443/acme/x',
    'https://github.com:80/acme/x',
    'https://github.com:/acme/x',
    'git+ssh://git@github.com:2222/acme/x.git',
    'git+https://github.com:22/acme/x.git',
    'https://githуb.com/acme/x',
    'https://github.com。evil.com/acme/x',
    'https://[::1]/acme/x',
    'https://0x7f.1/acme/x',
    'https://localhost/acme/x',
    'https://github.com/acme/x?ref=main',
    'https://github.com/acme/x.git?x#main',
    'https://github.com /acme/x',
    'https://github.com/acme/x y',
    ' https://github.com/acme/x',
    'https://github.com/acme/x\n',
    'https://github.com\t/acme/x',
    'https://github.com/acme/x\u0000',
    'https://github.com/acme/.git',
    'git://github.com/acme/x.git',
    'git+http://github.com/acme/x.git',
    'http://github.com/acme/x',
    'ssh://git@github.com/acme/x.git',
    'git+file:///srv/git/x',
    'git+file://github.com/acme/x',
    'file:///srv/git/x',
    'file:../x',
    'ftp://github.com/acme/x',
    'github://acme/x',
    'github:acme',
    'github:acme/x/y',
    'github:/acme/x',
    'github:acme/../x',
    'github:acme/%2e%2e',
    'sourcehut:acme/x',
    'user@github.com:acme/x.git',
    'git@github.com@evil.com:acme/x',
    'git@github.com:/acme/x',
    'git@github.com:acme/../x',
    'git@github.com.:acme/x',
    './x',
    '../x',
    '../../acme/x',
    '@acme/x',
    'acme/x/y',
    'acme',
    '',
    `https://codeload.github.com/acme/x/zip/${SHA}`,
    'https://codeload.github.com/acme/x/tar.gz/main',
    `https://codeload.github.com/acme/x/tar.gz/${SHA}/extra`,
    'https://codeload.github.com/acme/x',
    `git+https://codeload.github.com/acme/x/tar.gz/${SHA}`,
    `https://github.com/${'a'.repeat(3000)}/x`,
];

// Parseable, but a different identity: never covered by github.com/acme/*.
const FOREIGN: [string, string][] = [
    ['git@evil.com:acme/x', 'evil.com/acme/x'],
    ['git@evil.com:acme/x.git', 'evil.com/acme/x'],
    ['https://github.com.evil.com/acme/x', 'github.com.evil.com/acme/x'],
    ['https://evilgithub.com/acme/x', 'evilgithub.com/acme/x'],
    ['https://xn--gthub-cta.com/acme/x', 'xn--gthub-cta.com/acme/x'],
    ['https://xn--github-9zc.com/acme/x', 'xn--github-9zc.com/acme/x'],
    ['https://raw.github.com/acme/x', 'raw.github.com/acme/x'],
    ['https://github.com/acme-evil/x', 'github.com/acme-evil/x'],
    ['github:acme-evil/x', 'github.com/acme-evil/x'],
    ['github:evil/acme', 'github.com/evil/acme'],
    ['https://github.com/acme/x/y', 'github.com/acme/x/y'],
    ['https://github.com/evil/acme/x', 'github.com/evil/acme/x'],
    ['gitlab:acme/x', 'gitlab.com/acme/x'],
    ['bitbucket:acme/x', 'bitbucket.org/acme/x'],
    ['https://gitlab.com/acme/x.git', 'gitlab.com/acme/x'],
    [`https://codeload.github.com/acme-evil/x/tar.gz/${SHA}`, 'github.com/acme-evil/x'],
    ['https://github.com/acme/x/archive/main.tar.gz', 'github.com/acme/x/archive/main.tar.gz'],
];

test('SNPM-20 every accepted spelling normalises to one identity', () => {
    for (const spec of ACCEPTED) {
        assert.deepEqual(
            gitSource(spec),
            { host: 'github.com', path: 'acme/x', identity: 'github.com/acme/x' },
            spec,
        );
        assert.deepEqual(isGitAllowed(ACME, spec), { allowed: true, identity: 'github.com/acme/x' }, spec);
        assert.equal(isGitAllowed(ACME_X, spec).allowed, true, spec);
    }
});

test('SNPM-20 hostile and unsupported git specs yield no identity', () => {
    for (const spec of REFUSED) {
        assert.equal(gitSource(spec), null, JSON.stringify(spec));
        assert.deepEqual(isGitAllowed(ACME, spec), { allowed: false, identity: null }, JSON.stringify(spec));
    }
});

test('SNPM-20 rejects #@ ?@ and \\@ host spoofing', () => {
    const wide = policy(['github.com/acme/*', 'evil.com/acme/*']);
    for (const spec of [
        'https://evil.com#@github.com/acme/x',
        'https://evil.com?@github.com/acme/x',
        'https://evil.com\\@github.com/acme/x',
    ]) {
        assert.equal(isGitAllowed(wide, spec).allowed, false, spec);
    }
});

test('SNPM-20 a backslash is refused wherever it stands, the ref included', () => {
    assert.equal(isGitAllowed(ACME, 'github:acme/tool#v1').allowed, true);
    for (const spec of ['github:acme/tool#v1\\x', 'git+https://github.com/acme/tool.git#a\\b', 'acme/tool#\\']) {
        assert.equal(gitSource(spec), null, spec);
        assert.equal(isGitAllowed(ACME, spec).allowed, false, spec);
    }
});

test('SNPM-20 look-alike hosts and owners keep their own identity and are not allowed', () => {
    for (const [spec, identity] of FOREIGN) {
        assert.equal(gitSource(spec)?.identity, identity, spec);
        assert.deepEqual(isGitAllowed(ACME, spec), { allowed: false, identity }, spec);
        assert.equal(isGitAllowed(ACME_X, spec).allowed, false, spec);
    }
});

test('SNPM-20 allowlist entries compare whole segments', () => {
    assert.equal(isGitAllowed(ACME, 'github:acme/y').allowed, true);
    assert.equal(isGitAllowed(ACME_X, 'github:acme/y').allowed, false);
    assert.equal(isGitAllowed(ACME_X, 'github:acme/xy').allowed, false);
    assert.equal(isGitAllowed(ACME_X, 'github:acme/x.git').allowed, true);
    assert.equal(isGitAllowed(policy([]), 'github:acme/x').allowed, false);
    assert.equal(isGitAllowed(policy(['GitHub.com/Acme/X']), 'github:acme/x').allowed, true);
    assert.equal(isGitAllowed(policy(['gitlab.com/acme/*']), 'gitlab:acme/x').allowed, true);
    assert.equal(isGitAllowed(policy(['gitlab.com/acme/*']), 'github:acme/x').allowed, false);
});

test('SNPM-20 malformed allowlist entries never match', () => {
    for (const entry of [
        '*',
        '*/*/*',
        'github.com/*',
        'github.com/*/*',
        'github.com/*/x',
        'github.com/acme',
        'github.com/acme/x/y',
        'github.com/acme/x*',
        'github.com/ac*/x',
        'github.com/acme/.*',
        '.*/acme/x',
        'github.com/acme/',
        '',
    ]) {
        assert.equal(isGitAllowed(policy([entry]), 'github:acme/x').allowed, false, entry);
    }
});

test('SNPM-20 the ref never changes the identity', () => {
    for (const ref of ['#semver:^1', '#abc123', `#${SHA}`, '#feature/y', '#v1.0.0', '#@evil.com/z', '#../../evil/x']) {
        assert.equal(gitSource(`github:acme/x${ref}`)?.identity, 'github.com/acme/x', ref);
        assert.equal(gitSource(`git+https://github.com/acme/x.git${ref}`)?.identity, 'github.com/acme/x', ref);
    }
});

test('SNPM-20 registry URLs must sit under an approved registry', () => {
    const base = policy([]);
    for (const url of [
        'https://registry.npmjs.org/',
        'https://registry.npmjs.org',
        'https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz',
        'https://registry.npmjs.org/@acme/tool/-/tool-1.0.0.tgz',
        'HTTPS://REGISTRY.NPMJS.ORG/is-number/-/is-number-7.0.0.tgz',
        'https://registry.npmjs.org:443/is-number/-/is-number-7.0.0.tgz',
    ]) {
        assert.equal(isRegistryUrl(base, url), true, url);
    }
    for (const url of [
        'https://registry.npmjs.org.evil.com/',
        'https://registry.npmjs.org.evil.com/is-number/-/is-number-7.0.0.tgz',
        'http://registry.npmjs.org/',
        'http://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz',
        'https://user@registry.npmjs.org/is-number/-/is-number-7.0.0.tgz',
        'https://user:pw@registry.npmjs.org/is-number/-/is-number-7.0.0.tgz',
        'https://registry.npmjs.org@evil.com/is-number/-/is-number-7.0.0.tgz',
        'https://registry.npmjs.org:8443/is-number/-/is-number-7.0.0.tgz',
        'https://registry.npmjs.org:444/',
        'https://registry.npmjs.org/../evil/x.tgz',
        'https://registry.npmjs.org/is-number/../../x.tgz',
        'https://registry.npmjs.org/%2e%2e/x.tgz',
        'https://registry.npmjs.org/@acme%2ftool',
        'https://registry.npmjs.org//x.tgz',
        'https://registry.npmjs.org/x.tgz?next=https://evil.com',
        'https://registry.npmjs.org/x.tgz#frag',
        'https://registry.npmjs.org#@evil.com/x.tgz',
        'https://evil.com#@registry.npmjs.org/x.tgz',
        'https://evil.com\\@registry.npmjs.org/x.tgz',
        'https://registry.npmjs.org./x.tgz',
        'https://registry.yarnpkg.com/is-number/-/is-number-7.0.0.tgz',
        'https://evilregistry.npmjs.org/x.tgz',
        'https://npmjs.org/x.tgz',
        'git+https://registry.npmjs.org/x.tgz',
        'file:x.tgz',
        '//registry.npmjs.org/x.tgz',
        'registry.npmjs.org/x.tgz',
        ' https://registry.npmjs.org/x.tgz',
        '',
    ]) {
        assert.equal(isRegistryUrl(base, url), false, JSON.stringify(url));
    }
});

test('SNPM-20 a registry with a path or a port is matched on whole segments', () => {
    const scoped = policy([], ['https://npm.example.com/team/', 'https://npm.example.com:8443/']);
    assert.equal(isRegistryUrl(scoped, 'https://npm.example.com/team/x/-/x-1.0.0.tgz'), true);
    assert.equal(isRegistryUrl(scoped, 'https://npm.example.com/team'), true);
    assert.equal(isRegistryUrl(scoped, 'https://npm.example.com:8443/x/-/x-1.0.0.tgz'), true);
    assert.equal(isRegistryUrl(scoped, 'https://npm.example.com/team-evil/x.tgz'), false);
    assert.equal(isRegistryUrl(scoped, 'https://npm.example.com/x.tgz'), false);
    assert.equal(isRegistryUrl(scoped, 'https://npm.example.com/Team/x.tgz'), false);
    assert.equal(isRegistryUrl(scoped, 'https://npm.example.com:9000/x.tgz'), false);
    assert.equal(isRegistryUrl(policy([], []), 'https://registry.npmjs.org/x.tgz'), false);
});

test('SNPM-18 classifySpecifier table', () => {
    const table: [string, ReturnType<typeof classifySpecifier>][] = [
        ['1.2.3', 'registry'],
        ['^1.2.3', 'registry'],
        ['~1.2', 'registry'],
        ['>=1.0.0 <2.0.0', 'registry'],
        ['1.x || 2.x', 'registry'],
        ['*', 'registry'],
        ['latest', 'registry'],
        ['next', 'registry'],
        ['1.0.0-beta.1', 'registry'],
        ['1 - 2', 'registry'],
        ['npm:is-number@7.0.0', 'alias'],
        ['npm:is-number', 'alias'],
        ['npm:@acme/tool@^1', 'alias'],
        ['npm:evil@1', 'alias'],
        ['workspace:*', 'local'],
        ['workspace:^', 'local'],
        ['workspace:../a', 'local'],
        ['catalog:', 'local'],
        ['catalog:default', 'local'],
        ['link:../a', 'local'],
        ['file:../a', 'exotic'],
        ['file:x.tgz', 'exotic'],
        ['jsr:@acme/tool@1', 'exotic'],
        ['jsr:1.0.0', 'exotic'],
        ['github:acme/x', 'exotic'],
        ['acme/x', 'exotic'],
        ['@acme/x', 'exotic'],
        ['https://registry.npmjs.org/x/-/x-1.0.0.tgz', 'exotic'],
        ['http://example.com/x.tgz', 'exotic'],
        ['git+https://github.com/acme/x.git', 'exotic'],
        ['git+ssh://git@github.com/acme/x.git', 'exotic'],
        ['git@github.com:acme/x.git', 'exotic'],
        ['git://github.com/acme/x.git', 'exotic'],
        ['portal:../a', 'exotic'],
        ['patch:x@1.0.0#./x.patch', 'exotic'],
        ['unknown:thing', 'exotic'],
        ['WORKSPACE:*', 'exotic'],
        ['Link:../a', 'exotic'],
        ['NPM:evil@1', 'exotic'],
        ['FILE:../a', 'exotic'],
        ['npm:', 'exotic'],
        ['npm:evil@github:acme/x', 'exotic'],
        ['npm:evil@npm:other@1', 'exotic'],
        ['npm:../evil', 'exotic'],
        ['npm:@acme/tool/extra', 'exotic'],
        ['1.0.0\n', 'exotic'],
        ['1.0.0\tx', 'exotic'],
        ['1.0.0+build', 'exotic'],
        ['', 'exotic'],
    ];
    for (const [spec, kind] of table) {
        assert.equal(classifySpecifier(spec), kind, JSON.stringify(spec));
    }
});

test('SNPM-18 a control character or a malformed alias name never makes a specifier local or an alias', () => {
    for (const spec of ['link:a\u0000b', 'workspace:\u001b[2J', 'catalog:\n', 'link:a\u007f']) {
        assert.equal(classifySpecifier(spec), 'exotic', JSON.stringify(spec));
    }
    for (const spec of ['npm:@_x/y@1', 'npm:@.x/y', 'npm:.hidden@1', 'npm:a b@1']) {
        assert.equal(classifySpecifier(spec), 'exotic', spec);
    }
    assert.equal(classifySpecifier('npm:@scope/name@^1.0.0'), 'alias');
});
