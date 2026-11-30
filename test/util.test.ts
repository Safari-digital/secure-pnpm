import assert from 'node:assert/strict';
import { test } from 'node:test';

import { checkWorkspace } from '../src/core/config.ts';
import { inspectManifest } from '../src/core/lockfile.ts';
import { PolicyError, validatePolicy } from '../src/core/policy.ts';
import { EXACT_VERSION, PACKAGE_NAME, isInside, isNodeSupported, linkEscapes, splitNameVersion } from '../src/core/util.ts';

test('SNPM-3 Node.js 24.12 is the oldest supported runtime', () => {
    for (const version of ['24.12.0', '24.12.1', '24.13.0', '24.22.3', '25.0.0', '26.1.0']) {
        assert.ok(isNodeSupported(version), version);
    }
    for (const version of ['24.11.9', '24.0.0', '22.18.0', '23.99.0', '18.20.4', '', 'x', '24']) {
        assert.ok(!isNodeSupported(version), version);
    }
});

test('SNPM-18 one definition of a package name and of an exact version serves every module', () => {
    for (const name of ['a', 'left-pad', '@scope/name', '@a-b/c.d_e', '_private', '~tilde', 'UPPER', '@types/node']) {
        assert.ok(PACKAGE_NAME.test(name), name);
    }
    for (const name of ['', '@_x/y', '@.x/y', '@scope', '@scope/', 'a/b', '.hidden', 'a b', 'a@1', '@/x', 'a\nb', '__proto__/x']) {
        assert.ok(!PACKAGE_NAME.test(name), name);
    }
    for (const version of ['1.2.3', '0.0.0', '1.2.3-beta.1', '1.2.3+build.5', '1.2.3-rc.1+sha.abc']) {
        assert.ok(EXACT_VERSION.test(version), version);
    }
    for (const version of ['1.2', '^1.2.3', '1.2.3 ', 'v1.2.3', '1.2.x', 'latest', '1.2.3-', '1.2.3\n']) {
        assert.ok(!EXACT_VERSION.test(version), version);
    }
});

test('SNPM-18 policy, configuration and lockfile checks agree on boundary names', () => {
    const raw = {
        minimumReleaseAge: 0, registries: ['https://registry.npmjs.org/'], allowedGitSources: [], blockedPackages: [],
        blockedPackagesExclude: [], allowedBuilds: [] as string[], provenance: {}, workspaceKeys: ['allowBuilds'], submodules: [] as string[],
        maliciousList: { source: 'https://lists.example.com/x.json', maxBytes: 1, minEntries: 1, maxDropRatio: 0, refreshMinutes: 1, maxStaleMinutes: 1 },
        logRetentionDays: 1,
    };
    for (const [name, valid] of [['@a/b', true], ['_x', true], ['@_x/y', false], ['@.x/y', false]] as const) {
        const inPolicy = (): unknown => validatePolicy({ ...raw, allowedBuilds: [name] }, 'policy.json');
        if (valid) {
            assert.doesNotThrow(inPolicy, name);
        } else {
            assert.throws(inPolicy, PolicyError, name);
        }
        const builds = checkWorkspace(validatePolicy(raw, 'policy.json'), { allowBuilds: { [name]: false } }, { expected: 'x' });
        assert.equal(builds.some((item) => item.rule === 'allow-builds'), !valid, name);
        const manifest = inspectManifest(validatePolicy(raw, 'policy.json'), new Map(), { dependencies: { [name]: '1.0.0' } }, '.');
        assert.equal(manifest.some((item) => item.rule === 'manifest-shape'), !valid, name);
    }
});

test('SNPM-18 splitNameVersion, isInside and linkEscapes', () => {
    assert.deepEqual(splitNameVersion('@s/n@1.0.0'), { name: '@s/n', rest: '1.0.0' });
    assert.deepEqual(splitNameVersion('n@https://h/x@y.tgz'), { name: 'n', rest: 'https://h/x@y.tgz' });
    for (const text of ['n', '@s/n', 'n@', '@1.0.0', '']) {
        assert.equal(splitNameVersion(text), null, text);
    }
    for (const path of ['a', 'a/b', './a', 'a/../b', '.']) {
        assert.ok(isInside(path), path);
    }
    for (const path of ['..', '../a', 'a/../../b', '/abs', '~/x', 'C:/x', 'file:x', 'a\\b', 'a\u0000b', '', 7, null]) {
        assert.ok(!isInside(path), String(path));
    }
    assert.equal(linkEscapes('packages/b', '../a'), false);
    assert.equal(linkEscapes('packages/b', '../../..'), true);
    assert.equal(linkEscapes('.', '../a'), true);
});
