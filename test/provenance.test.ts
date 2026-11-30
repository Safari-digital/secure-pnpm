import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import type { Policy } from '../src/core/types.ts';
import type { AttestationFetcher } from '../src/adapters/provenance.ts';
import { checkProvenance, sourceRepository } from '../src/adapters/provenance.ts';

const REGISTRY = 'https://registry.npmjs.org/';
const SLSA_V1 = 'https://slsa.dev/provenance/v1';
const PUBLISH_V01 = 'https://github.com/npm/attestation/tree/main/specs/publish/v0.1';
const FIXTURE = readFileSync(join(import.meta.dirname, 'fixtures', 'attestations', 'esbuild-0.28.2.json'), 'utf8');

type Options = {
    subject?: string;
    workflow?: string | null;
    resolved?: string[];
    predicateType?: string;
    payloadType?: string;
};

function policy(provenance: Record<string, string>): Policy {
    return {
        minimumReleaseAge: 10080,
        registries: [REGISTRY],
        allowedGitSources: [],
        blockedPackages: [],
        blockedPackagesExclude: [],
        allowedBuilds: [],
        provenance,
        workspaceKeys: [],
        submodules: [],
        maliciousList: {
            source: 'https://lists.example/list.json',
            maxBytes: 1024,
            minEntries: 1,
            maxDropRatio: 0.1,
            refreshMinutes: 360,
            maxStaleMinutes: 10080,
        },
        logRetentionDays: 90,
    };
}

function envelope(statement: unknown, predicateType: string, payloadType = 'application/vnd.in-toto+json'): unknown {
    return {
        predicateType,
        bundle: {
            mediaType: 'application/vnd.dev.sigstore.bundle.v0.3+json',
            dsseEnvelope: { payload: Buffer.from(JSON.stringify(statement)).toString('base64'), payloadType },
        },
    };
}

function slsa(options: Options = {}): unknown {
    const workflow = options.workflow === undefined ? 'https://github.com/owner/repo' : options.workflow;
    const statement = {
        _type: 'https://in-toto.io/Statement/v1',
        subject: [{ name: options.subject ?? 'pkg:npm/tool@1.0.0', digest: { sha512: '00' } }],
        predicateType: options.predicateType ?? SLSA_V1,
        predicate: {
            buildDefinition: {
                buildType: 'https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1',
                externalParameters: workflow === null
                    ? {}
                    : { workflow: { ref: 'refs/heads/main', repository: workflow, path: '.github/workflows/publish.yml' } },
                resolvedDependencies: (options.resolved ?? []).map((uri) => ({ uri, digest: { gitCommit: '00' } })),
            },
        },
    };
    return envelope(statement, SLSA_V1, options.payloadType);
}

function publish(): unknown {
    const statement = {
        _type: 'https://in-toto.io/Statement/v0.1',
        subject: [{ name: 'pkg:npm/tool@1.0.0' }],
        predicateType: PUBLISH_V01,
        predicate: { name: 'tool', version: '1.0.0', registry: 'https://registry.npmjs.org' },
    };
    return envelope(statement, PUBLISH_V01);
}

function body(...attestations: unknown[]): string {
    return JSON.stringify({ attestations });
}

function serving(responses: Record<string, { status: number; body: string }>): { fetcher: AttestationFetcher; calls: string[] } {
    const calls: string[] = [];
    return {
        calls,
        fetcher: async (url) => {
            calls.push(url);
            return responses[url] ?? { status: 404, body: '{"error":"not found"}' };
        },
    };
}

const TOOL_URL = `${REGISTRY}-/npm/v1/attestations/tool@1.0.0`;
const TOOL = [{ name: 'tool', version: '1.0.0' }];
const TOOL_POLICY = policy({ tool: 'github.com/owner/repo' });

test('SNPM-21 reads the source repository of a real registry response', () => {
    assert.equal(sourceRepository(FIXTURE), 'github.com/evanw/esbuild');
});

test('SNPM-21 reads the repository from the workflow or from resolved dependencies', () => {
    assert.equal(sourceRepository(body(publish(), slsa())), 'github.com/owner/repo');
    assert.equal(sourceRepository(body(slsa({ workflow: 'https://GitHub.com/Owner/Repo.git' }))), 'github.com/owner/repo');
    const resolved = ['git+https://github.com/owner/repo@refs/heads/main'];
    assert.equal(sourceRepository(body(slsa({ workflow: null, resolved }))), 'github.com/owner/repo');
    assert.equal(sourceRepository(body(slsa({ resolved }))), 'github.com/owner/repo');
});

test('SNPM-21 finds no repository in a body it does not understand', () => {
    const bodies = [
        '',
        'not json',
        '[]',
        '{}',
        '{"attestations": {}}',
        body(),
        body(publish()),
        body(slsa({ workflow: null })),
        body(slsa({ workflow: 'http://github.com/owner/repo' })),
        body(slsa({ workflow: 'https://github.com/owner/repo/../other' })),
        body(slsa({ predicateType: PUBLISH_V01 })),
        body(slsa({ payloadType: 'text/plain' })),
        JSON.stringify({ attestations: [{ predicateType: SLSA_V1, bundle: { dsseEnvelope: { payload: 'e30', payloadType: 'application/vnd.in-toto+json' } } }] }),
        JSON.stringify({ attestations: [{ predicateType: SLSA_V1, bundle: { dsseEnvelope: { payload: '!!!', payloadType: 'application/vnd.in-toto+json' } } }] }),
        JSON.stringify({ attestations: [{ predicateType: SLSA_V1 }] }),
    ];
    for (const text of bodies) {
        assert.equal(sourceRepository(text), null, text);
    }
});

test('SNPM-21 finds no repository when the declared sources disagree', () => {
    const resolved = ['git+https://github.com/attacker/repo@refs/heads/main'];
    assert.equal(sourceRepository(body(slsa({ resolved }))), null);
    assert.equal(sourceRepository(body(slsa(), slsa({ workflow: 'https://github.com/attacker/repo' }))), null);
});

test('SNPM-21 accepts a package whose attestation names the expected repository', async () => {
    const registry = serving({ [TOOL_URL]: { status: 200, body: body(publish(), slsa()) } });
    assert.deepEqual(await checkProvenance(TOOL_POLICY, TOOL, REGISTRY, registry.fetcher), []);
    assert.deepEqual(registry.calls, [TOOL_URL]);
});

test('SNPM-21 accepts the real registry response for the default policy entry', async () => {
    const url = `${REGISTRY}-/npm/v1/attestations/esbuild@0.28.2`;
    const registry = serving({ [url]: { status: 200, body: FIXTURE } });
    const packages = [{ name: 'esbuild', version: '0.28.2' }];
    const expected = policy({ esbuild: 'github.com/evanw/esbuild' });
    assert.deepEqual(await checkProvenance(expected, packages, REGISTRY, registry.fetcher), []);
    const other = policy({ esbuild: 'github.com/evanw/esbuild-fork' });
    const violations = await checkProvenance(other, packages, REGISTRY, registry.fetcher);
    assert.equal(violations.length, 1);
    assert.match(violations[0]?.message ?? '', /built from github\.com\/evanw\/esbuild, expected github\.com\/evanw\/esbuild-fork/);
});

test('SNPM-21 reports a package without attestation (404)', async () => {
    const registry = serving({});
    const violations = await checkProvenance(TOOL_POLICY, TOOL, REGISTRY, registry.fetcher);
    assert.equal(violations.length, 1);
    assert.equal(violations[0]?.rule, 'provenance');
    assert.equal(violations[0]?.subject, 'tool@1.0.0');
    assert.match(violations[0]?.message ?? '', /no provenance attestation/);
    assert.equal(typeof violations[0]?.hint, 'string');
    assert.deepEqual(registry.calls, [TOOL_URL]);
});

test('SNPM-21 reports a repository mismatch', async () => {
    const attested = body(slsa({ workflow: 'https://github.com/attacker/repo' }));
    const registry = serving({ [TOOL_URL]: { status: 200, body: attested } });
    const violations = await checkProvenance(TOOL_POLICY, TOOL, REGISTRY, registry.fetcher);
    assert.equal(violations.length, 1);
    assert.equal(violations[0]?.rule, 'provenance');
    assert.match(violations[0]?.message ?? '', /built from github\.com\/attacker\/repo, expected github\.com\/owner\/repo/);
});

test('SNPM-21 does not accept a look-alike repository', async () => {
    const lookalikes = [
        'https://github.com/owner/repo-fork',
        'https://github.com/owner2/repo',
        'https://github.com.attacker.example/owner/repo',
        'https://gitlab.com/owner/repo',
        'https://github.com/owner/repo/extra',
    ];
    for (const workflow of lookalikes) {
        const registry = serving({ [TOOL_URL]: { status: 200, body: body(slsa({ workflow })) } });
        const violations = await checkProvenance(TOOL_POLICY, TOOL, REGISTRY, registry.fetcher);
        assert.equal(violations.length, 1, workflow);
    }
});

test('SNPM-21 reports an attestation issued for another package or version', async () => {
    for (const subject of ['pkg:npm/other@1.0.0', 'pkg:npm/tool@1.0.1', 'pkg:npm/%40scope/tool@1.0.0']) {
        const registry = serving({ [TOOL_URL]: { status: 200, body: body(slsa({ subject })) } });
        const violations = await checkProvenance(TOOL_POLICY, TOOL, REGISTRY, registry.fetcher);
        assert.equal(violations.length, 1, subject);
        assert.match(violations[0]?.message ?? '', /another package or version/);
    }
});

test('SNPM-21 fails closed on unusable responses and fetch errors', async () => {
    const responses = [
        { status: 200, body: 'not json' },
        { status: 200, body: body(publish()) },
        { status: 200, body: '{}' },
        { status: 500, body: body(slsa()) },
        { status: 302, body: '' },
        { status: 401, body: '' },
    ];
    for (const response of responses) {
        const registry = serving({ [TOOL_URL]: response });
        const violations = await checkProvenance(TOOL_POLICY, TOOL, REGISTRY, registry.fetcher);
        assert.equal(violations.length, 1, JSON.stringify(response));
        assert.equal(violations[0]?.rule, 'provenance');
    }
    const violations = await checkProvenance(TOOL_POLICY, TOOL, REGISTRY, async () => {
        throw new Error('network down');
    });
    assert.equal(violations.length, 1);
    assert.match(violations[0]?.message ?? '', /network down/);
});

test('SNPM-21 does not fetch packages that the policy does not name', async () => {
    const registry = serving({ [TOOL_URL]: { status: 200, body: body(slsa()) } });
    const packages = [
        { name: 'left', version: '1.0.0' },
        ...TOOL,
        { name: 'tool-extra', version: '1.0.0' },
        { name: 'toString', version: '1.0.0' },
        { name: '__proto__', version: '1.0.0' },
    ];
    assert.deepEqual(await checkProvenance(TOOL_POLICY, packages, REGISTRY, registry.fetcher), []);
    assert.deepEqual(registry.calls, [TOOL_URL]);
    const none = serving({});
    assert.deepEqual(await checkProvenance(policy({}), packages, REGISTRY, none.fetcher), []);
    assert.deepEqual(none.calls, []);
});

test('SNPM-21 checks every locked version once', async () => {
    const next = `${REGISTRY}-/npm/v1/attestations/tool@2.0.0`;
    const registry = serving({
        [TOOL_URL]: { status: 200, body: body(slsa()) },
        [next]: { status: 200, body: body(slsa({ subject: 'pkg:npm/tool@2.0.0', workflow: 'https://github.com/attacker/repo' })) },
    });
    const packages = [...TOOL, { name: 'tool', version: '2.0.0' }, ...TOOL];
    const violations = await checkProvenance(TOOL_POLICY, packages, REGISTRY, registry.fetcher);
    assert.deepEqual(violations.map((violation) => violation.subject), ['tool@2.0.0']);
    assert.deepEqual(registry.calls, [TOOL_URL, next]);
});

test('SNPM-21 builds the request for a scoped package and a registry without trailing slash', async () => {
    const url = 'https://registry.npmjs.org/-/npm/v1/attestations/@scope%2ftool@1.0.0';
    const attested = body(slsa({ subject: 'pkg:npm/%40scope/tool@1.0.0' }));
    const registry = serving({ [url]: { status: 200, body: attested } });
    const scoped = policy({ '@scope/tool': 'github.com/owner/repo' });
    const packages = [{ name: '@scope/tool', version: '1.0.0' }];
    assert.deepEqual(await checkProvenance(scoped, packages, 'https://registry.npmjs.org', registry.fetcher), []);
    assert.deepEqual(registry.calls, [url]);
});

test('SNPM-21 never sends a name or version that could change the request path', async () => {
    const registry = serving({});
    const packages = [
        { name: 'tool', version: '1.0.0/../../x' },
        { name: 'tool', version: '1.0.0?x=1' },
        { name: 'tool', version: 'https://host.example/tool.tgz' },
        { name: 'tool', version: '' },
    ];
    const violations = await checkProvenance(TOOL_POLICY, packages, REGISTRY, registry.fetcher);
    assert.equal(violations.length, 4);
    assert.deepEqual(registry.calls, []);
    const odd = policy({ '../tool': 'github.com/owner/repo' });
    const refused = await checkProvenance(odd, [{ name: '../tool', version: '1.0.0' }], REGISTRY, registry.fetcher);
    assert.equal(refused.length, 1);
    assert.deepEqual(registry.calls, []);
});

test('SNPM-21 reports a policy entry that is not a host/owner/repo', async () => {
    for (const expected of ['', 'owner/repo extra', 'https://github.com/owner/repo', 'github.com/owner/../repo']) {
        const registry = serving({ [TOOL_URL]: { status: 200, body: body(slsa()) } });
        const violations = await checkProvenance(policy({ tool: expected }), TOOL, REGISTRY, registry.fetcher);
        assert.equal(violations.length, 1, expected);
        assert.deepEqual(registry.calls, []);
    }
});

test('SNPM-21 refuses a registry that is not https', async () => {
    const registry = serving({});
    await assert.rejects(checkProvenance(TOOL_POLICY, TOOL, 'http://registry.npmjs.org/', registry.fetcher), /https registry/);
    assert.deepEqual(registry.calls, []);
});
