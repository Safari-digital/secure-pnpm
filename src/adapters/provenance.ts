import type { Policy, Violation } from '../core/types.ts';
import { gitSource } from '../core/git-url.ts';
import { isRecord, reason, violation } from '../core/util.ts';
import { get } from './http.ts';

export type AttestationFetcher = (url: string) => Promise<{ status: number; body: string }>;

const SLSA_V1 = 'https://slsa.dev/provenance/v1';
const IN_TOTO = 'application/vnd.in-toto+json';
const NAME = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/;
const VERSION = /^[0-9A-Za-z][0-9A-Za-z.+-]*$/;
const MAX_BYTES = 4 * 1024 * 1024;
const HINT = 'check the package origin, or change its entry under "provenance" in the policy';

type Statement = { subjects: string[]; repository: string | null };

function field(value: unknown, ...path: string[]): unknown {
    let current = value;
    for (const key of path) {
        if (!isRecord(current)) {
            return undefined;
        }
        current = current[key];
    }
    return current;
}

// Every declared source must be a git source and they must all agree, else null.
function repositoryOf(predicate: unknown): string | null {
    const specs: string[] = [];
    const workflow = field(predicate, 'buildDefinition', 'externalParameters', 'workflow', 'repository');
    if (typeof workflow === 'string') {
        specs.push(workflow);
    }
    const resolved = field(predicate, 'buildDefinition', 'resolvedDependencies');
    for (const dependency of Array.isArray(resolved) ? resolved : []) {
        const uri = field(dependency, 'uri');
        if (typeof uri === 'string' && uri.startsWith('git+')) {
            // `git+https://host/owner/repo@refs/heads/main`: drop the ref.
            specs.push(uri.split('@')[0] ?? '');
        }
    }
    const identities = new Set(specs.map((spec) => gitSource(spec)?.identity ?? null));
    const [identity] = [...identities];
    return identities.size === 1 && identity !== undefined ? identity : null;
}

// SLSA v1 statements of an attestations response; null when the body is not understood.
function statements(body: string): Statement[] | null {
    let parsed: unknown;
    try {
        parsed = JSON.parse(body);
    } catch {
        return null;
    }
    const attestations = field(parsed, 'attestations');
    if (!Array.isArray(attestations)) {
        return null;
    }
    const found: Statement[] = [];
    for (const attestation of attestations) {
        if (field(attestation, 'predicateType') !== SLSA_V1) {
            continue;
        }
        const payload = field(attestation, 'bundle', 'dsseEnvelope', 'payload');
        if (typeof payload !== 'string' || field(attestation, 'bundle', 'dsseEnvelope', 'payloadType') !== IN_TOTO) {
            return null;
        }
        let statement: unknown;
        try {
            statement = JSON.parse(Buffer.from(payload, 'base64').toString('utf8'));
        } catch {
            return null;
        }
        const subject = field(statement, 'subject');
        if (field(statement, 'predicateType') !== SLSA_V1 || !Array.isArray(subject)) {
            return null;
        }
        const subjects = subject.map((entry) => field(entry, 'name'));
        if (!subjects.every((name) => typeof name === 'string')) {
            return null;
        }
        found.push({ subjects: subjects as string[], repository: repositoryOf(field(statement, 'predicate')) });
    }
    return found;
}

export function sourceRepository(attestationsBody: string): string | null {
    const found = statements(attestationsBody);
    if (found === null || found.length === 0) {
        return null;
    }
    const repositories = new Set(found.map((statement) => statement.repository));
    const [repository] = [...repositories];
    return repositories.size === 1 && repository !== undefined ? repository : null;
}

// The purl npm writes: `pkg:npm/name@1.0.0`, scope encoded as `%40scope/name`.
function attests(body: string, name: string, version: string): boolean {
    const expected = `pkg:npm/${name}@${version}`;
    const found = statements(body) ?? [];
    return found.length > 0 && found.every((statement) => statement.subjects.some((subject) => {
        try {
            return decodeURIComponent(subject) === expected;
        } catch {
            return false;
        }
    }));
}

function expectedIdentity(expected: string): string | null {
    return gitSource(`https://${expected}`)?.identity ?? null;
}

function fetchAttestations(url: string): Promise<{ status: number; body: string }> {
    return get(url, MAX_BYTES);
}

function attestationsUrl(registry: string, name: string, version: string): string {
    const base = registry.endsWith('/') ? registry : `${registry}/`;
    return `${base}-/npm/v1/attestations/${name.replace('/', '%2f')}@${version}`;
}

async function verdict(
    policy: Policy,
    name: string,
    version: string,
    registry: string,
    fetcher: AttestationFetcher,
): Promise<string | null> {
    const expected = expectedIdentity(policy.provenance[name] ?? '');
    if (expected === null) {
        return 'the expected repository in the policy is not a valid host/owner/repo';
    }
    if (!NAME.test(name) || !VERSION.test(version)) {
        return 'name or version cannot be used in an attestation request';
    }
    let response: { status: number; body: string };
    try {
        response = await fetcher(attestationsUrl(registry, name, version));
    } catch (error) {
        return `attestation could not be fetched (${reason(error)})`;
    }
    if (response.status === 404) {
        return 'the registry holds no provenance attestation for this version';
    }
    if (response.status !== 200) {
        return `attestation request answered with status ${response.status}`;
    }
    // TODO(SNPM-21): verify the Sigstore bundle signature
    const actual = sourceRepository(response.body);
    if (actual === null) {
        return 'no usable SLSA provenance statement names a source repository';
    }
    if (actual !== expected) {
        return `built from ${actual}, expected ${expected}`;
    }
    if (!attests(response.body, name, version)) {
        return 'the provenance statement is about another package or version';
    }
    return null;
}

export async function checkProvenance(
    policy: Policy,
    packages: { name: string; version: string }[],
    registry: string,
    fetcher: AttestationFetcher = fetchAttestations,
): Promise<Violation[]> {
    if (!registry.startsWith('https://')) {
        throw new Error('provenance can only be checked against an https registry');
    }
    const violations: Violation[] = [];
    const seen = new Set<string>();
    for (const { name, version } of packages) {
        const subject = `${name}@${version}`;
        if (!Object.hasOwn(policy.provenance, name) || seen.has(subject)) {
            continue;
        }
        seen.add(subject);
        const problem = await verdict(policy, name, version, registry, fetcher);
        if (problem !== null) {
            violations.push(violation('provenance', subject, `provenance of ${subject}: ${problem}`, HINT));
        }
    }
    return violations;
}
