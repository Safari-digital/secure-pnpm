import { ALIAS_FORM, classifySpecifier, isGitAllowed, isRegistryUrl } from './git-url.ts';
import type { Dependency, MaliciousIndex, Policy, Violation } from './types.ts';
import { EXACT_VERSION, isRecord, linkEscapes, violation } from './util.ts';

const PINNED_COMMIT = /^[0-9a-f]{40,64}$/;
const RESOLUTION_KEYS = ['integrity', 'tarball', 'gitHosted', 'type', 'repo', 'commit', 'directory'];
const STRING_KEYS = ['integrity', 'tarball', 'type', 'repo', 'commit', 'directory'];
const GIT_TARBALL = /^(?:git[+:]|https:\/\/codeload\.)/i;
const USE_REGISTRY = 'depend on a version published on an approved registry';
const LINK = 'link:';

export function outsideLink(name: string, target: string, via: string | undefined): Violation {
    return violation(
        'exotic-source',
        `${name}@${target}`,
        `${name}${via === undefined ? '' : ` (${via})`} links to "${target}", outside the workspace`,
        'link to a relative path inside the workspace',
    );
}

export function aliasTarget(specifier: string): { name: string; range: string | null } | null {
    const match = typeof specifier === 'string' ? ALIAS_FORM.exec(specifier) : null;
    const name = match?.[1];
    if (name === undefined) {
        return null;
    }
    return { name, range: match?.[2] ?? null };
}

function exact(text: string | null | undefined): string | undefined {
    return typeof text === 'string' && EXACT_VERSION.test(text) ? text : undefined;
}

function label(dep: Dependency, version: string | undefined): string {
    const where = dep.via === undefined ? '' : ` (${dep.via})`;
    return `${version === undefined ? dep.name : `${dep.name}@${version}`}${where}`;
}

function gitHint(identity: string | null): string {
    return identity === null
        ? USE_REGISTRY
        : `${USE_REGISTRY}, or add "${identity}" to allowedGitSources in the policy`;
}

function checkName(policy: Policy, malicious: MaliciousIndex, dep: Dependency, version: string | undefined): Violation[] {
    const found: Violation[] = [];
    const subject = version === undefined ? dep.name : `${dep.name}@${version}`;
    if (malicious.has(dep.name)) {
        const versions = malicious.get(dep.name) ?? null;
        // A version-listed entry fires on a listed version, or on one that is not a plain version (a URL key
        // claims whatever it wants). An unknown version passes: the resolved one is judged by the hook and by
        // the lockfile pass.
        if (versions === null || (version !== undefined && (versions.includes(version) || !EXACT_VERSION.test(version)))) {
            const scope = versions === null ? 'every version' : `versions ${versions.join(', ')}`;
            found.push(violation(
                'malicious-package',
                subject,
                `${label(dep, version)} is on the malicious package list (${scope})`,
                'remove this dependency from package.json, then run "install"',
            ));
        }
    }
    const waived = !dep.direct && (policy.blockedPackagesExclude.includes(dep.name)
        || (version !== undefined && policy.blockedPackagesExclude.includes(`${dep.name}@${version}`)));
    if (!waived) {
        for (const entry of policy.blockedPackages) {
            if (new RegExp(`^(?:${entry.pattern})$`).test(dep.name)) {
                found.push(violation(
                    'blocked-package',
                    subject,
                    `${label(dep, version)} is blocked by the policy: ${entry.reason}`,
                    dep.direct
                        ? 'remove it from package.json, then run "install"; blockedPackagesExclude only covers transitive dependencies'
                        : `remove from package.json what pulls it in, then run "install"; or add "${dep.name}" to blockedPackagesExclude in the policy`,
                ));
                break;
            }
        }
    }
    return found;
}

function checkSpecifier(policy: Policy, malicious: MaliciousIndex, dep: Dependency, specifier: string): Violation[] {
    const kind = classifySpecifier(specifier);
    if (kind === 'registry') {
        return [];
    }
    if (kind === 'local') {
        // Containment depends on where the link is read from.
        return dep.importer !== undefined && specifier.startsWith(LINK) && linkEscapes(dep.importer, specifier.slice(LINK.length))
            ? [outsideLink(dep.name, specifier, dep.via)]
            : [];
    }
    if (kind === 'alias') {
        const target = aliasTarget(specifier);
        if (target !== null) {
            const via = `alias ${dep.name} -> ${specifier}${dep.via === undefined ? '' : `, ${dep.via}`}`;
            const aliased: Dependency = { name: target.name, direct: dep.direct, via };
            return checkName(policy, malicious, aliased, exact(target.range));
        }
    }
    const subject = `${dep.name}@${specifier}`;
    const git = isGitAllowed(policy, specifier);
    if (git.allowed) {
        return [];
    }
    return [violation(
        'exotic-source',
        subject,
        `${label(dep, undefined)} uses a source outside the approved registries (${specifier})`,
        gitHint(git.identity),
    )];
}

function checkResolution(policy: Policy, dep: Dependency, raw: unknown, version: string | undefined): Violation[] {
    const subject = version === undefined ? dep.name : `${dep.name}@${version}`;
    const who = label(dep, version);
    const unknown = (why: string): Violation[] => [violation(
        'unknown-resolution',
        subject,
        `${who} has a lockfile resolution that is not understood: ${why}`,
        'delete the entry and let the package manager resolve it again from an approved registry',
    )];
    if (!isRecord(raw)) {
        return unknown('not a mapping');
    }
    const fields = raw;
    for (const key of Object.keys(fields)) {
        if (!RESOLUTION_KEYS.includes(key)) {
            return unknown(`unexpected key "${key}"`);
        }
        if (STRING_KEYS.includes(key) ? typeof fields[key] !== 'string' || fields[key] === '' : typeof fields[key] !== 'boolean') {
            return unknown(`ill-typed key "${key}"`);
        }
    }
    const text = (key: string): string | undefined => {
        const value = Object.hasOwn(fields, key) ? fields[key] : undefined;
        return typeof value === 'string' ? value : undefined;
    };
    const integrity = text('integrity');
    const tarball = text('tarball');
    const type = text('type');
    const repo = text('repo');
    const commit = text('commit');
    const directory = text('directory');
    const gitHosted = Object.hasOwn(fields, 'gitHosted') && fields['gitHosted'] === true;
    const found: Violation[] = [];

    if (type !== undefined && type !== 'git' && type !== 'directory') {
        found.push(...unknown(`type "${type}"`));
    }
    if (tarball !== undefined) {
        if (gitHosted || GIT_TARBALL.test(tarball)) {
            const git = isGitAllowed(policy, tarball);
            if (!git.allowed) {
                found.push(violation(
                    'foreign-tarball',
                    subject,
                    `${who} is resolved from a git host that is not allowed (${tarball})`,
                    gitHint(git.identity),
                ));
            }
        } else if (!isRegistryUrl(policy, tarball)) {
            found.push(violation(
                'foreign-tarball',
                subject,
                `${who} is resolved from a tarball outside the approved registries (${tarball})`,
                `${USE_REGISTRY}; approved registries are listed under registries in the policy`,
            ));
        }
        if (integrity === undefined) {
            found.push(...unknown('tarball without integrity'));
        }
    } else if (gitHosted) {
        found.push(...unknown('gitHosted without tarball'));
    }
    if (type === 'git' || repo !== undefined) {
        const git = repo === undefined ? { allowed: false, identity: null } : isGitAllowed(policy, repo);
        if (!git.allowed) {
            found.push(violation(
                'git-resolution',
                subject,
                `${who} is resolved from a git repository that is not allowed (${repo ?? 'no repository'})`,
                gitHint(git.identity),
            ));
        } else if (type !== 'git' || commit === undefined || !PINNED_COMMIT.test(commit)) {
            found.push(violation(
                'git-resolution',
                subject,
                `${who} is resolved from git without a pinned full commit`,
                'reference the repository by a full commit hash',
            ));
        }
    }
    if (type === 'directory') {
        if (directory === undefined || directory.split('/').includes('..') || linkEscapes('.', directory)) {
            found.push(violation(
                'directory-resolution',
                subject,
                `${who} is resolved from a directory outside the project (${directory ?? 'no directory'})`,
                'keep local packages inside the workspace and reference them with workspace: or link:',
            ));
        }
    } else if (directory !== undefined) {
        found.push(...unknown('directory without type "directory"'));
    }
    if (found.length === 0 && integrity === undefined && tarball === undefined && type === undefined) {
        return unknown('no integrity and no known source');
    }
    return found;
}

export function evaluate(policy: Policy, malicious: MaliciousIndex, dep: Dependency): Violation[] {
    const version = dep.version ?? exact(dep.specifier);
    const found = checkName(policy, malicious, dep, version);
    if (dep.specifier !== undefined) {
        found.push(...checkSpecifier(policy, malicious, dep, dep.specifier));
    }
    if (dep.resolution !== undefined) {
        found.push(...checkResolution(policy, dep, dep.resolution, version));
    }
    return found;
}
