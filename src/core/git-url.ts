import type { Policy } from './types.ts';
import { CONTROL, NAME_PATTERN } from './util.ts';

export type GitSource = { host: string; path: string; identity: string };

type WebUrl = { host: string; port: number; parts: string[] };

const SHORTHANDS: ReadonlyMap<string, string> = new Map([
    ['github', 'github.com'],
    ['gitlab', 'gitlab.com'],
    ['bitbucket', 'bitbucket.org'],
]);

// Accepted git transports and their default port.
const SCHEMES: ReadonlyMap<string, number> = new Map([
    ['git+https:', 443],
    ['git+ssh:', 22],
    ['https:', 443],
]);

const CODELOAD_HOST = 'codeload.github.com';
const MAX_LENGTH = 2048;
const PRINTABLE_ASCII = /^[\x21-\x7e]+$/;
const HOST = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;
const GIT_SEGMENT = /^[a-z0-9_.~-]+$/;
const WEB_SEGMENT = /^[A-Za-z0-9@_.~+-]+$/;
const COMMIT = /^[0-9a-f]{7,64}$/;
const URL_FORM = /^([a-z][a-z0-9+.-]*:)\/\/([^/]*)(\/.*)?$/i;
const SHORTHAND_FORM = /^(github|gitlab|bitbucket):(?!\/\/)(.*)$/i;
const SCP_FORM = /^git@([^@:/]+):([^:]+)$/;
const BARE_FORM = /^[^/:@]+\/[^/:@]+$/;
const REGISTRY_SPEC = /^[\w.*^~<>=| -]+$/;
const LOCAL_PREFIXES = ['workspace:', 'catalog:', 'link:'];

// `npm:<name>[@range]`; groups: name, range.
export const ALIAS_FORM = new RegExp(`^npm:(${NAME_PATTERN})(?:@([\\w.*^~<>=| -]+))?$`);

function isPlain(text: string): boolean {
    return text.length <= MAX_LENGTH && PRINTABLE_ASCII.test(text) && !text.includes('\\');
}

// Host of an authority, or null. `user` is the only userinfo tolerated.
function hostOf(authority: string, user: string | null): { host: string; port: number | null } | null {
    let rest = authority;
    if (rest.includes('@')) {
        if (user === null || !rest.startsWith(`${user}@`)) {
            return null;
        }
        rest = rest.slice(user.length + 1);
        if (rest.includes('@')) {
            return null;
        }
    }
    const pieces = rest.split(':');
    if (pieces.length > 2) {
        return null;
    }
    const host = (pieces[0] ?? '').toLowerCase();
    if (!HOST.test(host)) {
        return null;
    }
    let port: number | null = null;
    if (pieces.length === 2) {
        const digits = pieces[1] ?? '';
        if (!/^[1-9][0-9]{0,4}$/.test(digits) || Number(digits) > 65535) {
            return null;
        }
        port = Number(digits);
    }
    // Second opinion from the platform parser: it must see the very same host.
    let parsed: URL;
    try {
        parsed = new URL(`https://${host}/`);
    } catch {
        return null;
    }
    if (parsed.hostname !== host || parsed.username !== '' || parsed.password !== '' || parsed.port !== '') {
        return null;
    }
    return { host, port };
}

function gitSegments(path: string): string[] | null {
    const parts = path.toLowerCase().split('/');
    for (const part of parts) {
        if (!GIT_SEGMENT.test(part) || part === '.' || part === '..') {
            return null;
        }
    }
    return parts;
}

function source(host: string, parts: string[], count: number | null): GitSource | null {
    const last = parts[parts.length - 1];
    if (last === undefined || parts.length < 2 || (count !== null && parts.length !== count)) {
        return null;
    }
    const repo = last.endsWith('.git') ? last.slice(0, -4) : last;
    if (repo === '' || repo === '.' || repo === '..') {
        return null;
    }
    const path = [...parts.slice(0, -1), repo].join('/');
    return { host, path, identity: `${host}/${path}` };
}

// Drops the `#ref` part; a `?` or `%` left in the path makes the caller fail on the segment charset.
function withoutRef(text: string): string {
    const hash = text.indexOf('#');
    return hash === -1 ? text : text.slice(0, hash);
}

function fromUrl(scheme: string, authority: string, rest: string): GitSource | null {
    const port = SCHEMES.get(scheme);
    if (port === undefined) {
        return null;
    }
    const where = hostOf(authority, scheme === 'git+ssh:' ? 'git' : null);
    if (where === null || (where.port !== null && where.port !== port)) {
        return null;
    }
    const path = withoutRef(rest);
    if (!path.startsWith('/')) {
        return null;
    }
    const parts = gitSegments(path.slice(1));
    if (parts === null) {
        return null;
    }
    if (where.host === CODELOAD_HOST) {
        const [owner, repo, kind, commit] = parts;
        if (scheme !== 'https:' || parts.length !== 4 || owner === undefined || repo === undefined) {
            return null;
        }
        if (kind !== 'tar.gz' || commit === undefined || !COMMIT.test(commit)) {
            return null;
        }
        return { host: 'github.com', path: `${owner}/${repo}`, identity: `github.com/${owner}/${repo}` };
    }
    return source(where.host, parts, null);
}

export function gitSource(spec: string): GitSource | null {
    if (typeof spec !== 'string' || !isPlain(spec)) {
        return null;
    }
    const url = URL_FORM.exec(spec);
    if (url !== null) {
        return fromUrl((url[1] ?? '').toLowerCase(), url[2] ?? '', url[3] ?? '');
    }
    const head = withoutRef(spec);
    const short = SHORTHAND_FORM.exec(head);
    if (short !== null) {
        const host = SHORTHANDS.get((short[1] ?? '').toLowerCase());
        const parts = gitSegments(short[2] ?? '');
        return host === undefined || parts === null ? null : source(host, parts, 2);
    }
    const scp = SCP_FORM.exec(head);
    if (scp !== null) {
        const where = hostOf(scp[1] ?? '', null);
        const parts = gitSegments(scp[2] ?? '');
        return where === null || parts === null ? null : source(where.host, parts, null);
    }
    if (BARE_FORM.test(head)) {
        const parts = gitSegments(head);
        return parts === null ? null : source('github.com', parts, 2);
    }
    return null;
}

// True for a well-formed allowlist entry: `host/owner/repo`, or `host/owner/*` when wildcards are accepted.
export function isSourcePattern(entry: string, wildcard: boolean): boolean {
    if (typeof entry !== 'string' || !isPlain(entry)) {
        return false;
    }
    const parts = entry.split('/');
    const [host, owner, repo] = parts;
    if (parts.length !== 3 || host === undefined || owner === undefined || repo === undefined) {
        return false;
    }
    if (hostOf(host, null)?.host !== host || host.includes(':')) {
        return false;
    }
    if (gitSegments(owner)?.[0] !== owner) {
        return false;
    }
    if (repo === '*') {
        return wildcard;
    }
    return gitSegments(repo)?.[0] === repo && !repo.endsWith('.git');
}

// Exact segment compare: no regex, no prefix match.
export function sourceMatches(entry: string, identity: string): boolean {
    const wanted = entry.toLowerCase().split('/');
    const actual = identity.split('/');
    if (wanted.length !== 3 || actual.length !== 3 || !isSourcePattern(entry.toLowerCase(), true)) {
        return false;
    }
    return wanted[0] === actual[0] && wanted[1] === actual[1] && (wanted[2] === '*' || wanted[2] === actual[2]);
}

export function isGitAllowed(policy: Policy, spec: string): { allowed: boolean; identity: string | null } {
    const found = gitSource(spec);
    if (found === null) {
        return { allowed: false, identity: null };
    }
    const allowed = policy.allowedGitSources.some((entry) => sourceMatches(entry, found.identity));
    return { allowed, identity: found.identity };
}

function webUrl(url: string): WebUrl | null {
    if (typeof url !== 'string' || !isPlain(url)) {
        return null;
    }
    const match = URL_FORM.exec(url);
    if (match === null || (match[1] ?? '').toLowerCase() !== 'https:') {
        return null;
    }
    const where = hostOf(match[2] ?? '', null);
    if (where === null) {
        return null;
    }
    const parts = (match[3] ?? '/').slice(1).split('/');
    if (parts[parts.length - 1] === '') {
        parts.pop();
    }
    for (const part of parts) {
        if (!WEB_SEGMENT.test(part) || part === '.' || part === '..') {
            return null;
        }
    }
    return { host: where.host, port: where.port ?? 443, parts };
}

// True for a URL usable as a registry root in the policy.
export function isRegistryRoot(url: string): boolean {
    return webUrl(url) !== null && url.endsWith('/');
}

// The registry root itself counts as approved.
export function isRegistryUrl(policy: Policy, url: string): boolean {
    const target = webUrl(url);
    if (target === null) {
        return false;
    }
    return policy.registries.some((registry) => {
        const root = webUrl(registry);
        return root !== null
            && root.host === target.host
            && root.port === target.port
            && root.parts.length <= target.parts.length
            && root.parts.every((part, at) => part === target.parts[at]);
    });
}

export function classifySpecifier(spec: string): 'registry' | 'alias' | 'local' | 'exotic' {
    if (typeof spec !== 'string') {
        return 'exotic';
    }
    if (REGISTRY_SPEC.test(spec)) {
        return 'registry';
    }
    if (ALIAS_FORM.test(spec)) {
        return 'alias';
    }
    if (LOCAL_PREFIXES.some((prefix) => spec.startsWith(prefix)) && !CONTROL.test(spec)) {
        return 'local';
    }
    return 'exotic';
}
