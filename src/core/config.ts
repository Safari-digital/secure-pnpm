import { isAbsolute } from 'node:path';

import { classifySpecifier, isGitAllowed, isRegistryUrl } from './git-url.ts';
import { mask } from './mask.ts';
import type { Policy, Violation } from './types.ts';
import {
    MANIFEST, NAME_PATTERN, VERSION_PATTERN, WORKSPACE_FILE, isInside, isRecord, isStrings, linkEscapes,
    violation,
} from './util.ts';

// Workspace-relative POSIX path of the hook entry file.
export type Hook = { expected: string };

type Config = Record<string, unknown>;
type Floor = { key: string; want: (policy: Policy) => string; holds: (value: unknown, policy: Policy) => boolean };
type Builtin = { scopes: readonly string[]; prefix: string | undefined };
// True when the value given to a forbidden setting is refused.
type Refuses = (value: unknown) => boolean;

// Variables that locate the configuration of the user, and whether they may be left unset.
const HOMES = [{ name: 'HOME', optional: false }, { name: 'XDG_CONFIG_HOME', optional: true }];
const EFFECTIVE = 'the effective pnpm configuration';
const BUILD_KEY = new RegExp(`^(${NAME_PATTERN})(?:@${VERSION_PATTERN})?$`);
const EXACT_ENTRY = new RegExp(`^${NAME_PATTERN}@${VERSION_PATTERN}$`);
const PIN_VERSION = /^\d+\.\d+\.\d+$/;
const MIN_VERSION = /^>=(\d+\.\d+\.\d+)$/;
const SCOPE = /^@[A-Za-z0-9_~-][A-Za-z0-9_.~-]*$/;
const SCOPED_REGISTRY = /^@.*:registry$/i;
// `//host/path/:name`: a setting for one registry; groups: `//host/path/`, name.
const PER_REGISTRY = /^(\/\/.+):([^:/]+)$/;
// Canonical names.
const CREDENTIALS = ['authtoken', 'auth', 'username', 'password', 'tokenhelper'];
const PER_REGISTRY_HARMLESS = ['alwaysauth', 'email'];
// pnpm decodes quotes and expands `${...}` in keys, and trims every Unicode space: only these spellings mean to it
// what they mean here.
const NPMRC_KEY = /^[A-Za-z0-9@/:._-]+(?:\[\])?$/;
const NPMRC_SECTION = /^\[[A-Za-z0-9@/:._ -]+\]$/;
const NPMRC_URL = /^[A-Za-z0-9:/._-]+$/;
const NPMRC_CONTROL = /[\u0000-\u0008\u000a-\u001f\u007f-\u009f\u2028\u2029]/;
// Transport and redirection settings, beyond the names pnpm is known to read.
const NPMRC_FAMILIES = /proxy|strictssl|^ssl|^tls|cert|^ca(?:file|path)?$|^key(?:file|path)?$|^npmrcauthfile$|^(?:user|global)config$/;
const ASCII_EDGES = /^[ \t]+|[ \t]+$/g;
const SHOWN_LENGTH = 80;
const SHOWN_VALUE = /^[a-z-]{1,20}$/;
const EXCLUSION_KEYS = ['minimumReleaseAgeExclude', 'trustPolicyExclude'];
const REGISTRY_ENTRY_KEYS = ['scopes', 'prefix'];
const RUNTIME_FIELDS = ['devEngines', 'engines'];

const FLOORS: readonly Floor[] = [
    {
        key: 'minimumReleaseAge',
        want: (policy) => `an integer >= ${policy.minimumReleaseAge}`,
        holds: (value, policy) => typeof value === 'number' && Number.isSafeInteger(value) && value >= policy.minimumReleaseAge,
    },
    { key: 'minimumReleaseAgeStrict', want: () => 'true', holds: (value) => value === true },
    { key: 'trustPolicy', want: () => '"no-downgrade"', holds: (value) => value === 'no-downgrade' },
    { key: 'blockExoticSubdeps', want: () => 'true', holds: (value) => value === true },
    { key: 'strictDepBuilds', want: () => 'true', holds: (value) => value === true },
    { key: 'verifyDepsBeforeRun', want: () => '"error"', holds: (value) => value === 'error' },
    { key: 'pmOnFail', want: () => '"error"', holds: (value) => value === 'error' },
];

const always: Refuses = () => true;
const unlessOff: Refuses = (value) => value !== false && value !== 'false';
const unlessOn: Refuses = (value) => value !== true && value !== 'true';

// What pnpm also honours from .npmrc and auth.ini files, without listing it.
const TRANSPORT: [string, Refuses][] = [
    ['strictSsl', unlessOn],
    ...['proxy', 'httpProxy', 'httpsProxy', 'noProxy', 'ca', 'cafile', 'cert', 'certfile', 'key', 'keyfile']
        .map((key): [string, Refuses] => [key, always]),
];

// The only settings refused in the merged view, beyond floors, registries and the hook file. Any other
// key is a machine preference (store, cache, retries, shell...) and is left alone.
export const FORBIDDEN_SETTINGS: ReadonlyMap<string, Refuses> = new Map<string, Refuses>([
    ...TRANSPORT,
    ...['trustLockfile', 'ignorePnpmfile', 'dangerouslyAllowAllBuilds', 'minimumReleaseAgeIgnoreMissingTime']
        .map((key): [string, Refuses] => [key, unlessOff]),
    ...['globalPnpmfile', 'configDependencies', 'include', 'permissions', 'referenceTime', 'trustPolicyIgnoreAfter', 'lockfileDir',
        // Each makes pnpm read registry and transport settings from a file nobody checks.
        'npmrcAuthFile', 'userconfig', 'globalconfig', 'configDir']
        .map((key): [string, Refuses] => [key, always]),
    ...['lockfile', 'sharedWorkspaceLockfile', 'verifyStoreIntegrity', 'strictStorePkgContentCheck']
        .map((key): [string, Refuses] => [key, unlessOn]),
    ['runtimeOnFail', (value) => value !== 'error'],
    // A listing taken with `--pm-on-fail=ignore` reports that flag, not the file value.
    ['pmOnFail', (value) => value !== 'error' && value !== 'ignore'],
]);

// Registries pnpm lists on its own, with the scopes and prefix it gives them.
const BUILTIN_REGISTRIES: ReadonlyMap<string, Builtin> = new Map([
    ['https://npm.jsr.io/', { scopes: ['@jsr'], prefix: undefined }],
    ['https://npm.pkg.github.com/', { scopes: [], prefix: 'gh' }],
    ['https://registry.npmjs.org/', { scopes: [], prefix: 'npmjs' }],
]);
const BUILTIN_SCOPED: ReadonlyMap<string, string> = new Map([['@jsr:registry', 'https://npm.jsr.io/']]);

function show(value: unknown): string {
    if (value === undefined) {
        return 'missing';
    }
    // Masked before it is cut: a shortened secret no longer looks like one.
    return cut(typeof value === 'string' ? JSON.stringify(mask(value)) : mask(JSON.stringify(value) ?? String(value)));
}

function cut(text: string): string {
    return text.length > SHOWN_LENGTH ? `${text.slice(0, SHOWN_LENGTH - 3)}...` : text;
}

function asciiTrim(text: string): string {
    return text.replace(ASCII_EDGES, '');
}

function withSlash(url: string): string {
    return url.endsWith('/') ? url : `${url}/`;
}

// A registry setting must be one of the policy roots, not merely a URL below one.
function isApproved(policy: Policy, url: unknown): boolean {
    return typeof url === 'string'
        && isRegistryUrl(policy, url)
        && policy.registries.some((root) => withSlash(root) === withSlash(url));
}

// .npmrc spells keys `strict-ssl`, `noproxy` or `ca[]`; the merged view spells them `strictSsl`.
function canonical(key: string): string {
    return key.replace(/\[\]$/, '').replace(/[-_]/g, '').toLowerCase();
}

function index(settings: Iterable<[string, Refuses]>): ReadonlyMap<string, Refuses> {
    return new Map([...settings].map(([key, refuses]) => [canonical(key), refuses]));
}

const FORBIDDEN = index(FORBIDDEN_SETTINGS);
const NPMRC_FORBIDDEN = index(TRANSPORT);

// Credentials are refused for a host that is not an approved registry; the per-registry form of a
// setting is judged like the setting itself.
function isForbidden(policy: Policy, table: ReadonlyMap<string, Refuses>, key: string, value: unknown): boolean {
    const [, host, name] = PER_REGISTRY.exec(key) ?? [];
    if (host !== undefined && name !== undefined && CREDENTIALS.includes(canonical(name))) {
        return !isApproved(policy, `https:${host}`);
    }
    return table.get(canonical(name ?? key))?.(value) ?? false;
}

function registryViolation(subject: string, url: unknown, where: string): Violation {
    return violation(
        'registry',
        subject,
        `${subject} in ${where} points to ${show(url)}, which is not an approved registry`,
        'use a registry listed under "registries" in the policy',
    );
}

function checkFloors(policy: Policy, config: Config, where: string, effective: boolean): Violation[] {
    const found: Violation[] = [];
    for (const floor of FLOORS) {
        const value = config[floor.key];
        // The listing never reports the file value of pmOnFail: FORBIDDEN_SETTINGS judges what it shows.
        if ((effective && floor.key === 'pmOnFail') || floor.holds(value, policy)) {
            continue;
        }
        const want = floor.want(policy);
        found.push(violation(
            'config-floor',
            floor.key,
            `${floor.key} is ${show(value)} in ${where}, expected ${want}`,
            `set "${floor.key}: ${want.replaceAll('"', '')}" explicitly in ${WORKSPACE_FILE}`,
        ));
    }
    return found;
}

function checkPnpmfile(config: Config, hook: Hook, where: string): Violation[] {
    const value = config['pnpmfile'];
    const single = Array.isArray(value) && value.length === 1 ? value[0] : value;
    if (typeof single === 'string' && single === hook.expected) {
        return [];
    }
    return [violation(
        'pnpmfile',
        'pnpmfile',
        `pnpmfile is ${show(value)} in ${where}, expected exactly "${hook.expected}"`,
        `set "pnpmfile: ${hook.expected}" in ${WORKSPACE_FILE} and declare no other hook file`,
    )];
}

function checkAllowBuilds(policy: Policy, config: Config, where: string, required: boolean): Violation[] {
    const builds = config['allowBuilds'];
    if (builds === undefined && !required) {
        return [];
    }
    if (!isRecord(builds)) {
        return [violation(
            'allow-builds',
            'allowBuilds',
            `allowBuilds is ${show(builds)} in ${where}, expected a map of package name to boolean`,
            'write "allowBuilds: { <name>: false }", or "allowBuilds: {}" when no dependency has a build script',
        )];
    }
    const found: Violation[] = [];
    for (const [key, value] of Object.entries(builds)) {
        const name = BUILD_KEY.exec(key)?.[1];
        if (name === undefined) {
            found.push(violation(
                'allow-builds',
                key,
                `allowBuilds entry "${key}" in ${where} is not a package name or name@exact-version`,
                'use "<name>" or "<name>@<x.y.z>" as the key',
            ));
        } else if (typeof value !== 'boolean') {
            found.push(violation(
                'allow-builds',
                key,
                `allowBuilds entry "${key}" in ${where} is ${show(value)}, expected a boolean`,
                'use true or false',
            ));
        } else if (value && !policy.allowedBuilds.includes(name)) {
            found.push(violation(
                'allow-builds',
                key,
                `allowBuilds lets "${key}" run build scripts in ${where}, but "${name}" is not approved`,
                `set the entry to false, or add "${name}" to allowedBuilds in the policy`,
            ));
        }
    }
    return found;
}

function checkExclusions(config: Config, where: string): Violation[] {
    const found: Violation[] = [];
    for (const key of EXCLUSION_KEYS) {
        const list = config[key];
        if (list === undefined) {
            continue;
        }
        if (!Array.isArray(list)) {
            found.push(violation('exclusion', key, `${key} in ${where} must be a list of name@version entries`, 'list exact "<name>@<x.y.z>" entries'));
            continue;
        }
        for (const entry of list as unknown[]) {
            if (typeof entry !== 'string' || !EXACT_ENTRY.test(entry)) {
                found.push(violation(
                    'exclusion',
                    key,
                    `${key} entry ${show(entry)} in ${where} is not an exact name@version`,
                    'exclude one exact version at a time: "<name>@<x.y.z>"',
                ));
            }
        }
    }
    return found;
}

// `{ scopes, prefix }` entry of a URL-keyed registries map; null when it is not one.
function registryEntry(value: unknown): { scopes: string[]; prefix: string | undefined } | null {
    if (!isRecord(value) || !Object.keys(value).every((name) => REGISTRY_ENTRY_KEYS.includes(name))) {
        return null;
    }
    const scopes = value['scopes'] ?? [];
    const prefix = value['prefix'];
    return isStrings(scopes) && (prefix === undefined || typeof prefix === 'string') ? { scopes, prefix } : null;
}

function checkWorkspaceRegistries(policy: Policy, workspace: Config): Violation[] {
    const found: Violation[] = [];
    if (workspace['registry'] !== undefined && !isApproved(policy, workspace['registry'])) {
        found.push(registryViolation('registry', workspace['registry'], WORKSPACE_FILE));
    }
    const registries = workspace['registries'];
    const fallback = policy.registries[0] ?? '<approved registry>';
    if (!isRecord(registries)) {
        found.push(violation(
            'registry',
            'registries',
            `registries is ${show(registries)} in ${WORKSPACE_FILE}, expected a map with a "default" entry`,
            `declare "registries: { default: ${fallback} }"`,
        ));
        return found;
    }
    let hasDefault = false;
    for (const [key, value] of Object.entries(registries)) {
        const subject = `registries.${key}`;
        if (typeof value === 'string') {
            if (key !== 'default' && !SCOPE.test(key)) {
                found.push(violation('registry', subject, `registries key "${key}" in ${WORKSPACE_FILE} is neither "default" nor a scope`, 'use "default" or "@scope" as the key'));
            } else if (!isApproved(policy, value)) {
                found.push(registryViolation(subject, value, WORKSPACE_FILE));
            } else if (key === 'default') {
                hasDefault = true;
            }
            continue;
        }
        const entry = registryEntry(value);
        if (entry === null) {
            found.push(violation(
                'registry',
                subject,
                `registries entry "${key}" in ${WORKSPACE_FILE} is ${show(value)}, expected a URL or { scopes, prefix }`,
                'use "<scope>: <url>" entries',
            ));
        } else if (!isApproved(policy, key)) {
            found.push(registryViolation(subject, key, WORKSPACE_FILE));
        } else if (entry.scopes.includes('@')) {
            hasDefault = true;
        }
    }
    if (!hasDefault) {
        found.push(violation('registry', 'registries', `registries in ${WORKSPACE_FILE} declares no approved default registry`, `add "default: ${fallback}" under registries`));
    }
    return found;
}

function checkEffectiveRegistries(policy: Policy, config: Config): Violation[] {
    const found: Violation[] = [];
    const unreadable = 'check the pnpm version: this output is not understood';
    if (!isApproved(policy, config['registry'])) {
        found.push(registryViolation('registry', config['registry'], EFFECTIVE));
    }
    for (const [key, value] of Object.entries(config)) {
        if (SCOPED_REGISTRY.test(key) && BUILTIN_SCOPED.get(key) !== value && !isApproved(policy, value)) {
            found.push(registryViolation(key, value, EFFECTIVE));
        }
    }
    const registries = config['registries'];
    if (registries === undefined) {
        return found;
    }
    if (!isRecord(registries)) {
        found.push(violation('registry', 'registries', `registries is ${show(registries)} in ${EFFECTIVE}, expected a map keyed by URL`, unreadable));
        return found;
    }
    for (const [url, value] of Object.entries(registries)) {
        const subject = `registries.${url}`;
        const entry = registryEntry(value);
        if (entry === null) {
            found.push(violation('registry', subject, `registries entry "${url}" is ${show(value)} in ${EFFECTIVE}, expected { scopes, prefix }`, unreadable));
            continue;
        }
        const builtin = BUILTIN_REGISTRIES.get(url);
        const untouched = builtin !== undefined
            && entry.prefix === builtin.prefix
            && entry.scopes.every((scope) => builtin.scopes.includes(scope));
        if (!untouched && !isApproved(policy, url)) {
            found.push(registryViolation(subject, url, EFFECTIVE));
        }
    }
    return found;
}

// A specifier that replaces what a manifest asks for: a registry version, an alias or an allowed git source.
function checkSource(policy: Policy, rule: string, subject: string, what: string, target: unknown, where: string, local: boolean): Violation[] {
    const kind = typeof target === 'string' ? classifySpecifier(target) : 'exotic';
    if (kind === 'registry' || kind === 'alias') {
        return [];
    }
    if (kind === 'local' && typeof target === 'string' && local) {
        return target.startsWith('link:') && linkEscapes('.', target.slice('link:'.length))
            ? [violation(rule, subject, `${what} in ${where} links to ${show(target)}, outside the workspace`, 'link to a relative path inside the workspace')]
            : [];
    }
    const git = typeof target === 'string' && kind === 'exotic' ? isGitAllowed(policy, target) : { allowed: false, identity: null };
    if (git.allowed) {
        return [];
    }
    return [violation(
        rule,
        subject,
        `${what} in ${where} points to ${show(target)}, which is not a registry version`,
        git.identity === null
            ? 'use a version published on an approved registry'
            : `use a registry version, or add "${git.identity}" to allowedGitSources in the policy`,
    )];
}

function checkOverrides(policy: Policy, config: Config, where: string): Violation[] {
    const overrides = config['overrides'];
    if (overrides === undefined) {
        return [];
    }
    if (!isRecord(overrides)) {
        return [violation('override', 'overrides', `overrides in ${where} must be a map of selector to version`, 'write "overrides: { <name>: <version> }"')];
    }
    return Object.entries(overrides)
        .flatMap(([selector, target]) => checkSource(policy, 'override', selector, `override "${selector}"`, target, where, true));
}

// Catalog entries stand in for manifest specifiers, which would otherwise hide a foreign source behind `catalog:`.
function checkCatalogs(policy: Policy, config: Config, where: string): Violation[] {
    const found: Violation[] = [];
    const named = config['catalogs'];
    const catalogs: [string, unknown][] = [['catalog', config['catalog']]];
    if (isRecord(named)) {
        catalogs.push(...Object.entries(named).map(([name, entries]): [string, unknown] => [`catalogs.${name}`, entries]));
    } else if (named !== undefined) {
        catalogs.push(['catalogs', null]);
    }
    for (const [label, entries] of catalogs) {
        if (entries === undefined) {
            continue;
        }
        if (!isRecord(entries)) {
            found.push(violation('catalog', label, `${label} in ${where} must be a map of package name to version`, 'write "<name>: <version range>" entries'));
            continue;
        }
        for (const [name, target] of Object.entries(entries)) {
            found.push(...checkSource(policy, 'catalog', `${label}.${name}`, `${label} entry "${name}"`, target, where, false));
        }
    }
    return found;
}

function checkPatches(workspace: Config): Violation[] {
    const patches = workspace['patchedDependencies'];
    if (patches === undefined) {
        return [];
    }
    if (!isRecord(patches)) {
        return [violation(
            'override',
            'patchedDependencies',
            `patchedDependencies in ${WORKSPACE_FILE} must be a map of name@version to patch file`,
            'write "patchedDependencies: { <name>@<version>: patches/<file>.patch }"',
        )];
    }
    return Object.entries(patches).filter(([, path]) => !isInside(path)).map(([name, path]) => violation(
        'override',
        name,
        `patch for "${name}" is ${show(path)}, expected a relative path inside the workspace`,
        'keep patch files in the workspace and reference them with a relative path',
    ));
}

export function checkWorkspace(policy: Policy, workspace: unknown, hook: Hook): Violation[] {
    if (!isRecord(workspace)) {
        return [violation('workspace-key', WORKSPACE_FILE, `${WORKSPACE_FILE} must be a mapping of settings`, 'start from the template shipped with this tool')];
    }
    const found: Violation[] = [];
    for (const key of Object.keys(workspace)) {
        if (!policy.workspaceKeys.includes(key)) {
            found.push(violation(
                'workspace-key',
                key,
                `"${key}" is not an accepted setting in ${WORKSPACE_FILE}`,
                'remove it; accepted keys are listed under "workspaceKeys" in the policy',
            ));
        }
    }
    found.push(...checkFloors(policy, workspace, WORKSPACE_FILE, false));
    found.push(...checkWorkspaceRegistries(policy, workspace));
    found.push(...checkPnpmfile(workspace, hook, WORKSPACE_FILE));
    found.push(...checkAllowBuilds(policy, workspace, WORKSPACE_FILE, true));
    found.push(...checkExclusions(workspace, WORKSPACE_FILE));
    if (workspace['trustPolicyIgnoreAfter'] !== undefined) {
        found.push(violation(
            'exclusion',
            'trustPolicyIgnoreAfter',
            `trustPolicyIgnoreAfter is set in ${WORKSPACE_FILE}: it exempts whole ranges of versions from the trust policy`,
            'remove it and list exact versions under trustPolicyExclude',
        ));
    }
    found.push(...checkOverrides(policy, workspace, WORKSPACE_FILE));
    found.push(...checkCatalogs(policy, workspace, WORKSPACE_FILE));
    found.push(...checkPatches(workspace));
    return found;
}

export function checkEffective(policy: Policy, effective: unknown, hook: Hook): Violation[] {
    if (!isRecord(effective)) {
        return [violation(
            'config-floor',
            EFFECTIVE,
            `${EFFECTIVE} could not be read as a mapping of settings`,
            'run "pnpm config list --json" to see what pnpm reports',
        )];
    }
    const found = checkFloors(policy, effective, EFFECTIVE, true);
    found.push(...checkEffectiveRegistries(policy, effective));
    found.push(...checkPnpmfile(effective, hook, EFFECTIVE));
    for (const [key, value] of Object.entries(effective)) {
        if (isForbidden(policy, FORBIDDEN, key, value)) {
            // Proxy addresses, keys and credentials are never shown.
            const shown = typeof value === 'boolean' || (typeof value === 'string' && SHOWN_VALUE.test(value)) ? String(value) : 'set';
            found.push(violation(
                'forbidden-setting',
                key,
                `${key} is ${shown} in ${EFFECTIVE}`,
                `remove "${key}" from the global pnpm config.yaml, from .npmrc files and from ${WORKSPACE_FILE}`,
            ));
        }
    }
    found.push(...checkAllowBuilds(policy, effective, EFFECTIVE, false));
    found.push(...checkExclusions(effective, EFFECTIVE));
    found.push(...checkOverrides(policy, effective, EFFECTIVE));
    found.push(...checkCatalogs(policy, effective, EFFECTIVE));
    return found;
}

// Why a literal setting is refused, or null. `@` and `//` open the registry settings: there, only known names pass.
function npmrcProblem(policy: Policy, key: string, value: string): string | null {
    const plain = canonical(key);
    if (plain === 'registry' || plain.startsWith('@')) {
        const known = plain === 'registry' || SCOPED_REGISTRY.test(plain);
        return known && NPMRC_URL.test(value) && isApproved(policy, value) ? null : 'does not point to an approved registry';
    }
    const weakens = 'redirects or weakens the connection to the registry';
    if (plain.startsWith('//')) {
        const [, host = '', name = ''] = PER_REGISTRY.exec(key) ?? [];
        if (CREDENTIALS.includes(canonical(name))) {
            return isApproved(policy, `https:${host}`) ? null : 'gives credentials to a host that is not an approved registry';
        }
        return PER_REGISTRY_HARMLESS.includes(canonical(name)) ? null : weakens;
    }
    const refuses = NPMRC_FORBIDDEN.get(plain);
    return (refuses === undefined ? NPMRC_FAMILIES.test(plain) : refuses(value)) ? weakens : null;
}

// pnpm honours registry, credential and transport settings of .npmrc and auth.ini files without listing the
// transport ones. Only lines that cannot be read two ways are judged by their key; any other line is refused.
// Section headers mean nothing to pnpm: the keys below one count like the others.
export function checkNpmrc(policy: Policy, text: string, file: string): Violation[] {
    const found: Violation[] = [];
    for (const [at, raw] of text.replace(/^\ufeff/, '').split('\n').entries()) {
        const line = asciiTrim(raw.replace(/\r$/, ''));
        const literal = !NPMRC_CONTROL.test(line);
        if (literal && (line === '' || line.startsWith('#') || line.startsWith(';') || NPMRC_SECTION.test(line))) {
            continue;
        }
        const eq = line.indexOf('=');
        const key = asciiTrim(eq < 0 ? line : line.slice(0, eq));
        const value = eq < 0 ? 'true' : asciiTrim(line.slice(eq + 1));
        if (!literal || !NPMRC_KEY.test(key)) {
            // Nothing of the line is shown: it may hold a secret.
            found.push(violation(
                'npmrc',
                `line ${at + 1}`,
                `line ${at + 1} of ${file} is not a literal key=value setting, so pnpm may read another key than the one written`,
                'write the key without quotes, ${...}, escapes or special characters, or remove the line',
            ));
            continue;
        }
        const problem = npmrcProblem(policy, key, value);
        if (problem !== null) {
            // The value may be a secret: only the key is shown.
            const shown = cut(mask(key));
            found.push(violation('npmrc', shown, `${shown} in ${file} ${problem}`, `remove the line from ${file}`));
        }
    }
    return found;
}

// A runtime entry lets pnpm download and run another Node.js unless it is told to fail instead.
export function checkRuntime(manifest: unknown, where: string): Violation[] {
    const found: Violation[] = [];
    for (const field of RUNTIME_FIELDS) {
        const holder = isRecord(manifest) ? manifest[field] : undefined;
        const runtime = isRecord(holder) ? holder['runtime'] : undefined;
        for (const entry of runtime === undefined ? [] : [runtime].flat()) {
            if (!isRecord(entry) || entry['onFail'] !== 'error') {
                found.push(violation(
                    'runtime-pin',
                    `${field}.runtime`,
                    `${field}.runtime in ${where} lets pnpm download a runtime (onFail is ${show(isRecord(entry) ? entry['onFail'] : entry)})`,
                    'set "onFail": "error" and install Node.js yourself, or remove the entry',
                ));
            }
        }
    }
    return found;
}

type PnpmSpec = { kind: 'exact'; version: string } | { kind: 'min'; version: string };

function packageManager(manifest: unknown): Config | null {
    const engines = isRecord(manifest) ? manifest['devEngines'] : undefined;
    const manager = isRecord(engines) ? engines['packageManager'] : undefined;
    return isRecord(manager) ? manager : null;
}

function pnpmSpec(manifest: unknown): PnpmSpec | null {
    const manager = packageManager(manifest);
    const version = manager?.['version'];
    if (manager === null || manager['name'] !== 'pnpm' || typeof version !== 'string') {
        return null;
    }
    if (PIN_VERSION.test(version)) {
        return { kind: 'exact', version };
    }
    const match = MIN_VERSION.exec(version);
    return match !== null ? { kind: 'min', version: match[1]! } : null;
}

function meetsMinimum(running: string, minimum: string): boolean {
    if (!PIN_VERSION.test(running)) {
        return false;
    }
    const a = running.split('.').map(Number);
    const b = minimum.split('.').map(Number);
    for (let i = 0; i < 3; i++) {
        if (a[i]! !== b[i]!) {
            return a[i]! > b[i]!;
        }
    }
    return true;
}

export function pinnedVersion(manifest: unknown): string | null {
    const spec = pnpmSpec(manifest);
    return spec?.kind === 'exact' ? spec.version : null;
}

export function checkPin(manifest: unknown, running: string): Violation[] {
    const manager = packageManager(manifest);
    const spec = pnpmSpec(manifest);
    const found: Violation[] = [];
    const root = `the root ${MANIFEST}`;
    const example = `{ "name": "pnpm", "version": ">=${PIN_VERSION.test(running) ? running : '<x.y.z>'}", "onFail": "error" }`;
    if (manager === null || spec === null) {
        found.push(violation(
            'pnpm-pin',
            'devEngines.packageManager',
            `devEngines.packageManager in ${root} is ${show(manager ?? undefined)}, expected pnpm with a minimum (>=x.y.z) or exact (x.y.z) version`,
            `declare "devEngines": { "packageManager": ${example} }`,
        ));
    }
    if (manager !== null && manager['onFail'] !== 'error') {
        found.push(violation(
            'pnpm-pin',
            'devEngines.packageManager.onFail',
            `devEngines.packageManager.onFail is ${show(manager['onFail'])} in ${root}, expected "error"`,
            'set "onFail": "error" so that another pnpm version is refused, never downloaded',
        ));
    }
    const legacy = isRecord(manifest) ? manifest['packageManager'] : undefined;
    if (legacy !== undefined && (spec === null || spec.kind !== 'exact' || legacy !== `pnpm@${spec.version}`)) {
        found.push(violation(
            'pnpm-pin',
            'packageManager',
            `packageManager is ${show(legacy)} in ${root}, which differs from the devEngines pin`,
            spec?.kind === 'exact' ? `remove the field or set it to "pnpm@${spec.version}"` : 'remove the "packageManager" field',
        ));
    }
    if (spec?.kind === 'exact' && running !== spec.version) {
        found.push(violation(
            'pnpm-version',
            'pnpm',
            `the running pnpm is ${show(running)} but the project pins ${spec.version}`,
            `install pnpm ${spec.version}, or update the pin in ${root}`,
        ));
    } else if (spec?.kind === 'min' && !meetsMinimum(running, spec.version)) {
        found.push(violation(
            'pnpm-version',
            'pnpm',
            `the running pnpm is ${show(running)} but the project requires >=${spec.version}`,
            `install pnpm >=${spec.version}, or update devEngines.packageManager.version in ${root}`,
        ));
    }
    found.push(...checkRuntime(manifest, root));
    return found;
}

// From an empty or relative path pnpm reads the directory it runs in, and without HOME the one of the account:
// files that are not those checked here.
export function checkHomes(env: Record<string, string>): Violation[] {
    return HOMES.flatMap(({ name, optional }) => {
        const value = env[name];
        if (value === undefined ? optional : isAbsolute(value)) {
            return [];
        }
        const state = value === undefined ? 'not set' : value === '' ? 'empty' : 'a relative path';
        return [violation(
            'environment',
            name,
            `${name} is ${state}: pnpm would read its configuration from a directory that is not checked`,
            `set ${name} to an absolute path${optional ? ', or unset it' : ''}`,
        )];
    });
}
