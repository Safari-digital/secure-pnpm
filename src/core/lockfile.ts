import { checkRuntime } from './config.ts';
import { aliasTarget, evaluate, outsideLink } from './evaluate.ts';
import { classifySpecifier, gitSource } from './git-url.ts';
import type { Dependency, MaliciousIndex, Policy, Resolution, Violation } from './types.ts';
import {
    CONTROL, EXACT_VERSION, PACKAGE_NAME, isRecord, isStrings, linkEscapes, splitNameVersion, violation,
} from './util.ts';

// `declared`: dependency names each importer manifest still asks for. When given, a blocked or malicious
// entry that no manifest reaches any more is tolerated, so that a command which rewrites the lockfile can drop it.
export type LockfileContext = { overrides: unknown; patchedDependencies: unknown; declared?: ReadonlyMap<string, ReadonlySet<string>> };

type Rec = Record<string, unknown>;
type Key = { name: string; ref: string };
type Scan = { policy: Policy; malicious: MaliciousIndex; found: Violation[]; declared: LockfileContext['declared'] };

const VERSION = '9.0';
const TOP_KEYS = [
    'lockfileVersion', 'settings', 'overrides', 'patchedDependencies', 'pnpmfileChecksum', 'importers', 'packages',
    'snapshots', 'catalogs', 'time', 'ignoredOptionalDependencies',
];
const ENV_TOP_KEYS = ['lockfileVersion', 'importers', 'packages', 'snapshots'];
const SETTINGS: Readonly<Record<string, string>> = {
    autoInstallPeers: 'boolean',
    excludeLinksFromLockfile: 'boolean',
    autoDedupe: 'boolean',
    dedupeInjectedDeps: 'boolean',
    dedupePeerDependents: 'boolean',
    linkWorkspacePackages: 'boolean',
    injectWorkspacePackages: 'boolean',
    peersSuffixMaxLength: 'number',
};
const IMPORTER_GROUPS = ['dependencies', 'devDependencies', 'optionalDependencies'];
const MANIFEST_GROUPS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
const PACKAGE_KEYS = [
    'resolution', 'version', 'engines', 'deprecated', 'hasBin', 'cpu', 'os', 'libc', 'peerDependencies',
    'peerDependenciesMeta', 'bundledDependencies',
];
const SNAPSHOT_KEYS = ['dependencies', 'optionalDependencies', 'transitivePeerDependencies', 'optional'];
const SNAPSHOT_GROUPS = ['dependencies', 'optionalDependencies'];
const NON_REGISTRY_FIELDS = ['gitHosted', 'type', 'repo', 'commit', 'directory'];
const PREFIXED = /^[A-Za-z][\w.-]*:\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const CHECKSUM = /^sha256-[A-Za-z0-9+/]{43}=$/;
const PATCH_HASH = /^[0-9a-f]{64}$/;
const ENV_PACKAGE = /^(?:pnpm|@pnpm\/exe\.[a-z0-9-]+)$/;
const UNNAMED = '(unnamed)';
const LINK = 'link:';
const NAME_RULES = ['malicious-package', 'blocked-package'];
const REGENERATE = 'regenerate the lockfile with the pinned package manager and review the diff';

function get(rec: Rec, key: string): unknown {
    return Object.hasOwn(rec, key) ? rec[key] : undefined;
}

function same(left: unknown, right: unknown): boolean {
    if (left === right) {
        return true;
    }
    if (Array.isArray(left) || Array.isArray(right)) {
        return Array.isArray(left) && Array.isArray(right) && left.length === right.length
            && left.every((item, at) => same(item, right[at]));
    }
    if (!isRecord(left) || !isRecord(right)) {
        return false;
    }
    const keys = Object.keys(left);
    return keys.length === Object.keys(right).length
        && keys.every((key) => Object.hasOwn(right, key) && same(left[key], right[key]));
}

function shape(subject: string, message: string): Violation {
    return violation('lockfile-shape', subject, `lockfile: ${message}`, REGENERATE);
}

function splitKey(key: string): Key | null {
    const split = splitNameVersion(key);
    return split === null ? null : { name: split.name, ref: split.rest };
}

// Drops the peer / patch suffix: `1.3.0(patch_hash=…)` -> `1.3.0`.
function bare(ref: string): string {
    const at = ref.indexOf('(');
    return at === -1 ? ref : ref.slice(0, at);
}

// Packages key a dependency reference points to: `<name>@<ref>`, or the reference itself (`<other>@<ref>`).
function resolveRef(packages: Rec, name: string, ref: string): string | null {
    const own = `${name}@${ref}`;
    if (Object.hasOwn(packages, own)) {
        return own;
    }
    return Object.hasOwn(packages, ref) && splitKey(ref) !== null ? ref : null;
}

function isImporterPath(path: string): boolean {
    if (path === '.') {
        return true;
    }
    return !path.includes('\\') && !CONTROL.test(path) && !/^[A-Za-z]:/.test(path)
        && path.split('/').every((part) => part !== '' && part !== '.' && part !== '..');
}

function mismatch(path: string, name: string, specifier: string, version: string): Violation {
    return violation(
        'specifier-mismatch',
        `${name}@${specifier}`,
        `importer ${path}: ${name} is declared as "${specifier}" but locked to "${version}"`,
        `${REGENERATE}; a registry range must lock to a registry version`,
    );
}

// One `{specifier, version}` entry of an importer. Returns the packages key it locks, if any.
function inspectEntry(scan: Scan, packages: Rec, path: string, name: string, entry: unknown): string | null {
    const subject = `${path} > ${name}`;
    if (!PACKAGE_NAME.test(name)) {
        scan.found.push(shape(subject, `importer ${path} has an invalid dependency name "${name}"`));
        return null;
    }
    const specifier = isRecord(entry) ? get(entry, 'specifier') : undefined;
    const version = isRecord(entry) ? get(entry, 'version') : undefined;
    if (!isRecord(entry) || typeof specifier !== 'string' || typeof version !== 'string' || Object.keys(entry).length !== 2) {
        scan.found.push(shape(subject, `importer ${path}: ${name} must be exactly {specifier, version} strings`));
        return null;
    }
    const dep: Dependency = { name, direct: true, specifier, via: `importer ${path}`, importer: path };
    const stale = scan.declared !== undefined && scan.declared.get(path)?.has(name) !== true;
    const judged = evaluate(scan.policy, scan.malicious, dep).filter(({ rule }) => !stale || !NAME_RULES.includes(rule));
    scan.found.push(...judged);
    const kind = classifySpecifier(specifier);
    const ref = bare(version);
    if (ref.startsWith(LINK)) {
        if (kind !== 'registry' && kind !== 'local') {
            scan.found.push(mismatch(path, name, specifier, version));
        } else if (linkEscapes(path, ref.slice(LINK.length))) {
            scan.found.push(outsideLink(name, ref, `importer ${path}`));
        }
        return null;
    }
    const key = resolveRef(packages, name, ref);
    const locked = key === null ? null : splitKey(key);
    if (key === null || locked === null) {
        scan.found.push(shape(subject, `importer ${path}: ${name} is locked to "${version}", which is not in packages`));
        return null;
    }
    let ok: boolean;
    if (kind === 'registry' || kind === 'local') {
        ok = key === `${name}@${ref}` && EXACT_VERSION.test(ref);
    } else if (kind === 'alias') {
        const target = aliasTarget(specifier);
        ok = target !== null && locked.name === target.name && EXACT_VERSION.test(locked.ref)
            && (ref === key || (name === target.name && ref === locked.ref));
    } else if (judged.some((violation) => violation.rule === 'exotic-source')) {
        ok = true;
    } else {
        const asked = gitSource(specifier);
        const got = gitSource(locked.ref);
        ok = asked !== null && got !== null && asked.identity === got.identity;
    }
    if (!ok) {
        scan.found.push(mismatch(path, name, specifier, version));
    }
    return key;
}

function registryTarball(name: string, version: string, tarball: string): boolean {
    const base = name.slice(name.indexOf('/') + 1);
    return tarball.endsWith(`/${name}/-/${base}-${version}.tgz`);
}

// Consistency between a packages key and its resolution; the source itself is judged by evaluate().
function inspectResolution(scan: Scan, key: string, at: Key, entry: Rec, resolution: Rec): void {
    const text = (field: string): string | undefined => {
        const value = get(resolution, field);
        return typeof value === 'string' ? value : undefined;
    };
    const tarball = text('tarball');
    const type = text('type');
    if (EXACT_VERSION.test(at.ref)) {
        if (text('integrity') === undefined || NON_REGISTRY_FIELDS.some((field) => Object.hasOwn(resolution, field))) {
            scan.found.push(shape(key, `${key} is keyed as a registry version but is not resolved from a registry`));
        }
        if (tarball !== undefined && !registryTarball(at.name, at.ref, tarball)) {
            scan.found.push(violation('tarball-mismatch', key, `${key} is locked to a tarball that is not its own registry tarball (${tarball})`, REGENERATE));
        }
        if (Object.hasOwn(entry, 'version') && entry['version'] !== at.ref) {
            scan.found.push(shape(key, `${key} carries a different version field`));
        }
        return;
    }
    if (tarball !== undefined) {
        if (at.ref !== tarball) {
            scan.found.push(shape(key, `${key} is not keyed by its own tarball (${tarball})`));
        }
    } else if (type === 'git') {
        const repo = text('repo');
        const wanted = repo === undefined ? null : gitSource(repo);
        const keyed = gitSource(at.ref);
        // An unparsable repository is already refused by evaluate().
        if (wanted !== null && (keyed === null || keyed.identity !== wanted.identity || !at.ref.endsWith(`#${text('commit') ?? ''}`))) {
            scan.found.push(shape(key, `${key} is not keyed by its own repository and commit`));
        }
    } else if (type === 'directory') {
        if (at.ref !== `file:${text('directory') ?? ''}`) {
            scan.found.push(shape(key, `${key} is not keyed by its own directory`));
        }
    } else if (PREFIXED.test(at.ref)) {
        // Nothing in the lockfile ties a registry prefix to a URL, so the origin cannot be checked here.
        scan.found.push(violation(
            'registry-prefix',
            key,
            `${key} is locked through a named registry prefix, whose origin the lockfile does not record`,
            'declare the registry without a prefix in pnpm-workspace.yaml and regenerate the lockfile',
        ));
    } else {
        scan.found.push(shape(key, `${key} has a version that is neither a registry version nor a known source`));
    }
}

function inspectPackages(
    scan: Scan, packages: Rec, direct: ReadonlySet<string>, live: ReadonlySet<string> | null, envVersion: string | null, env: boolean,
): void {
    for (const key of Object.keys(packages)) {
        const entry = packages[key];
        const at = splitKey(key);
        if (at === null || !isRecord(entry)) {
            scan.found.push(shape(key, `packages entry "${key}" is malformed`));
            continue;
        }
        for (const field of Object.keys(entry)) {
            if (!PACKAGE_KEYS.includes(field)) {
                scan.found.push(shape(key, `${key} has an unexpected field "${field}"`));
            }
        }
        const version = get(entry, 'version');
        if (version !== undefined && (typeof version !== 'string' || !EXACT_VERSION.test(version))) {
            scan.found.push(shape(key, `${key} has an ill-formed version field`));
        }
        const resolution = get(entry, 'resolution');
        if (!isRecord(resolution)) {
            scan.found.push(shape(key, `${key} has no resolution`));
            continue;
        }
        const dep: Dependency = { name: at.name, direct: direct.has(key), version: at.ref, via: 'lockfile' };
        // The key reference is passed as the version: a URL is not a plain version for name checks.
        const judged = evaluate(scan.policy, scan.malicious, { ...dep, resolution: resolution as Resolution });
        scan.found.push(...judged.filter(({ rule }) => live === null || live.has(key) || !NAME_RULES.includes(rule)));
        inspectResolution(scan, key, at, entry, resolution);
        if (env) {
            const keys = Object.keys(resolution);
            const plain = ENV_PACKAGE.test(at.name) && at.ref === envVersion && keys.length === 1 && keys[0] === 'integrity';
            if (!plain) {
                scan.found.push(shape(key, `${key} is not allowed in the package manager document`));
            }
        }
    }
}

function inspectSnapshots(scan: Scan, packages: Rec, snapshots: Rec): void {
    for (const key of Object.keys(snapshots)) {
        const entry = snapshots[key];
        if (!Object.hasOwn(packages, bare(key)) || !isRecord(entry)) {
            scan.found.push(shape(key, `snapshot "${key}" is malformed or has no packages entry`));
            continue;
        }
        for (const field of Object.keys(entry)) {
            if (!SNAPSHOT_KEYS.includes(field)) {
                scan.found.push(shape(key, `snapshot ${key} has an unexpected field "${field}"`));
            }
        }
        const optional = get(entry, 'optional');
        const peers = get(entry, 'transitivePeerDependencies');
        if ((optional !== undefined && typeof optional !== 'boolean') || (peers !== undefined && !isStrings(peers))) {
            scan.found.push(shape(key, `snapshot ${key} has an ill-typed field`));
        }
        for (const group of SNAPSHOT_GROUPS) {
            const deps = get(entry, group);
            if (deps === undefined) {
                continue;
            }
            if (!isRecord(deps)) {
                scan.found.push(shape(key, `snapshot ${key} has a malformed ${group} section`));
                continue;
            }
            for (const name of Object.keys(deps)) {
                const ref = deps[name];
                const link = typeof ref === 'string' && bare(ref).startsWith(LINK) ? bare(ref).slice(LINK.length) : null;
                if (link !== null && linkEscapes('.', link)) {
                    scan.found.push(outsideLink(name, `${LINK}${link}`, `snapshot ${key}`));
                } else if (link === null && (typeof ref !== 'string' || resolveRef(packages, name, bare(ref)) === null)) {
                    scan.found.push(shape(key, `snapshot ${key} depends on ${name}@${String(ref)}, which is not in packages`));
                }
            }
        }
    }
}

function configDependencies(scan: Scan, path: string, importer: Rec): void {
    const config = get(importer, 'configDependencies');
    if (config === undefined) {
        return;
    }
    if (!isRecord(config) || Object.keys(config).length > 0) {
        scan.found.push(violation(
            'config-dependency',
            path,
            `importer ${path} locks config dependencies, which run code outside the dependency checks`,
            'remove configDependencies from pnpm-workspace.yaml and regenerate the lockfile',
        ));
    }
}

// Importers of the normal document. Returns the packages keys they lock.
function inspectImporters(scan: Scan, packages: Rec, importers: Rec): Set<string> {
    const direct = new Set<string>();
    for (const path of Object.keys(importers)) {
        const importer = importers[path];
        if (!isImporterPath(path) || !isRecord(importer)) {
            scan.found.push(shape(path, `importer "${path}" is malformed`));
            continue;
        }
        configDependencies(scan, path, importer);
        for (const group of Object.keys(importer)) {
            if (group === 'configDependencies') {
                continue;
            }
            const deps = importer[group];
            if (!IMPORTER_GROUPS.includes(group) || !isRecord(deps)) {
                scan.found.push(shape(path, `importer ${path} has an unexpected or malformed section "${group}"`));
                continue;
            }
            for (const name of Object.keys(deps)) {
                const key = inspectEntry(scan, packages, path, name, deps[name]);
                if (key !== null) {
                    direct.add(key);
                }
            }
        }
    }
    return direct;
}

// Importers of the package manager document. Returns the locked pnpm version, if any.
function inspectEnvImporters(scan: Scan, packages: Rec, importers: Rec): string | null {
    let locked: string | null = null;
    for (const path of Object.keys(importers)) {
        const importer = importers[path];
        if (path !== '.' || !isRecord(importer)) {
            scan.found.push(shape(path, `package manager document: importer "${path}" is unexpected or malformed`));
            continue;
        }
        configDependencies(scan, path, importer);
        for (const group of Object.keys(importer)) {
            if (group === 'configDependencies') {
                continue;
            }
            const deps = importer[group];
            const pnpm = isRecord(deps) ? get(deps, 'pnpm') : undefined;
            const version = isRecord(pnpm) ? get(pnpm, 'version') : undefined;
            const specifier = isRecord(pnpm) ? get(pnpm, 'specifier') : undefined;
            const pinned = group === 'packageManagerDependencies' && isRecord(deps) && Object.keys(deps).length === 1
                && isRecord(pnpm) && Object.keys(pnpm).length === 2 && typeof version === 'string' && EXACT_VERSION.test(version)
                && typeof specifier === 'string' && (specifier === version || /^>=\d+\.\d+\.\d+$/.test(specifier))
                && Object.hasOwn(packages, `pnpm@${version}`);
            if (!pinned || typeof version !== 'string') {
                scan.found.push(shape(group, `package manager document: section "${group}" may only pin pnpm to one exact locked version`));
                continue;
            }
            locked = version;
        }
    }
    return locked;
}

// Packages keys the manifests still reach through the importers and snapshots.
function reached(importers: Rec, snapshots: Rec, declared: ReadonlyMap<string, ReadonlySet<string>>): Set<string> {
    const queue: string[] = [];
    const follow = (name: string, ref: unknown): void => {
        if (typeof ref === 'string') {
            queue.push(Object.hasOwn(snapshots, `${name}@${ref}`) ? `${name}@${ref}` : ref);
        }
    };
    for (const [path, importer] of Object.entries(importers)) {
        for (const group of IMPORTER_GROUPS) {
            const deps = isRecord(importer) ? get(importer, group) : undefined;
            for (const [name, entry] of Object.entries(isRecord(deps) ? deps : {})) {
                if (declared.get(path)?.has(name) === true && isRecord(entry)) {
                    follow(name, get(entry, 'version'));
                }
            }
        }
    }
    const seen = new Set<string>();
    for (let key = queue.pop(); key !== undefined; key = queue.pop()) {
        const entry = Object.hasOwn(snapshots, key) ? snapshots[key] : undefined;
        if (seen.has(key) || !isRecord(entry)) {
            continue;
        }
        seen.add(key);
        for (const group of SNAPSHOT_GROUPS) {
            const deps = get(entry, group);
            for (const [name, ref] of Object.entries(isRecord(deps) ? deps : {})) {
                follow(name, ref);
            }
        }
    }
    return new Set([...seen].map(bare));
}

function inspectSettings(scan: Scan, settings: unknown): void {
    if (settings === undefined) {
        return;
    }
    if (!isRecord(settings)) {
        scan.found.push(shape('settings', 'settings is not a mapping'));
        return;
    }
    for (const key of Object.keys(settings)) {
        if (typeof settings[key] !== get(SETTINGS, key)) {
            scan.found.push(shape(`settings.${key}`, `settings.${key} is unknown or ill-typed`));
        }
    }
}

// Lockfile entries must be declared in pnpm-workspace.yaml. Declared entries the lockfile lacks are
// tolerated: the lockfile is then stale and the package manager rewrites it.
function inspectDeclared(scan: Scan, doc: Rec, context: LockfileContext): void {
    const overrides = get(doc, 'overrides');
    const declared = isRecord(context.overrides) ? context.overrides : {};
    if (overrides !== undefined && !isRecord(overrides)) {
        scan.found.push(shape('overrides', 'overrides is not a mapping'));
    } else if (overrides !== undefined) {
        for (const key of Object.keys(overrides)) {
            if (!Object.hasOwn(declared, key) || !same(overrides[key], declared[key])) {
                scan.found.push(violation(
                    'unexpected-override',
                    key,
                    `lockfile override "${key}" is not the one declared in pnpm-workspace.yaml`,
                    'declare it under overrides in pnpm-workspace.yaml, or remove it from the lockfile',
                ));
            }
        }
    }
    const patches = get(doc, 'patchedDependencies');
    const patched = isRecord(context.patchedDependencies) ? context.patchedDependencies : {};
    if (patches !== undefined && !isRecord(patches)) {
        scan.found.push(shape('patchedDependencies', 'patchedDependencies is not a mapping'));
    } else if (patches !== undefined) {
        for (const key of Object.keys(patches)) {
            const hash = patches[key];
            if (typeof hash !== 'string' || !PATCH_HASH.test(hash)) {
                scan.found.push(shape(key, `patch entry "${key}" is not a sha256 hash`));
            }
            if (!Object.hasOwn(patched, key)) {
                scan.found.push(violation(
                    'unexpected-patch',
                    key,
                    `lockfile patch "${key}" is not declared in pnpm-workspace.yaml`,
                    'declare it under patchedDependencies in pnpm-workspace.yaml, or remove it from the lockfile',
                ));
            }
        }
    }
}

function inspectCatalogs(scan: Scan, catalogs: unknown): void {
    if (catalogs === undefined) {
        return;
    }
    if (!isRecord(catalogs)) {
        scan.found.push(shape('catalogs', 'catalogs is not a mapping'));
        return;
    }
    for (const catalog of Object.keys(catalogs)) {
        const entries = catalogs[catalog];
        if (!isRecord(entries)) {
            scan.found.push(shape(`catalogs.${catalog}`, `catalog "${catalog}" is not a mapping`));
            continue;
        }
        for (const name of Object.keys(entries)) {
            const entry = entries[name];
            const specifier = isRecord(entry) ? get(entry, 'specifier') : undefined;
            const version = isRecord(entry) ? get(entry, 'version') : undefined;
            if (!PACKAGE_NAME.test(name) || typeof specifier !== 'string' || typeof version !== 'string' || !EXACT_VERSION.test(version)) {
                scan.found.push(shape(`catalogs.${catalog}.${name}`, `catalog entry "${name}" is malformed`));
                continue;
            }
            const dep: Dependency = { name, direct: true, specifier, via: `catalog ${catalog}` };
            scan.found.push(...evaluate(scan.policy, scan.malicious, dep));
        }
    }
}

function inspectExtras(scan: Scan, doc: Rec): void {
    const checksum = get(doc, 'pnpmfileChecksum');
    if (checksum !== undefined && (typeof checksum !== 'string' || !CHECKSUM.test(checksum))) {
        scan.found.push(shape('pnpmfileChecksum', 'pnpmfileChecksum is not a sha256 checksum'));
    }
    const time = get(doc, 'time');
    if (time !== undefined && (!isRecord(time) || !Object.values(time).every((value) => typeof value === 'string'))) {
        scan.found.push(shape('time', 'time is not a mapping of strings'));
    }
    const ignored = get(doc, 'ignoredOptionalDependencies');
    if (ignored !== undefined && !isStrings(ignored)) {
        scan.found.push(shape('ignoredOptionalDependencies', 'ignoredOptionalDependencies is not a list of names'));
    }
}

function inspectDocument(scan: Scan, doc: unknown, env: boolean, context: LockfileContext): void {
    const label = env ? 'package manager document' : 'document';
    if (!isRecord(doc)) {
        scan.found.push(shape(label, `${label} is not a mapping`));
        return;
    }
    const version = get(doc, 'lockfileVersion');
    if (version !== VERSION) {
        scan.found.push(violation(
            'lockfile-version',
            typeof version === 'string' || typeof version === 'number' ? String(version) : label,
            `lockfile: ${label} is not in the supported format (lockfileVersion '${VERSION}')`,
            'remove any lockfile format setting and regenerate the lockfile with the pinned package manager',
        ));
        return;
    }
    const allowed = env ? ENV_TOP_KEYS : TOP_KEYS;
    for (const key of Object.keys(doc)) {
        if (!allowed.includes(key)) {
            scan.found.push(shape(key, `${label} has an unexpected key "${key}"`));
        }
    }
    const sections: Rec = {};
    for (const name of ['importers', 'packages', 'snapshots']) {
        const section = get(doc, name);
        if (isRecord(section)) {
            sections[name] = section;
        } else if (section !== undefined || name === 'importers') {
            scan.found.push(shape(name, `${label} has a missing or malformed ${name} section`));
        }
    }
    const packages = isRecord(sections['packages']) ? sections['packages'] : {};
    const importers = isRecord(sections['importers']) ? sections['importers'] : {};
    const snapshots = isRecord(sections['snapshots']) ? sections['snapshots'] : {};
    if (env) {
        const locked = inspectEnvImporters(scan, packages, importers);
        inspectPackages(scan, packages, new Set(locked === null ? [] : [`pnpm@${locked}`]), null, locked, true);
    } else {
        inspectSettings(scan, get(doc, 'settings'));
        inspectDeclared(scan, doc, context);
        inspectCatalogs(scan, get(doc, 'catalogs'));
        inspectExtras(scan, doc);
        const live = scan.declared === undefined ? null : reached(importers, snapshots, scan.declared);
        inspectPackages(scan, packages, inspectImporters(scan, packages, importers), live, null, false);
    }
    inspectSnapshots(scan, packages, snapshots);
}

export function inspectLockfile(policy: Policy, malicious: MaliciousIndex, documents: unknown[], context: LockfileContext): Violation[] {
    const scan: Scan = { policy, malicious, found: [], declared: context.declared };
    if (!Array.isArray(documents) || documents.length < 1 || documents.length > 2) {
        return [shape('documents', 'expected one document, or two when the package manager is pinned')];
    }
    // With two documents the first one locks the package manager itself.
    documents.forEach((doc, at) => {
        // pnpm leaves the second document empty while nothing but the package manager is locked.
        if (at === 0 || doc !== null) {
            inspectDocument(scan, doc, documents.length === 2 && at === 0, context);
        }
    });
    return scan.found;
}

export function importerPaths(documents: unknown[]): string[] {
    const doc = Array.isArray(documents) ? documents[documents.length - 1] : undefined;
    const importers = isRecord(doc) ? get(doc, 'importers') : undefined;
    return isRecord(importers) ? Object.keys(importers) : [];
}

export function inspectManifest(policy: Policy, malicious: MaliciousIndex, manifest: unknown, importer: string): Violation[] {
    const bad = (message: string): Violation => violation(
        'manifest-shape',
        importer,
        `package.json of ${importer}: ${message}`,
        'fix the manifest so that every dependency is a "name": "specifier" pair',
    );
    if (!isRecord(manifest)) {
        return [bad('not a JSON object')];
    }
    // The root manifest is covered by checkPin, which runs for every command.
    const found = importer === '.' ? [] : checkRuntime(manifest, `package.json of ${importer}`);
    if (Object.hasOwn(manifest, 'pnpm')) {
        found.push(violation(
            'manifest-pnpm-field',
            importer,
            `package.json of ${importer} has a "pnpm" field, which configures the package manager outside pnpm-workspace.yaml`,
            'remove the "pnpm" field; settings belong in pnpm-workspace.yaml',
        ));
    }
    for (const group of MANIFEST_GROUPS) {
        const deps = get(manifest, group);
        if (deps === undefined) {
            continue;
        }
        if (!isRecord(deps)) {
            found.push(bad(`${group} is not an object`));
            continue;
        }
        for (const name of Object.keys(deps)) {
            const specifier = deps[name];
            if (!PACKAGE_NAME.test(name) || typeof specifier !== 'string') {
                found.push(bad(`${group} has a malformed entry "${name}"`));
                continue;
            }
            const dep: Dependency = { name, direct: true, specifier, via: `${group} of ${importer}`, importer };
            found.push(...evaluate(policy, malicious, dep));
        }
    }
    return found;
}

// A target without a package name (`github:o/r`, a URL, a path) yields an empty name.
export function splitTarget(target: string): { name: string; specifier: string | null } {
    const at = target.indexOf('@', 1);
    const head = at === -1 ? target : target.slice(0, at);
    if (PACKAGE_NAME.test(head)) {
        return { name: head, specifier: at === -1 ? null : target.slice(at + 1) };
    }
    return { name: aliasTarget(target)?.name ?? '', specifier: target };
}

// `importer`: workspace-relative path of the project the targets are added to.
export function inspectTargets(policy: Policy, malicious: MaliciousIndex, targets: string[], importer = '.'): Violation[] {
    return targets.flatMap((target) => {
        const { name, specifier } = splitTarget(target);
        const dep: Dependency = { name: name === '' ? UNNAMED : name, direct: true, via: 'command line', importer };
        if (specifier !== null) {
            dep.specifier = specifier;
        }
        return evaluate(policy, malicious, dep);
    });
}

// The manifest as it will be once `names` are removed from it.
export function withoutDependencies(manifest: unknown, names: readonly string[]): unknown {
    if (!isRecord(manifest)) {
        return manifest;
    }
    const pruned: Rec = { ...manifest };
    for (const group of MANIFEST_GROUPS) {
        const deps = get(manifest, group);
        if (isRecord(deps)) {
            pruned[group] = Object.fromEntries(Object.entries(deps).filter(([name]) => !names.includes(name)));
        }
    }
    return pruned;
}

// Packages locked at an exact registry version, for the provenance check.
export function lockedPackages(documents: unknown[]): { name: string; version: string }[] {
    return documents.flatMap((document) => {
        const section = isRecord(document) ? get(document, 'packages') : undefined;
        return (isRecord(section) ? Object.keys(section) : []).flatMap((key) => {
            const at = splitKey(key);
            return at !== null && EXACT_VERSION.test(at.ref) ? [{ name: at.name, version: at.ref }] : [];
        });
    });
}

// Names an importer manifest asks for, in any dependency group.
export function declaredNames(manifest: unknown): Set<string> {
    const names = new Set<string>();
    for (const group of MANIFEST_GROUPS) {
        const deps = isRecord(manifest) ? get(manifest, group) : undefined;
        for (const name of isRecord(deps) ? Object.keys(deps) : []) {
            names.add(name);
        }
    }
    return names;
}
