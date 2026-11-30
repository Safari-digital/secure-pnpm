#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { readFileSync, realpathSync } from 'node:fs';
import { delimiter, dirname, join, relative, sep } from 'node:path';

import { fail, info, journal, report } from '../src/adapters/log.ts';
import { loadMalicious } from '../src/adapters/malicious-list.ts';
import { HOOK_FILE, OVERLAY_FILE, SHIM_DIR, TOOL_DIR, basePolicy, loadPolicy } from '../src/adapters/policy-file.ts';
import { effectiveConfig, findPnpm, runningVersion, spawnPnpm } from '../src/adapters/pnpm.ts';
import { checkProvenance } from '../src/adapters/provenance.ts';
import {
    dirsBelow, expectedHook, findRoot, foreignMembers, hasSubmodules, importerDirs, leavesRoot, npmrcFiles, otherManifests,
    physicalDir, projectDir, readLockfile, readManifest, readWorkspace, strayFiles, strayPnpmfiles, submodulePaths,
} from '../src/adapters/workspace.ts';
import { parseArgv, purgeEnv } from '../src/core/argv.ts';
import { checkEffective, checkHomes, checkNpmrc, checkPin, checkWorkspace } from '../src/core/config.ts';
import {
    declaredNames, inspectLockfile, inspectManifest, inspectTargets, lockedPackages, withoutDependencies,
} from '../src/core/lockfile.ts';
import type { MaliciousIndex, Policy, Violation } from '../src/core/types.ts';
import {
    LOCKFILE, MANIFEST, MINUTE, NODE_FLOOR, ROOT_VARIABLE, WORKSPACE_FILE, isNodeSupported, isRecord, reason, violation,
} from '../src/core/util.ts';

type Env = Record<string, string>;
type Setup = { found: Violation[]; bin: string | null; workspace: unknown; registry: string | null };
type Removal = { importer: string; names: string[] };
// `rewrites`: the command resolves again, so lockfile entries no manifest reaches any more will be dropped.
type Pass = {
    targets: string[]; importer: string; needLockfile: boolean; needChecksum: boolean; rewrites: boolean; removal: Removal | null;
};
type Entry = { command: string; kind: string; argc: number };

const CHECK = 'check';
const PIN_FLAG = '--pm-on-fail=error';
// Set for every script by the guard and by the pnpm it starts.
const SCRIPT_VARIABLES = [ROOT_VARIABLE, 'pnpm_config_verify_deps_before_run', 'npm_config_user_agent'];
const RESOLVING = ['install', 'add', 'update', 'remove', 'dedupe'];
const FULL: Pass = { targets: [], importer: '.', needLockfile: false, needChecksum: false, rewrites: false, removal: null };

function ownVersion(): string {
    const manifest: unknown = JSON.parse(readFileSync(join(TOOL_DIR, MANIFEST), 'utf8'));
    return isRecord(manifest) && typeof manifest['version'] === 'string' ? manifest['version'] : 'unknown';
}

function unreadable(subject: string, error: unknown): Violation {
    return violation('unreadable', subject, `${subject} could not be read: ${reason(error)}`, 'fix or restore it, then run the command again');
}

// Runs a read and turns a failure into a violation: nothing unreadable is ever skipped.
function attempt<T>(found: Violation[], subject: string, read: () => T): T | undefined {
    try {
        return read();
    } catch (error) {
        found.push(unreadable(subject, error));
        return undefined;
    }
}

function posixPath(root: string, path: string): string {
    return relative(root, path).split(sep).join('/') || '.';
}

// Physical containment: the tool may be reached through a link.
function isWithin(path: string, parent: string): boolean {
    try {
        return `${realpathSync(path)}${sep}`.startsWith(`${realpathSync(parent)}${sep}`);
    } catch {
        return false;
    }
}

// Launcher scripts that must never be taken for the pnpm binary.
function launchers(root: string): string[] {
    return [join(root, 'pnpm'), join(TOOL_DIR, 'pnpm'), join(SHIM_DIR, 'pnpm')].flatMap((path) => {
        try {
            return [realpathSync(path)];
        } catch {
            return [];
        }
    });
}

// `start` is the directory pnpm will run in: its project must belong to the workspace, and the
// configuration is read from there.
function checkSetup(root: string, start: string, policy: Policy, env: Env): Setup {
    const setup: Setup = { found: checkHomes(env), bin: findPnpm(env, launchers(root)), workspace: undefined, registry: null };
    const { found, bin } = setup;
    if (found.length > 0) {
        return setup;
    }
    if (bin === null) {
        found.push(violation(
            'pnpm-missing',
            'pnpm',
            'no pnpm binary was found on PATH (launcher scripts of this tool do not count)',
            'install the pnpm version pinned in the root package.json and put its directory on PATH',
        ));
        return setup;
    }
    const running = attempt(found, 'the pnpm version', () => runningVersion(bin, env, root));
    const manifest = attempt(found, MANIFEST, () => readManifest(root));
    if (running !== undefined && manifest !== undefined) {
        found.push(...checkPin(manifest, running));
    }
    const workspace = attempt(found, WORKSPACE_FILE, () => readWorkspace(root));
    if (workspace === undefined) {
        return setup;
    }
    setup.workspace = workspace;
    const declared = expectedHook(root, workspace, HOOK_FILE);
    found.push(...checkWorkspace(policy, workspace, declared.hook), ...declared.found);
    for (const name of strayPnpmfiles(root)) {
        found.push(violation(
            'stray-pnpmfile',
            name,
            `${name} sits at the workspace root, where pnpm would load it as a hook`,
            'delete it; the only accepted hook is the one named by "pnpmfile"',
        ));
    }
    // Lockfile importers are left out on purpose: only the reviewed `packages` globs make a member.
    const layout = attempt(found, 'the workspace packages', () => ({
        members: importerDirs(root, workspace, null, policy.submodules),
        // An unreadable lockfile is reported by the dependency pass; here it only widens the search.
        importers: importerDirs(root, workspace, attempt([], LOCKFILE, () => readLockfile(root)) ?? null, policy.submodules),
        foreign: foreignMembers(root, workspace, policy.submodules),
    })) ?? { members: [root], importers: [root], foreign: [] };
    const { members } = layout;
    const submodules = attempt(found, '.gitmodules', () => submodulePaths(root)) ?? [];
    for (const { path, kind } of layout.foreign) {
        found.push(violation(
            'foreign-member',
            path,
            `the "packages" globs of ${WORKSPACE_FILE} reach the ${kind} ${path}, which pnpm would install as part of this workspace`,
            kind === 'submodule'
                ? `declare it under "submodules" in ${OVERLAY_FILE}, or add "!${path}/**" to "packages" in ${WORKSPACE_FILE}`
                : `add "!${path}/**" to "packages" in ${WORKSPACE_FILE}`,
        ));
    }
    for (const path of policy.submodules) {
        const why = !submodules.includes(path) ? 'is not listed in .gitmodules'
            : isWithin(TOOL_DIR, join(root, path)) ? 'holds this tool, which is not a package of the project'
                : hasSubmodules(root, path) ? 'has submodules of its own, which are not inspected' : null;
        if (why !== null) {
            found.push(violation('submodule', path, `${path}, declared in ${OVERLAY_FILE}, ${why}`, `remove it from "submodules" in ${OVERLAY_FILE}`));
        }
    }
    for (const path of otherManifests(root, [...dirsBelow(start, root), ...layout.importers])) {
        found.push(violation(
            'manifest-format',
            path,
            `${path} is a manifest pnpm reads but that is not checked here`,
            `move its content to ${MANIFEST} and delete it`,
        ));
    }
    const project = projectDir(start, root);
    if (!members.includes(project)) {
        found.push(violation(
            'outside-workspace',
            posixPath(root, project),
            `${posixPath(root, project)} is not a package of this workspace: pnpm would treat it as a project of its own, without the hook`,
            `add it to "packages" in ${WORKSPACE_FILE}, or run from the workspace root`,
        ));
    }
    for (const path of strayFiles(root, [...dirsBelow(start, root), ...members])) {
        found.push(violation(
            path.endsWith(LOCKFILE) ? 'stray-lockfile' : 'stray-pnpmfile',
            path,
            `${path} sits below the workspace root, where pnpm would use it in place of the root one`,
            'delete it; one lockfile and one hook serve the whole workspace',
        ));
    }
    for (const { file, text } of attempt(found, 'the .npmrc files', () => npmrcFiles([root, start], env)) ?? []) {
        found.push(...checkNpmrc(policy, text, file.startsWith(`${root}${sep}`) ? posixPath(root, file) : file));
    }
    const effective = attempt(found, 'the effective pnpm configuration', () => effectiveConfig(bin, env, start));
    if (effective !== undefined) {
        found.push(...checkEffective(policy, effective, declared.hook));
        const registry = isRecord(effective) ? effective['registry'] : undefined;
        setup.registry = typeof registry === 'string' ? registry : null;
    }
    return setup;
}

// pnpm hashes the entry file only, line endings normalised.
function hookChecksum(): string {
    const text = readFileSync(HOOK_FILE, 'utf8').replaceAll('\r\n', '\n');
    return `sha256-${createHash('sha256').update(text).digest('base64')}`;
}

function checkChecksum(documents: unknown[]): Violation[] {
    const last = documents[documents.length - 1];
    const recorded = isRecord(last) ? last['pnpmfileChecksum'] : undefined;
    // An empty last document locks no package: nothing was resolved yet.
    if (last === null || recorded === hookChecksum()) {
        return [];
    }
    return [violation(
        'pnpmfile-checksum',
        LOCKFILE,
        recorded === undefined
            ? `${LOCKFILE} was not resolved through the hook`
            : `${LOCKFILE} was resolved through another version of the hook`,
        'run "install" without --frozen-lockfile so that every package goes through the current hook',
    )];
}

function checkDependencies(root: string, policy: Policy, index: MaliciousIndex, workspace: unknown, pass: Pass): Violation[] {
    const found: Violation[] = [];
    const settings = isRecord(workspace) ? workspace : {};
    const read = attempt(found, LOCKFILE, () => ({ documents: readLockfile(root) }));
    if (read === undefined) {
        return found;
    }
    const { documents } = read;
    const declared = new Map<string, Set<string>>();
    for (const dir of attempt(found, 'the workspace packages', () => importerDirs(root, workspace, documents, policy.submodules)) ?? []) {
        const importer = posixPath(root, dir);
        const raw = attempt(found, `package.json of ${importer}`, () => readManifest(dir));
        if (raw !== undefined) {
            const manifest = pass.removal?.importer === importer ? withoutDependencies(raw, pass.removal.names) : raw;
            declared.set(importer, declaredNames(manifest));
            found.push(...inspectManifest(policy, index, manifest, importer));
        }
    }
    if (documents !== null) {
        const context = { overrides: settings['overrides'], patchedDependencies: settings['patchedDependencies'] };
        found.push(...inspectLockfile(policy, index, documents, pass.rewrites ? { ...context, declared } : context));
        if (pass.needChecksum) {
            found.push(...checkChecksum(documents));
        }
    } else if (pass.needLockfile) {
        found.push(violation('lockfile-missing', LOCKFILE, `${LOCKFILE} is missing`, 'run "install" once and commit the lockfile'));
    }
    found.push(...inspectTargets(policy, index, pass.targets, pass.importer));
    return found;
}

// The list, or the violation that stands in its place: there is no verdict without it.
// `hook`: the hook only reads the cache, so a list that could not be stored is of no use to it.
async function malicious(root: string, policy: Policy, hook: boolean): Promise<MaliciousIndex | Violation> {
    const now = Date.now();
    const hint = 'check the network access to the list named by maliciousList.source in the policy';
    try {
        const list = await loadMalicious(policy, root, now);
        if (list.unsaved !== undefined && hook) {
            return violation('malicious-list', 'malicious package list', list.unsaved, 'make node_modules/.cache/secure-pnpm writable');
        }
        if (list.unsaved !== undefined) {
            info(list.unsaved);
        } else if (now - list.fetchedAt >= policy.maliciousList.refreshMinutes * MINUTE) {
            info('the malicious package list could not be refreshed, using the cached copy');
        }
        return list.index;
    } catch (error) {
        return violation('malicious-list', 'malicious package list', reason(error), hint);
    }
}

async function provenance(root: string, policy: Policy, registry: string | null): Promise<Violation[]> {
    try {
        const wanted = lockedPackages(readLockfile(root) ?? []).filter(({ name }) => Object.hasOwn(policy.provenance, name));
        const source = registry ?? policy.registries[0];
        if (wanted.length === 0 || source === undefined) {
            return [];
        }
        return await checkProvenance(policy, wanted, source);
    } catch (error) {
        return [unreadable('the provenance attestations', error)];
    }
}

function policyOf(root: string, found: Violation[]): Policy | null {
    try {
        return loadPolicy(root);
    } catch (error) {
        found.push(violation(
            'policy',
            OVERLAY_FILE,
            reason(error),
            `an overlay may only tighten the policy shipped with this tool; fix ${OVERLAY_FILE}`,
        ));
        return null;
    }
}

// Returns false when the entry could not be written. Without a usable policy the shipped retention applies.
function record(root: string | null, policy: Policy | null, entry: Entry, found: readonly Violation[]): boolean {
    if (root === null) {
        return true;
    }
    const outcome = found.length === 0 ? 'allowed' : 'refused';
    const rules = found.map(({ rule }) => rule);
    try {
        journal(root, { ...entry, outcome, rules }, Date.now(), (policy ?? basePolicy()).logRetentionDays);
        return true;
    } catch (error) {
        info(`the journal could not be written: ${reason(error)}`);
        return false;
    }
}

function refuse(root: string | null, policy: Policy | null, entry: Entry, found: readonly Violation[]): number {
    report(found);
    record(root, policy, entry, found);
    return 1;
}

function noWorkspace(dir: string): Violation {
    return violation(
        'no-workspace',
        dir,
        `no ${WORKSPACE_FILE} was found in ${dir} or above`,
        `create ${WORKSPACE_FILE} from the template shipped with this tool`,
    );
}

function escapingLink(command: string): Violation {
    return violation(
        'refused-link',
        command,
        `${command} leads outside the workspace, where the content of the package is under nobody's review`,
        'only link to a directory of this workspace',
    );
}

// Physical start directory and workspace root, or the violation that stops everything.
function locate(cwd: string, dir: string | null): { start: string; root: string } | Violation {
    let start: string;
    try {
        start = physicalDir(cwd, dir);
    } catch (error) {
        return violation('no-workspace', dir ?? cwd, `the directory could not be entered: ${reason(error)}`, 'check the -C/--dir value');
    }
    const root = findRoot(start);
    return root === null ? noWorkspace(start) : { start, root };
}

async function check(argv: string[], cwd: string, env: Env): Promise<number> {
    const entry: Entry = { command: CHECK, kind: CHECK, argc: argv.length };
    const place = locate(cwd, null);
    if (argv.length > 1 || 'rule' in place) {
        return refuse('rule' in place ? null : place.root, null, entry, [argv.length > 1
            ? violation('refused-argument', CHECK, '"check" takes no argument', 'run it from the project')
            : place as Violation]);
    }
    const { root, start } = place;
    const found: Violation[] = [];
    const policy = policyOf(root, found);
    if (policy === null) {
        return refuse(root, null, entry, found);
    }
    const setup = checkSetup(root, start, policy, env);
    found.push(...setup.found);
    const index = setup.workspace === undefined ? null : await malicious(root, policy, false);
    if (index === null || 'rule' in index) {
        return refuse(root, policy, entry, index === null ? found : [...found, index]);
    }
    found.push(...checkDependencies(root, policy, index, setup.workspace, { ...FULL, needLockfile: true, needChecksum: true }));
    found.push(...await provenance(root, policy, setup.registry));
    if (found.length > 0) {
        return refuse(root, policy, entry, found);
    }
    record(root, policy, entry, found);
    info('check passed');
    return 0;
}

async function run(argv: string[], cwd: string, base: Env): Promise<number> {
    const parsed = parseArgv(argv);
    if (!parsed.ok) {
        const here = locate(cwd, null);
        const entry: Entry = { command: 'refused', kind: 'refused', argc: argv.length };
        return refuse('rule' in here ? null : here.root, null, entry, parsed.violations);
    }
    const entry: Entry = { command: parsed.command, kind: parsed.kind, argc: argv.length };
    const place = locate(cwd, parsed.dir);
    if ('rule' in place) {
        return refuse(null, null, entry, [place]);
    }
    const { root, start } = place;
    const found: Violation[] = [];
    const policy = policyOf(root, found);
    if (policy === null) {
        return refuse(root, null, entry, found);
    }
    // The hook judges packages for this root, whatever directory pnpm runs it from.
    const env = { ...base, [ROOT_VARIABLE]: root };
    const setup = checkSetup(root, start, policy, env);
    if (setup.bin === null || setup.found.length > 0) {
        return refuse(root, policy, entry, setup.found);
    }
    // With a selection, pnpm resolves them from the directories it selects.
    const bases = parsed.selects ? [start, ...importerDirs(root, setup.workspace, null, policy.submodules)] : [start];
    if (parsed.links.some((target) => bases.some((base) => leavesRoot(root, base, target)))) {
        return refuse(root, policy, entry, [escapingLink(parsed.command)]);
    }
    let index: MaliciousIndex | null = null;
    if (parsed.kind !== 'read') {
        const list = await malicious(root, policy, true);
        if ('rule' in list) {
            return refuse(root, policy, entry, [list]);
        }
        index = list;
        const importer = posixPath(root, projectDir(start, root));
        const removes = parsed.command === 'remove';
        found.push(...checkDependencies(root, policy, index, setup.workspace, {
            targets: removes ? [] : parsed.targets,
            importer,
            needLockfile: parsed.frozen,
            needChecksum: parsed.frozen,
            rewrites: !parsed.frozen && RESOLVING.includes(parsed.command),
            // What `remove` names is on its way out of that one manifest.
            removal: removes && !parsed.selects ? { importer, names: parsed.targets } : null,
        }));
        if (found.length > 0) {
            return refuse(root, policy, entry, found);
        }
    }
    // A command that can install or run code leaves a trace, or does not run.
    if (!record(root, policy, entry, []) && parsed.kind !== 'read') {
        return refuse(root, policy, entry, [violation(
            'journal',
            'audit.log',
            'the audit journal could not be written, so the command would leave no trace',
            'make node_modules/.cache/secure-pnpm/audit.log a writable regular file',
        )]);
    }
    // -C/--dir was taken out of the arguments: pnpm starts in the very directory that was checked.
    // A script that calls pnpm finds the shim, hence this guard, before the binary.
    const shimmed = { ...env, PATH: [SHIM_DIR, base['PATH'] ?? ''].join(delimiter) };
    const code = await spawnPnpm(setup.bin, [PIN_FLAG, ...parsed.argv], shimmed, start);
    if (code !== 0 || parsed.kind !== 'install' || index === null) {
        return code;
    }
    // pnpm may have rewritten the lockfile, the manifests and the workspace file: judge the result.
    const workspace = attempt(found, WORKSPACE_FILE, () => readWorkspace(root));
    if (workspace !== undefined) {
        const declared = expectedHook(root, workspace, HOOK_FILE);
        found.push(...checkWorkspace(policy, workspace, declared.hook), ...declared.found);
        found.push(...checkDependencies(root, policy, index, workspace, FULL));
    }
    if (found.length > 0) {
        fail('pnpm finished, but what it left behind violates the policy');
        return refuse(root, policy, entry, found);
    }
    return 0;
}

async function main(argv: string[]): Promise<number> {
    if (!isNodeSupported(process.versions.node)) {
        fail(`Node.js ${NODE_FLOOR.join('.')} or later is required, found ${process.versions.node}`);
        return 1;
    }
    if (argv.length === 1 && (argv[0] === '--version' || argv[0] === '-v')) {
        process.stdout.write(`secure-pnpm ${ownVersion()}\n`);
        return 0;
    }
    const purged = purgeEnv(process.env);
    // For the requests made here. The launcher does it as well: Node.js reads some of these only when it starts.
    for (const name of purged.removed) {
        delete process.env[name];
    }
    const nested = purged.removed.includes(ROOT_VARIABLE);
    const ignored = purged.removed.filter((name) => !nested || !SCRIPT_VARIABLES.includes(name));
    if (ignored.length > 0) {
        info(`ignoring settings from the environment: ${ignored.join(', ')}`);
    }
    // pnpm runs the hook with the first `node` on PATH: make it this one.
    const path = [dirname(process.execPath), purged.env['PATH'] ?? ''].filter((part) => part !== '').join(delimiter);
    const env = { ...purged.env, PATH: path };
    return argv[0] === CHECK ? check(argv, process.cwd(), env) : run(argv, process.cwd(), env);
}

try {
    process.exit(await main(process.argv.slice(2)));
} catch (error) {
    fail(reason(error));
    process.exit(1);
}
