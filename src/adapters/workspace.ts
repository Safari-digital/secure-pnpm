import { lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

import type { Hook } from '../core/config.ts';
import { importerPaths } from '../core/lockfile.ts';
import type { Violation } from '../core/types.ts';
import { LOCKFILE, MANIFEST, OTHER_MANIFESTS, WORKSPACE_FILE, isRecord, linkEscapes, violation } from '../core/util.ts';
import { parseYaml } from '../core/yaml.ts';
import { readOptional } from './files.ts';

const GITMODULES = '.gitmodules';
const PNPMFILES = ['.pnpmfile.cjs', '.pnpmfile.mjs', '.pnpmfile.js'];
const SKIPPED_DIRS = ['node_modules', '.git'];
// The forms git itself writes in .gitmodules. Git accepts more (comments after a value, escapes, quotes inside it...).
const SECTION = /^\[([A-Za-z0-9-]+)(?: "[^"\\]*")?\]$/;
const SETTING = /^([A-Za-z][A-Za-z0-9-]*)\s*=\s*(?:"([^"\\]*)"|([^"\\#;]*))$/;
// Literal names, `*`, `?` and `**` only: pnpm gives a meaning to other characters, such as `$` or `<a:1,2>`.
const GLOB_SEGMENT = /^[A-Za-z0-9_@.*?-]+$/;
// What a byte that is not valid UTF-8 is read as.
const UNDECODABLE = '\uFFFD';

// One matcher per path segment; null stands for `**`.
type Glob = readonly (RegExp | null)[];
type Globs = { include: Glob[]; exclude: Glob[] };
// For each glob, the positions reached after the segments of a path.
type Trail = { include: number[][]; exclude: number[][] };
// `link`: the first linked directory on the way there.
type Member = { path: string; link: string | null };

function isFile(path: string): boolean {
    try {
        return statSync(path).isFile();
    } catch {
        return false;
    }
}

function isDirectory(path: string): boolean {
    try {
        return statSync(path).isDirectory();
    } catch {
        return false;
    }
}

function exists(path: string): boolean {
    try {
        lstatSync(path);
        return true;
    } catch {
        return false;
    }
}

// True when `target`, resolved from `dir`, leads or may lead outside `root` (a physical path): as written, or
// through symbolic links.
export function leavesRoot(root: string, dir: string, target: string): boolean {
    if (linkEscapes(relative(root, dir).split(sep).join('/'), target)) {
        return true;
    }
    for (let path = `${dir}${sep}${target}`; ; path = dirname(path)) {
        try {
            const real = realpathSync.native(path);
            return real !== root && !real.startsWith(`${root}${sep}`);
        } catch {
            // A link to nowhere may come to life anywhere; otherwise the nearest existing ancestor decides.
            if (exists(path) || dirname(path) === path) {
                return true;
            }
        }
    }
}

// The directory pnpm ends up in after `cd <dir>`: `..` and symbolic links are resolved by the file system,
// never textually (`link/..` is the parent of the link target).
export function physicalDir(cwd: string, dir: string | null): string {
    const path = dir === null ? cwd : isAbsolute(dir) ? dir : `${cwd}${sep}${dir}`;
    return realpathSync.native(path);
}

function hasManifest(dir: string): boolean {
    return [MANIFEST, ...OTHER_MANIFESTS].some((name) => isFile(join(dir, name)));
}

// Nearest ancestor (or self) that `accepts`, not going above `stop`.
function nearest(start: string, accepts: (dir: string) => boolean, stop: string | null): string | null {
    let dir = resolve(start);
    for (;;) {
        if (accepts(dir)) {
            return dir;
        }
        const parent = dirname(dir);
        if (parent === dir || dir === stop) {
            return null;
        }
        dir = parent;
    }
}

export function findRoot(start: string): string | null {
    return nearest(start, (dir) => isFile(join(dir, WORKSPACE_FILE)), null);
}

// The project pnpm works on from `start`: the nearest directory with a manifest, the root at most.
export function projectDir(start: string, root: string): string {
    return nearest(start, hasManifest, root) ?? root;
}

// Directories from `start` up to the root, the root excluded.
export function dirsBelow(start: string, root: string): string[] {
    const dirs: string[] = [];
    for (let dir = resolve(start); dir !== root && dir.startsWith(`${root}${sep}`); dir = dirname(dir)) {
        dirs.push(dir);
    }
    return dirs;
}

export function readWorkspace(root: string): unknown {
    const documents = parseYaml(readFileSync(join(root, WORKSPACE_FILE), 'utf8'));
    if (documents.length !== 1) {
        throw new Error(`${WORKSPACE_FILE} must hold exactly one YAML document, found ${documents.length}`);
    }
    return documents[0];
}

export function readLockfile(root: string): unknown[] | null {
    const text = readOptional(join(root, LOCKFILE));
    return text === null ? null : parseYaml(text);
}

export function readManifest(dir: string): unknown {
    return JSON.parse(readFileSync(join(dir, MANIFEST), 'utf8'));
}

// Relative POSIX path without `.` / `..` segments, or null.
function relativePath(raw: string): string | null {
    const parts = raw.replaceAll('\\', '/').split('/').filter((part) => part !== '' && part !== '.');
    if (raw.startsWith('/') || /^[A-Za-z]:/.test(raw) || parts.length === 0 || parts.includes('..')) {
        return null;
    }
    return parts.join('/');
}

// Throws on a line it does not understand, so that no submodule goes unseen.
export function submodulePaths(root: string): string[] {
    const text = readOptional(join(root, GITMODULES));
    if (text === null) {
        return [];
    }
    const found = new Set<string>();
    let inside = false;
    for (const raw of text.split(/\r?\n/)) {
        const line = raw.trim();
        if (line === '' || line.startsWith('#') || line.startsWith(';')) {
            continue;
        }
        const section = SECTION.exec(line);
        const setting = SETTING.exec(line);
        if (section !== null) {
            inside = section[1]?.toLowerCase() === 'submodule';
            continue;
        }
        if (setting === null) {
            throw new Error(`${GITMODULES}: unsupported line "${line}"`);
        }
        const path = inside && setting[1]?.toLowerCase() === 'path' ? relativePath((setting[2] ?? setting[3] ?? '').trim()) : null;
        if (path !== null) {
            found.add(path);
        }
    }
    return [...found].sort();
}

function segmentMatcher(segment: string): RegExp | null {
    if (segment === '**') {
        return null;
    }
    const body = segment
        .replace(/[.$^+]/g, '\\$&')
        .replaceAll('*', '[^/]*')
        .replaceAll('?', '[^/]');
    // A wildcard does not match a leading dot.
    return new RegExp(`^${/^[*?]/.test(segment) ? '(?!\\.)' : ''}${body}$`, 's');
}

function compileGlobs(patterns: unknown): Globs {
    const globs: Globs = { include: [], exclude: [] };
    if (patterns === undefined || patterns === null) {
        return globs;
    }
    if (!Array.isArray(patterns)) {
        throw new Error(`${WORKSPACE_FILE}: packages must be a list of globs`);
    }
    for (const pattern of patterns) {
        if (typeof pattern !== 'string') {
            throw new Error(`${WORKSPACE_FILE}: packages must be a list of globs`);
        }
        const negated = pattern.startsWith('!');
        const segments = (negated ? pattern.slice(1) : pattern).split('/').filter((part) => part !== '' && part !== '.');
        const bad = segments.length === 0 || segments.some((part) => part === '..' || !GLOB_SEGMENT.test(part)
            || (part.includes('**') && part !== '**'));
        if (bad || pattern.startsWith('/') || pattern.startsWith('!/')) {
            throw new Error(`${WORKSPACE_FILE}: unsupported packages glob "${pattern}"`);
        }
        (negated ? globs.exclude : globs.include).push(segments.map(segmentMatcher));
    }
    return globs;
}

function isUnder(path: string, parents: readonly string[]): boolean {
    return parents.some((parent) => path === parent || path.startsWith(`${parent}/`));
}

function isSkipped(path: string, submodules: readonly string[]): boolean {
    return isUnder(path, submodules) || path.split('/').some((part) => SKIPPED_DIRS.includes(part));
}

// `**` may match no segment at all.
function settle(glob: Glob, positions: number[]): number[] {
    const reached = new Set(positions);
    for (const at of reached) {
        if (glob[at] === null) {
            reached.add(at + 1);
        }
    }
    return [...reached].sort((a, b) => a - b);
}

function setOff(globs: Globs): Trail {
    const begin = (glob: Glob): number[] => settle(glob, [0]);
    return { include: globs.include.map(begin), exclude: globs.exclude.map(begin) };
}

function advance(globs: Globs, trail: Trail, name: string): Trail {
    const step = (positions: number[], glob: Glob): number[] => settle(glob, positions.flatMap((at) => {
        const part = glob[at];
        // A wildcard does not match a leading dot.
        return part === null ? (name.startsWith('.') ? [] : [at]) : part?.test(name) ? [at + 1] : [];
    }));
    return {
        include: globs.include.map((glob, at) => step(trail.include[at] ?? [], glob)),
        exclude: globs.exclude.map((glob, at) => step(trail.exclude[at] ?? [], glob)),
    };
}

function accepts(globs: Globs, trail: Trail): boolean {
    const ends = (set: Glob[], at: number[][]): boolean => set.some((glob, index) => at[index]?.includes(glob.length));
    return ends(globs.include, trail.include) && !ends(globs.exclude, trail.exclude);
}

// Whether a path further down may match, at any depth when `deep`.
function leadsOn(globs: Globs, trail: Trail, deep: boolean): boolean {
    return globs.include.some((glob, index) => trail.include[index]?.some((at) => (
        deep ? glob.slice(at).includes(null) : at < glob.length)));
}

// Whether an exclusion that ends with `**` covers everything further down.
function isCutOff(globs: Globs, trail: Trail): boolean {
    return globs.exclude.some((glob, index) => glob.at(-1) === null && trail.exclude[index]?.includes(glob.length));
}

function matches(globs: Globs, path: string): boolean {
    return accepts(globs, path.split('/').reduce((trail, name) => advance(globs, trail, name), setOff(globs)));
}

function linkTarget(path: string): string | null {
    return isDirectory(path) ? realpathSync.native(path) : null;
}

// Directories with a manifest that the globs match. With `follow`, linked ones are entered too.
function walk(root: string, globs: Globs, submodules: readonly string[], follow: boolean): Member[] {
    const members: Member[] = [];
    const seen = new Set<string>();
    const top = realpathSync.native(root);
    // `real` is the physical directory behind `path`: however many links lead there, it is entered once for what
    // is left to match, so that a cycle ends by itself.
    const enter = (real: string, path: string, trail: Trail, link: string | null): void => {
        const key = JSON.stringify([real, trail, link]);
        if (seen.has(key)) {
            return;
        }
        seen.add(key);
        for (const entry of readdirSync(real, { withFileTypes: true })) {
            const below = path === '' ? entry.name : `${path}/${entry.name}`;
            const linked = entry.isSymbolicLink();
            if (!(linked ? follow : entry.isDirectory()) || isSkipped(below, submodules)) {
                continue;
            }
            const next = advance(globs, trail, entry.name);
            const onward = leadsOn(globs, next, false);
            if (entry.name.includes(UNDECODABLE) && (accepts(globs, next) || onward)) {
                throw new Error(`${below}: directory name is not valid UTF-8`);
            }
            const target = !accepts(globs, next) && !onward ? null : linked ? linkTarget(join(real, entry.name)) : join(real, entry.name);
            if (target === null || (linked && isCutOff(globs, next))) {
                continue;
            }
            const member = { path: below, link: link ?? (linked ? below : null) };
            // Above the workspace lies a whole file system, which is not walked: the link itself is the finding.
            const climbs = linked && target !== top && isUnder(top, [target.replace(/\/$/, '')]) && leadsOn(globs, next, true);
            if (climbs || (accepts(globs, next) && hasManifest(target))) {
                members.push(member);
            }
            if (onward && !climbs) {
                enter(target, below, next, member.link);
            }
        }
    };
    enter(top, '', setOff(globs), null);
    return members;
}

function packageGlobs(workspace: unknown): Globs {
    return compileGlobs(isRecord(workspace) && Object.hasOwn(workspace, 'packages') ? workspace['packages'] : undefined);
}

// Absolute directories, the root first. Lockfile importers are included so that their manifests get inspected too.
// `accepted`: submodules the project declares, whose packages are members like any other.
export function importerDirs(
    root: string, workspace: unknown, lockDocs: unknown[] | null, accepted: readonly string[] = [],
): string[] {
    const base = resolve(root);
    const globs = packageGlobs(workspace);
    const submodules = submodulePaths(base).filter((path) => !accepted.includes(path));
    const found = new Set<string>();
    if (globs.include.length > 0) {
        walk(base, globs, submodules, false).forEach(({ path }) => found.add(path));
    }
    for (const importer of lockDocs === null ? [] : importerPaths(lockDocs)) {
        const path = relativePath(importer);
        if (importer !== '.' && path !== null && !isSkipped(path, submodules) && hasManifest(join(base, path))) {
            found.add(path);
        }
    }
    return [base, ...[...found].sort().map((path) => join(base, path))];
}

// Undeclared submodules and linked directories that the `packages` globs reach: pnpm makes members of them, while
// `importerDirs` leaves them out.
export function foreignMembers(
    root: string, workspace: unknown, accepted: readonly string[] = [],
): { path: string; kind: 'submodule' | 'linked directory' }[] {
    const base = resolve(root);
    const globs = packageGlobs(workspace);
    if (globs.include.length === 0) {
        return [];
    }
    const submodules = submodulePaths(base).filter((path) => !accepted.includes(path));
    const reached = walk(base, globs, [], true);
    const links = reached.flatMap(({ link }) => (link === null || isUnder(link, submodules) ? [] : [link]));
    return [
        ...submodules
            .filter((path) => matches(globs, path) || reached.some((member) => isUnder(member.path, [path])))
            .map((path) => ({ path, kind: 'submodule' as const })),
        ...[...new Set(links)].sort().map((path) => ({ path, kind: 'linked directory' as const })),
    ];
}

// Manifests pnpm reads in place of package.json, as workspace-relative paths.
export function otherManifests(root: string, dirs: readonly string[]): string[] {
    return filesIn(root, dirs, OTHER_MANIFESTS);
}

// A submodule of a submodule escapes the .gitmodules of the project.
export function hasSubmodules(root: string, path: string): boolean {
    return exists(join(root, path, GITMODULES));
}

export function strayPnpmfiles(root: string): string[] {
    return PNPMFILES.filter((name) => exists(join(root, name)));
}

function filesIn(root: string, dirs: readonly string[], names: readonly string[]): string[] {
    return [...new Set(dirs)].flatMap((dir) => names
        .filter((name) => exists(join(dir, name)))
        .map((name) => relative(root, join(dir, name)).split(sep).join('/')));
}

// Hook files and lockfiles in directories below the root, where pnpm would use them in place of the root ones.
export function strayFiles(root: string, dirs: readonly string[]): string[] {
    return filesIn(root, dirs.filter((dir) => dir !== root), [...PNPMFILES, LOCKFILE]);
}

// The .npmrc and auth.ini files pnpm reads registry, credential and transport settings from, when it runs in
// one of `dirs`.
export function npmrcFiles(dirs: readonly string[], env: Record<string, string>): { file: string; text: string }[] {
    const home = env['HOME'] ?? '';
    const config = env['XDG_CONFIG_HOME'] ?? '';
    const candidates = [...new Set(dirs)].map((dir) => join(dir, '.npmrc'));
    if (home !== '') {
        candidates.push(join(home, '.npmrc'));
    }
    if (config !== '') {
        candidates.push(join(config, 'pnpm', 'auth.ini'));
    } else if (home !== '') {
        candidates.push(join(home, '.config', 'pnpm', 'auth.ini'), join(home, 'Library', 'Preferences', 'pnpm', 'auth.ini'));
    }
    return candidates.flatMap((file) => {
        const text = readOptional(file);
        return text === null ? [] : [{ file, text }];
    });
}

// The declared pnpmfile is accepted under any spelling that leads to `hookFile`, the entry file of the running tool.
export function expectedHook(root: string, workspace: unknown, hookFile: string): { hook: Hook; found: Violation[] } {
    const expected = relative(root, hookFile).split(sep).join('/');
    const raw = isRecord(workspace) ? workspace['pnpmfile'] : undefined;
    const declared: unknown = Array.isArray(raw) && raw.length === 1 ? raw[0] : raw;
    if (typeof declared !== 'string') {
        return { hook: { expected }, found: [] };
    }
    const target = resolve(root, declared);
    try {
        if (realpathSync(target) === realpathSync(hookFile)) {
            return { hook: { expected: declared }, found: [] };
        }
    } catch {
        // Reported below.
    }
    return {
        hook: { expected },
        found: [violation(
            'pnpmfile',
            declared,
            exists(target)
                ? `pnpmfile "${declared}" is not the hook of the secure-pnpm that is running`
                : `pnpmfile "${declared}" does not exist`,
            `set "pnpmfile: ${expected}" in ${WORKSPACE_FILE}`,
        )],
    };
}
