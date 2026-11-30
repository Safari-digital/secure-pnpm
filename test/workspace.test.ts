import assert from 'node:assert/strict';
import { copyFileSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { after, test } from 'node:test';

import {
    dirsBelow, expectedHook, findRoot, foreignMembers, importerDirs, leavesRoot, npmrcFiles, otherManifests, physicalDir,
    projectDir, readLockfile, readManifest, readWorkspace, strayFiles, strayPnpmfiles, submodulePaths,
} from '../src/adapters/workspace.ts';
import { YamlError } from '../src/core/yaml.ts';

const FIXTURES = join(import.meta.dirname, 'fixtures');
const TEMP: string[] = [];

after(() => {
    for (const dir of TEMP) {
        rmSync(dir, { recursive: true, force: true });
    }
});

// Creates a temporary project from a `relative path -> content` map.
function project(files: Record<string, string>): string {
    const root = mkdtempSync(join(tmpdir(), 'workspace-test-'));
    TEMP.push(root);
    for (const [path, content] of Object.entries(files)) {
        mkdirSync(dirname(join(root, path)), { recursive: true });
        writeFileSync(join(root, path), content);
    }
    return root;
}

function pkg(name: string): string {
    return JSON.stringify({ name, version: '1.0.0' });
}

function dirs(root: string, packages: unknown, lockDocs: unknown[] | null = null): string[] {
    const workspace = packages === undefined ? {} : { packages };
    return importerDirs(root, workspace, lockDocs).map((dir) => relative(root, dir).replaceAll('\\', '/') || '.');
}

const TREE: Record<string, string> = {
    'pnpm-workspace.yaml': 'packages:\n  - "packages/*"\n',
    'package.json': pkg('root'),
    'packages/a/package.json': pkg('a'),
    'packages/b/package.json': pkg('b'),
    'packages/b/nested/package.json': pkg('b-nested'),
    'packages/no-manifest/readme.txt': '',
    'packages/.hidden/package.json': pkg('hidden'),
    'packages/a/node_modules/dep/package.json': pkg('dep'),
    'apps/web/package.json': pkg('web'),
    'apps/group/api/package.json': pkg('api'),
    'apps/group/api/node_modules/x/package.json': pkg('x'),
    'apps/package.json': pkg('apps'),
    'tools/guard/package.json': pkg('guard'),
    'tools/other/package.json': pkg('other'),
    'node_modules/top/package.json': pkg('top'),
    '.git/modules/package.json': pkg('git'),
};

test('SNPM-13 findRoot returns the nearest ancestor holding pnpm-workspace.yaml', () => {
    const root = project({
        ...TREE,
        'packages/a/src/deep/file.ts': '',
        'vendor/inner/pnpm-workspace.yaml': 'packages: []\n',
        'vendor/inner/lib/x.ts': '',
    });
    assert.equal(findRoot(root), root);
    assert.equal(findRoot(join(root, 'packages/a/src/deep')), root);
    assert.equal(findRoot(join(root, 'packages', 'a', '..', 'b')), root);
    assert.equal(findRoot(join(root, 'vendor/inner/lib')), join(root, 'vendor/inner'));
    // A path that does not exist yet still resolves through its ancestors.
    assert.equal(findRoot(join(root, 'packages/missing/dir')), root);
});

test('SNPM-13 findRoot returns null without a workspace file, and ignores a directory of that name', () => {
    const bare = project({ 'sub/dir/file.txt': '' });
    mkdirSync(join(bare, 'sub', 'pnpm-workspace.yaml'));
    // Only meaningful when no ancestor of the temporary directory is itself a workspace.
    if (findRoot(tmpdir()) === null) {
        assert.equal(findRoot(join(bare, 'sub/dir')), null);
    }
    assert.notEqual(findRoot(join(bare, 'sub/dir')), join(bare, 'sub'));
});

test('SNPM-13 importerDirs matches `packages/*` one level deep', () => {
    const root = project(TREE);
    assert.deepEqual(dirs(root, ['packages/*']), ['.', 'packages/a', 'packages/b']);
    assert.deepEqual(dirs(root, ['./packages/*/']), ['.', 'packages/a', 'packages/b']);
});

test('SNPM-13 importerDirs matches `apps/**` at any depth, never inside node_modules', () => {
    const root = project(TREE);
    assert.deepEqual(dirs(root, ['apps/**']), ['.', 'apps', 'apps/group/api', 'apps/web']);
    assert.deepEqual(dirs(root, ['**']), [
        '.', 'apps', 'apps/group/api', 'apps/web', 'packages/a', 'packages/b', 'packages/b/nested', 'tools/guard', 'tools/other',
    ]);
});

test('SNPM-13 importerDirs honours negations and partial wildcards', () => {
    const root = project(TREE);
    assert.deepEqual(dirs(root, ['packages/*', '!packages/b']), ['.', 'packages/a']);
    assert.deepEqual(dirs(root, ['apps/**', '!apps/group/**', '!apps']), ['.', 'apps/web']);
    assert.deepEqual(dirs(root, ['!packages/a', 'packages/*']), ['.', 'packages/b']);
    assert.deepEqual(dirs(root, ['tools/g*']), ['.', 'tools/guard']);
    assert.deepEqual(dirs(root, ['tools/oth?r', 'packages/a']), ['.', 'packages/a', 'tools/other']);
    assert.deepEqual(dirs(root, ['packages/.hidden']), ['.', 'packages/.hidden']);
});

test('SNPM-13 importerDirs excludes submodule paths', () => {
    const root = project({
        ...TREE,
        '.gitmodules': [
            '[submodule "guard"]',
            '\tpath = tools/guard',
            '\turl = https://git.example.com/acme/guard.git',
            '[submodule "vendored apps"]',
            '    path = "apps/group"',
            '    url = https://git.example.com/acme/group.git',
            '',
        ].join('\n'),
    });
    assert.deepEqual(submodulePaths(root), ['apps/group', 'tools/guard']);
    assert.deepEqual(dirs(root, ['tools/*', 'apps/**']), ['.', 'apps', 'apps/web', 'tools/other']);
    assert.deepEqual(dirs(root, ['**']), ['.', 'apps', 'apps/web', 'packages/a', 'packages/b', 'packages/b/nested', 'tools/other']);
    // A lockfile cannot bring a submodule back in.
    const lockDocs = [{ importers: { '.': {}, 'tools/guard': {}, 'apps/group/api': {}, 'tools/other': {} } }];
    assert.deepEqual(dirs(root, ['packages/a'], lockDocs), ['.', 'packages/a', 'tools/other']);
});

test('SNPM-13 submodulePaths reads .gitmodules and drops unusable paths', () => {
    assert.deepEqual(submodulePaths(project({ 'package.json': pkg('x') })), []);
    const root = project({
        '.gitmodules': [
            '# comment',
            '[core]',
            '  path = not/a/submodule',
            '[submodule "a"]',
            '  PATH=./libs/a/',
            '  url = ../a.git',
            '[submodule "b"]',
            'path = libs/b',
            '[submodule "c"]',
            'path = ../outside',
            '[submodule "d"]',
            'path = /abs',
            '[submodule "e"]',
            'path = libs/a',
        ].join('\r\n'),
    });
    assert.deepEqual(submodulePaths(root), ['libs/a', 'libs/b']);
});

test('SNPM-13 submodulePaths refuses what it does not read the way git does', () => {
    for (const line of [
        'path = vendor/x # c', 'path = vendor/x ; c', '[submodule "x"] path = vendor/x', '[submodule "x"] # c', 'path = "vendor"/x',
        'path = vendor\\x', 'path', '[submodule.x]', '[submodule "a\\"b"]', 'path = "a', '[submodule',
    ]) {
        const root = project({ '.gitmodules': ['[submodule "x"]', line, ''].join('\n') });
        assert.throws(() => submodulePaths(root), /\.gitmodules: unsupported line/, line);
    }
});

test('SNPM-13 importerDirs returns only the root without package globs', () => {
    const root = project(TREE);
    assert.deepEqual(dirs(root, undefined), ['.']);
    assert.deepEqual(dirs(root, []), ['.']);
    assert.deepEqual(importerDirs(root, null, null), [root]);
    assert.deepEqual(dirs(root, ['!packages/a']), ['.']);
});

test('SNPM-13 importerDirs adds lockfile importers that exist, never outside paths or node_modules', () => {
    const root = project(TREE);
    const lockDocs = [{ importers: { '.': {}, 'tools/guard': {}, 'gone/away': {}, '../outside': {}, 'node_modules/top': {}, '/abs': {} } }];
    assert.deepEqual(dirs(root, ['packages/a'], lockDocs), ['.', 'packages/a', 'tools/guard']);
});

test('SNPM-13 importerDirs does not follow symbolic links', () => {
    const root = project(TREE);
    symlinkSync(join(root, 'tools'), join(root, 'packages', 'linked'), 'dir');
    assert.deepEqual(dirs(root, ['packages/*']), ['.', 'packages/a', 'packages/b']);
    assert.deepEqual(dirs(root, ['packages/**']), ['.', 'packages/a', 'packages/b', 'packages/b/nested']);
});

test('SNPM-13 importerDirs refuses globs it does not understand', () => {
    const root = project(TREE);
    for (const packages of ['packages/*', ['packages/{a,b}'], ['packages/[ab]'], ['../other/*'], ['/abs/*'], ['packages/**x'], [3], ['!'], ['packages/!(a)']]) {
        assert.throws(() => dirs(root, packages), /packages/, JSON.stringify(packages));
    }
});

test('SNPM-13 importerDirs works on the committed workspace fixture', () => {
    const root = join(FIXTURES, 'workspace');
    assert.deepEqual(dirs(root, (readWorkspace(root) as { packages: unknown }).packages, readLockfile(root)), ['.', 'packages/a', 'packages/b']);
});

test('SNPM-10 strayPnpmfiles reports pnpmfiles at the root only', () => {
    assert.deepEqual(strayPnpmfiles(project(TREE)), []);
    const root = project({ ...TREE, '.pnpmfile.cjs': '', '.pnpmfile.mjs': '', 'packages/a/.pnpmfile.cjs': '', 'pnpmfile.cjs': '' });
    assert.deepEqual(strayPnpmfiles(root), ['.pnpmfile.cjs', '.pnpmfile.mjs']);
    assert.deepEqual(strayPnpmfiles(join(FIXTURES, 'pnpmfile')), ['.pnpmfile.cjs']);
    // A dangling link still counts: something put it there.
    const linked = project(TREE);
    symlinkSync(join(linked, 'missing.js'), join(linked, '.pnpmfile.js'));
    assert.deepEqual(strayPnpmfiles(linked), ['.pnpmfile.js']);
});

test('SNPM-11 readLockfile returns null when the lockfile is absent', () => {
    assert.equal(readLockfile(project(TREE)), null);
});

test('SNPM-11 readLockfile returns every document and fails closed on unsupported syntax', () => {
    assert.equal(readLockfile(join(FIXTURES, 'small'))?.length, 1);
    assert.equal(readLockfile(join(FIXTURES, 'env-document'))?.length, 2);
    assert.throws(() => readLockfile(join(FIXTURES, 'format-v13')), YamlError);
    const root = project({ ...TREE, 'pnpm-lock.yaml': '' });
    assert.deepEqual(readLockfile(root), []);
});

test('SNPM-5 readWorkspace refuses a pnpm-workspace.yaml with two documents', () => {
    const root = project({ 'pnpm-workspace.yaml': 'minimumReleaseAge: 10080\n---\ntrustLockfile: true\n' });
    assert.throws(() => readWorkspace(root), /exactly one YAML document, found 2/);
    assert.throws(() => readWorkspace(project({ 'pnpm-workspace.yaml': '# nothing\n' })), /exactly one YAML document, found 0/);
    assert.throws(() => readWorkspace(project({ 'pnpm-workspace.yaml': 'a: &x 1\n' })), YamlError);
    assert.throws(() => readWorkspace(project({ 'package.json': '{}' })), /ENOENT/);
});

test('SNPM-5 readWorkspace returns the single document', () => {
    assert.deepEqual(readWorkspace(join(FIXTURES, 'workspace')), { packages: ['packages/*'] });
    const root = project({ 'pnpm-workspace.yaml': '---\npackages:\n  - apps/**\n  - "!apps/x"\n' });
    assert.deepEqual(readWorkspace(root), { packages: ['apps/**', '!apps/x'] });
});

test('SNPM-12 readManifest parses package.json and fails on a missing or broken one', () => {
    const root = project({ ...TREE, 'broken/package.json': '{' });
    assert.deepEqual(readManifest(join(root, 'packages/a')), { name: 'a', version: '1.0.0' });
    assert.throws(() => readManifest(join(root, 'broken')), SyntaxError);
    assert.throws(() => readManifest(join(root, 'packages/no-manifest')), /ENOENT/);
});

test('SNPM-13 physicalDir resolves .. and symbolic links the way a chdir does, never textually', () => {
    const base = realpathSync(project({ 'guarded/pnpm-workspace.yaml': '', 'evil/pnpm-workspace.yaml': '', 'evil/deep/package.json': pkg('deep') }));
    symlinkSync('../evil/deep', join(base, 'guarded', 'link'));
    const guarded = join(base, 'guarded');
    assert.equal(physicalDir(guarded, null), guarded);
    assert.equal(physicalDir(guarded, 'link'), join(base, 'evil', 'deep'));
    // Textually `link/..` is the guarded project; on disk it is the parent of the link target.
    assert.equal(physicalDir(guarded, 'link/..'), join(base, 'evil'));
    assert.equal(findRoot(physicalDir(guarded, 'link/..')), join(base, 'evil'));
    assert.equal(findRoot(physicalDir(guarded, 'link')), join(base, 'evil'));
    assert.equal(physicalDir(guarded, join(base, 'evil')), join(base, 'evil'));
    assert.throws(() => physicalDir(guarded, 'missing'));
    // Reached through a link, the root is still reported by its physical path.
    symlinkSync(guarded, join(base, 'alias'));
    assert.equal(findRoot(physicalDir(join(base, 'alias'), null)), guarded);
});

test('SNPM-13 projectDir is the nearest directory with a manifest, the root at most', () => {
    const root = project({
        'pnpm-workspace.yaml': '',
        'package.json': pkg('root'),
        'packages/a/package.json': pkg('a'),
        'packages/a/src/deep/x.ts': '',
        'sub/package.json': pkg('sub'),
        'docs/readme.md': '',
    });
    assert.equal(projectDir(root, root), root);
    assert.equal(projectDir(join(root, 'docs'), root), root);
    assert.equal(projectDir(join(root, 'packages/a/src/deep'), root), join(root, 'packages/a'));
    assert.equal(projectDir(join(root, 'sub'), root), join(root, 'sub'));
    // A directory that is not matched by `packages` is not a member, whatever it holds.
    const members = importerDirs(root, { packages: ['packages/*'] }, null);
    assert.ok(members.includes(projectDir(join(root, 'packages/a/src'), root)));
    assert.ok(!members.includes(projectDir(join(root, 'sub'), root)));
    assert.deepEqual(dirsBelow(join(root, 'packages/a/src'), root), [join(root, 'packages/a/src'), join(root, 'packages/a'), join(root, 'packages')]);
    assert.deepEqual(dirsBelow(root, root), []);
});

test('SNPM-5 strayFiles finds hook files and lockfiles below the root', () => {
    const root = project({
        'pnpm-workspace.yaml': '',
        'pnpm-lock.yaml': '',
        'packages/a/pnpm-lock.yaml': '',
        'packages/a/src/.pnpmfile.cjs': '',
        'packages/.pnpmfile.mjs': '',
        'packages/b/package.json': pkg('b'),
    });
    const below = dirsBelow(join(root, 'packages/a/src'), root);
    assert.deepEqual(strayFiles(root, [...below, root, join(root, 'packages/a'), join(root, 'packages/b')]).sort(), [
        'packages/.pnpmfile.mjs', 'packages/a/pnpm-lock.yaml', 'packages/a/src/.pnpmfile.cjs',
    ]);
    assert.deepEqual(strayFiles(root, [root, join(root, 'packages/b')]), []);
});

test('SNPM-7 npmrcFiles returns the ini files pnpm reads, and only those that exist', () => {
    const base = project({
        'root/.npmrc': 'a=1',
        'root/sub/.npmrc': 'e=5',
        'root/other/.npmrc': 'ignored=1',
        'home/.npmrc': 'b=2',
        'home/.config/pnpm/auth.ini': 'c=3',
        'xdg/pnpm/auth.ini': 'd=4',
    });
    const root = join(base, 'root');
    const home = join(base, 'home');
    const texts = (env: Record<string, string>): string[] => npmrcFiles([root], env).map(({ text }) => text);
    assert.deepEqual(texts({ HOME: home }), ['a=1', 'b=2', 'c=3']);
    assert.deepEqual(texts({ HOME: home, XDG_CONFIG_HOME: join(base, 'xdg') }), ['a=1', 'b=2', 'd=4']);
    assert.deepEqual(texts({}), ['a=1']);
    assert.deepEqual(npmrcFiles([join(base, 'home', '.config')], {}), []);
    // The directory pnpm runs in is read too, once.
    assert.deepEqual(npmrcFiles([root, join(root, 'sub'), root], {}).map(({ text }) => text), ['a=1', 'e=5']);
});

test('SNPM-5 expectedHook only accepts a pnpmfile that is the entry file of the running tool', () => {
    const root = project({
        'pnpm-workspace.yaml': '',
        'tools/guard/hooks/pnpmfile.mjs': 'export const hooks = {};',
        'hooks/other.mjs': 'export const hooks = {};',
    });
    const hookFile = join(root, 'tools/guard/hooks/pnpmfile.mjs');
    copyFileSync(hookFile, join(root, 'hooks/copy.mjs'));
    symlinkSync(hookFile, join(root, 'hooks/link.mjs'));
    symlinkSync(join(root, 'hooks/copy.mjs'), join(root, 'hooks/link-to-copy.mjs'));
    const check = (pnpmfile: unknown): { expected: string; rules: string[]; message: string } => {
        const { hook, found } = expectedHook(root, { pnpmfile }, hookFile);
        return { expected: hook.expected, rules: found.map((item) => item.rule), message: found[0]?.message ?? '' };
    };
    const canonical = 'tools/guard/hooks/pnpmfile.mjs';
    for (const spelling of [canonical, `./${canonical}`, 'tools/../tools/guard/hooks/pnpmfile.mjs', 'hooks/link.mjs', hookFile]) {
        assert.deepEqual(check(spelling), { expected: spelling, rules: [], message: '' }, spelling);
    }
    assert.deepEqual(check([canonical]), { expected: canonical, rules: [], message: '' });
    // An existing file is not enough: it must be this very file.
    for (const foreign of ['hooks/other.mjs', 'hooks/copy.mjs', 'hooks/link-to-copy.mjs', 'pnpm-workspace.yaml']) {
        const result = check(foreign);
        assert.deepEqual([result.expected, result.rules], [canonical, ['pnpmfile']], foreign);
        assert.match(result.message, /is not the hook/, foreign);
    }
    assert.match(check('hooks/missing.mjs').message, /does not exist/);
    // Anything that is not one string is left to the configuration check, which refuses it.
    for (const shape of [undefined, [canonical, 'hooks/other.mjs'], [], 7]) {
        assert.deepEqual(check(shape), { expected: canonical, rules: [], message: '' });
    }
});

test('SNPM-13 a directory whose manifest is package.json5 or package.yaml is a project too', () => {
    const root = project({
        'package.json': pkg('root'), 'packages/a/package.json5': '{}', 'packages/b/package.yaml': 'name: b', 'packages/c/package.yml': 'name: c',
        'other/package.yaml': 'name: other', 'packages/b/src/x.ts': '', 'packages/d/package.json': pkg('d'), 'packages/d/package.yaml': 'name: d',
    });
    assert.deepEqual(dirs(root, ['packages/*']), ['.', 'packages/a', 'packages/b', 'packages/d']);
    assert.deepEqual(dirs(root, [], [{ importers: { other: {}, 'packages/c': {} } }]), ['.', 'other']);
    assert.equal(projectDir(join(root, 'packages', 'b', 'src'), root), join(root, 'packages', 'b'));
    const found = otherManifests(root, importerDirs(root, { packages: ['packages/*'] }, null));
    assert.deepEqual(found, ['packages/a/package.json5', 'packages/b/package.yaml', 'packages/d/package.yaml']);
    symlinkSync('nowhere', join(root, 'package.json5'));
    assert.deepEqual(otherManifests(root, [root]), ['package.json5']);
});

test('SNPM-13 foreignMembers names the submodules and links the globs reach', () => {
    const root = project({
        ...TREE,
        '.gitmodules': ['[submodule "guard"]', '\tpath = tools/guard', '[submodule "docs"]', '\tpath = docs', ''].join('\n'),
        'tools/guard/test/fixture/package.json': pkg('fixture'),
        'docs/readme.txt': '',
        'elsewhere/lib/package.yaml': 'name: lib',
    });
    const foreign = (...packages: string[]): string[] => foreignMembers(root, { packages }).map(({ path, kind }) => `${kind} ${path}`);
    assert.deepEqual(foreign('packages/*'), []);
    assert.deepEqual(foreign('**'), ['submodule docs', 'submodule tools/guard']);
    assert.deepEqual(foreign('tools/*'), ['submodule tools/guard']);
    assert.deepEqual(foreign('tools/guard/test/*'), ['submodule tools/guard']);
    // Leaving out the directory alone still lets pnpm reach what is below it.
    assert.deepEqual(foreign('**', '!docs/**', '!tools/guard'), ['submodule tools/guard']);
    assert.deepEqual(foreign('**', '!docs/**', '!tools/guard/**'), []);
    assert.deepEqual(foreignMembers(root, {}), []);

    const outside = project({ 'in/deep/package.json': pkg('deep'), 'package.json': pkg('outside') });
    symlinkSync(outside, join(root, 'packages', 'linked'));
    symlinkSync(join(root, 'docs'), join(root, 'packages', 'plain'));
    symlinkSync('nowhere', join(root, 'packages', 'broken'));
    assert.deepEqual(foreign('packages/*'), ['linked directory packages/linked']);
    assert.deepEqual(foreign('packages/linked/in/*'), ['linked directory packages/linked']);
    assert.deepEqual(foreign('packages/**', '!packages/linked'), ['linked directory packages/linked']);
    assert.deepEqual(foreign('packages/**', '!packages/linked/**'), []);
    // Links that loop or climb above the workspace are not walked for ever.
    symlinkSync(root, join(root, 'packages', 'loop'));
    symlinkSync('/', join(root, 'packages', 'top'));
    symlinkSync('..', join(root, 'packages', 'a', 'up'));
    assert.deepEqual(foreign('packages/*'), ['linked directory packages/linked', 'linked directory packages/loop']);
    assert.ok(foreign('packages/**').includes('linked directory packages/loop') && foreign('packages/**').includes('linked directory packages/top'));
});

test('SNPM-13 foreignMembers follows any number of nested links and ends on cycles', () => {
    const root = project({ 'packages/p/package.json': pkg('p'), '.x/60/package.json': pkg('ext') });
    const foreign = (...packages: string[]): string[] => foreignMembers(root, { packages }).map(({ path }) => path);
    symlinkSync('../../.x/1', join(root, 'packages', 'p', 'lib'));
    symlinkSync('.x/1', join(root, 'lk'));
    for (let at = 1; at < 60; at++) {
        mkdirSync(join(root, '.x', String(at)), { recursive: true });
        symlinkSync(`../${at + 1}`, join(root, '.x', String(at), 'a'));
    }
    // More links than the system itself accepts in one path.
    assert.deepEqual(foreign('packages/**'), ['packages/p/lib']);
    assert.deepEqual(foreign(`lk${'/a'.repeat(59)}`), ['lk']);
    assert.deepEqual(foreign(`lk${'/a'.repeat(58)}`), []);
    assert.deepEqual(foreign('packages/**', '!packages/p/lib/**'), []);

    const loops = project({ 'packages/a/package.json': pkg('a'), 'packages/a/sub/package.json': pkg('sub'), 'free/x/y.txt': '' });
    const inLoops = (...packages: string[]): string[] => foreignMembers(loops, { packages }).map(({ path }) => path);
    symlinkSync('../x', join(loops, 'free', 'x', 'self'));
    symlinkSync('../x', join(loops, 'free', 'x', 'again'));
    assert.deepEqual(inLoops('free/**'), []);
    symlinkSync('../../packages/a', join(loops, 'packages', 'a', 'self'));
    symlinkSync('self', join(loops, 'packages', 'a', 'twice'));
    // A way through a cycle counts, whatever the number of turns the glob asks for.
    assert.deepEqual(inLoops('packages/a/self/self/self/self/self/self/sub'), ['packages/a/self']);
    assert.deepEqual(inLoops('packages/a/self/**/sub'), ['packages/a/self']);
    assert.deepEqual(inLoops('packages/a/self/self/other'), []);
    assert.deepEqual(inLoops('packages/**'), ['packages/a/self', 'packages/a/twice']);
    assert.deepEqual(inLoops('packages/**', '!packages/a/self/**', '!packages/a/twice/**'), []);
    symlinkSync('.', join(loops, 'here'));
    assert.deepEqual(inLoops('here/**/nowhere'), []);
    assert.deepEqual(inLoops('here/**/sub'), ['here']);
    // A directory that is also reached without a link does not hide the link.
    const twin = project({ 'packages/a/sub/package.json': pkg('sub') });
    symlinkSync('a', join(twin, 'packages', 'z'));
    assert.deepEqual(foreignMembers(twin, { packages: ['packages/**'] }).map(({ path }) => path), ['packages/z']);
    // What lies above the workspace is not walked: the link is refused unless it is left out.
    symlinkSync('/', join(loops, 'top'));
    assert.deepEqual(inLoops('top/**/nowhere'), ['top']);
    assert.deepEqual(inLoops('top/**/nowhere', '!top/**'), []);
    assert.deepEqual(inLoops('top/nowhere'), []);
});

test('SNPM-9 leavesRoot follows a link target as written and as it resolves', () => {
    const base = realpathSync(project({ 'root/pnpm-workspace.yaml': '', 'root/packages/a/package.json': pkg('a'), 'root/lib/x': '', 'out/x': '' }));
    const root = join(base, 'root');
    const a = join(root, 'packages', 'a');
    symlinkSync(join(base, 'out'), join(root, 'escape'));
    symlinkSync(join(base, 'later'), join(root, 'dangling'));
    symlinkSync(a, join(root, 'inner'));
    for (const target of ['./lib', 'lib/../packages/a', '.', './missing', 'inner', 'missing/deep']) {
        assert.equal(leavesRoot(root, root, target), false, target);
    }
    for (const target of ['../out', '..', '../root/../out', 'escape', './escape/x', 'escape/missing', 'dangling', 'dangling/x', '../missing', '/etc', 'lib/../../out']) {
        assert.equal(leavesRoot(root, root, target), true, target);
    }
    assert.equal(leavesRoot(root, a, '../../lib'), false);
    assert.equal(leavesRoot(root, a, '../../../out'), true);
    // Inside as written, outside once the link is resolved.
    assert.equal(leavesRoot(root, root, 'escape/../lib'), true);
});

test('SNPM-13 a packages glob with any character beyond names and wildcards is refused', () => {
    const root = mkdtempSync(join(tmpdir(), 'secure-pnpm-glob-'));
    try {
        for (const glob of ['packages/$', '$/$', '<packages/*:1>', 'packages/<?:1,9>', 'packages/<a:1,>', 'a/{b,c}', 'a/[b]', 'a b', 'é', 'a/+(b)', '!!a', 'a\\b', 'a,b', 'a:b']) {
            assert.throws(() => importerDirs(root, { packages: [glob] }, null), /unsupported packages glob/, glob);
            assert.throws(() => foreignMembers(root, { packages: [glob] }), /unsupported packages glob/, glob);
        }
        assert.doesNotThrow(() => importerDirs(root, { packages: ['packages/*', 'apps/**', '@s/a-b_c.d', './x?', '!apps/old/**'] }, null));
    } finally {
        rmSync(root, { recursive: true, force: true });
    }
});

test('SNPM-13 a directory name that is not valid UTF-8 is refused where a glob reaches it', { skip: process.platform !== 'linux' }, () => {
    const root = mkdtempSync(join(tmpdir(), 'secure-pnpm-name-'));
    try {
        mkdirSync(join(root, 'packages'));
        mkdirSync(Buffer.concat([Buffer.from(`${root}/packages/p`), Buffer.from([0xff])]));
        assert.throws(() => importerDirs(root, { packages: ['packages/*'] }, null), /not valid UTF-8/);
        assert.doesNotThrow(() => importerDirs(root, { packages: ['apps/*'] }, null));
    } finally {
        rmSync(root, { recursive: true, force: true });
    }
});
