import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { parseYaml, YamlError } from '../src/core/yaml.ts';

const FIXTURES = join(import.meta.dirname, 'fixtures');
const YAML_NAMES = ['pnpm-lock.yaml', 'pnpm-workspace.yaml'];
// JSON-like lockfile indented with tabs: outside the supported subset.
const UNSUPPORTED = new Set(['format-v13/pnpm-lock.yaml']);

type Rec = Record<string, unknown>;

function rec(v: unknown): Rec {
    assert.ok(typeof v === 'object' && v !== null && !Array.isArray(v), 'expected a mapping');
    return v as Rec;
}

function at(v: unknown, ...path: string[]): unknown {
    let cur = v;
    for (const key of path) {
        const obj = rec(cur);
        assert.ok(Object.hasOwn(obj, key), `missing key ${key}`);
        cur = obj[key];
    }
    return cur;
}

function fixture(dir: string, name: string): string {
    return readFileSync(join(FIXTURES, dir, name), 'utf8');
}

function fixtureFiles(): string[] {
    const out: string[] = [];
    for (const entry of readdirSync(FIXTURES, { withFileTypes: true })) {
        if (!entry.isDirectory()) continue;
        for (const name of YAML_NAMES) {
            try {
                readFileSync(join(FIXTURES, entry.name, name));
                out.push(`${entry.name}/${name}`);
            } catch {
                // fixture without this file
            }
        }
    }
    return out.sort();
}

function one(text: string): unknown {
    const docs = parseYaml(text);
    assert.equal(docs.length, 1);
    return docs[0];
}

function refuses(text: string, pattern?: RegExp): void {
    assert.throws(
        () => parseYaml(text),
        (err: unknown) => {
            assert.ok(err instanceof YamlError, `expected YamlError, got ${String(err)}`);
            if (pattern) assert.match(err.message, pattern);
            return true;
        },
        `should refuse: ${JSON.stringify(text)}`,
    );
}

// --- fixtures ---

test('SNPM-11 yaml: every fixture lockfile and workspace file parses or throws YamlError', () => {
    const files = fixtureFiles();
    assert.ok(files.length >= 30, 'fixtures are present');
    for (const file of files) {
        const text = readFileSync(join(FIXTURES, file), 'utf8');
        if (UNSUPPORTED.has(file)) {
            refuses(text, /tabs/);
            continue;
        }
        const docs = parseYaml(text);
        assert.ok(docs.length >= 1, `${file}: at least one document`);
        for (const doc of docs) rec(doc);
        if (file.endsWith('pnpm-lock.yaml')) {
            for (const doc of docs) assert.equal(at(doc, 'lockfileVersion'), '9.0', file);
        } else {
            assert.equal(docs.length, 1, file);
        }
    }
});

test('SNPM-11 yaml: tab-indented JSON-like lockfile is refused, never half-parsed', () => {
    const text = fixture('format-v13', 'pnpm-lock.yaml');
    assert.throws(() => parseYaml(text), (err: unknown) => err instanceof YamlError && err.line === 2);
});

test('SNPM-11 yaml: two-document lockfile (env document first)', () => {
    const docs = parseYaml(fixture('env-document', 'pnpm-lock.yaml'));
    assert.equal(docs.length, 2);
    const [env, main] = docs;
    assert.deepEqual(at(env, 'importers', '.', 'configDependencies'), {});
    assert.deepEqual(at(env, 'importers', '.', 'packageManagerDependencies', 'pnpm'), {
        specifier: '12.23.0',
        version: '12.23.0',
    });
    assert.deepEqual(at(env, 'packages', '@pnpm/exe.linux-arm64-musl@12.23.0'), {
        resolution: {
            integrity: 'sha512-C09Z3tFnPz7CYiae326dGlJcRUNCBtlJvMc04S9M8YKACebHHyamxCItLAisvGdHVf1BawtU9shV0FngjYxMwA==',
        },
        cpu: ['arm64'],
        os: ['linux'],
        libc: ['musl'],
    });
    assert.deepEqual(at(env, 'packages', 'pnpm@12.23.0'), {
        resolution: {
            integrity: 'sha512-AtqU/68TP0YHQyKv5VL5DUC19xriWa77zNrMUIWx1hfpjWXgEx9XSLm2dEWXjuUFXX1ZpHPx7vDVBIVP781ZdQ==',
        },
        engines: { node: '>=18' },
        hasBin: true,
    });
    assert.equal(at(env, 'snapshots', '@pnpm/exe.win32-x64@12.23.0', 'optional'), true);
    assert.equal(at(env, 'snapshots', 'pnpm@12.23.0', 'optionalDependencies', '@pnpm/exe.linux-x64'), '12.23.0');
    assert.equal(Object.hasOwn(rec(env), 'settings'), false);

    assert.deepEqual(at(main, 'settings'), { autoInstallPeers: true, excludeLinksFromLockfile: false });
    assert.deepEqual(at(main, 'importers', '.', 'dependencies', 'is-number'), { specifier: '7.0.0', version: '7.0.0' });
    assert.deepEqual(at(main, 'snapshots'), { 'is-number@7.0.0': {} });
});

test('SNPM-11 yaml: lockfile keys and values holding URLs (git and tarball fixtures)', () => {
    const git = one(fixture('git', 'pnpm-lock.yaml'));
    const url = 'https://codeload.github.com/jonschlinkert/is-number/tar.gz/98e8ff1da1a89f93d1397a24d7413ed15421c139';
    assert.deepEqual(at(git, 'importers', '.', 'dependencies', 'is-number'), {
        specifier: 'github:jonschlinkert/is-number#98e8ff1da1a89f93d1397a24d7413ed15421c139',
        version: url,
    });
    assert.deepEqual(at(git, 'packages', `is-number@${url}`), {
        resolution: {
            gitHosted: true,
            integrity: 'sha512-i6H8exN6+GNlQil/h332wpAVudv+/oZHE+RB5X5II0plCyeoaTz0ajgHZMF/FEU1kTCLcSVo6a7Be/oOPr5ivg==',
            tarball: url,
        },
        version: '7.0.0',
        engines: { node: '>=0.12.0' },
    });
    assert.deepEqual(at(git, 'snapshots', `is-number@${url}`), {});

    const tar = one(fixture('tarball', 'pnpm-lock.yaml'));
    const tgz = 'https://registry.yarnpkg.com/is-number/-/is-number-7.0.0.tgz';
    assert.deepEqual(at(tar, 'packages', `is-number@${tgz}`, 'resolution'), {
        integrity: 'sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==',
        tarball: tgz,
    });

    const incl = one(fixture('include-tarball-url', 'pnpm-lock.yaml'));
    assert.equal(
        at(incl, 'packages', 'is-odd@3.0.1', 'resolution', 'tarball'),
        'https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz',
    );
});

test('SNPM-11 yaml: alias and override fixtures keep "npm:" specifiers and patch hashes as strings', () => {
    const alias = one(fixture('alias', 'pnpm-lock.yaml'));
    assert.deepEqual(at(alias, 'importers', '.', 'dependencies'), {
        num: { specifier: 'npm:is-number@7.0.0', version: 'is-number@7.0.0' },
        odd: { specifier: 'npm:is-odd@^3.0.1', version: 'is-odd@3.0.1' },
    });
    const hash = 'ad4c2d11f3426210b4a292bbaaafe99acff08afa6dab662a3ea739592229eb45';
    const over = one(fixture('overrides', 'pnpm-lock.yaml'));
    assert.deepEqual(at(over, 'overrides'), { 'is-number': '7.0.0' });
    assert.deepEqual(at(over, 'patchedDependencies'), { 'left-pad@1.3.0': hash });
    assert.equal(at(over, 'importers', '.', 'dependencies', 'left-pad', 'version'), `1.3.0(patch_hash=${hash})`);
    assert.deepEqual(at(over, 'snapshots', `left-pad@1.3.0(patch_hash=${hash})`), {});
    assert.equal(at(over, 'packages', 'left-pad@1.3.0', 'deprecated'), 'use String.prototype.padStart()');
});

test('SNPM-11 yaml: Nuxt lockfile spot checks (quoted peer-suffixed keys, explicit long key)', () => {
    const text = fixture('nuxt', 'pnpm-lock.yaml');
    const doc = one(text);
    assert.deepEqual(Object.keys(rec(doc)), ['lockfileVersion', 'settings', 'importers', 'packages', 'snapshots']);
    assert.deepEqual(at(doc, 'packages', '@nuxt/kit@4.7.0', 'resolution'), {
        integrity: 'sha512-78NsjcazI8PQPE0H8+mx+0c4Wm1GlvM5Oxj60sCHil0TUjTMjqRVMoORgJLPyPulMhD2Ih1rEZh5TEvXkytdLA==',
    });
    assert.deepEqual(at(doc, 'packages', '@nuxt/kit@4.7.0', 'engines'), { node: '^20.19.0 || >=22.12.0' });
    const snapshots = rec(at(doc, 'snapshots'));
    assert.ok(Object.hasOwn(snapshots, '@babel/core@7.29.13(supports-color@10.2.2)'));
    assert.ok(Object.hasOwn(snapshots, '@babel/helper-module-imports@7.29.7(supports-color@10.2.2)'));

    // Keys longer than 1024 characters are written as `? key` / `: value`.
    const long = Object.keys(snapshots).filter((key) => key.length > 1000);
    assert.equal(long.length, 1);
    const key = long[0] ?? '';
    assert.ok(key.startsWith('@nuxt/vite-builder@4.7.0(@babel/plugin-syntax-jsx@7.29.7('));
    assert.ok(text.includes(`\n  ? '${key}'\n  : dependencies:\n`));
    const entry = rec(snapshots[key]);
    assert.deepEqual(Object.keys(entry), ['dependencies', 'optionalDependencies', 'transitivePeerDependencies']);
    assert.equal(at(entry, 'dependencies', 'consola'), '3.4.2');
    assert.ok(Array.isArray(entry.transitivePeerDependencies));

    // Every 2-space-indented quoted key of the text is a key of packages or snapshots.
    const packages = rec(at(doc, 'packages'));
    let seen = 0;
    for (const line of text.split('\n')) {
        const m = /^ {2}'([^']+)':/.exec(line);
        if (!m) continue;
        seen++;
        const name = m[1] ?? '';
        assert.ok(Object.hasOwn(packages, name) || Object.hasOwn(snapshots, name), name);
    }
    assert.ok(seen > 100);
});

test('SNPM-11 yaml: fixture workspace files', () => {
    assert.deepEqual(one(fixture('nuxt', 'pnpm-workspace.yaml')), {
        minimumReleaseAge: 10080,
        minimumReleaseAgeStrict: true,
        trustPolicy: 'no-downgrade',
        blockExoticSubdeps: true,
        strictDepBuilds: true,
        verifyDepsBeforeRun: 'error',
        minimumReleaseAgeExclude: [
            'nuxt@4.7.0',
            '@nuxt/kit@4.7.0',
            '@nuxt/schema@4.7.0',
            '@nuxt/nitro-server@4.7.0',
            '@nuxt/nitro-v3-server@4.7.0',
            '@nuxt/vite-builder@4.7.0',
            '@nuxt/vite-server@4.7.0',
            '@nuxt/cli@4.1.0',
            '@vercel/nft@1.11.12',
            'nitropack@2.14.0',
        ],
        allowBuilds: { esbuild: false },
    });
    assert.deepEqual(one(fixture('scoped-registry-prefix', 'pnpm-workspace.yaml')), {
        registries: { 'https://registry.npmmirror.com/': { scopes: ['@sindresorhus'], prefix: 'mirror' } },
    });
    assert.deepEqual(one(fixture('overrides', 'pnpm-workspace.yaml')), {
        overrides: { 'is-number': '7.0.0' },
        patchedDependencies: { 'left-pad@1.3.0': 'patches/left-pad@1.3.0.patch' },
    });
    assert.deepEqual(one(fixture('workspace', 'pnpm-workspace.yaml')), { packages: ['packages/*'] });
    assert.deepEqual(one(fixture('format-v13', 'pnpm-workspace.yaml')), { lockfile: { format: 'v13' } });
});

test('SNPM-11 yaml: parses the 200 KB Nuxt lockfile', () => {
    const text = fixture('nuxt', 'pnpm-lock.yaml');
    assert.ok(text.length > 190_000);
    assert.equal(parseYaml(text).length, 1);
});

// --- documents ---

test('SNPM-11 yaml: document streams', () => {
    assert.deepEqual(parseYaml(''), []);
    assert.deepEqual(parseYaml('\n# only a comment\n\n'), []);
    assert.deepEqual(parseYaml('a: 1'), [{ a: 1 }]);
    assert.deepEqual(parseYaml('---\na: 1\n'), [{ a: 1 }]);
    assert.deepEqual(parseYaml('a: 1\n---\nb: 2\n'), [{ a: 1 }, { b: 2 }]);
    assert.deepEqual(parseYaml('---\na: 1\n---\nb: 2\n--- # third\n- c\n'), [{ a: 1 }, { b: 2 }, ['c']]);
    assert.deepEqual(parseYaml('---\n---\n'), [null, null]);
    assert.deepEqual(parseYaml('---\n'), [null]);
    assert.deepEqual(parseYaml('\uFEFFa: 1\r\nb:\r\n  - x\r\n'), [{ a: 1, b: ['x'] }]);
    assert.deepEqual(parseYaml('plain text'), ['plain text']);
    assert.deepEqual(parseYaml("'quoted'"), ['quoted']);
    assert.deepEqual(parseYaml('42'), [42]);
    // The same key in two documents is not a duplicate.
    assert.deepEqual(parseYaml('a: 1\n---\na: 2'), [{ a: 1 }, { a: 2 }]);
});

// --- block collections ---

test('SNPM-11 yaml: block mappings and sequences', () => {
    const text = [
        'top:',
        '  nested:',
        '    deep: value',
        '  empty:',
        '  other: 2',
        'list:',
        '  - a',
        '  - b: 1',
        '    c: 2',
        '  -',
        '    d: 3',
        '  - - x',
        '    - y',
        '  -',
        'same:',
        '- one',
        '- two',
        'after: done',
        'trailing:',
    ].join('\n');
    assert.deepEqual(one(text), {
        top: { nested: { deep: 'value' }, empty: null, other: 2 },
        list: ['a', { b: 1, c: 2 }, { d: 3 }, ['x', 'y'], null],
        same: ['one', 'two'],
        after: 'done',
        trailing: null,
    });
});

test('SNPM-11 yaml: sequence items holding mappings, nested lists and flow values', () => {
    const text = [
        '- name: a',
        '  deps:',
        '    - x',
        '    - y',
        '  opts: {k: v}',
        '-   wide: 1',
        '    still: 2',
        '- [1, 2]',
        '- {a: b}',
        "- 'q: r'",
        '- key:',
        '  - under',
    ].join('\n');
    assert.deepEqual(one(text), [
        { name: 'a', deps: ['x', 'y'], opts: { k: 'v' } },
        { wide: 1, still: 2 },
        [1, 2],
        { a: 'b' },
        'q: r',
        { key: ['under'] },
    ]);
});

test('SNPM-11 yaml: explicit "? key" / ": value" pairs with scalar keys', () => {
    const text = [
        'snapshots:',
        "  ? 'a@1.0.0(b@2.0.0)'",
        '  : dependencies:',
        '      b: 2.0.0',
        '    optional: true',
        '  ? plain-key',
        '  : scalar',
        '  ? nested',
        '  :',
        '    x: 1',
        '  ? empty',
        '  :',
        '  normal: 1',
    ].join('\n');
    assert.deepEqual(one(text), {
        snapshots: {
            'a@1.0.0(b@2.0.0)': { dependencies: { b: '2.0.0' }, optional: true },
            'plain-key': 'scalar',
            nested: { x: 1 },
            empty: null,
            normal: 1,
        },
    });
    refuses('? a\nb: 1', /explicit key/);
    refuses('? a', /explicit key/);
    refuses('? [a, b]\n: 1', /complex keys/);
    refuses('? {a: b}\n: 1', /complex keys/);
    refuses('?\n  a: 1\n: 2', /complex keys/);
    refuses('? a: b\n: 1', /complex keys/);
    refuses('? - a\n: 1');
    refuses('? a\n: 1\n? a\n: 2', /duplicate/);
    refuses('? __proto__\n: 1', /forbidden/);
    refuses('? <<\n: {a: 1}', /merge/);
});

// --- keys ---

test('SNPM-11 yaml: plain and quoted keys', () => {
    const text = [
        "'@scope/name@1.0.0':",
        '  ok: 1',
        "'@scope/name@1.0.0(peer@2.0.0)': {}",
        '"double: key": 2',
        "'it''s': 3",
        '/path: 4',
        'is-number@https://host/x.tgz: {}',
        'https://registry.npmmirror.com/:',
        '  scopes: ["@x"]',
        '.: dot',
        'left-pad@1.3.0: patches/left-pad@1.3.0.patch',
        'spaced key : 5',
        '1: numeric key',
        'true: bool key',
        "'': empty quoted key",
        'a#b: hash in key',
        '-dash: 6',
        "'<<': quoted merge-looking key",
        "'quoted' : spaced colon",
    ].join('\n');
    assert.deepEqual(one(text), {
        '@scope/name@1.0.0': { ok: 1 },
        '@scope/name@1.0.0(peer@2.0.0)': {},
        'double: key': 2,
        "it's": 3,
        '/path': 4,
        'is-number@https://host/x.tgz': {},
        'https://registry.npmmirror.com/': { scopes: ['@x'] },
        '.': 'dot',
        'left-pad@1.3.0': 'patches/left-pad@1.3.0.patch',
        'spaced key': 5,
        '1': 'numeric key',
        true: 'bool key',
        '': 'empty quoted key',
        'a#b': 'hash in key',
        '-dash': 6,
        '<<': 'quoted merge-looking key',
        quoted: 'spaced colon',
    });
});

test('SNPM-11 yaml: key order is preserved', () => {
    assert.deepEqual(Object.keys(rec(one('zeta: 1\nalpha: 2\nmid: 3'))), ['zeta', 'alpha', 'mid']);
});

// --- scalars ---

test('SNPM-11 yaml: plain scalars with ":" not followed by a space stay whole', () => {
    const text = [
        'registry: https://registry.npmjs.org/',
        'link: link:../a',
        'alias: npm:x@1',
        'integrity: sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==',
        'git: github:user/repo#abc123',
        'range: ^20.19.0 || >=22.12.0',
        'peer: 1.3.0(patch_hash=abc)(react@18.0.0)',
        'ws: workspace:*',
        'time: 12:30:00',
        'file: file:local-tar-pkg-0.1.0.tgz',
        'version: 7.0.0',
        'glob: packages/*',
        'neg: -x',
        'q: ?x',
        'c: :x',
    ].join('\n');
    assert.deepEqual(one(text), {
        registry: 'https://registry.npmjs.org/',
        link: 'link:../a',
        alias: 'npm:x@1',
        integrity: 'sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==',
        git: 'github:user/repo#abc123',
        range: '^20.19.0 || >=22.12.0',
        peer: '1.3.0(patch_hash=abc)(react@18.0.0)',
        ws: 'workspace:*',
        time: '12:30:00',
        file: 'file:local-tar-pkg-0.1.0.tgz',
        version: '7.0.0',
        glob: 'packages/*',
        neg: '-x',
        q: '?x',
        c: ':x',
    });
});

test('SNPM-11 yaml: comments start only at "#" preceded by whitespace', () => {
    const text = [
        '# leading comment',
        'key: value # trailing comment',
        '  # indented comment',
        'frag: github:user/repo#main',
        'both: a#b   # real comment',
        'empty: # nothing here',
        "quoted: 'a # b' # c",
        'dq: "x: y # z"',
        'list:',
        '  - item # c',
        '  # between',
        '  - # empty item',
        '  - last',
        'flow: {a: 1} # c',
    ].join('\n');
    assert.deepEqual(one(text), {
        key: 'value',
        frag: 'github:user/repo#main',
        both: 'a#b',
        empty: null,
        quoted: 'a # b',
        dq: 'x: y # z',
        list: ['item', null, 'last'],
        flow: { a: 1 },
    });
});

test('SNPM-11 yaml: scalar typing follows JSON, quoted scalars stay strings', () => {
    const text = [
        't: true',
        'f: false',
        'n: null',
        'tilde: ~',
        'blank:',
        'T: True',
        'F: FALSE',
        'N: Null',
        'int: 10080',
        'zero: 0',
        'neg: -5',
        'float: 1.5',
        'negf: -0.25',
        'exp: 1e3',
        'exp2: 2.5E-1',
        "qv: '9.0'",
        'dqv: "12"',
        "qt: 'true'",
        'qn: "null"',
        "qe: ''",
        'ver: 9.0',
        'semver: 12.23.0',
        'lead: 007',
        'plus: +1',
        'hex: 0x1F',
        'oct: 0o17',
        'dot: .5',
        'trail: 1.',
        'inf: .inf',
        'nan: .nan',
        'yes: yes',
        'no: no',
        'on: on',
        'big: 12345678901234567890',
        'huge: 1e999',
        'hash: 0123456789abcdef',
        'range: ^1.0.0',
        'star: 1.x',
    ].join('\n');
    assert.deepEqual(one(text), {
        t: true,
        f: false,
        n: null,
        tilde: null,
        blank: null,
        T: true,
        F: false,
        N: null,
        int: 10080,
        zero: 0,
        neg: -5,
        float: 1.5,
        negf: -0.25,
        exp: 1000,
        exp2: 0.25,
        qv: '9.0',
        dqv: '12',
        qt: 'true',
        qn: 'null',
        qe: '',
        ver: 9,
        semver: '12.23.0',
        lead: '007',
        plus: '+1',
        hex: '0x1F',
        oct: '0o17',
        dot: '.5',
        trail: '1.',
        inf: '.inf',
        nan: '.nan',
        yes: 'yes',
        no: 'no',
        on: 'on',
        big: '12345678901234567890',
        huge: '1e999',
        hash: '0123456789abcdef',
        range: '^1.0.0',
        star: '1.x',
    });
});

test('SNPM-11 yaml: quoted scalar escapes', () => {
    const text = [
        "single: 'it''s a ''test'''",
        "raw: 'no \\n escape'",
        'dq: "tab\\there \\"q\\" back\\\\slash nl\\n"',
        'uni: "\\x41\\u00e9\\U0001F600\\/"',
        "sp: '  padded  '",
        'brace: "{not: flow}"',
        "amp: '&anchor *alias !tag |block'",
    ].join('\n');
    assert.deepEqual(one(text), {
        single: "it's a 'test'",
        raw: 'no \\n escape',
        dq: 'tab\there "q" back\\slash nl\n',
        uni: 'A\u00e9\u{1F600}/',
        sp: '  padded  ',
        brace: '{not: flow}',
        amp: '&anchor *alias !tag |block',
    });
    refuses('a: "bad \\q escape"', /escape/);
    refuses('a: "bad \\x4"', /escape/);
    refuses('a: "bad \\uZZZZ"', /escape/);
    refuses('a: "bad \\UFFFFFFFF"', /escape/);
});

// --- flow collections ---

test('SNPM-11 yaml: flow mappings and sequences on one line', () => {
    const text = [
        'resolution: {integrity: sha512-abc+/==, tarball: https://host/pkg/-/pkg-1.0.0.tgz}',
        'spaced: { esbuild: false }',
        'engines: {node: \'>=18\'}',
        'range: {node: ^20.19.0 || >=22.12.0}',
        'cpu: [arm64]',
        'multi: [x64, arm64, "a, b", \'c]d\']',
        'empty_map: {}',
        'empty_seq: []',
        'spaced_empty: { }',
        'nested: {a: [1, {b: c}], d: {e: [f]}}',
        'json: {"k":"v", "n":1, "t":true, "z":null}',
        'trail: [a, b,]',
        'trail_map: {a: 1,}',
        'nulls: {a: , b: ~, c:}',
        'urls: [https://a.example/x, link:../y, npm:z@1]',
        'typed: [1, 1.5, true, null, 9.0.0, \'1\']',
        'hash: {u: github:a/b#c}',
        'scoped: {"@scope/x": 1.0.0, \'y(z@1)\': 2}',
    ].join('\n');
    assert.deepEqual(one(text), {
        resolution: { integrity: 'sha512-abc+/==', tarball: 'https://host/pkg/-/pkg-1.0.0.tgz' },
        spaced: { esbuild: false },
        engines: { node: '>=18' },
        range: { node: '^20.19.0 || >=22.12.0' },
        cpu: ['arm64'],
        multi: ['x64', 'arm64', 'a, b', 'c]d'],
        empty_map: {},
        empty_seq: [],
        spaced_empty: {},
        nested: { a: [1, { b: 'c' }], d: { e: ['f'] } },
        json: { k: 'v', n: 1, t: true, z: null },
        trail: ['a', 'b'],
        trail_map: { a: 1 },
        nulls: { a: null, b: null, c: null },
        urls: ['https://a.example/x', 'link:../y', 'npm:z@1'],
        typed: [1, 1.5, true, null, '9.0.0', '1'],
        hash: { u: 'github:a/b#c' },
        scoped: { '@scope/x': '1.0.0', 'y(z@1)': 2 },
    });
});

test('SNPM-11 yaml: flow collections wrapped over several lines', () => {
    const text = [
        'allowBuilds: {',
        '  esbuild: false, # comment inside',
        '  sharp: true',
        '  }',
        'list: [',
        '    a,',
        '',
        '    # comment line',
        '    b,',
        '    {c: 1,',
        '     d: [2,',
        '         3]}',
        '  ]',
        'items:',
        '  - [x,',
        '     y]',
        '  - z',
        'after: 1',
    ].join('\n');
    assert.deepEqual(one(text), {
        allowBuilds: { esbuild: false, sharp: true },
        list: ['a', 'b', { c: 1, d: [2, 3] }],
        items: [['x', 'y'], 'z'],
        after: 1,
    });
    assert.deepEqual(one('{\n  "a": 1,\n  "b": [true, null]\n}\n'), { a: 1, b: [true, null] });
    assert.deepEqual(one('[\n1,\n2\n]'), [1, 2]);
});

test('SNPM-11 yaml: malformed flow collections are refused', () => {
    refuses('a: {b: 1', /unterminated/);
    refuses('a: [1, 2', /unterminated/);
    refuses('a: {b: 1\n---\nc: 2', /unterminated/);
    refuses('a: {b: 1} extra', /unexpected content/);
    refuses('a: [1] [2]', /unexpected content/);
    refuses('a: {b: 1}# c', /unexpected content/);
    refuses('a: [1 2, {x}]');
    refuses('a: {b}');
    refuses('a: {b, c}');
    refuses('a: {b:c}');
    refuses('a: [b: c]');
    refuses('a: [,]');
    refuses('a: [a,,b]');
    refuses('a: {: 1}');
    refuses('a: {b: 1 c: 2}');
    refuses('a: {b: c: d}');
    refuses('a: ]');
    refuses('a: }');
    refuses('a: [x{y]');
    refuses('{a: 1}: b');
    refuses('a: {b: 1, b: 2}', /duplicate/);
    refuses('a: {\nb: 1}', /indentation/);
    refuses('a: {\n  b: 1\n}', /indentation/);
    refuses('a: {b: "x\n  y"}', /quoted/);
    refuses('a: [&x 1, *x]', /anchors/);
    refuses('a: [!!str 1]', /tags/);
    refuses('a: {<<: {b: 1}}', /merge/);
    refuses('a: {__proto__: 1}', /forbidden/);
    refuses('a: {"constructor": 1}', /forbidden/);
    refuses('a: {? b: 1}');
    refuses('a: [1,\t2]', /tabs/);
});

// --- refusals ---

test('SNPM-11 yaml: anchors, aliases and tags are refused', () => {
    refuses('a: &anchor 1', /anchors/);
    refuses('a: &x\n  b: 1', /anchors/);
    refuses('&x a: 1', /anchors/);
    refuses('a: *alias', /aliases/);
    refuses('- *alias', /aliases/);
    refuses('*alias : 1', /aliases/);
    refuses('a: !!str 1', /tags/);
    refuses('a: !custom\n  b: 1', /tags/);
    refuses('!!map\na: 1', /tags/);
    refuses('- !!int 1', /tags/);
});

test('SNPM-11 yaml: block scalars are refused', () => {
    refuses('a: |\n  text', /block scalars/);
    refuses('a: >\n  text', /block scalars/);
    refuses('a: |-\n  text', /block scalars/);
    refuses('a: >+\n  text', /block scalars/);
    refuses('- |\n  text', /block scalars/);
});

test('SNPM-11 yaml: tabs are refused', () => {
    refuses('a:\n\tb: 1', /tabs/);
    refuses('\ta: 1', /tabs/);
    refuses('a:\n  \tb: 1', /tabs/);
    refuses('a:\tb', /tabs/);
    refuses('a: b\tc', /tabs/);
    refuses('{\n\t"a": 1\n}', /tabs/);
    // Whitespace-only lines and tabs inside quotes are harmless.
    assert.deepEqual(one('a: 1\n\t\nb: "x\ty"'), { a: 1, b: 'x\ty' });
});

test('SNPM-11 yaml: duplicate keys are refused', () => {
    refuses('a: 1\na: 2', /duplicate key "a"/);
    refuses("a: 1\n'a': 2", /duplicate/);
    refuses('x:\n  a: 1\n  b: 2\n  a: 3', /duplicate/);
    refuses('- a: 1\n  a: 2', /duplicate/);
    refuses('1: a\n"1": b', /duplicate/);
    assert.throws(() => parseYaml('a: 1\nb: 2\na: 3'), (err: unknown) => err instanceof YamlError && err.line === 3);
});

test('SNPM-11 yaml: prototype-polluting keys are refused and objects stay clean', () => {
    refuses('__proto__: {polluted: true}', /forbidden key "__proto__"/);
    refuses('a:\n  __proto__:\n    x: 1', /forbidden/);
    refuses("'__proto__': 1", /forbidden/);
    refuses('"constructor": 1', /forbidden/);
    refuses('constructor:\n  prototype: 1', /forbidden/);
    refuses('prototype: 1', /forbidden/);
    refuses('- __proto__: 1', /forbidden/);
    assert.equal(({} as Rec).polluted, undefined);
    const doc = rec(one('toString: 1\nhasOwnProperty: 2\nvalueOf: {}'));
    assert.deepEqual(Object.keys(doc), ['toString', 'hasOwnProperty', 'valueOf']);
    assert.equal(Object.getPrototypeOf(doc), Object.prototype);
});

test('SNPM-11 yaml: merge keys, complex keys and directives are refused', () => {
    refuses('base: {a: 1}\nderived:\n  <<: {b: 2}', /merge keys/);
    refuses('<<: 1', /merge keys/);
    refuses('? [a, b]\n: value', /complex keys/);
    refuses('a: ? b', /complex keys/);
    refuses('%YAML 1.2\n---\na: 1', /directives/);
    refuses('%TAG ! tag:example.com,2000:\n---\na: 1', /directives/);
    refuses('a: 1\n...\n', /document end/);
    refuses('--- a: 1', /"---"/);
    refuses('--- text', /"---"/);
});

test('SNPM-11 yaml: ambiguous or multi-line scalars are refused', () => {
    refuses('a: b: c', /":"/);
    refuses('a: b:', /":"/);
    refuses('- a: b: c', /":"/);
    refuses('a: text\n  continued');
    refuses('a:\n  text\n  continued');
    refuses('text\nmore');
    refuses("a: 'unterminated", /quoted/);
    refuses('a: "unterminated', /quoted/);
    refuses("a: 'multi\n  line'", /quoted/);
    refuses("a: 'x' y", /unexpected content/);
    refuses("a: 'x'# y", /unexpected content/);
    refuses('a: "x"y: 1');
    refuses("'a'x: 1");
    refuses("'a':b");
    refuses('a: @reserved', /"@"/);
    refuses('a: `reserved', /"`"/);
    refuses('a: %reserved', /"%"/);
    refuses('a: -', /"-"/);
    refuses('a: - b', /"-"/);
    refuses('a: , b');
    refuses(': value', /empty key/);
    refuses('a: 1\njust text');
    refuses('a: 1\n- b', /sequence entry/);
    refuses('- a\nb: 1');
    refuses('- a\n- b\nc');
});

test('SNPM-11 yaml: inconsistent indentation is refused', () => {
    refuses('a:\n    b: 1\n  c: 2', /indentation/);
    refuses('a: 1\n  b: 2', /indentation/);
    refuses('a:\n  - x\n    - y', /indentation/);
    refuses('- a\n  - b', /indentation/);
    refuses('a:\n  - x\n  b: 1', /indentation/);
    refuses('- a: 1\n   b: 2', /indentation/);
    refuses('  a: 1\nb: 2');
    refuses('a:\n  b: 1\n c: 2');
});

test('SNPM-11 yaml: nesting depth is bounded', () => {
    refuses(`a: ${'['.repeat(200)}${']'.repeat(200)}`, /too deep/);
    const lines: string[] = [];
    for (let d = 0; d < 200; d++) lines.push(`${' '.repeat(d)}k:`);
    refuses(lines.join('\n'), /too deep/);
    refuses(`${'- '.repeat(200)}x`, /too deep/);
    assert.deepEqual(one('a: [[[[1]]]]'), { a: [[[[1]]]] });
});

test('SNPM-11 yaml: errors carry the line number and never leak other error types', () => {
    try {
        parseYaml('ok: 1\nlist:\n  - a\n  - &bad b\n');
        assert.fail('should throw');
    } catch (err) {
        assert.ok(err instanceof YamlError);
        assert.ok(err instanceof Error);
        assert.equal(err.name, 'YamlError');
        assert.equal(err.line, 4);
        assert.match(err.message, /line 4/);
    }
    assert.throws(() => parseYaml(42 as unknown as string), YamlError);

    // Truncating or corrupting a real lockfile yields a value or a YamlError, nothing else.
    const text = fixture('small', 'pnpm-lock.yaml');
    for (let cut = 0; cut < text.length; cut += 7) {
        for (const sample of [text.slice(0, cut), `${text.slice(0, cut)}\t${text.slice(cut)}`, `${text.slice(0, cut)}{${text.slice(cut)}`]) {
            try {
                parseYaml(sample);
            } catch (err) {
                assert.ok(err instanceof YamlError, `cut ${cut}: ${String(err)}`);
            }
        }
    }
});
