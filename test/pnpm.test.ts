import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import type { SpawnSyncReturns } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';
import { after, test } from 'node:test';

import { findPnpm } from '../src/adapters/pnpm.ts';
import { TOOL_DIR } from '../src/adapters/policy-file.ts';

const BASE = realpathSync(mkdtempSync(join(tmpdir(), 'secure-pnpm-bin-')));
const TEMPLATE = join(import.meta.dirname, '..', 'templates', 'pnpm');

after(() => rmSync(BASE, { recursive: true, force: true }));

function bin(dir: string, content: string, mode = 0o755): string {
    mkdirSync(join(BASE, dir), { recursive: true });
    writeFileSync(join(BASE, dir, 'pnpm'), content);
    chmodSync(join(BASE, dir, 'pnpm'), mode);
    return join(BASE, dir);
}

test('SNPM-10 findPnpm takes the first executable on an absolute PATH entry', () => {
    const real = bin('real', '\u007fELF binary');
    const other = bin('other', '#!/bin/sh\necho 12.23.0\n');
    const plain = bin('plain', 'not executable', 0o644);
    mkdirSync(join(BASE, 'dir', 'pnpm'), { recursive: true });
    const path = (...dirs: string[]): Record<string, string> => ({ PATH: dirs.join(':') });
    assert.equal(findPnpm(path(real, other)), join(real, 'pnpm'));
    assert.equal(findPnpm(path(other, real)), join(other, 'pnpm'));
    assert.equal(findPnpm(path(join(BASE, 'missing'), plain, join(BASE, 'dir'), real)), join(real, 'pnpm'));
    assert.equal(findPnpm(path(plain)), null);
    assert.equal(findPnpm({}), null);
    assert.equal(findPnpm(path('')), null);
});

test('SNPM-10 findPnpm never searches a relative PATH entry', () => {
    const real = bin('abs', 'binary');
    bin('cwd', 'binary');
    const before = process.cwd();
    process.chdir(join(BASE, 'cwd'));
    try {
        assert.equal(findPnpm({ PATH: `.::${real}` }), join(real, 'pnpm'));
        assert.equal(findPnpm({ PATH: '.:cwd:' }), null);
    } finally {
        process.chdir(before);
    }
});

test('SNPM-4 findPnpm skips the project launcher and any script that starts this tool', () => {
    const real = bin('real2', 'binary');
    const launcher = bin('project', '#!/bin/sh\nexec node "$dir/tools/secure-pnpm/bin/secure-pnpm.ts" "$@"\n');
    assert.equal(findPnpm({ PATH: `${launcher}:${real}` }), join(real, 'pnpm'));
    assert.equal(findPnpm({ PATH: launcher }), null);
    // The shipped template is recognised as it is.
    mkdirSync(join(BASE, 'templated'));
    symlinkSync(TEMPLATE, join(BASE, 'templated', 'pnpm'));
    assert.equal(findPnpm({ PATH: `${join(BASE, 'templated')}:${real}` }), join(real, 'pnpm'));
    // A launcher named by the caller is skipped whatever it contains, also through a link.
    const renamed = bin('renamed', '#!/bin/sh\nexec node "$dir/vendor/guard/bin/cli.ts" "$@"\n');
    assert.equal(findPnpm({ PATH: `${renamed}:${real}` }), join(renamed, 'pnpm'));
    assert.equal(findPnpm({ PATH: `${renamed}:${real}` }, [join(renamed, 'pnpm')]), join(real, 'pnpm'));
    mkdirSync(join(BASE, 'linked'));
    symlinkSync(join(renamed, 'pnpm'), join(BASE, 'linked', 'pnpm'));
    assert.equal(findPnpm({ PATH: `${join(BASE, 'linked')}:${real}` }, [join(renamed, 'pnpm')]), join(real, 'pnpm'));
});

test('SNPM-4 the editor entry is a pnpm package that leads to the guard', () => {
    const dir = join(TOOL_DIR, 'ide', 'pnpm');
    const manifest = JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as { name: string; bin: { pnpm: string } };
    assert.equal(manifest.name, 'pnpm');
    const entry = join(dir, manifest.bin.pnpm);
    assert.equal(entry, join(dir, 'bin', 'pnpm.cjs'));
    const run = (...args: string[]): SpawnSyncReturns<string> => spawnSync(process.execPath, [entry, ...args], {
        cwd: BASE, encoding: 'utf8', env: { HOME: BASE, PATH: [dirname(process.execPath), '/usr/bin', '/bin'].join(delimiter) },
    });
    assert.match(run('--version').stdout, /^secure-pnpm \d/);
    const refused = run('dlx', 'x');
    assert.equal(refused.status, 1);
    assert.match(refused.stderr, /refused-command/);
});
