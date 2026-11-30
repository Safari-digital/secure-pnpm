import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';

const ROOT = join(import.meta.dirname, '..');
const MANIFEST = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as Record<string, unknown>;
// typescript checks the sources; @types/node is what lets it check code written against Node itself.
const DEV_ONLY = ['@types/node', 'typescript'];
const EXACT = /^\d+\.\d+\.\d+$/;
const OTHER_MANAGERS = /\b(?:npx|yarn|bun|deno)\b/i;

function sources(dir: string): string[] {
    return readdirSync(join(ROOT, dir), { withFileTypes: true, recursive: true })
        .filter((entry) => entry.isFile())
        .map((entry) => join(entry.parentPath, entry.name));
}

test('SNPM-3 no runtime dependency, exact development tools only, one entry point', () => {
    for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies', 'bundledDependencies']) {
        assert.equal(MANIFEST[field], undefined, field);
    }
    const dev = MANIFEST['devDependencies'] as Record<string, string>;
    for (const [name, version] of Object.entries(dev)) {
        assert.ok(DEV_ONLY.includes(name), `unexpected devDependency ${name}`);
        assert.match(version, EXACT, name);
    }
    assert.deepEqual(MANIFEST['bin'], { 'secure-pnpm': './bin/secure-pnpm.ts' });
    // Everything that runs imports node: built-ins and relative files only.
    for (const file of [...sources('bin'), ...sources('hooks'), ...sources('src')]) {
        const imports = [...readFileSync(file, 'utf8').matchAll(/(?:from|import\()\s*'([^']+)'/g)].map((match) => match[1] ?? '');
        for (const specifier of imports) {
            assert.ok(specifier.startsWith('node:') || specifier.startsWith('.'), `${file} imports ${specifier}`);
        }
    }
});

test('SNPM-1 nothing that runs deals with another package manager', () => {
    for (const file of [...sources('bin'), ...sources('hooks'), ...sources('src'), ...sources('templates')]) {
        assert.doesNotMatch(readFileSync(file, 'utf8'), OTHER_MANAGERS, file);
    }
    assert.deepEqual(readdirSync(join(ROOT, 'bin')), ['secure-pnpm.ts']);
});
