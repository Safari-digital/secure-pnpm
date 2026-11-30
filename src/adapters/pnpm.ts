import { execFileSync, spawn } from 'node:child_process';
import { accessSync, closeSync, constants, openSync, readSync, realpathSync, statSync } from 'node:fs';
import { delimiter, isAbsolute, join } from 'node:path';

const NAME = 'pnpm';
const OWN_NAME = 'secure-pnpm';
const HEAD_BYTES = 1024;
// Nothing on the command line overrides this level, and it keeps pnpm from switching to another version.
const NO_PIN = '--pm-on-fail=ignore';
const PROBE_TIMEOUT = 30_000;
const MAX_OUTPUT = 4 * 1024 * 1024;
const FORWARDED: readonly NodeJS.Signals[] = ['SIGINT', 'SIGTERM', 'SIGHUP'];

function isExecutable(path: string): boolean {
    try {
        accessSync(path, constants.X_OK);
        return statSync(path).isFile();
    } catch {
        return false;
    }
}

// A project launcher on PATH is a script that starts this tool again, not the package manager.
function isLauncher(path: string, launchers: readonly string[]): boolean {
    try {
        const bytes = Buffer.alloc(HEAD_BYTES);
        const fd = openSync(path, 'r');
        const head = bytes.toString('latin1', 0, readSync(fd, bytes, 0, HEAD_BYTES, 0));
        closeSync(fd);
        return launchers.includes(realpathSync(path)) || (head.startsWith('#!') && head.includes(OWN_NAME));
    } catch {
        return true;
    }
}

// First executable `pnpm` on PATH that is the real binary. Relative PATH entries (the current directory) are
// never searched; `launchers` are real paths of launcher scripts to skip.
export function findPnpm(env: Record<string, string>, launchers: readonly string[] = []): string | null {
    for (const dir of (env['PATH'] ?? '').split(delimiter)) {
        const candidate = join(dir, NAME);
        if (isAbsolute(dir) && isExecutable(candidate) && !isLauncher(candidate, launchers)) {
            return candidate;
        }
    }
    return null;
}

function probe(bin: string, args: string[], env: Record<string, string>, cwd: string): string {
    return execFileSync(bin, [NO_PIN, ...args], {
        cwd,
        env,
        encoding: 'utf8',
        timeout: PROBE_TIMEOUT,
        maxBuffer: MAX_OUTPUT,
        stdio: ['ignore', 'pipe', 'pipe'],
    });
}

// Version of the binary itself: a plain `--version` inside a pinned project may answer for another pnpm.
export function runningVersion(bin: string, env: Record<string, string>, cwd: string): string {
    return probe(bin, ['--version'], env, cwd).trim();
}

// Merged view of every explicitly set value, as pnpm reports it from the directory it is about to run in.
export function effectiveConfig(bin: string, env: Record<string, string>, dir: string): unknown {
    return JSON.parse(probe(bin, ['config', 'list', '--json'], env, dir));
}

export function spawnPnpm(bin: string, argv: string[], env: Record<string, string>, cwd: string): Promise<number> {
    return new Promise((done, failed) => {
        const child = spawn(bin, argv, { cwd, env, stdio: 'inherit' });
        const forward = (signal: NodeJS.Signals): void => {
            child.kill(signal);
        };
        const settle = (): void => {
            for (const signal of FORWARDED) {
                process.off(signal, forward);
            }
        };
        for (const signal of FORWARDED) {
            process.on(signal, forward);
        }
        child.on('error', (error) => {
            settle();
            failed(error);
        });
        child.on('close', (code) => {
            settle();
            done(code ?? 1);
        });
    });
}
