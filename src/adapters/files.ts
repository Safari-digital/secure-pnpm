// File access shared by the adapters: tolerant reads and the project-local cache directory.

import { randomBytes } from 'node:crypto';
import {
    closeSync, constants, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync,
} from 'node:fs';
import { join } from 'node:path';

import { isRecord } from '../core/util.ts';

const CACHE_SEGMENTS = ['node_modules', '.cache', 'secure-pnpm'];

function hasCode(error: unknown, code: string): boolean {
    return isRecord(error) && error['code'] === code;
}

// Content of a file, or null when it does not exist.
export function readOptional(path: string): string | null {
    try {
        return readFileSync(path, 'utf8');
    } catch (error) {
        if (hasCode(error, 'ENOENT')) {
            return null;
        }
        throw error;
    }
}

export function cacheDir(root: string): string {
    return join(root, ...CACHE_SEGMENTS);
}

// Walks the cache path one segment at a time, so that nothing is created or used behind a symbolic link.
function ensureCacheDir(root: string, create = true): string {
    let dir = realpathSync(root);
    for (const segment of CACHE_SEGMENTS) {
        dir = join(dir, segment);
        try {
            if (create) {
                mkdirSync(dir);
            }
        } catch (error) {
            if (!hasCode(error, 'EEXIST')) {
                throw error;
            }
        }
        if (!lstatSync(dir).isDirectory()) {
            throw new Error(`${dir} is not a plain directory and could lead outside the project, refusing to use it`);
        }
    }
    return dir;
}

function open(root: string, name: string, flags: number, create: boolean): number {
    return openSync(join(ensureCacheDir(root, create), name), flags | constants.O_NOFOLLOW, 0o644);
}

// Content of a cache file, or null when it does not exist; a symbolic link is refused.
export function readCacheFile(root: string, name: string): string | null {
    let fd: number;
    try {
        fd = open(root, name, constants.O_RDONLY, false);
    } catch (error) {
        if (hasCode(error, 'ENOENT')) {
            return null;
        }
        throw error;
    }
    try {
        return readFileSync(fd, 'utf8');
    } finally {
        closeSync(fd);
    }
}

export function appendCacheFile(root: string, name: string, text: string): void {
    const fd = open(root, name, constants.O_WRONLY | constants.O_APPEND | constants.O_CREAT, true);
    try {
        writeFileSync(fd, text);
    } finally {
        closeSync(fd);
    }
}

// Same-directory temporary file then rename: readers never see a partial file.
export function writeAtomic(root: string, name: string, text: string): void {
    const dir = ensureCacheDir(root);
    const tmp = join(dir, `${name}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`);
    try {
        writeFileSync(tmp, text, { flag: 'wx' });
        renameSync(tmp, join(dir, name));
    } catch (error) {
        rmSync(tmp, { force: true });
        throw error;
    }
}
