import { realpathSync } from 'node:fs';
import { isAbsolute } from 'node:path';

import { readCached } from '../src/adapters/malicious-list.ts';
import { loadPolicy } from '../src/adapters/policy-file.ts';
import { findRoot } from '../src/adapters/workspace.ts';
import { evaluate } from '../src/core/evaluate.ts';
import type { Dependency, MaliciousIndex, Policy, Violation } from '../src/core/types.ts';
import { ROOT_VARIABLE, isRecord, reason } from '../src/core/util.ts';

export type Manifest = Record<string, unknown>;
export type ReadPackage = (pkg: Manifest) => Manifest;

// Development dependencies of a resolved package are never installed.
const GROUPS = ['dependencies', 'optionalDependencies', 'peerDependencies'];
const LAUNCHER_HINT = 'run pnpm through the project launcher (./pnpm), which refreshes the list';

function text(value: unknown): string | undefined {
    return typeof value === 'string' && value !== '' ? value : undefined;
}

function refusal(subject: string, violations: readonly Violation[]): Error {
    const lines = violations.map(({ rule, message, hint }) => {
        return `  - [${rule}] ${message}${hint === undefined ? '' : ` (hint: ${hint})`}`;
    });
    return new Error([`secure-pnpm refused ${subject}:`, ...lines].join('\n'));
}

export function createReadPackage(policy: Policy, malicious: MaliciousIndex): ReadPackage {
    return (pkg) => {
        if (!isRecord(pkg)) {
            throw new Error('secure-pnpm refused a package manifest that is not an object');
        }
        const name = text(pkg['name']);
        const version = text(pkg['version']);
        const subject = name === undefined ? 'a package without a name' : `${name}${version === undefined ? '' : `@${version}`}`;
        const found: Violation[] = [];
        if (name !== undefined) {
            const self: Dependency = { name, direct: false };
            if (version !== undefined) {
                self.version = version;
            }
            found.push(...evaluate(policy, malicious, self));
        }
        for (const group of GROUPS) {
            const deps = pkg[group];
            if (deps === undefined || deps === null) {
                continue;
            }
            if (!isRecord(deps)) {
                throw new Error(`secure-pnpm refused ${subject}: ${group} is not an object`);
            }
            for (const [dep, specifier] of Object.entries(deps)) {
                if (typeof specifier !== 'string') {
                    throw new Error(`secure-pnpm refused ${subject}: ${group} has a malformed entry "${dep}"`);
                }
                found.push(...evaluate(policy, malicious, {
                    name: dep,
                    direct: false,
                    specifier,
                    via: `${group} of ${subject}`,
                }));
            }
        }
        if (found.length > 0) {
            throw refusal(subject, found);
        }
        return pkg;
    };
}

function workspaceRoot(): string | null {
    const named = process.env[ROOT_VARIABLE];
    if (named === undefined) {
        return findRoot(realpathSync(process.cwd()));
    }
    return isAbsolute(named) && findRoot(named) === named ? named : null;
}

function load(): ReadPackage {
    const root = workspaceRoot();
    if (root === null) {
        throw new Error('secure-pnpm: no pnpm-workspace.yaml found for this project');
    }
    const policy = loadPolicy(root);
    try {
        return createReadPackage(policy, readCached(policy, root, Date.now()).index);
    } catch (error) {
        throw new Error(`secure-pnpm: ${reason(error)}; ${LAUNCHER_HINT}`);
    }
}

let active: ReadPackage | null = null;

// Loaded lazily: pnpm imports this file for every command, most of which resolve nothing.
function readPackage(pkg: Manifest): Manifest {
    active ??= load();
    return active(pkg);
}

export const hooks = { readPackage };
