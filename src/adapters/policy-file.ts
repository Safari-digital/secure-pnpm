// Location of this tool's own files and loading of the policy, shared by the launcher and the hook.

import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { tightenPolicy, validatePolicy } from '../core/policy.ts';
import type { Policy } from '../core/types.ts';
import { readOptional } from './files.ts';

export const TOOL_DIR = dirname(dirname(dirname(fileURLToPath(import.meta.url))));
export const HOOK_FILE = join(TOOL_DIR, 'hooks', 'pnpmfile.mjs');
export const SHIM_DIR = join(TOOL_DIR, 'shims');
export const OVERLAY_FILE = 'secure-pnpm.json';

const POLICY_FILE = 'policy.json';

// The floor shipped with this tool.
export function basePolicy(): Policy {
    const text = readOptional(join(TOOL_DIR, POLICY_FILE));
    return validatePolicy(text === null ? undefined : JSON.parse(text), POLICY_FILE);
}

// The floor, tightened by the optional project overlay.
export function loadPolicy(root: string): Policy {
    const overlay = readOptional(join(root, OVERLAY_FILE));
    return overlay === null ? basePolicy() : tightenPolicy(basePolicy(), JSON.parse(overlay), OVERLAY_FILE);
}
