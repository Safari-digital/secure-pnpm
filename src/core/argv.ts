import { COMMANDS, GLOBAL_OPTIONS, REFUSED } from './commands.ts';
import type { CommandSpec, OptionSpec } from './commands.ts';
import type { ParsedArgv, PurgedEnv, RefusedArgv, Violation } from './types.ts';
import { CONTROL, ROOT_VARIABLE, URL_SCHEME } from './util.ts';

// What pnpm reads as configuration, and what redirects or weakens the transport of pnpm, git and Node.js. Whoever
// sets the environment also sets PATH and HOME: the rest (NODE_OPTIONS, GIT_SSH_COMMAND...) stays theirs.
const ENV_DROPPED = new RegExp(`^(?:${[
    'p?npm_config_.*',
    '(?:https?|all|no)_proxy', 'proxy', 'node_use_env_proxy', 'git_proxy_command',
    'node_extra_ca_certs', 'node_use_system_ca', 'ssl_cert_(?:file|dir)',
    'node_tls_reject_unauthorized', 'sslkeylogfile', 'git_ssl_.*',
    ROOT_VARIABLE,
].join('|')})$`, 'is');
const SELECTORS = ['--recursive', '--filter', '--filter-prod', '--workspace-root'];
const PLAIN_WORD = /^[a-z][a-z0-9:-]{0,39}$/;
const OPTION_NAME = /^--?[a-z][a-z0-9-]*$/;

class Refusal extends Error {
    violation: Violation;

    constructor(violation: Violation) {
        super(violation.message);
        this.violation = violation;
    }
}

function refuse(rule: string, subject: string, message: string, hint: string): never {
    throw new Refusal({ rule, subject, message, hint });
}

// '--no-Ignore_scripts=false' -> 'ignorescripts'
export function normalizeKey(option: string): string {
    const eq = option.indexOf('=');
    const name = eq < 0 ? option : option.slice(0, eq);
    return name
        .replace(/^-+/, '')
        .toLowerCase()
        .replace(/^no[-_]/, '')
        .replace(/[-_]/g, '');
}

type State = {
    spec: CommandSpec | null;
    dir: string | null;
    selects: boolean;
    targets: string[];
    links: string[];
    frozen: boolean;
    help: boolean;
    subcommand: string | null;
};

// The tables are the whole allowlist: any other option, under any spelling, stops here.
function lookup(state: State, name: string): OptionSpec {
    const found = state.spec?.options.get(name) ?? GLOBAL_OPTIONS.get(name);
    if (found) return found;
    if (normalizeKey(name).startsWith('config.')) {
        return refuse(
            'config-override',
            '--config.<key>',
            'a --config.<key> option overrides the project configuration from the command line',
            'set the value in pnpm-workspace.yaml and have it reviewed',
        );
    }
    // The name is typed by the caller and may hold anything, a secret included.
    const shown = OPTION_NAME.test(name) ? name : '<option>';
    return refuse(
        'refused-option',
        shown,
        state.spec ? `${shown} is not an accepted option of "${state.spec.name}"` : `${shown} is not accepted before the command`,
        state.spec ? 'remove the option' : 'only workspace selection and output options may precede the command',
    );
}

function apply(state: State, spec: OptionSpec, name: string, value: string | null): void {
    if (spec.names.includes('--dir')) {
        if (state.dir !== null) refuse('refused-option', name, `${name} is given more than once`, 'pass it once');
        state.dir = value;
    }
    if (SELECTORS.some((selector) => spec.names.includes(selector))) state.selects = true;
    if (spec.names.includes('--frozen-lockfile')) state.frozen = true;
    if (spec.names.includes('--help')) state.help = true;
}

function separateValue(name: string, next: string | undefined): string {
    if (next === undefined || next === '' || next.startsWith('-')) {
        return refuse('refused-option', name, `${name} needs a value`, `write ${name}=<value>`);
    }
    return next;
}

// Returns how many extra argv entries were consumed.
function longOption(state: State, token: string, next: string | undefined): number {
    const eq = token.indexOf('=');
    const name = eq < 0 ? token : token.slice(0, eq);
    const inline = eq < 0 ? null : token.slice(eq + 1);
    const spec = lookup(state, name);
    if (spec.value === 'none') {
        if (inline !== null) {
            refuse('refused-option', name, `${name} is a flag and takes no value`, `write ${name} alone or remove it`);
        }
        apply(state, spec, name, null);
        return 0;
    }
    if (inline !== null) {
        if (inline === '') refuse('refused-option', name, `${name} needs a value`, `write ${name}=<value>`);
        apply(state, spec, name, inline);
        return 0;
    }
    if (spec.value === 'optional') {
        apply(state, spec, name, null);
        return 0;
    }
    apply(state, spec, name, separateValue(name, next));
    return 1;
}

// Combined shorts: every letter must be a listed flag; a value-taking one ends the group.
function shortOptions(state: State, token: string, next: string | undefined): number {
    for (let at = 1; at < token.length; at++) {
        const name = `-${token.charAt(at)}`;
        if (state.spec?.bareShorts && token.length > 2) {
            refuse(
                'refused-option',
                state.spec.name,
                `pnpm hands a combined or attached short option to the script after "${state.spec.name}"`,
                'write the option and its value as two words, use the long form, or place it before the command',
            );
        }
        const spec = lookup(state, name);
        if (spec.value !== 'required') {
            apply(state, spec, name, null);
            continue;
        }
        const rest = token.slice(at + 1);
        if (rest === '') {
            apply(state, spec, name, separateValue(name, next));
            return 1;
        }
        const value = rest.startsWith('=') ? rest.slice(1) : rest;
        if (value === '') refuse('refused-option', name, `${name} needs a value`, `write ${name} <value>`);
        apply(state, spec, name, value);
        return 0;
    }
    return 0;
}

function resolve(word: string): CommandSpec {
    const spec = COMMANDS.get(word);
    if (spec) return spec;
    const reason = REFUSED.get(word);
    if (reason !== undefined) {
        return refuse('refused-command', word, `"${word}" is not allowed: ${reason}`, 'the accepted commands are listed in src/core/commands.ts of this tool');
    }
    // pnpm would run a script, a local bin or any binary on PATH under that name.
    return refuse(
        'unknown-command',
        PLAIN_WORD.test(word) ? word : '(unknown command)',
        'unknown command: pnpm would run a script or any program of that name',
        'use "run <script>"',
    );
}

function isRelativePath(target: string): boolean {
    if (target === '' || CONTROL.test(target) || target.includes('\\') || URL_SCHEME.test(target)) return false;
    if (target.startsWith('/') || target.startsWith('~') || target.startsWith('@')) return false;
    if (target === '.' || target === '..') return true;
    // A bare word is a package name for pnpm, not a path.
    return target.startsWith('./') || target.startsWith('../') || target.includes('/');
}

function positional(state: State, spec: CommandSpec, word: string): void {
    if (spec.subcommands.length > 0 && state.subcommand === null) {
        if (!spec.subcommands.includes(word)) {
            refuse(
                'refused-command',
                `${spec.name} ${PLAIN_WORD.test(word) ? word : '(other)'}`,
                `"${spec.name}" only accepts: ${spec.subcommands.join(', ')}`,
                'change protected settings in pnpm-workspace.yaml and have them reviewed',
            );
        }
        state.subcommand = word;
        return;
    }
    if (spec.args === 'none') {
        refuse('refused-argument', spec.name, `"${spec.name}" takes no argument`, 'remove the extra argument');
    }
    if (spec.args === 'targets') state.targets.push(word);
    if (spec.args === 'paths') {
        if (!isRelativePath(word)) {
            refuse(
                'refused-link',
                spec.name,
                'link only accepts a relative path inside the repository',
                'write the path as ./dir or ../dir',
            );
        }
        // Where it leads depends on the directory, which the caller resolves.
        state.links.push(word);
    }
}

// Letters of a short group that precede `C`: `-rCdir` keeps `-r` once the directory is taken out.
function withoutDir(token: string): string[] {
    const kept = token.startsWith('--') ? '' : token.slice(1, token.indexOf('C'));
    return kept === '' ? [] : [`-${kept}`];
}

function parse(argv: string[]): ParsedArgv {
    const state: State = { spec: null, dir: null, selects: false, targets: [], links: [], frozen: false, help: false, subcommand: null };
    const forward: string[] = [];
    let optionsEnded = false;
    let at = 0;
    for (; at < argv.length; at++) {
        const token = argv[at];
        if (typeof token !== 'string') refuse('refused-argument', '(argv)', 'malformed argument list', 'pass strings');
        const spec: CommandSpec | null = state.spec;
        if (!optionsEnded && token === '--') {
            if (!spec) {
                refuse('refused-option', '--', '"--" before the command makes pnpm run any program', 'remove "--"');
            }
            // pnpm drops it and takes the next word as the script or program.
            if (spec.args === 'script') break;
            optionsEnded = true;
            forward.push(token);
            continue;
        }
        if (!optionsEnded && token.startsWith('-') && token.length > 1) {
            const before = state.dir;
            const used = token.startsWith('--')
                ? longOption(state, token, argv[at + 1])
                : shortOptions(state, token, argv[at + 1]);
            // The directory is applied by the caller, so that pnpm cannot read it another way.
            forward.push(...(state.dir === before ? argv.slice(at, at + 1 + used) : withoutDir(token)));
            at += used;
            continue;
        }
        if (!spec) {
            state.spec = resolve(token);
            forward.push(token);
            if (state.spec.args === 'verbatim') {
                at++;
                break;
            }
            continue;
        }
        if (token === '-') refuse('refused-argument', spec.name, '"-" is not an accepted argument', 'remove it');
        if (spec.args === 'script') break;
        positional(state, spec, token);
        forward.push(token);
    }
    forward.push(...argv.slice(at));
    const spec = state.spec;
    if (!spec) {
        if (state.help || argv.length === 0) {
            return { ok: true, command: 'help', kind: 'read', dir: state.dir, selects: false, targets: [], links: [], frozen: false, argv: forward };
        }
        return refuse('unknown-command', '(none)', 'no command given', 'name a command, for example "install"');
    }
    if (spec.subcommands.length > 0 && state.subcommand === null && !state.help) {
        refuse(
            'refused-command',
            spec.name,
            `"${spec.name}" needs one of: ${spec.subcommands.join(', ')}`,
            `write "${spec.name} ${spec.subcommands[0] ?? ''}"`,
        );
    }
    return {
        ok: true,
        command: spec.name,
        kind: spec.kind,
        dir: state.dir,
        selects: state.selects,
        targets: state.targets,
        links: state.links,
        frozen: state.frozen || spec.name === 'ci',
        argv: forward,
    };
}

export function parseArgv(argv: string[]): ParsedArgv | RefusedArgv {
    try {
        return parse(argv);
    } catch (error) {
        if (error instanceof Refusal) return { ok: false, violations: [error.violation] };
        throw error;
    }
}

// Returns the names of what was dropped, never the values.
export function purgeEnv(env: Record<string, string | undefined>): PurgedEnv {
    const kept: Record<string, string> = {};
    const removed: string[] = [];
    for (const [name, value] of Object.entries(env)) {
        if (ENV_DROPPED.test(name)) removed.push(name);
        else if (value !== undefined) kept[name] = value;
    }
    return { env: kept, removed };
}
