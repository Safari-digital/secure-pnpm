// Command and option tables for pnpm 12.23.0. Data only: what is not listed here is refused.

import type { CommandKind } from './types.ts';

type OptionValue = 'none' | 'required' | 'optional';

export type OptionSpec = {
    // Every accepted spelling, long and short, exactly as pnpm documents them.
    names: string[];
    // 'required': `--opt v` or `--opt=v`; 'optional': only `--opt=v`; 'none': bare flag.
    value: OptionValue;
};

// What the words following the command are.
//   none     no positional accepted
//   targets  package specs, judged by the caller
//   paths    relative paths only (link)
//   free     names or patterns that install nothing new; options stay inspected
//   script   the first positional and everything after it is handed to a script, verbatim
//   verbatim everything after the command is handed to a script, verbatim
type Args = 'none' | 'targets' | 'paths' | 'free' | 'script' | 'verbatim';

export type CommandSpec = {
    name: string;
    kind: CommandKind;
    args: Args;
    options: Map<string, OptionSpec>;
    // When set, the first positional must be one of these.
    subcommands: string[];
    // pnpm hands `-Cdir`, `-C=dir` and `-rw` to the script here: only single-letter shorts are options.
    bareShorts: boolean;
};

// 'names... <v>' takes a value, 'names... [=v]' takes one only with `=`.
function option(text: string): OptionSpec {
    const words = text.split(' ');
    const last = words[words.length - 1];
    if (last === '<v>') return { names: words.slice(0, -1), value: 'required' };
    if (last === '[=v]') return { names: words.slice(0, -1), value: 'optional' };
    return { names: words, value: 'none' };
}

function optionMap(texts: readonly string[]): Map<string, OptionSpec> {
    const map = new Map<string, OptionSpec>();
    for (const text of texts) {
        const spec = option(text);
        for (const name of spec.names) map.set(name, spec);
    }
    return map;
}

// The only options accepted before the command; also accepted after it.
export const GLOBAL_OPTIONS = optionMap([
    '-C --dir <v>',
    '-F --filter <v>',
    '--filter-prod <v>',
    '-r --recursive',
    '-w --workspace-root',
    '--reporter <v>',
    '--loglevel <v>',
    '--color [=v]',
    '--no-color',
    '--stream',
    '--aggregate-output',
    '--parallel',
    '--sort',
    '--no-sort',
    '--reverse',
    '--workspace-concurrency <v>',
    '--fail-if-no-match',
    '--include-workspace-root',
    '-s --silent',
    '--no-progress',
    '--bail',
    '--no-bail',
    '-h --help',
]);

const SCOPE = ['-P --prod --production', '-D --dev', '--no-optional'];

const INSTALL = [
    ...SCOPE,
    '--ignore-scripts',
    '--frozen-lockfile',
    '--no-frozen-lockfile',
    '--prefer-frozen-lockfile',
    '--no-prefer-frozen-lockfile',
    '--lockfile-only',
    '--fix-lockfile',
    '--offline',
    '--prefer-offline',
];

const LISTING = [...SCOPE, '--depth <v>', '--json', '--long', '--parseable', '--exclude-peers'];

type Row = [name: string, aliases: string[], args: Args, options: string[], subcommands?: string[]];

const INSTALL_COMMANDS: Row[] = [
    ['install', ['i'], 'targets', INSTALL],
    ['ci', ['clean-install', 'ic', 'install-clean'], 'none', INSTALL],
    // Positionals go to the test script.
    ['install-test', ['it'], 'free', INSTALL],
    ['add', [], 'targets', [
        '-P --save-prod',
        '-D --save-dev',
        '-O --save-optional',
        '-E --save-exact',
        '--save-peer',
        '--workspace',
        '--ignore-scripts',
        '--lockfile-only',
    ]],
    ['update', ['up', 'upgrade'], 'targets', [
        ...SCOPE,
        '-L --latest',
        '-i --interactive',
        '-E --save-exact',
        '--depth <v>',
        '--workspace',
        '--no-save',
        '--ignore-scripts',
        '--lockfile-only',
    ]],
    ['remove', ['rm', 'uninstall', 'un', 'uni'], 'targets', [
        '-P --save-prod',
        '-D --save-dev',
        '-O --save-optional',
        '--lockfile-only',
    ]],
    ['dedupe', [], 'none', ['--check', '--ignore-scripts', '--lockfile-only', '--offline', '--prefer-offline']],
    ['prune', [], 'none', [...SCOPE, '--ignore-scripts']],
    ['fetch', [], 'none', ['-P --prod --production', '-D --dev']],
    // A project script of the same name replaces these two built-ins.
    ['rebuild', [], 'free', ['--pending']],
    ['rb', [], 'free', ['--pending']],
    ['link', ['ln'], 'paths', ['--hard']],
    ['unlink', ['dislink'], 'free', []],
    ['patch', [], 'free', ['--ignore-existing']],
    ['patch-remove', [], 'free', []],
];

const RUN_COMMANDS: Row[] = [
    ['run', ['run-script'], 'script', ['--if-present', '-s --sequential', '--resume-from <v>']],
    ['exec', [], 'script', ['-c --shell-mode']],
    // Options are parsed by pnpm until the first positional or `--`.
    ['restart', [], 'script', ['--if-present']],
    ['test', ['t', 'tst'], 'verbatim', []],
    ['start', [], 'verbatim', []],
    ['stop', [], 'verbatim', []],
    // Runs the project's prepack/prepare scripts.
    ['pack', [], 'none', ['--dry-run', '--json']],
];

const READ_COMMANDS: Row[] = [
    ['list', ['ls'], 'free', [...LISTING, '--only-projects', '--lockfile-only']],
    ['ll', ['la'], 'free', [...LISTING, '--only-projects', '--lockfile-only']],
    ['why', [], 'free', LISTING],
    ['outdated', [], 'free', [
        ...SCOPE,
        '--compatible',
        '--long',
        '--json',
        '--no-table',
        '--format <v>',
        '--sort-by <v>',
    ]],
    // `--fix` rewrites overrides: not listed.
    ['audit', [], 'none', [...SCOPE, '--json', '--audit-level <v>', '--ignore-registry-errors']],
    ['licenses', ['licences'], 'free', [...SCOPE, '--json', '--long']],
    ['peers', [], 'free', ['--json', '--lockfile-only']],
    ['root', [], 'none', []],
    ['bin', [], 'none', []],
    ['view', ['info', 'show', 'v'], 'free', ['--json']],
    ['sbom', [], 'none', [
        ...SCOPE,
        '--sbom-format <v>',
        '--sbom-type <v>',
        '--sbom-spec-version <v>',
        '--lockfile-only',
        '--exclude-peers',
    ]],
    ['ignored-builds', [], 'none', []],
    ['find-hash', [], 'free', []],
    ['help', [], 'free', []],
    ['doctor', [], 'none', ['--offline', '--json']],
    ['config', ['c'], 'free', ['--json'], ['get', 'list']],
    ['store', [], 'free', [], ['path', 'status']],
];

// Commands whose trailing words go to a script, attached and combined short options included.
const BARE_SHORTS = ['run', 'exec', 'restart', 'install-test'];

export const COMMANDS = new Map<string, CommandSpec>();

function register(kind: CommandKind, rows: Row[]): void {
    for (const [name, aliases, args, options, subcommands] of rows) {
        const spec: CommandSpec = {
            name,
            kind,
            args,
            options: optionMap(options),
            subcommands: subcommands ?? [],
            bareShorts: BARE_SHORTS.includes(name),
        };
        for (const word of [name, ...aliases]) COMMANDS.set(word, spec);
    }
}

register('install', INSTALL_COMMANDS);
register('run', RUN_COMMANDS);
register('read', READ_COMMANDS);

// Real pnpm commands (and bin aliases) that are never forwarded, with the reason shown to the user.
const REFUSED_COMMANDS: [reason: string, words: string[]][] = [
    [
        'downloads and runs code outside the lockfile',
        ['dlx', 'create', 'pnpx', 'pnx', 'env', 'runtime', 'rt', 'pipeline', 'import'],
    ],
    ['replaces or bypasses the pinned pnpm', ['self-update', 'with', 'setup', 'shim', 'pm']],
    [
        'changes a protected setting; edit pnpm-workspace.yaml and have it reviewed',
        ['approve-builds', 'approve', 'permissions', 'set', 'catalog', 'patch-commit'],
    ],
    ['a project script of the same name replaces this built-in', ['clean', 'purge', 'tasks', 'deploy']],
    ['use "config get <key>"', ['get']],
    ['use "-r <command>"', ['recursive', 'multi', 'm']],
    [
        'writes to the registry or to registry credentials',
        [
            'publish', 'stage', 'unpublish', 'deprecate', 'undeprecate', 'access', 'dist-tag', 'dist-tags',
            'owner', 'owners', 'team', 'star', 'unstar', 'profile', 'token', 'login', 'adduser', 'logout',
        ],
    ],
    [
        'not part of the guarded workflow',
        [
            'init', 'pkg', 'set-script', 'ss', 'edit', 'change', 'version', 'lane', 'pack-app', 'cache',
            'completion', 'completion-server', 'prefix', 'cat-file', 'cat-index', 'whoami', 'ping', 'search',
            's', 'se', 'find', 'stars', 'fund', 'bugs', 'issues', 'docs', 'home', 'repo',
        ],
    ],
];

export const REFUSED = new Map<string, string>();
for (const [reason, words] of REFUSED_COMMANDS) {
    for (const word of words) REFUSED.set(word, reason);
}
