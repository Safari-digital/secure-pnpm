// Shared contracts. Core modules are pure: no I/O, no process access.

export type Violation = {
    rule: string;
    subject: string;
    message: string;
    hint?: string;
};

export type BlockedPackage = { pattern: string; reason: string };

export type MaliciousListPolicy = {
    source: string;
    maxBytes: number;
    minEntries: number;
    maxDropRatio: number;
    refreshMinutes: number;
    maxStaleMinutes: number;
};

export type Policy = {
    minimumReleaseAge: number;
    registries: string[];
    allowedGitSources: string[];
    blockedPackages: BlockedPackage[];
    blockedPackagesExclude: string[];
    allowedBuilds: string[];
    provenance: Record<string, string>;
    workspaceKeys: string[];
    // Submodules of the project whose packages may be workspace members.
    submodules: string[];
    maliciousList: MaliciousListPolicy;
    logRetentionDays: number;
};

// Package name -> affected versions, null meaning every version.
export type MaliciousIndex = ReadonlyMap<string, readonly string[] | null>;

export type Resolution = {
    integrity?: string;
    tarball?: string;
    gitHosted?: boolean;
    type?: string;
    repo?: string;
    commit?: string;
    directory?: string;
};

export type Dependency = {
    name: string;
    // Asked for by name (argv target, importer manifest) rather than pulled in.
    direct: boolean;
    version?: string;
    specifier?: string;
    resolution?: Resolution;
    // Where it was found: importer path, parent package, lockfile key.
    via?: string;
    // Workspace-relative path of the importer a link: specifier is read from.
    importer?: string;
};

export type CommandKind = 'install' | 'run' | 'read';

export type ParsedArgv = {
    ok: true;
    command: string;
    kind: CommandKind;
    // Value of -C/--dir, when given.
    dir: string | null;
    // True when -r, --filter or -w selects projects other than the one in the working directory.
    selects: boolean;
    // Package specs named on the command line (add, update, install <pkg>...).
    targets: string[];
    // Directories named on the command line (link).
    links: string[];
    // True when the command line asks for a frozen install.
    frozen: boolean;
    // Argv to hand over to pnpm: the input without -C/--dir, which the caller applies as the working directory.
    argv: string[];
};

export type RefusedArgv = { ok: false; violations: Violation[] };

export type PurgedEnv = { env: Record<string, string>; removed: string[] };

export type MaliciousList = {
    index: MaliciousIndex;
    fetchedAt: number;
    // Set when a freshly fetched list could not be stored: the hook, which only reads the cache, cannot use it.
    unsaved?: string;
};
