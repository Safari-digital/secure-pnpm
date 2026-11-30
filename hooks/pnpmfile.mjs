// Entry file loaded by pnpm, which only accepts .mjs/.cjs/.js. A Node.js too old to load TypeScript fails the import.
const supported = await import('../src/core/util.ts')
    .then(({ isNodeSupported }) => isNodeSupported(process.versions.node), () => false);

if (!supported) {
    throw new Error(`secure-pnpm needs Node.js 24.12 or later to run its pnpm hook, found ${process.versions.node}`);
}

// Set by the launcher for every pnpm it starts: without it, nothing was checked before this process.
if (process.env.SECURE_PNPM_ROOT === undefined) {
    throw new Error('secure-pnpm: pnpm was started directly; run every command through the project launcher (./pnpm)');
}

// pnpm silently ignores a pnpmfile that does not export `hooks`.
export const { hooks } = await import('./pnpmfile.ts');
