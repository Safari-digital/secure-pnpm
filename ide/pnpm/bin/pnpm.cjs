#!/usr/bin/env node
const { spawn } = require('node:child_process');
const { constants } = require('node:os');
const { join } = require('node:path');

const launcher = join(__dirname, '..', '..', '..', 'pnpm');
const child = spawn(launcher, process.argv.slice(2), { stdio: 'inherit' });

for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.on(signal, () => child.kill(signal));
}
child.on('error', (error) => {
    console.error(`secure-pnpm: ${launcher} could not be started: ${error.message}`);
    process.exit(1);
});
child.on('close', (code, signal) => process.exit(code ?? 128 + (constants.signals[signal] ?? 0)));
