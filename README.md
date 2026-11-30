# secure-pnpm

A supply-chain guard that wraps pnpm: it checks the project configuration, the lockfile and every dependency against a policy before pnpm runs, and refuses anything below it.

## Use it in a project

Requires Node.js 24.12 or later and pnpm on `PATH`, at the version the project pins.

1. Add this repository as a git submodule at `tools/secure-pnpm`.
2. Copy `templates/pnpm` to the project root and keep it executable. If the submodule lives elsewhere, edit the `tool` variable in that file.
3. Copy the settings of `templates/pnpm-workspace.yaml` into the project's `pnpm-workspace.yaml`. The `pnpmfile` setting must point to `hooks/pnpmfile.mjs` of the submodule.
4. Pin pnpm to one exact version in the root `package.json`:

    ```json
    "devEngines": {
        "packageManager": { "name": "pnpm", "version": "<x.y.z>", "onFail": "error" }
    }
    ```

5. Run every pnpm command through the launcher: `./pnpm install`, `./pnpm add <package>`, `./pnpm run <script>`. The hook refuses the pnpm commands it is loaded for when pnpm was started directly.
6. Run `./pnpm check` in CI. It verifies the whole setup and the committed lockfile without running any command, and exits with 1 on any violation.
7. In an editor that asks for a package manager as a Node.js package directory, choose `ide/pnpm` of the submodule.

## Policy

`policy.json` holds the floor: minimum release age, approved registries, allowed git sources, blocked packages, packages allowed to run build scripts, expected provenance, accepted `pnpm-workspace.yaml` keys and the malicious package list.

A project may add a `secure-pnpm.json` file at its root with any subset of those keys. This overlay can only tighten the policy; an overlay that loosens it is refused.

Its `submodules` key lists the git submodules whose packages are workspace members, for example `["packages/lib"]`. They are inspected like any other member; a submodule that is not listed is refused.
