# Contributing

## Setup

- Node 24 is the pinned development version (`mise.toml`); Node >= 22 is the
  engines floor.
- Install from the lockfile with `npm ci`. The lockfile is authoritative;
  dependency changes go through it, never through a plain `npm install`.

## Verify before commit

The CI gate is the contract. Run it in order:

```sh
npm run format:check
npm run lint
npm test
npm run build
```

CI also runs the package smoke test (`scripts/smoke-package.sh`), which packs
the tarball and imports it as CJS and ESM.

`npm test` runs the Node native test runner over `test/**/*.test.ts`; test
conventions live in `test/AGENTS.md`.

## Branches and commits

- Branch from `master` as `<owner>/dev-<card>-<summary>`.
- Conventional commit titles: `feat:`, `fix:`, `chore:`, `docs:`, `test:`,
  `style:`. One logical change per PR.
- Add a test for changed behavior, mirroring the `lib/` structure under
  `test/`.
- CI must be green on the PR before merge. A feature PR may pre-bump
  `package.json`; otherwise the release script owns version bumps (see
  `RELEASE.md`).
