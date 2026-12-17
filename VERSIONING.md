# Versioning and releasing

lanleak follows [Semantic Versioning 2.0.0](https://semver.org/), with an
explicit pre-1.0 policy (current phase).

## The rules for lanleak (0.x)

| Bump              | When                                                                                                                                     | Examples from this repo's history                                                 |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| **PATCH** `0.x.Y` | Bug fixes and tarball-metadata-only changes. No new user-facing capability.                                                              | 0.8.1 (ship plain JS — installed bin was broken), 0.16.1 (bind-address probe fix) |
| **MINOR** `0.X.0` | New backward-compatible features: flags, outputs, integrations. Output details may change; every change is called out in `CHANGELOG.md`. | 0.10.0 (MCP server), 0.17.0 (service checks), 0.19.0 (Host-header diagnostic)     |
| **MAJOR** `1.0.0` | Reserved for the first release where the CLI/JSON/SARIF/MCP contracts are declared stable.                                               | — not yet —                                                                       |

Pre-1.0 honesty note: in 0.x, _any_ release may technically contain
breaking-ish output changes. That is why the changelog records them.

Retroactive note: 0.15.2 was a metadata/docs-only bump published as a
MINOR. Under these rules it should have been a PATCH. It stays in history
as a lesson, not a precedent.

## Lockstep rule (learned the hard way at 0.16.1)

One release commit touches **both** version strings, plus the changelog:

- `export const VERSION = "X.Y.Z"` in `src/lanleak.js` (what `--version` prints)
- `"version": "X.Y.Z"` in `package.json` (what npm sees)

… and the release is tagged `vX.Y.Z` on that commit. If the two strings
ever disagree, `npm pack` ships a tarball whose `--version` lies.

## Release checklist

1. Tests green (`npm test`), live audit sanity-checked.
2. Bump both version strings; add the `CHANGELOG.md` entry.
3. Commit, push, tag `vX.Y.Z`, push tags (`git push --tags`).
4. Dry-run the tarball (`npm pack --dry-run`): confirm contents
   (bin/src/hooks/docs/AGENTS.md/README/LICENSE — never tests or `.git`).
5. **Stage, don't publish directly** (2FA accounts):
   `npm pack --pack-destination <tmp>` then
   `npm stage publish <tarball>`.
6. Wait for validation to clear (`npm stage list lanleak` → `status: staged`).
7. Approve with 2FA: web UI (Staged Packages → Approve → security key) or
   `npm stage approve <id> --otp=<code>`. Staging defers proof-of-presence
   to approval; approval is where 2FA is enforced.
8. Verify: `npm view lanleak version` and an `npx -y lanleak` smoke from a
   neutral directory.

## Staged-queue hygiene

- Keep **one** pending staged version when possible.
- Approve only the **newest** staged version. Approving an older staged
  version after a newer one regresses the `latest` dist-tag.
- Superseded staged entries: reject them in the web UI
  (`npm stage reject <id>` also requires 2FA) or let them expire.
  Staged entries are invisible to installs until approved.
- **Wedged-slot lesson (0.15.0):** a staged version created under a
  different auth flow became invisible to `npm stage list` yet blocked
  re-publishing that version string (E409). Recovery used there: bump to
  the next version and stage fresh. Never fight a wedged slot — move on.
- Never unpublish a live version (npm's rules effectively forbid it past
  72h anyway). Deprecate with a message instead, if ever needed.

## Tags

Git tags exist for every release from v0.3.0 (the first commit) through
v0.19.0. Versions 0.1.x–0.2.x predate the git repository and exist only as
npm-registry history and release notes. Future releases tag as they ship.
