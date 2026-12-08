# Releasing

## One-time repo settings (keeps Dependabot hands-off)

Run once, with the `gh` CLI logged in with the `workflow` scope (`gh auth refresh -h github.com -s workflow && gh auth setup-git`):

```bash
gh repo edit --enable-auto-merge --delete-branch-on-merge
gh api -X PUT repos/itxshakil/laravel-form-shield/branches/main/protection --input - <<'JSON'
{
  "required_status_checks": { "strict": false, "contexts": ["CI passed"] },
  "enforce_admins": false,
  "required_pull_request_reviews": null,
  "restrictions": null
}
JSON
```

After that, Dependabot's monthly PRs for GitHub Actions and the npm test tooling merge themselves when CI is green. `enforce_admins: false` means you can still push straight to `main`.

## Each release

1. Make sure CI on `main` is green.
2. Move `## [Unreleased]` entries in `CHANGELOG.md` under a dated version heading, update the compare links at the bottom, and commit.
   Every PR that changes behaviour adds its own `Unreleased` entry, so this step only dates them.
   It stays manual: `main` requires the `CI passed` check, so a workflow can't commit the changelog after a release without a personal token or a bypass rule.
3. Tag and push:

    ```bash
    git tag -s v2.0.1 -m "v2.0.1"
    git push origin v2.0.1
    ```

4. The Release workflow checks that the tag installs cleanly without dev dependencies. Then publish the draft release that release-drafter prepared, or run `gh release create v2.0.1 --notes-from-tag`.
   Check the draft's version first: it is resolved from PR labels, so a release whose PRs carry no labels resolves to a patch.
5. Check that Packagist shows the tag within about ten minutes. If it does not, check the GitHub hook (Packagist, your package, Settings) and press Update.

## Two-branch flow

- `main` is the current release line, 2.x.
  New work and fixes go there through PRs, and ship as `v2.x.y`, marked Latest.
- `1.x` gets security fixes only, until 2027-09-30.
  Those go through PRs against `1.x`, ship as `v1.x.y`, and are never marked Latest.
- CI runs on both branches.
- Release drafter keeps a separate draft for each branch.
  The `1.x` draft uses `.github/release-drafter-1x.yml`.
- When a security fix applies to both lines, fix it on `main` first, then cherry-pick it into `1.x`.

## Versioning

- Patch: bug fixes, docs, new disposable domains.
- Minor: new signals (off by default, or with a weight that can't quarantine on its own), new options, new integrations.
- Major: anything that changes a default verdict for existing traffic, renames a config key, or changes the stored columns.

Changing a default weight or the threshold changes verdicts for every installed app, so it's at least a minor version with a CHANGELOG note. Treat it as breaking if the change makes quarantining more likely.
