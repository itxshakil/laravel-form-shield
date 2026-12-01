# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.4.1] - 2026-12-01

### Fixed
- Livewire: after `resetFormShield()`, the shield script never armed the form again, because it remembered the `<form>` element and Livewire keeps the same element.
  The next real submit scored `no_js`, and an autofilled honeypot on it became a hard flag.
  The script now arms whenever the marker doesn't hold the current token.
- The README quick start, the Livewire docs and the installer's next steps called `FormShield::inspect($request, 'contact')` without saying to define the `contact` profile, so copying them threw on the first submit.
  They now show the profile, and the exception says how to define it.
- The README and Livewire examples sent side effects on `! $verdict->isSpam`, which is also true for a rate-limited submission.
  They now use `$verdict->passes()`.

## [1.4.0] - 2026-12-01

### Added
- `php artisan form-shield:digest` mails a summary of the submissions quarantined in the last day: counts by reason, the soft signals behind any score, and how many are waiting for review.
  A quarantined sender sees a normal success message, so this is how a real person caught by mistake gets found.
  Configure it with `FORM_SHIELD_DIGEST_TO` and, optionally, `FORM_SHIELD_REVIEW_URL`, and schedule it.
- Laravel Boost guidelines: pick `itxshakil/laravel-form-shield` in `php artisan boost:install` and your AI agent learns where the shield goes and how to inspect, store and test.

### Fixed
- Two concurrent requests could both take the last slot under a rate cap, because the count was read and written separately.
  Each attempt is now counted first and compared after, and a rejected request's counts are taken back.

## [1.3.0] - 2026-12-01

### Added
- `php artisan form-shield:doctor` checks the setup problems a test suite won't notice and exits non-zero on a failure.
  It checks the `APP_KEY`, an autofill-prone honeypot name, an `array` or `null` cache outside local, profiles and weights at the threshold, the exemption model, the log table under `store.auto`, and the PCRE JIT.
- A Form Shield section in `php artisan about`.
- `form-shield:report --json`, for CI and dashboards.
- `exemption.max_per_day` (default 3): how many times a day one email address may use the known-sender exemption on a profile.
- The `form-shield-payload-migration` publish tag, which widens the log's payload column on an existing table.

### Changed
- A published config's maps (`weights`, `exemption`, `content`, `rate_limits`, `store` and the rest) are merged over the package's one level deep, so a key added in a later version takes its default instead of being missing.
  Lists and `profiles` are used as published.
  Deleting a weight's line no longer turns a signal off; set the weight to `0`.
- The known-sender exemption is limited per address per day.
  A scraped customer address used to carry a bot past scoring indefinitely.
- New installs create the log's `payload` column as `LONGTEXT`.
- The installer tells you to place `<x-form-shield />` just before the submit button, as the docs do.

### Fixed
- An encrypted payload over 64KB, such as one long non-ASCII message, failed to save to MySQL's `TEXT` column, and the visitor got an error under `store.auto`.
- Redacted keys are dropped from the log payload at any depth, so `user[password]` no longer reaches it.

### Upgrading
- If you deleted weight lines to turn signals off, set those weights to `0`.
- If you use the built-in log: `php artisan vendor:publish --tag=form-shield-payload-migration && php artisan migrate`.
- Set `exemption.max_per_day` to `null` to keep exemptions unlimited.

## [1.2.1] - 2026-12-01

### Security
- Livewire: `inspectFormShield()` scored any key the browser wrote into the client-writable `formShield` array over the component's own values.
  A bot could score a clean `message` or borrow a customer's `email` for the known-sender exemption.
  Only the three shield inputs are read from it now.
- A clean decoy key could hide the stored one: only the first non-empty key in each `inputs` list was checked.
  Every listed key is checked now; see Changed.
- An email domain containing a NUL byte made the DNS check throw, a 500 for the visitor.
  Domains that aren't valid hostnames, or are over 253 characters, are no longer looked up, and the cache key is hashed so a long domain fits a database cache column.
- The `<a href` markup check took seconds on a 50KB message without the PCRE JIT.
  The attribute run is now bounded.
- One invalid UTF-8 byte switched `foreign_script` off for the message.
  Input text is now scrubbed before the checks run.

### Changed
- The text checks read every `inputs.message` and `inputs.name` key together, `foreign_script` checks each message key on its own, and `disposable_email` and `no_mx` check every email key.
  A form that posts two of the listed message keys gets a different `duplicate` fingerprint than before, once.
- The known-sender exemption applies only when every `inputs.email` key holds the same address.
- `no_mx` cache keys changed, so each domain is looked up once more after upgrading.

## [1.2.0] - 2026-12-01

### Added
- Attempts are counted per network as well as per IP (`rate_limits.network_prefix`, /24 and /64 by default), because bot networks rotate through addresses in one /24 to stay under per-IP caps.
- `rate_limits.per_network_per_day`: an optional per-profile cap on that count. Off by default.
- `busy_network` soft signal (weight 2): fires once the sender's network passes `busy_network_after` (default 5) attempts on the profile today, hard-flagged ones included. On its own it can't quarantine; with `no_js` it does.

### Changed
- The default honeypot name is `form_reference` instead of `fax_number`, which autofill can recognise. A published config keeps its own name.
  Tests or SPA markup that hard-code `fax_number` should read `FormShield::fieldNames()['honeypot']`, and published views need re-publishing to get the opt-out attributes.
  Forms rendered before the rename post the old name until they expire, which fires `unexpected_fields` where `allowed_fields` is set.
- Docs place `<x-form-shield />` last in the form, just before the submit button, so the honeypot is never the first text input that password managers fill.
- A test that posts a filled honeypot to prove quarantine must now send no script marker: `$this->formShieldFields(withJs: false)`.

### Fixed
- Browser and password-manager autofill could fill the honeypot, so a real person was quarantined silently.
  A filled honeypot is now hard only when the shield script didn't run.
  When it did, the fill scores as the new soft signal `honeypot_with_js` (weight 3, below the threshold), so it takes one more signal to quarantine, and a known sender is exempt.
- The honeypot input carries the password-manager opt-outs `data-1p-ignore`, `data-lpignore="true"`, `data-bwignore` and `data-form-type="other"`.

### Upgrading
- A published config has no weights for the new signals; add `'honeypot_with_js' => 3` and `'busy_network' => 2` to `weights` (`honeypot_with_js` falls back to 3 on its own).
- Misconfigured trusted proxies now matter even with every cap off: every visitor would count against one network.
- See the README's [Upgrading](README.md#12) section for the honeypot rename, published views and test changes.

## [1.1.0] - 2026-11-03

### Added
- `requires_token` profile option, for forms the app cannot render (a form on another site, a webhook). The token, `expired` and `too_fast` checks are skipped and `no_js` never fires; the honeypot still applies.
- `exemption.without_global_scopes`, so a tenant or soft-delete scope cannot hide an existing customer from the known-sender exemption.
- Content signals: with `content.signals` on, the `NoSpamContent` checks also score as the soft signals `excessive_links`, `link_markup` and `blocked_phrase`, for forms that cannot show an error.
- `form-shield:columns --no-index`, for tables whose `is_spam` index is built concurrently in its own migration.
- `form-shield:report --without-global-scopes`, for models whose global scopes hide quarantined rows.

### Changed
- Dev tooling: jsdom 25 → 30 for the JS tests.
- CI: a single `CI passed` check that summarises every job, for branch protection.
- Dependabot PRs for CI actions and dev-only npm tooling merge themselves once CI passes.

### Upgrading
- A published config has no weights for the content signals; add them before turning on `content.signals`, or they score 0.

## [1.0.1] - 2026-10-03

### Changed
- CI: updated `actions/checkout` and `actions/setup-node` to v7, `ramsey/composer-install` to v4, `actions/labeler` to v7 and `release-drafter` to v7. Removes the Node.js 20 deprecation warnings on every job. The JS tests now run on Node 24.
- Dependabot now opens one grouped PR a month for GitHub Actions, plus one for the npm dev tooling, instead of one PR per update.

No changes to the package code.

## [1.0.0] - 2026-10-03

First release. It ships what was planned as 1.0, 1.1 and 1.2 in a single version.

### Core
- `FormShield::inspect()` returns a `Verdict`: clean, flagged, expired or rate limited, always with the full signal map and score.
- Hard signals: honeypot, missing or forged token, too fast. Plus an expired state for forms open past `max_age_seconds`.
- Soft signals: `no_js`, `duplicate`, `disposable_email`, `no_mx` (deferred and cached), `foreign_script`, `no_user_agent`, `url_in_name`.
- Known-sender exemption that runs after the hard signals.
- Profiles: per-form threshold, weights, input map, timing, signal set, exemption and caps.
- Custom signals: `extend()` (soft), `extendHard()`, `DeferredSignal`, `forget()`.
- `<x-form-shield />` Blade component and the `@formShieldScripts` directive (CSP-nonce aware).
- `NoSpamContent` validation rule: link count, link markup, blocked phrases.
- `HasSpamVerdict` model trait and the `$table->spamColumns()` / `dropSpamColumns()` migration macros. Labels never overwrite the detector's record.
- `form-shield:report`: per-signal precision against reviewed rows, false positives and misses.
- Testing: `FormShield::fake()` with assertions, and the `InteractsWithFormShield` trait.

### Setup and storage
- `form-shield:install`: publishes the config and asks where verdicts go (an existing table, or the built-in log). Takes `--table`, `--log`, `--migrate` and `--force` for non-interactive use.
- `form-shield:columns {table}`: writes the migration adding the spam columns to an existing table. Refuses tables that already have them and never writes a duplicate.
- Built-in submissions log (`form_shield_submissions`, `ShieldSubmission` model) for forms that don't store posts: `FormShield::record()`, `FormShield::recorded()`, optional auto-logging, encrypted payloads with redaction, polymorphic subject, prunable after `retention_days`.
- `form-shield:report` defaults to the built-in log when no model is given.
- `Model::createWithVerdict($data, $verdict)` on `HasSpamVerdict`: your data goes through `$fillable`, the verdict columns are force-filled, so they're never silently dropped.
- Enums: `VerdictStatus` (`$verdict->status`), `Reason` (built-in reasons, with `$verdict->knownReason()` and `hasReason()`), `BuiltInSignal`, `SpamSource`, `StorageOption`.
- The installer validates the table name first and exits non-zero on failure. It never runs `migrate` while a target table is missing, keeps an existing config unless `--force` is given, and offers to run migrations interactively.

### Livewire, SPAs and middleware (planned 1.1)
- `WithFormShield` Livewire trait and `<x-form-shield wire />`.
- `form-shield:{profile}` middleware and the `$request->spamVerdict()` macro.
- Optional JSON fields endpoint, plus a `client.js` helper for Inertia, Vue, React and cross-origin forms.
- New signals: `gibberish` and `unexpected_fields`.

### Rate limits and events (planned 1.2)
- Per-profile daily and global hourly caps per IP, with an IPv4/IPv6 CIDR allowlist and a `rate_limited` verdict (a 429 from the middleware).
- Events: `SubmissionInspected`, `SubmissionQuarantined`, `SubmissionReviewed`.

[Unreleased]: https://github.com/itxshakil/laravel-form-shield/compare/v1.4.1...HEAD
[1.4.1]: https://github.com/itxshakil/laravel-form-shield/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/itxshakil/laravel-form-shield/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/itxshakil/laravel-form-shield/compare/v1.2.1...v1.3.0
[1.2.1]: https://github.com/itxshakil/laravel-form-shield/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/itxshakil/laravel-form-shield/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/itxshakil/laravel-form-shield/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/itxshakil/laravel-form-shield/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/itxshakil/laravel-form-shield/releases/tag/v1.0.0
