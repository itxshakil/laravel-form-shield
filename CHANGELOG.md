# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [2.0.3] - 2026-12-28

### Fixed
- `no_mx` no longer fires for, or remembers, a DNS lookup that failed.
  A domain without records is asked again after an hour instead of a day.
- Actions held with `unlessSpam()` are kept on the log row when the subject passed to `record()` doesn't hold them.

### Security
- The queued re-score job is encrypted: its payload held the sender's email and message.

## [2.0.2] - 2026-12-09

### Fixed
- `php artisan view:cache` (and so `php artisan optimize`) no longer fails in apps without Laravel Pulse.
  The Pulse card's view sat in the package's always-registered view path, and `view:cache` compiles every registered view, so its `x-pulse::` components could not be resolved.
  The card's view is now registered, and published with `form-shield-views`, only when Pulse's service provider is loaded; its name `form-shield::pulse.card` is unchanged.

## [2.0.1] - 2026-12-08

### Fixed
- Marking a soft-deleted record, or one a global scope hides, as ham or spam now locks it, clears its held actions and releases them once.
  The review read the row through the model's scopes, so it found nothing and left the held actions in place.
- `HasSpamVerdict::applyRescoredVerdict()` is now protected.
  It was public and marked `@internal`; an app that called it saved a verdict without noting it, so an older re-score job could overwrite that verdict.

## [2.0.0] - 2026-12-08

The 2.0 line.
Read [UPGRADING.md](UPGRADING.md) before you move a 1.x app: `composer require itxshakil/laravel-form-shield:^2.0`, `php artisan form-shield:upgrade`, `php artisan migrate`.

### Added
- `php artisan form-shield:upgrade` moves a 1.x app to 2.0: it backs up and rewrites the config, generates `FORM_SHIELD_HASH_KEY`, writes the table migrations, and lists the code that still uses a 1.x name.
  The 1.x settings go in `form-shield.v1-overrides.php` in the project root, laid over the new config while it exists, with lists replaced whole and each `env()` call kept on its own key.
  The backup goes to `storage/app/form-shield/form-shield.v1.php`, and the 1.x token window reads `FORM_SHIELD_LEGACY_UNTIL`, to be set at deploy.
  A Rector set (`FormShieldSetList::V2`) rewrites the common code changes.
- Challenges: a policy with a challenge band (`challengeAbove()`, `quarantineAbove()`) parks a grey-zone submission, answers with a challenge, and replays the original submission once it is solved.
  Drivers: a self-hosted proof of work (ALTCHA compatible, the default), Turnstile, hCaptcha and Friendly Captcha.
  Solving waives the challenge band only: the replay is scored again, keeps the visitor's address, and still quarantines in the quarantine band.
  A Livewire re-run or an upload resubmission gets a single-use pass, kept server-side and bound to the policy, the scored input and the session.
  `FormShield::respond()` returns the challenge response for controllers that do not use the middleware.
- Escalating bans (`bans`, `banAfter()`), and a per-form cap, `rate_limits.per_form_per_minute`.
  A banned sender is counted against the caps like anyone, and its verdicts are not logged.
- Held actions: `$verdict->unlessSpam()` holds a side effect on a quarantined record, and `markAsHam()` runs it once the review is committed.
  Each held entry is signed with a key derived from `FORM_SHIELD_HASH_KEY` and checked before it is unserialised.
  New `spam_held` column and `SubmissionReleased` event.
- Report-only mode (`report_only`, `reportOnly()`) for challenges, bans and rate limits.
  It records `would_*` findings, and `form-shield:report` and the digest show them.
- Verdicts carry an `action`, an `actor` and every `findings` entry, and `passes()` is true only for `Action::Allow`.
- Fluent per-form policies: `FormShield::policy('contact')->threshold(5)->signal(...)`, plus `policyUsing()` to choose the policy per request and `cachePrefixUsing()` to separate tenants.
  A form rendered without a profile is minted for the policy the resolver picks.
- Livewire components name their policy in `formShieldProfile()`, used by mount, reset and inspection.
  A 1.x component that only passes a name to `inspectFormShield()` keeps working with its `default` token.
- One `signals` config block per signal (`enabled`, `weight`, `mode`, `options`).
  `mode: report` records a signal's findings without letting them count, and a signal that throws no longer fails the request.
- Tokens are versioned and signed, bound to the profile, and verified against `APP_PREVIOUS_KEYS`.
  A token minted for `default` is still accepted on any policy, as every 1.x token was, and records a weight-0 `unbound_token` finding so `form-shield:report` shows the unbound forms.
  A token no key verifies is quarantined as `no_token`.
  `tokens.bind_session`, `tokens.single_use` and `tokens.legacy_until` are new.
- A queued re-score (`RescoreSubmission`, `SubmissionRescored`) runs the networked checks on a saved record, from a redacted `SubmissionSnapshot`, and leaves reviewed rows alone.
- New events: `SubmissionThrottled`, `SignalFailed`, `SubmissionRescored` and `SubmissionReleased`.
- Storage: the `spam_action`, `spam_actor`, `spam_profile`, `spam_campaign` and `spam_held` columns, keyed hashes of the IP, network and email (`FORM_SHIELD_HASH_KEY`), a `Recorder` contract, and `form-shield:columns --upgrade`.
- Client v2: the endpoint returns `names`, `values` and `expires_at`, and the script re-arms forms after restores and navigation and refreshes tokens before they expire.
  The module will be published to npm as `@itxshakil/form-shield`, with types for the client and `challenge.js`.
  The challenge solver runs in a Web Worker (`worker-src blob:`) and on the page where a worker is refused.
- Verified agents (experimental): Web Bot Auth signatures (Ed25519, `draft-ietf-webbotauth-httpsig-protocol-01`) are checked against the agent's key directory.
  `agent_policy` is `score` by default; `allowAgents([...])`, `scoreAgents()` and `blockAgents()` set it per policy.
  Only agents named in `allowed_agents` skip `no_js` and `too_fast`: a valid signature proves key ownership, not trust.
  The key directory fetch pins DNS, refuses redirects and private addresses, and caps the body at 64 KB.
- Edge adapters read Cloudflare bot scores and Vercel BotID verdicts, only from a trusted proxy that sends the shared `edge.secret`.
  New `edge_bot_score` signal, in report mode.
- New signals:
  - `campaign`: near-duplicate messages from several senders, found with a SimHash fingerprint;
  - `injection_like`: a weight-0 label for text that reads like an attempt to steer a language model, read with `$verdict->injectionLike()`;
  - `header_mismatch` and `behaviour`, both in report mode;
  - `reputation`: a local, decaying score learned from `markAsSpam()` and `markAsHam()`, in report mode, stored in the new `form_shield_reputation` table.
- An AI classifier (experimental, off by default) scores grey-zone submissions through `laravel/ai` or any OpenAI-compatible endpoint.
  It sends redacted text only, and stops at a monthly spending cap.
- `php artisan form-shield:tune` proposes weights from the precision of each signal in the report, and `--write` puts them in the overrides file.
- `php artisan form-shield:privacy:export` and `form-shield:privacy:erase` answer access and erasure requests for an email address.
  Retention is set per policy, and `docs/privacy.md` lists every outbound call.
- A Laravel Pulse card for actions, reasons and campaigns.
- `form-shield:digest --channel=slack` and `--channel=webhook`; a webhook body is signed with `webhook_secret`.
- Form descriptions (experimental, off by default): `Policy::describe()` adds WebMCP attributes to a form and serves its description at `/.well-known/form-shield/{policy}`.
- `docs/protocol.md` specifies the token, marker, proof of work and fingerprint formats, with JSON test vectors, for ports to other languages.
- `docs/owasp.md` maps the package to the OWASP automated threats and ASVS.
- Doctor checks for the hash key, `APP_PREVIOUS_KEYS`, the 1.x token window, `no_mx` without storage, challenge drivers, challenge bands and the new columns.

### Changed
- PHP 8.3, `ext-sodium` and `ext-mbstring` are required, with Laravel 12.71 or 13.45 and later.
- The timestamp token is `v2.<issued_at>.<profile>.<nonce>.<mac>`, and the JS marker is `sha256("form-shield-marker:" + token)`.
- `SubmissionInspected` and `SubmissionQuarantined` carry a `SubmissionSnapshot` and fire after storage.
- `VerdictStatus` has a `Challenge` case, so an exhaustive `match` on it needs a new arm.
- An undefined profile falls back to `default` with one logged warning, where it threw.
- The built-in log stores keyed hashes by default.
  Set `store.raw_identifiers` to keep the raw IP and email.
- `foreign_script` is off until you name the scripts your visitors write in.
- The MX check, and any `DeferredSignal`, never runs before the response: it runs in a queued re-score once the verdict is saved on a record.
  Set `options.inline` on a signal to run it during inspection, as in 1.x.
- Rate limit, exemption and duplicate cache keys hold keyed hashes, and the caps and bans use `cache_store` when it is set.
- `form-shield:report --profile` filters on the stored policy name, and reads every row without it.
- A hard-flagged verdict lists the soft findings too, and the stateful soft signals run on it.
- `FormShield::extend()` closures receive a `Policy`, may return a `Finding`, and no longer write to the config.

### Removed
- The 1.x top-level keys `weights`, `allowed_scripts`, `busy_network_after`, `email_dns_check`, `disposable_domains`, `disposable_domains_file` and `content` are gone from the package config.
  A published config that still has them is read.
- The `fields` key of the fields endpoint response, now `values`.

### Fixed
- Under Octane, the disposable domain list, the signal registry and the shield script were cached for the life of the worker.
  They are now reread when the file changes, or resolved per request.
- A column added by a migration after a worker booted is picked up without a restart.

### Upgrading
See [UPGRADING.md](UPGRADING.md).
The 1.x `Verdict` accessors (`status`, `reason`, `signals`, `isSpam`, `isExpired`, `isRateLimited`) stay as deprecated shims, and the 1.x config keys are still read.
Forms rendered before the upgrade keep working until `tokens.legacy_until`.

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

[Unreleased]: https://github.com/itxshakil/laravel-form-shield/compare/v2.0.3...HEAD
[2.0.3]: https://github.com/itxshakil/laravel-form-shield/compare/v2.0.2...v2.0.3
[2.0.2]: https://github.com/itxshakil/laravel-form-shield/compare/v2.0.1...v2.0.2
[2.0.1]: https://github.com/itxshakil/laravel-form-shield/compare/v2.0.0...v2.0.1
[2.0.0]: https://github.com/itxshakil/laravel-form-shield/compare/v1.4.1...v2.0.0
[1.4.1]: https://github.com/itxshakil/laravel-form-shield/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/itxshakil/laravel-form-shield/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/itxshakil/laravel-form-shield/compare/v1.2.1...v1.3.0
[1.2.1]: https://github.com/itxshakil/laravel-form-shield/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/itxshakil/laravel-form-shield/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/itxshakil/laravel-form-shield/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/itxshakil/laravel-form-shield/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/itxshakil/laravel-form-shield/releases/tag/v1.0.0
