# FAQ

**Will this stop every bot?**
No.
Targeted attackers who run a real browser, wait a few seconds and type unique messages will get through, as they get through honeypots and most CAPTCHAs.
Form Shield is built for the generic form-spam bots that make up most of the volume, and for learning which rules work against your traffic.

**Should I use it for login or registration?**
Those face credential stuffing and account abuse, which need rate limiting, email verification and possibly a CAPTCHA. Form Shield's quarantine model fits forms whose output a person reads, like contact, quote, booking, support and lead forms.

**Can I use it together with a CAPTCHA?**
Yes, and it can run one for you.
A policy with a challenge band shows Turnstile, hCaptcha, Friendly Captcha or the self-hosted proof of work to the grey zone only, and replays the submission once it is solved.
See [challenges](challenges.md).
Or add your own CAPTCHA result as a custom hard signal and keep the scoring and report.

**What about `spatie/laravel-honeypot`?**
It's a solid honeypot plus timing check that rejects the request.
Form Shield does that and goes further: scoring, quarantine, stored verdicts and the report.
Use one or the other on a given form, not both.

**A real customer was quarantined.
What now?**
Mark the row as ham.
Then run the report: a false positive usually points at one signal with an innocent explanation you hadn't considered.
See [tuning](tuning.md).

**Our customers write in Arabic / Hindi / Russian.**
The signal is off by default.
To use it, set `signals.foreign_script.enabled` to `true` and list your visitors' scripts in `signals.foreign_script.options.scripts`.
A published 1.x `allowed_scripts` still turns it on.

**Why does a test get quarantined with no error?**
It posted without the shield fields.
Use `InteractsWithFormShield::formShieldFields()`.
See [testing](testing.md).

**I am upgrading from 1.x.**
See [UPGRADING](../UPGRADING.md).
Three commands do most of it.

**Does it work with Octane?**
Yes.
Nothing keeps per-request state in a worker.
Signals are resolved fresh for every inspection.
The disposable domain file is reread whenever its modification time or size changes, and a missing file is retried.
Registrations (`FormShield::extend()` and code policies) are configuration: define them in a service provider's `boot()`, never while handling a request.
A column or table that a migration added after the worker booted is picked up without a restart, within a minute: a missing one is remembered for 60 seconds, so requests don't ask the schema each time.

**Does it work without a database?**
Inspection does (it needs the cache only).
Storing verdicts and the report need a table: either columns on yours (`form-shield:columns`) or the built-in log (`form-shield:install --log`).

**My contact form only sends an email.
Where do quarantined messages go?**
Into the built-in log.
Run `php artisan form-shield:install --log --migrate`, then call `FormShield::record($request, $verdict)`, or set `FORM_SHIELD_STORE=true`.
Review them with `ShieldSubmission::spam()->unreviewed()`.
