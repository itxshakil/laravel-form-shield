# Report-only mode

Challenges, bans and rate limits all turn real visitors away when they are wrong.
Report-only mode makes the decision and records it, without applying it, so you can see how often it would have fired and how precise it would have been before you switch it on.

```php
// config/form-shield.php, top level or per profile
'report_only' => ['challenge', 'ban', 'rate_limit'],
```

or in code:

```php
FormShield::policy('contact')->reportOnly('ban');   // one rule
FormShield::policy('contact')->reportOnly();        // all three
```

An unknown name throws, and `reportsOnly('ban')` reads it back.

## What each rule does

| Rule | Normal | In report-only mode |
|---|---|---|
| `challenge` | A score in the challenge band is challenged. | The submission is allowed, and a `would_challenge` finding records the score and `challenge_above`. |
| `ban` | Enough quarantines ban the sender. | The strikes are counted as usual, no ban is written, and a `would_ban` finding records the scope and length. An existing ban found later is recorded as a `would_ban` too, and the submission is inspected normally. |
| `rate_limit` | A request over a cap gets a `429`. | Every counter is hit, nothing is rejected, and a `would_rate_limit` finding records `retry_after`. The request is scored on its merits and no `SubmissionThrottled` event fires. |

Each submission keeps the action it would have had without that rule: `Allow` for a would-be challenge or rate limit, and the scored action under a would-be ban.

The `would_*` findings sit in `spam_signals` at weight zero, so they never add to the score and the report's signal table ignores them.
A soft signal in `report` mode is stored beside them as `would_<signal>` with its weight, never added to the score; the report's signal table lists it under its own name, in mode `report`.
A queued re-score re-judges `would_challenge` against the new score.

## Reading the result

```bash
php artisan form-shield:report
```

The report gains a "Would have" table:

| Column | Meaning |
|---|---|
| Would have | `would_challenge`, `would_ban` or `would_rate_limit`. |
| Fired | Rows in the window where the rule would have applied. |
| Reviewed | Of those, how many a person labelled. |
| Reviewed as ham | Of those, how many the person said were legitimate, so the rule would have hurt a real visitor. |
| Precision | `(Reviewed - Reviewed as ham) / Reviewed`, as for a signal. |

`--json` carries the same rows under `would_have`, an empty list when there are none.
The quarantine digest adds one line, "Report-only, not applied", with the counts, when it is sent.

When the precision is high on enough reviewed rows, take the rule out of `report_only`.

## Limits

- A report-only rate limit on a request that is also expired drops its `would_rate_limit` finding.
- The digest is still sent only when something was quarantined, even if a `would_*` finding fired.
