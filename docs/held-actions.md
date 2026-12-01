# Held actions

A quarantined submission skips your side effects, so a false positive is stuck in the database until someone notices.
A held action turns that into one click: you write the side effect once, and it runs when a reviewer rescues the row.

```php
$verdict = $request->spamVerdict();

$verdict = $verdict->unlessSpam(fn () => Mail::to($team)->send(new NewInquiry($data)));

$inquiry = Inquiry::createWithVerdict($data, $verdict);

return to_route('contact.thanks');
```

`unlessSpam()` does one of these, depending on the verdict:

| Action | What happens |
|---|---|
| `Allow` | The closure runs now, or the job is dispatched now. |
| `Quarantine`, `Ban` | The closure or job is held on the record. |
| `Challenge`, `RateLimited`, `Expired` | Nothing runs and nothing is kept. |

A verdict is immutable, so `unlessSpam()` returns a new one.
Keep the return value, and call it before you store the verdict.

## Releasing

```php
$inquiry->markAsHam($admin);   // runs what was held, once
$inquiry->markAsSpam($admin);  // discards it
```

`markAsHam()` runs every held action in a database transaction, on a locked re-read of the column, so two reviewers clicking at once run them once.
It then fires `SubmissionReleased($record, $actions)` when at least one action ran.
An action that throws is reported with `report()`, and it and the actions after it stay held, so releasing again retries them.

A closure or a queued job both work:

```php
$verdict = $verdict->unlessSpam(new SendWelcomeEmail($inquiry->email));   // a ShouldQueue job
```

## What is stored

Held actions live in the `spam_held` column, a JSON list of `{type, payload}`.
Closures are serialised with Laravel's `SerializableClosure` and signed with your app key, so a tampered column cannot run arbitrary code.
Jobs are serialised and dispatched on release.
A held closure is verified against the app key when it runs, so release or discard the held rows before you rotate `APP_KEY`.

Keep what a closure captures small, and use `static` closures that take ids rather than models.
Capturing `$this` serialises the whole object.

## Requirements

- The `spam_held` column, which comes with `$table->spamColumns()` and with `form-shield:upgrade` or `form-shield:columns {table} --upgrade`.
  Without it, the action is dropped with one logged warning, which is how 1.x behaved, and `form-shield:doctor` warns when `store.auto` is on and the built-in log lacks it.
- Something to keep the action on: `createWithVerdict()`, `applyVerdict()` followed by `save()`, `FormShield::record()`, or `store.auto`.
  With no record, a quarantined action is dropped.
- Calling both `createWithVerdict()` and `record()` with the same verdict holds the action on both rows, and it runs on each release.
  Pick one.
