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

`markAsHam()` takes the held actions off the row in the same locked write as the review, so two reviewers clicking at once run them once.
They run after that write is committed, never inside the transaction, and `SubmissionReleased($record, $actions)` fires when at least one ran.
An action that throws is reported with `report()`, and it and the actions after it are held again, so releasing again retries them.

A closure or a queued job both work:

```php
$verdict = $verdict->unlessSpam(new SendWelcomeEmail($inquiry->email));   // a ShouldQueue job
```

## What is stored

Held actions live in the `spam_held` column, a JSON list of `{type, payload, mac}`.
Closures are serialised with Laravel's `SerializableClosure`, jobs with `serialize()`.
Each entry is signed with a key derived from `FORM_SHIELD_HASH_KEY`, and the signature is checked before anything is unserialised.
An entry that fails the check, because something other than Form Shield wrote the column (a mass assignment, a hand edit), is reported and never run.
It stays in `spam_held` after the release, so you can see what was written there.
Without `FORM_SHIELD_HASH_KEY`, the key is derived from `APP_KEY`, so release or discard the held rows before you rotate it.

Keep what a closure captures small, and use `static` closures that take ids rather than models.
Capturing `$this` serialises the whole object.

## Requirements

- The `spam_held` column, which comes with `$table->spamColumns()` and with `form-shield:upgrade` or `form-shield:columns {table} --upgrade`.
  Without it, the action is dropped with one logged warning, which is how 1.x behaved, and `form-shield:doctor` warns when `store.auto` is on and the built-in log lacks it.
- Something to keep the action on: `createWithVerdict()`, `applyVerdict()` followed by `save()`, `FormShield::record()`, or `store.auto`.
  With no record, a quarantined action is dropped.
- With `FormShield::record($request, $verdict, $inquiry)`, the action stays on `$inquiry` when it holds it already, which it does after `createWithVerdict()`, and not again on the log row.
  A subject that doesn't hold it, such as a user or an order, leaves the action on the log row: call `markAsHam()` on that row to run it.
  An action added after `store.auto` logged the row is held on that row when you call `record()` without a subject.
