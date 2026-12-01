# Events

| Event | When | Payload |
|---|---|---|
| `Itxshakil\FormShield\Events\SubmissionInspected` | after every inspection and after storage | `verdict`, `submission` (a snapshot), `record` |
| `Itxshakil\FormShield\Events\SubmissionQuarantined` | when the verdict is spam, after storage | `verdict`, `submission` (a snapshot), `record` |
| `Itxshakil\FormShield\Events\SubmissionThrottled` | when the middleware or the inspector rate-limits a request | `profile`, `retryAfter`, `ipHash` |
| `Itxshakil\FormShield\Events\SignalFailed` | when a signal throws | `signal`, `error`, `profile` |
| `Itxshakil\FormShield\Events\SubmissionRescored` | when the queued re-score of a stored row finishes | `record`, `before`, `after` (verdicts) |
| `Itxshakil\FormShield\Events\SubmissionReleased` | when `markAsHam()` ran at least one [held action](held-actions.md) | `record`, `actions` (how many ran) |
| `Itxshakil\FormShield\Events\SubmissionReviewed` | `markAsSpam()` / `markAsHam()` | `submission` (the model), `isSpam`, `wasSpam`, `reviewedBy`, `changedVerdict()` |

Set `form-shield.events` to `false` to turn them all off.

## What the events carry

`submission` is a `SubmissionSnapshot`, not the raw `Submission`.
Its `input` is redacted with the same rules as the stored log.
Redacted keys are dropped, strings are capped, and uploaded files become a type placeholder.
Its `ipHash` is a keyed hash of the address, or null when there is none, and `userAgent` is the user agent.
Because it holds only scalars and arrays, the events serialise into queued listeners.

`record` is the log row written for this inspection, or null when nothing was stored.
Events fire after storage, so a listener can rely on `record` being saved.
If your app calls `FormShield::inspect()` and later `FormShield::record()` itself, the events have already fired with `record` set to null.
Turn on `store.auto` if listeners need the row.

## Upgrading from 1.x

This is a breaking change: `$event->submission` was a `Submission` and is now a `SubmissionSnapshot`.
Listeners that read raw input through `$event->submission->string()` or `all()` must read `$event->submission->input` instead.
`$event->verdict` is unchanged.
Events used to fire before storage and now fire after it.

## Examples

Count verdicts for a dashboard:

```php
Event::listen(fn (SubmissionInspected $e) => Cache::increment('spam:'.($e->verdict->isSpam ? 'flagged' : 'clean')));
```

Send the held-back email when a reviewer rescues a submission:

```php
Event::listen(function (SubmissionReviewed $e) {
    if ($e->changedVerdict() && ! $e->isSpam) {
        Mail::to('team@your-company.com')->queue(new NewInquiry($e->submission));
    }
});
```

The snapshot's `input` is redacted, but it can still contain personal data.
Don't log it wholesale.
