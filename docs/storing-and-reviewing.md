# Storing verdicts and reviewing

You have two options.
Pick one per form; you can mix them across forms.

| | Columns on your table | Built-in log |
|---|---|---|
| Use when | the form already saves a row (`inquiries`, `leads`, `bookings`) | the form only sends an email, or you want every form's verdicts in one place |
| Setup | `php artisan form-shield:columns inquiries` | `php artisan form-shield:install --log` |
| Model | your model + `HasSpamVerdict` | `Itxshakil\FormShield\Models\ShieldSubmission` |
| Report | `form-shield:report "App\Models\Inquiry"` | `form-shield:report` |

`php artisan form-shield:install` asks which one you want.

## Option 1: columns on your own table

```bash
php artisan form-shield:columns inquiries            # writes the migration
php artisan form-shield:columns inquiries --migrate  # ...and runs it
```

The command refuses a table that already has spam columns, won't write a second migration for the same table, and warns (but still writes) if the table doesn't exist yet.
The migration it writes is just:

```php
Schema::create('inquiries', function (Blueprint $table) {
    $table->id();
    $table->string('email');
    $table->text('message');
    $table->spamColumns();
    $table->timestamps();
});

// down()
$table->dropSpamColumns();
```

Pass `false` to leave out the `is_spam` index, for a large table whose index you build concurrently in its own migration:

```php
$table->spamColumns(false);

// down()
$table->dropSpamColumns(false);
```

`form-shield:columns inquiries --no-index` writes a migration that does exactly this.
The drop takes the same flag instead of asking the database, so the two calls stay symmetrical.

`spamColumns()` adds:

| Column | Type |
|---|---|
| `is_spam` | boolean, indexed (unless you pass `false`), default false |
| `spam_reason` | string(128), nullable |
| `spam_score` | small int (signed), default 0 |
| `spam_signals` | json, nullable |
| `spam_source` | string(16), default `detector` |
| `reviewed_at` | timestamp, nullable |
| `reviewed_by` | string, nullable |
| `spam_action` | string(16), default `allow`: the verdict's `Action` |
| `spam_actor` | string(128), nullable: `human`, `unknown` or `agent:<name>` |
| `spam_profile` | string(64), indexed, default `default`: the policy that judged it |
| `spam_campaign` | string(32), nullable, indexed |
| `spam_held` | json, nullable: work held until a reviewer releases the row, see [held actions](held-actions.md) |

The 2.0 columns are written only when the table has them, so a table you have not upgraded keeps working.
To add them to a table that has the 1.x columns, run `php artisan form-shield:columns inquiries --upgrade`, or `php artisan form-shield:upgrade` for every table at once.

A row you read back can be turned into the verdict it came from with `Verdict::fromRecord($row)`.

### The model

```php
use Itxshakil\FormShield\Concerns\HasSpamVerdict;
use Itxshakil\FormShield\Contracts\ReviewsSpam;

class Inquiry extends Model implements ReviewsSpam
{
    use HasSpamVerdict;
}
```

Implement `ReviewsSpam` beside the trait.
The trait already provides every method of the interface, and code that only knows the model, such as an admin panel or a review package, can type against it.
`ShieldSubmission` implements it too.

The trait adds casts, and:

```php
Inquiry::createWithVerdict($data, $verdict);
// or, in two steps:
Inquiry::make($data)->applyVerdict($verdict)->save();

Inquiry::spam()->get();
Inquiry::notSpam()->get();
Inquiry::unreviewed()->spam()->latest()->paginate();   // the review queue
Inquiry::actorType('agent')->get();                    // 'human', 'agent' or 'unknown'

$inquiry->markAsHam($admin);      // Authenticatable, an id, a string, or null
$inquiry->markAsSpam($admin);

$inquiry->detectorFlagged();      // what the detector said, whatever happened since
$inquiry->isFalsePositive();      // reviewed ham, detector flagged it
$inquiry->isMissedSpam();         // reviewed spam, detector passed it
```

Don't spread `$verdict->toAttributes()` into `create()`.
If the model has a `$fillable` list (most do), Laravel silently drops the spam columns, and the row is saved as "not spam".
Under `Model::shouldBeStrict()` you get an exception instead.
`createWithVerdict()` and `applyVerdict()` force-fill only the verdict columns; your own `$data` still goes through `$fillable`.

`actorType()` reads the `spam_actor` column.
`unknown` includes rows with no actor recorded, and every row of a table that has no `spam_actor` column yet.
Any other type throws an `InvalidArgumentException`.

`$verdict->reasons()` lists the enforced findings in the order they are stored: the hard reason that flagged the row, then the enforced soft signals that added weight.
Weight-0 labels (`injection_like`, `known_sender`, `unbound_token`), report-mode findings and the `would_*` findings are left out, and `Verdict::fromRecord($row)->reasons()` gives the same reasons.
On MySQL, whose JSON columns re-sort object keys, the soft signals of a rebuilt verdict can come back in another order.

`markAsSpam()` and `markAsHam()` never touch `spam_reason`, `spam_score` or `spam_signals`, and they dispatch `SubmissionReviewed`.
`markAsHam()` also runs the [held actions](held-actions.md) of the row, and `markAsSpam()` discards them.
Both also teach the local [reputation](reputation.md) the identifiers the row holds.

## Option 2: the built-in log

```bash
php artisan form-shield:install --log --migrate
# or: php artisan vendor:publish --tag=form-shield-migrations && php artisan migrate
```

This creates `form_shield_submissions`, with columns for: profile, payload (encrypted), user agent, an optional polymorphic `subject`, three keyed hashes (`ip_hash`, `network_hash` and `email_hash`), and the spam columns.

The log stores hashes, not the raw IP address and email.
They are enough to group submissions by sender and to see which network a flood came from, and the hash columns hold no address that a breach could leak.
The payload is encrypted, but a [held action](held-actions.md) is stored as signed, readable text, so don't capture an address in one.
The hashes are keyed with `FORM_SHIELD_HASH_KEY`, which the installer generates.
Keep that key apart from `APP_KEY`, so rotating the app key does not change every stored hash.
Without it, a key derived from `APP_KEY` is used, and `form-shield:doctor` warns.
To store the raw `ip` and `email` as well, set `store.raw_identifiers` to `true`.
Upgrading a 1.x log adds the hash columns and leaves the raw values it already has.
Its rows keep their 1.x outcome: `spam_action` stays empty and reads from `is_spam`, and `spam_profile` is copied from the 1.x `profile` column, so `form-shield:report --profile` still finds them.

If you created the table before 1.3, widen its payload column.
It was `TEXT`, which MySQL caps at 64KB, and one long non-ASCII message, once encrypted, could exceed that and fail to save:

```bash
php artisan vendor:publish --tag=form-shield-payload-migration && php artisan migrate
```

Don't re-publish `form-shield-migrations` for this; it would add a second create migration.

```php
$verdict = FormShield::inspect($request, 'contact');
$record = FormShield::record($request, $verdict);

// later, if your app does create something from it:
$record->attachTo($ticket);
// or in one go: FormShield::record($request, $verdict, $ticket);
```

Set `FORM_SHIELD_STORE=true` (`store.auto`) to log every inspection without calling `record()`.
`FormShield::recorded($request)` returns the row written for the current request.

What gets stored:

- **The payload**, minus `_token`, `_method`, the shield fields and every key in `store.redact` (passwords and card fields by default), at any depth, so `user[password]` is dropped too.
  Uploaded files become a `[Illuminate\Http\UploadedFile]` placeholder, and long strings are capped at 10,000 characters.
- **Encrypted at rest** with your app key (`store.encrypt_payload`).
  Rotating `APP_KEY` makes old payloads unreadable; the verdict columns are unaffected.
- **Hashed:** the sender's IP, network and email, as above.
- **Not stored:** rate-limited and expired submissions, and submissions from a banned sender.
  Logging floods would let a bot fill your table.

`ShieldSubmission` uses `HasSpamVerdict`, so everything below (scopes, `markAsHam()`, `markAsSpam()`, events) works the same.

### Pruning the log

```php
// routes/console.php
Schedule::command('model:prune', ['--model' => [\Itxshakil\FormShield\Models\ShieldSubmission::class]])->daily();
```

Unreviewed rows older than `store.retention_days` (90) are removed.
Reviewed rows are kept, because they're the report's ground truth.

To customise the model (extra relations, a different connection), extend `ShieldSubmission` and set `store.model`.

## Store clean submissions too

Store the verdict on **every** row, not only flagged ones.
The report needs the signal maps of clean rows to count misses, and to see which signals fire on legitimate traffic.

## Handling the ham decision

`markAsHam()` records the label and runs the row's [held actions](held-actions.md).
For anything you didn't hold with `unlessSpam()`, listen for the event:

```php
Event::listen(function (SubmissionReviewed $event) {
    if ($event->submission instanceof Inquiry && $event->changedVerdict() && ! $event->isSpam) {
        Mail::to('team@your-company.com')->queue(new NewInquiry($event->submission));
    }
});
```

## A minimal review screen

Any admin UI works: Filament, Nova, or a plain Blade table.
You need a list of `unreviewed()->spam()` rows, and two buttons calling `markAsHam()` / `markAsSpam()`.
Showing `spam_signals` next to each row helps reviewers see why it was flagged.

Review a sample of **clean** rows now and then too.
Misses only show up in the report if someone marks them.

## The quarantine digest

A quarantined sender sees a normal success message, so a real person caught by mistake never knows to try again.
Someone has to look, and `form-shield:digest` mails them a reason to:

```dotenv
FORM_SHIELD_DIGEST_TO=team@your-company.com,owner@your-company.com
FORM_SHIELD_REVIEW_URL=https://your-app.test/admin/quarantine   # optional: the digest's button
```

```php
// routes/console.php
Schedule::command('form-shield:digest')->dailyAt('08:00');
Schedule::command('form-shield:digest', ['App\Models\Inquiry'])->dailyAt('08:00');  // a table of your own
```

It counts the quarantined rows from the last 24 hours that nobody has reviewed, by reason, with the soft signals behind any score, and how many are waiting in total.
Nothing is sent when nothing was quarantined.

| Option | What it does |
|---|---|
| `{model?}` | A model using `HasSpamVerdict`. Defaults to the built-in log. |
| `--hours=24` | How far back to look. Match it to the schedule. |
| `--channel=*` | `mail`, `slack` or `webhook`. Repeat it to send to several. Defaults to `mail`. |
| `--to=*` | Mail recipients, instead of `digest.to`. |
| `--without-global-scopes` | Read rows a global scope on the model hides. |
| `--dry-run` | Print the summary instead of sending it. |

By default it sends `Itxshakil\FormShield\Notifications\QuarantineDigest` through the `mail` channel.
For another channel of your own, extend it and send it from your own command; its public properties carry the counts.

### Slack and webhook

Both are opt-in and off until you set a URL.
Neither needs a package beyond Laravel itself: Form Shield posts JSON with Laravel's HTTP client, so it does not depend on `laravel/slack-notification-channel`.

```dotenv
FORM_SHIELD_DIGEST_SLACK_WEBHOOK_URL=https://hooks.slack.com/services/T000/B000/XXXX
FORM_SHIELD_DIGEST_WEBHOOK_URL=https://ops.your-company.com/hooks/form-shield
FORM_SHIELD_DIGEST_WEBHOOK_SECRET=a-long-random-string   # optional: signs the webhook body
```

```php
Schedule::command('form-shield:digest', ['--channel' => ['mail', 'slack']])->dailyAt('08:00');
```

Slack gets a Block Kit message built for an incoming webhook: a header, the counts by reason, and a button to `digest.review_url`.

The webhook gets this JSON body:

```json
{
  "id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
  "sent_at": "2026-12-01T08:00:00Z",
  "quarantined": 3,
  "waiting": 4,
  "hours": 24,
  "reasons": {"score": 2, "honeypot": 1},
  "signals": {"no_js": 2},
  "would_have": {},
  "threats": {},
  "review_url": "https://your-app.test/admin/quarantine"
}
```

It holds a unique `id`, the time it was sent, counts, reason and signal names and the review link.
It never holds a message, an address or any other input.

Every request carries `X-Form-Shield-Timestamp`, the time it was sent in Unix seconds.
With `digest.webhook_secret` set, it also carries `X-Form-Shield-Signature: sha256=<hex>`.
The hex is the HMAC-SHA256 of the timestamp, a `.`, and the raw request body, keyed with the secret.
Verify it on the receiving side against the bytes you received, before parsing, with a constant-time comparison.
Refuse a timestamp more than 5 minutes from your clock, so a captured request can't be replayed later, and remember the `id`s you have seen within that window to refuse an exact replay:

```php
$timestamp = (string) $request->header('X-Form-Shield-Timestamp');
$expected = 'sha256='.hash_hmac('sha256', $timestamp.'.'.$request->getContent(), config('services.form_shield.webhook_secret'));

abort_unless(hash_equals($expected, (string) $request->header('X-Form-Shield-Signature')), 401);
abort_unless(ctype_digit($timestamp) && abs(time() - (int) $timestamp) <= 300, 401);
abort_unless(Cache::add('form-shield-digest:'.$request->json('id'), true, 600), 409);
```

Each channel sends data off your server, so `form-shield:doctor` lists them under outbound features.
Say why in `digest.slack_reason` and `digest.webhook_reason`, so your privacy notice can.
A channel that is down fails the command, and the other channels still go out.

## Pruning

Nothing is pruned automatically.
With Laravel's `Prunable`:

```php
public function prunable(): Builder
{
    return static::spam()->unreviewed()->where('created_at', '<', now()->subDays(90));
}
```

Keep reviewed rows: they're your ground truth.
