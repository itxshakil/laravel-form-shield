# Upgrading from 1.x to 2.0

Form Shield 2.0 needs PHP 8.3, `ext-sodium` and `ext-mbstring`, on Laravel 12.71 or later, or Laravel 13.45 or later.
Most 1.x apps upgrade in three commands:

```bash
composer require itxshakil/laravel-form-shield:^2.0
php artisan form-shield:upgrade
php artisan migrate
```

Then run `php artisan config:clear` and `php artisan form-shield:doctor`.

`form-shield:upgrade` does the mechanical part:

- It backs up your published config to `storage/app/form-shield/form-shield.v1.php`, writes the 2.0 config, and puts the settings that differ from the new defaults in `form-shield.v1-overrides.php` in the project root.
  The new config lays that file over itself while it exists: maps merge key by key, and a list you set replaces the default list whole.
  Nothing else goes in `config/`, because Laravel loads every file there as config of its own.
- It keeps your `env()` calls, each on the key it was on.
- It generates `FORM_SHIELD_HASH_KEY` in `.env` when there is none.
- It writes one migration per table that holds the spam columns: the built-in `form_shield_submissions` table, and every model in `app/` that uses `HasSpamVerdict`.
- It makes sure the new `form_shield_reputation` table gets created: the built-in log's upgrade migration creates it, and when no such migration is waiting to run it writes a migration of its own.
- It lists the code that still uses a 1.x name, with a hint for each line.

An app that never published the config skips the config step and gets the rest.
It offers to run the migrations when it finishes, in which case `php artisan migrate` has nothing left to do, and its closing line says what is left to run.
It is safe to run twice, and `--dry-run` prints everything it would do without writing anything.
`--migrate` runs the migrations at the end, and `--force` overwrites an existing backup of a 1.x config.
Once you have checked the overrides file, fold what you keep into `config/form-shield.php` and delete it.
A later run reads a config with the 2.0 shape (a `tokens` block and a `signals` map) as already upgraded, folded or not.
It then skips the config step, never touches `storage/app/form-shield/form-shield.v1.php`, even with `--force`, and still writes any migration that is missing.
Until then, commit `form-shield.v1-overrides.php` and deploy it with the app: the config reads it on every boot, and without it your 1.x settings fall back to the 2.0 defaults.
`form-shield:doctor` warns when the config loads it and it is missing.

Forms that were open before the deploy keep working.
The overrides file sets `tokens.legacy_until` to `env('FORM_SHIELD_LEGACY_UNTIL', <the upgrade time plus max_age_seconds>)`, and 1.x tokens are accepted until then.
Set `FORM_SHIELD_LEGACY_UNTIL` when you deploy, to the deploy time plus `max_age_seconds`, so the window starts when 2.0 does rather than when you ran the tool.
Remove it once the window has passed; `form-shield:doctor` warns while it reaches past a token's lifetime.

If you use Rector, the package ships a set that rewrites the common code changes below:

```php
// rector.php
use Itxshakil\FormShield\Rector\FormShieldSetList;
use Rector\Config\RectorConfig;

return RectorConfig::configure()->withSets([FormShieldSetList::V2]);
```

The set rewrites `! $verdict->isSpam` to `$verdict->passes()`, and a bare `$verdict->isSpam` to `$verdict->action->isQuarantinedOrBanned()`, on a `Verdict` only.
It rewrites the `Profile` type of an `extend()` closure to `Policy`, and leaves a TODO comment on `$event->submission` reads in `SubmissionInspected` and `SubmissionQuarantined` listeners.
`passes()` is not the exact inverse of `isSpam`: an expired or rate-limited verdict was not spam, so `! $verdict->isSpam` let it through, and `passes()` doesn't.
Code that relied on handling an expired form inside that branch must test `Action::Expired` on its own (see [the verdict](#the-verdict)).
Review the set's diff before you commit it.

The rest of this page lists every breaking change, with the code before and after.

## Tokens

The value in the timestamp field is now a versioned, signed token, `v2.<issued_at>.<profile>.<nonce>.<mac>`, bound to the profile it was minted for.
A token from a form rendered for one named profile no longer verifies on another, and fails with `no_token`.
A form that names no profile mints for `default`, and any profile still accepts its token, as in 1.x.
Such a submission carries a weight-0 `unbound_token` finding, and `form-shield:report` lists the profiles that receive them.

Before, the profile did not matter:

```blade
<x-form-shield />
```

```php
FormShield::inspect($request, 'booking');
```

After, render the form for its own profile, so its token is bound to it:

```blade
<x-form-shield profile="booking" />
```

```php
FormShield::inspect($request, 'booking');
FormShield::fields('booking');      // for hand-built markup
FormShield::fieldSet('booking');    // for Inertia props
```

With `FormShield::policyUsing()`, a form rendered without a profile is minted for the policy the resolver picks for the rendering request.
Any policy accepts a token minted for `default`.
`form-shield:upgrade` notes the forms that name no profile.

A Livewire component names its policy in a `formShieldProfile()` method: see [Livewire](#livewire).

In tests, mint for the profile you post to:

```php
$this->post('/book', [...$data, ...$this->formShieldFields(profile: 'booking')]);
```

The JS marker is no longer the token itself.
The shield script writes `sha256("form-shield-marker:" + token)` as lowercase hex into the marker field.
Tests and hand-built markup that copied the timestamp value into the marker field must use `Token::marker($token)` instead.
In a Livewire test that means `$component->set('formShield._fs_js', Token::marker($component->get('formShield._fs_started')))`.

There is a fourth shield field, `_fs_behaviour` (`fields.behaviour`), which the shield script fills on submit.
Code that strips the shield fields by hard-coded name before saving the input would now pass it on, and a model without that column fails with an unknown-column error.
Strip them by their configured names instead:

```php
use Illuminate\Support\Arr;
use Itxshakil\FormShield\Facades\FormShield;

$data = Arr::except($request->all(), array_values(FormShield::fieldNames()));
```

A profile that renames its fields strips its own names: `FormShield::fieldNames('webhook')`.

### Field names

The shield field names come from `fields` at the top level of the config.
A profile can still rename any of them under `profiles.<name>.fields`, as in 1.x, and the rename applies to that profile's forms and inspection, its honeypot included.
The component, `FormShield::fields()`, `fieldSet()`, the fields endpoint and the Livewire trait render a profile's own names, and `FormShield::fieldNames('webhook')` returns them.
A Livewire form on such a profile renders `<x-form-shield wire profile="contact" />`, with the name its `formShieldProfile()` returns, so the inputs bind the names its state holds.
A form rendered without the profile, or a Livewire component whose `formShieldProfile()` returns `default`, posts the default names, so every submission to that profile is quarantined: `form-shield:doctor` warns for each profile that renames its fields.
`form-shield:doctor` fails a profile whose shield names are empty or clash with each other or with `_token` or `_method`, and warns when one is also a scored input alias.

### Grace window

`tokens.legacy_until` is a Unix timestamp until which 1.x tokens are still accepted, read from `FORM_SHIELD_LEGACY_UNTIL`.
`null` refuses them, so every form rendered before the upgrade reads as `no_token`.
Set it at deploy to the deploy time plus `max_age_seconds`.
During the window, a 1.x page whose script copied the token into the marker field still counts as having run the script.

If you fold `form-shield.v1-overrides.php` into `config/form-shield.php`, keep its `tokens.legacy_until` line.
Drop it, and the 2.0 default reads `FORM_SHIELD_LEGACY_UNTIL` with no fallback, so the grace window exists only if that variable is set at deploy.
Without it, every form open at the deploy is quarantined as `no_token`.
Only the top-level `tokens.legacy_until` applies; a profile cannot set its own.

### Rotating APP_KEY

Tokens are signed with a key derived from `APP_KEY`.
Keys in `APP_PREVIOUS_KEYS` still verify, so rotating the key no longer breaks forms that are already open:

```dotenv
APP_KEY=base64:the-new-key
APP_PREVIOUS_KEYS=base64:the-old-key
```

A token that no key verifies is quarantined as `no_token`, as in 1.x.
A tampered token and one signed with a key that is gone can't be told apart without trusting the token, so both fail closed.
Keep the old key in `APP_PREVIOUS_KEYS` for at least `max_age_seconds` after a rotation; `form-shield:doctor` reminds you while the list is empty.

New options: `tokens.bind_session` also binds a token to the visitor's session, and `tokens.single_use` lets a token verify once.
With `bind_session`, logging in or out regenerates the session id, so render the form again after either.
With `single_use`, a form that stays on screen needs fresh fields after each submit, `resetFormShield()` in Livewire.

## The verdict

A verdict now carries an `action`, an `actor` and every `findings` entry:

| Property | Type |
|---|---|
| `action` | `Enums\Action`: `Allow`, `Challenge`, `Quarantine`, `Ban`, `RateLimited` or `Expired` |
| `actor` | `Actor`: `human`, `agent:<name>` or `unknown`, read as a string |
| `findings` | `list<Finding>`: signal, weight, hard, mode and evidence of everything that fired |
| `confidence` | `float` |
| `campaign`, `threat` | `?string`, reserved and null for now |

The 1.x accessors stay as shims: `status`, `reason`, `signals`, `isSpam`, `isExpired`, `isRateLimited`, and the `Verdict::clean()`, `flagged()`, `expired()` and `rateLimited()` constructors.
They are marked `@deprecated` and give no runtime notice, so existing controllers keep working.

Before:

```php
if ($verdict->isExpired) {
    return back()->withErrors(['message' => __('form-shield::messages.expired')]);
}

if (! $verdict->isSpam) {
    Mail::to($team)->queue(new NewInquiry($inquiry));
}
```

After:

```php
use Itxshakil\FormShield\Enums\Action;

if ($verdict->action === Action::Expired) {
    return back()->withErrors(['message' => __('form-shield::messages.expired')]);
}

if ($verdict->passes()) {
    Mail::to($team)->queue(new NewInquiry($inquiry));
}
```

`passes()` is true only for `Action::Allow`.
Use it for side effects, because `! $verdict->isSpam` is also true for an expired, rate-limited or challenged submission.

`VerdictStatus` gained a `Challenge` case, so an exhaustive `match` on it throws `UnhandledMatchError` for a challenged submission until it has a new arm.
Match on `Action` instead:

```php
return match ($verdict->action) {
    Action::Allow, Action::Quarantine, Action::Ban, Action::Challenge => to_route('contact.thanks'),
    Action::Expired => back()->withInput()->withErrors(['message' => __('form-shield::messages.expired')]),
    Action::RateLimited => abort(429),
};
```

Two behaviours changed with it:

- A hard-flagged verdict now lists the soft findings too, so `$verdict->signals` and `score` are no longer empty for a honeypot hit.
  The stored `spam_signals` and `spam_score` carry them.
- The soft signals with state (`duplicate`, `busy_network`) now also run on hard-flagged submissions.

The stored `spam_signals` map can hold keys that never count toward the score:

- `would_<signal>`, for a soft signal in report mode, with the weight it would have added;
- `would_challenge`, `would_ban` and `would_rate_limit`, from report-only rules, at weight 0;
- weight-0 labels such as `injection_like`, `known_sender` and `unbound_token`.

Code that sums the map, or lists its keys as reasons, should skip `would_*` keys and zero weights, or use `$verdict->reasons()`.

## Signals and the config

Every signal has one block in `signals`, with `enabled`, `weight`, `mode` and `options`.
The 1.x top-level keys are gone from the package config, but a published config that still has them is read:

| 1.x key | 2.0 location |
|---|---|
| `weights.no_js` | `signals.no_js.weight` |
| `allowed_scripts` | `signals.foreign_script.options.scripts`, with `enabled` |
| `busy_network_after` | `signals.busy_network.options.after` |
| `email_dns_check` | `signals.no_mx.enabled` |
| `disposable_domains`, `disposable_domains_file` | `signals.disposable_email.options.domains` and `.file` |
| `content.signals`, `content.max_links`, `content.phrases` | `signals.excessive_links`, `link_markup` and `blocked_phrase`, with their `options` |

A value in the block wins over its 1.x key at the same level.
`form-shield:upgrade` moves what you changed into the block for you, and keeps your `env()` calls.
`FORM_SHIELD_DNS_CHECK` and `FORM_SHIELD_STORE` read an empty value as off, as 1.x did, so a `phpunit.xml` that sets them to `"false"` behaves the same when tests run in parallel.

A published `weights` map is laid over the package's weights, as it has been since 1.3: a signal it doesn't list keeps its default weight.
To turn a signal off, give it a weight of `0`, or set `'enabled' => false` in its block.

Before:

```php
'weights' => ['no_js' => 1],
'busy_network_after' => 8,
```

After:

```php
'signals' => [
    'no_js' => ['enabled' => true, 'weight' => 1, 'mode' => 'enforce', 'options' => []],
    'busy_network' => ['enabled' => true, 'weight' => 2, 'mode' => 'enforce', 'options' => ['after' => 8]],
],
```

A profile can override one field of one block:

```php
'profiles' => [
    'newsletter' => ['signals' => ['no_mx' => ['enabled' => false], 'no_js' => ['weight' => 1]]],
],
```

A top-level 1.x `signals` list (the soft signals a profile runs) still works inside a profile, but the upgrade tool does not convert it at the top level.
It warns, and you list the signals you want off as `'enabled' => false` instead.

`mode` is new: `'report'` records a signal's findings without letting them count.
A signal that throws no longer fails the request.
It is reported, recorded as a `signal_failed` finding with no weight, and announced with a `SignalFailed` event.

### foreign_script is off by default

The `foreign_script` check no longer runs until you name the scripts your visitors write in.
It used to treat everything outside `Latin` as foreign, which punished real visitors in Arabic, Hindi or Russian.

```php
'foreign_script' => ['enabled' => true, 'weight' => 2, 'mode' => 'enforce', 'options' => ['scripts' => ['Latin', 'Cyrillic']]],
```

A published 1.x `allowed_scripts` still turns it on, so an upgraded app keeps the behaviour it had.

### The MX lookup runs after the response

`no_mx`, and any signal implementing `DeferredSignal`, no longer runs during the request.
The verdict carries them as pending, and saving it on a record (`store.auto`, `FormShield::record()`, `createWithVerdict()`, or `applyVerdict()` and `save()`) queues a `RescoreSubmission` job.
The job runs them on the stored record and fires `SubmissionRescored`.
A clean row can become a quarantined one a moment later, so run a queue worker.
The job never changes a row a reviewer already decided.

A verdict that is never saved on a record leaves them unrun.
To keep 1.x behaviour for a signal, run it before the response with `options.inline`:

```php
'signals' => [
    'no_mx' => ['enabled' => true, 'weight' => 2, 'mode' => 'enforce', 'options' => ['inline' => true]],
],
```

`form-shield:doctor` warns when `no_mx` is on, `store.auto` is off and `inline` is off.

The job carries a `SubmissionSnapshot`: the redacted input (strings capped at 10000 characters), the keyed IP hash and the user agent.
A custom `DeferredSignal` that runs there sees only those fields: no IP address, and nothing in `store.redact`.
A quarantine found by the re-score is not a strike toward a ban, because the job never holds the address.

### Custom signals

An `extend()` closure now receives a `Policy` where it received a `Profile`, and may return a `Finding` with evidence instead of a boolean.
The weight argument is a fallback, and `FormShield::extend()` no longer writes to the config.
Set `signals.<name>.weight` to override it.

Before:

```php
FormShield::extend('mentions_crypto', function (Submission $submission, Profile $profile): bool {
    return str_contains(mb_strtolower($profile->message($submission)), 'crypto');
}, weight: 2);
```

After:

```php
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Policy;

FormShield::extend('mentions_crypto', function (Submission $submission, Policy $policy): ?Finding {
    return str_contains(mb_strtolower($policy->message($submission)), 'crypto')
        ? new Finding('mentions_crypto', $policy->weight('mentions_crypto'), evidence: ['word' => 'crypto'])
        : null;
}, weight: 2);
```

A closure that returns a boolean, and a class that implements the 1.x `Signal`, `HardSignal` or `DeferredSignal` contract, keep working.
A class can implement `Contracts\Evaluates` instead, to return a `Finding`.

## Policies

`Policy` is the settings object for one form, and `Profile` is now a deprecated subclass of it.
`signals.honeypot_with_js.enabled = false` turns the new autofilled-honeypot signal off.
Config profiles still work.
You can also build a policy in a service provider's `boot()`:

```php
FormShield::policy('contact')
    ->threshold(5)
    ->signal('no_js', weight: 1)
    ->withoutSignal('no_mx')
    ->maxAge(86400);
```

See [policies](docs/policies.md).

### An undefined profile falls back

Before, `FormShield::inspect($request, 'contcat')` threw `InvalidArgumentException`.
Now an undefined name starts from the `default` profile, keeps its own name for tokens and rate-limit keys, and logs one warning per name per process.
Declare the name under `profiles`, or with `FormShield::policy('contcat')`, and the warning stops.

`FormShield::profile()` now returns a `Policy`, and a custom `SenderExemption` receives a `Policy` where it received a `Profile`.

## Events

`SubmissionInspected` and `SubmissionQuarantined` carry a `SubmissionSnapshot`, not the live `Submission`.
The snapshot holds the redacted `input`, a keyed `ipHash` and the `userAgent`, so it serialises into queued listeners.
Both events also gain a `record` property, and they fire after the verdict is stored, not before.

Before:

```php
Event::listen(function (SubmissionQuarantined $event) {
    Log::info('quarantined', ['email' => $event->submission->string('email')]);
});
```

After:

```php
Event::listen(function (SubmissionQuarantined $event) {
    Log::info('quarantined', [
        'row' => $event->record?->getKey(),
        'email' => $event->submission->input['email'] ?? null,
        'ip' => $event->submission->ipHash,
    ]);
});
```

New events: `SubmissionThrottled`, `SignalFailed`, `SubmissionRescored` and `SubmissionReleased`.
See [events](docs/events.md).

## Storage

The spam columns gained `spam_action`, `spam_actor`, `spam_profile`, `spam_campaign` and `spam_held`, and `spam_score` is now a signed small integer.
The built-in log also gained `ip_hash`, `network_hash` and `email_hash`.
`form-shield:upgrade` writes the migration for each table.
Existing rows keep their 1.x outcome: `spam_action` stays null and reads from `is_spam`, and the built-in log copies its 1.x `profile` into `spam_profile`.
On a model table, the upgrade migration gives existing rows `spam_profile = 'default'`, because the column is not nullable and 1.x did not store a profile on models.
`form-shield:report --profile=contact` therefore leaves out rows stored before the upgrade; run it without `--profile` to see them.
To do one table by hand:

```bash
php artisan form-shield:columns inquiries --upgrade
php artisan migrate
```

New tables use `$table->spamColumns()`, which now includes them.
The upgrade migration cannot be rolled back, and it leaves the raw `ip` and `email` of existing log rows in place.

A new table, `form_shield_reputation`, holds what the package learns locally, such as the fingerprints the [`campaign`](docs/signals.md#campaigns) signal groups messages by.
It holds keyed hashes and fingerprints only.
`form-shield:upgrade` sets it up; by hand, run `php artisan vendor:publish --tag=form-shield-reputation-migration` and migrate.

### Hashed identifiers

The log no longer stores the raw IP address and email by default.
It stores keyed hashes, enough to group submissions by sender.
The key is `FORM_SHIELD_HASH_KEY`, which `form-shield:install` and `form-shield:upgrade` generate.
Keep it apart from `APP_KEY`, so rotating the app key does not change every stored hash.
Without it, a key derived from `APP_KEY` is used, and `form-shield:doctor` warns.
Rate limit, exemption and duplicate cache keys hold the same keyed hashes, never a raw address or email, so counters from 1.x start again after the upgrade.

To keep storing the raw values, opt in:

```php
'store' => ['raw_identifiers' => true],
```

### Custom recorders

`FormShield::record()` and `recorded()` return `?Model`.
To send the log elsewhere, bind your own `Contracts\Recorder`.

### The report

`form-shield:report --profile` no longer defaults to `default`.
Without the option it reads every row, and with it the report filters on `spam_profile`.

`--json` gained keys:

- `report_mode` lists each soft signal in report mode, counted from its `would_<signal>` findings, with the weight it would have added (the text report shows these in a "Report mode" table, apart from the signals that counted);
- `would_have` measures the report-only rules' `would_*` findings;
- `threats` groups the totals by the threat each policy declares;
- `unbound_tokens` counts, per policy, the submissions whose token was minted for `default`.

## The fields endpoint and the JS client

`GET /form-shield/fields` returns `names`, `values` and `expires_at`.
The `fields` key is gone.
It takes `?profile=contact`, so the token is minted for the form's own profile.

Before:

```js
const { fields } = await (await fetch('/form-shield/fields')).json();
```

After:

```js
const { names, values, expires_at } = await (await fetch('/form-shield/fields?profile=contact')).json();
```

`names` and `values` now include a fourth field, `behaviour` (`_fs_behaviour`).
The shield script fills it on submit; a form you render yourself, in React or Vue, should send it empty or leave it out.
Hand-built markup writes the marker with `markerFor(token)` from `client.js`, on the first input or pointer press, never the token itself.

`FormShield::fields()` still returns the plain map of values.
`FormShield::fieldSet()` returns the endpoint's shape, for an Inertia prop.
The client module will be published to npm as `@itxshakil/form-shield` when 2.0 is released; until then import it from `vendor/itxshakil/laravel-form-shield/resources/js/client.js`.
TypeScript finds its declarations in `client.d.ts` beside it, so the import type-checks without `allowJs`.
The shield script now re-arms forms after a back-forward restore, `turbo:render`, `htmx:afterSwap` and `livewire:navigated`, and refreshes the token before it expires when the endpoint is on.

## Challenges

A challenge is opt-in.
Nothing changes until a policy sets a challenge band:

```php
FormShield::policy('contact')->challengeAbove(3)->quarantineAbove(6);
```

A submission that scores in the band, without a hard finding, is parked and answered with a challenge.
The default is the self-hosted proof-of-work challenge, and Turnstile, hCaptcha and Friendly Captcha are drivers you can pick.
Once the visitor solves it, the original submission is replayed to your route.
Solving waives the challenge band only: the replay is scored again, and a score in the quarantine band, or a hard signal, still quarantines it.
A Content Security Policy needs `worker-src blob:` for the solver's Web Worker; without it, the solver runs on the page.

If you use the middleware, nothing else changes, but act only on `$verdict->passes()`.
The middleware swaps the challenge in after your controller ran, so a controller that tests `! $verdict->isSpam` would run its side effects for a challenged submission.

If you call `FormShield::inspect()` yourself, ask for the response before any side effect:

```php
$verdict = FormShield::inspect($request, 'contact');

if ($response = FormShield::respond($verdict, $request)) {
    return $response;   // a challenge, or a 429 when rate limited
}
```

The challenge needs a shared cache store.
The package always registers `POST form-shield/challenge/{id}`, with `throttle:30,1`, while `challenge.enabled` is on, which is the default, even before any policy sets a challenge band.
See [challenges](docs/challenges.md).

## Bans

Bans are off.
Set `bans.after`, or a policy's `banAfter()`, to ban a sender for repeat quarantines.
A banned sender gets your normal success response, and nothing is inspected or stored.
It is still counted against the rate caps, so over a cap it gets the same `429` as anyone.
See [rate limits](docs/rate-limits.md#bans).

`rate_limits.per_form_per_minute` is also new: a cap on every submission to a profile, whoever sends it.

## Held actions

`$verdict->unlessSpam()` holds work until a reviewer releases a quarantined row, which needs the new `spam_held` column:

```php
$verdict = $verdict->unlessSpam(fn () => Mail::to($team)->send(new NewInquiry($data)));
$inquiry = Inquiry::createWithVerdict($data, $verdict);
```

`markAsHam()` runs the held work once the review is committed.
Each held entry is signed with a key derived from `FORM_SHIELD_HASH_KEY`, and an entry that fails the check is reported and skipped.
See [held actions](docs/held-actions.md).

## Livewire

The token is bound to a policy when the component mounts, before any submission names one.
Naming the component's policy in a `formShieldProfile()` method is recommended, not required:

Before:

```php
$verdict = $this->inspectFormShield('contact', $data);
```

After:

```php
protected function formShieldProfile(): string
{
    return 'contact';
}

// ...
$verdict = $this->inspectFormShield(data: $data);
```

`mountWithFormShield()`, `resetFormShield()` and `inspectFormShield()` all use it.
A component left as in 1.x, which only passes `'contact'`, keeps working: it mints `default` tokens at mount, and those are accepted for the name it passes.
Its tokens are not bound to `contact` until it overrides `formShieldProfile()`.
`form-shield:upgrade` lists the components that pass a name.
See [Livewire](docs/livewire.md).

## Report-only mode

Put the challenge band, bans or the rate limits in report-only mode to see what they would do before they do it:

```php
'report_only' => ['challenge', 'ban', 'rate_limit'],
```

See [report-only mode](docs/report-only.md).

## Octane

Nothing keeps per-request state in a worker any more.
Define `FormShield::extend()` and `FormShield::policy()` calls in a service provider's `boot()`, never while handling a request.

## Checklist

- [ ] `composer require itxshakil/laravel-form-shield:^2.0`, `form-shield:upgrade`, `migrate`.
- [ ] `php artisan form-shield:doctor` passes.
- [ ] `php artisan config:clear` after the upgrade.
- [ ] Forms render with `profile="..."` when the profile is not `default`.
- [ ] Every page with a shield form loads `@formShieldScripts`, once, after the form or in the layout, or no real visitor writes the marker and every submission scores `no_js`.
- [ ] `<x-form-shield />` is the last thing before the submit button, so password managers never take the honeypot for the first text field.
- [ ] A profile that renames its fields under `profiles.<name>.fields` passes `form-shield:doctor` with only its renamed-fields warning, its forms render with that profile, and its own code strips `FormShield::fieldNames('<name>')`.
- [ ] Livewire components on a named policy define `formShieldProfile()` (recommended: it binds their tokens to the policy).
- [ ] `APP_PREVIOUS_KEYS` holds the old key whenever you rotate `APP_KEY`.
- [ ] `FORM_SHIELD_LEGACY_UNTIL` is set at deploy.
- [ ] Hand-built markup, SPA clients and tests send the derived marker and read `values`.
- [ ] Side effects run on `$verdict->passes()`.
- [ ] Listeners read the snapshot, not the live submission.
- [ ] A queue worker runs, if verdicts are saved and the MX check is on; or `signals.no_mx.options.inline` is on.
- [ ] `FORM_SHIELD_HASH_KEY` is set in every environment.
- [ ] `tokens.legacy_until` is removed once the window has passed.
