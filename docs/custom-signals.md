# Custom signals

## A closure

```php
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;

// In a service provider's boot()
FormShield::extend('mentions_crypto', function (Submission $submission, Policy $policy): bool {
    return str_contains(mb_strtolower($policy->message($submission)), 'crypto');
}, weight: 2);
```

The closure may also return a `Finding`, to attach evidence, or `null` for "did not fire":

```php
use Itxshakil\FormShield\Finding;

FormShield::extend('mentions_crypto', function (Submission $submission, Policy $policy): ?Finding {
    return str_contains(mb_strtolower($policy->message($submission)), 'crypto')
        ? new Finding('mentions_crypto', $policy->weight('mentions_crypto'), evidence: ['word' => 'crypto'])
        : null;
}, weight: 2);
```

The weight is kept in the signal registry, not written to the config.
Set `signals.mentions_crypto.weight` in the config file, or in a profile, and that wins over the one passed here.
The same block takes `enabled` and `mode`: `'mode' => 'report'` records the signal's findings without letting them count, so you can watch a new signal on real traffic first.
A signal that throws is skipped: the verdict gets a `signal_failed` finding, the error is reported, and a `SignalFailed` event is dispatched.

## A class

```php
use Itxshakil\FormShield\Contracts\Signal;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\Submission;

final class SubjectInAllCaps implements Signal
{
    public function name(): string
    {
        return 'all_caps_subject';
    }

    public function fires(Submission $submission, Profile $profile): bool
    {
        $subject = $submission->string('subject');

        return mb_strlen($subject) > 10 && $subject === mb_strtoupper($subject);
    }
}

FormShield::extend('all_caps_subject', SubjectInAllCaps::class, weight: 1);
```

Classes are resolved from the container, so constructor injection works.

A class can instead implement `Itxshakil\FormShield\Contracts\Evaluates`, whose `evaluate(Submission, Policy): ?Finding` returns a `Finding` (with evidence if you like) or `null`.
Take the weight from `$policy->weight($this->name())`.
A 1.x `Signal` receives a `Profile`, which is a `Policy`, so it keeps working.

## Hard signals

A hard signal quarantines on its own and runs before the known-sender exemption:

```php
FormShield::extendHard('blocked_ip', fn (Submission $s) => in_array($s->ip(), $blocked, true));
```

or implement `Itxshakil\FormShield\Contracts\HardSignal`.

## Deferred signals

Implement `Itxshakil\FormShield\Contracts\DeferredSignal` for anything slow or networked, such as a reputation API.
It never runs before the response: it runs in the queued re-score once the verdict is saved on a record, and only while the verdict is still undecided.
See [deferred signals](signals.md#deferred-signals).

The re-score rebuilds the submission from a `SubmissionSnapshot`, so a deferred signal sees the redacted input (strings capped at 10000 characters) and the user agent.
It sees no IP address, and no field in `store.redact`.
Set `options.inline` on the signal to run it during inspection instead, with the full submission.

## Removing a built-in

```php
FormShield::forget('foreign_script');      // everywhere
```

To drop a signal for one form only, disable it in that policy: `'signals' => ['foreign_script' => ['enabled' => false]]` in a profile, or `FormShield::policy('contact')->withoutSignal('foreign_script')`.

## Reading the submission safely

`Submission::string($key)` returns `''` for anything that isn't a string, such as arrays, numbers or nulls.
Use it, or the policy helpers (`$policy->email($submission)`, `->name($submission)`, `->message($submission)`, which follow the `inputs` map), instead of reaching into `all()`.
Bots post hostile shapes on purpose.

## Contributing a signal

If a signal is useful beyond your app, open a PR.
Include its precision from `form-shield:report` on real traffic and its innocent explanations.
See [CONTRIBUTING.md](../CONTRIBUTING.md).
