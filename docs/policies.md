# Policies and profiles

A policy is the rules for one kind of form: its threshold, signals, timing, rate limits and bands.
Pass its name to `inspect()`, to the middleware, or to the Livewire helper:

```php
FormShield::inspect($request, 'booking');
Route::post('/book', ...)->middleware('form-shield:booking');
$this->inspectFormShield('booking');
```

You can define a policy in two ways, and mix them.
The second layers over the first, so config sets the baseline and code adjusts it.

## In the config: profiles

```php
// config/form-shield.php
'profiles' => [
    'default' => [],

    // An embedded booking widget: free text lives in `remarks`, the form
    // can sit open for days, and the visitor is often on a locked-down
    // corporate browser.
    'booking' => [
        'inputs' => ['message' => ['remarks']],
        'max_age_seconds' => 259200,
        'signals' => ['no_js' => ['weight' => 1]],
    ],

    // A newsletter box: no message field, so judge the email hard.
    'newsletter' => [
        'threshold' => 3,
        'signals' => [
            'url_in_name' => ['enabled' => false],
            'gibberish' => ['enabled' => false],
        ],
        'rate_limits' => ['per_ip_per_day' => 5],
    ],
],
```

Built-in signal names are available as an enum, if you prefer them to strings:

```php
use Itxshakil\FormShield\Enums\BuiltInSignal;

'signals' => [BuiltInSignal::NoJavaScript->value => ['weight' => 1]],
```

## In code: the fluent builder

```php
use Itxshakil\FormShield\Enums\SignalMode;
use Itxshakil\FormShield\Facades\FormShield;

// In a service provider's boot()
FormShield::policy('contact')
    ->threshold(5)
    ->signal('no_js', weight: 1)
    ->signal('gibberish', mode: SignalMode::Report)
    ->withoutSignal('no_mx')
    ->minSeconds(5)
    ->maxAge(86400)
    ->requiresToken()
    ->challengeAbove(3)->quarantineAbove(5)
    ->banAfter(quarantines: 3, windowSeconds: 3600)
    ->reportOnly('ban')
    ->allowAgents(['agent.example']);
```

Naming a signal with `signal()` enables it.
Each call returns the same policy, so the calls chain, and a policy starts from the config profile of the same name when there is one.
`threshold()` with no argument reads the threshold back.
`allowAgents()`, `scoreAgents()` and `blockAgents()` set what the form does with a verified agent; `scoreAgents()` is the default.
Agent support is experimental and may change in a minor release.
See [agents](agents.md#what-a-form-does-with-a-verified-agent).

Define code policies in a service provider's `boot()`, as you do for `FormShield::extend()`.
The registry is a singleton, so under Octane it outlives the request, and a policy built while handling a request would leak into the next one.

`FormShield::profile('contact')` returns the resolved policy, for reading settings.

## How a policy resolves

From the lowest to the highest:

1. the package defaults,
2. the top-level config,
3. the config profile of the same name,
4. whatever the builder set in code.

Field names (`fields`) come from the top-level config, and a config profile can rename any of them for its own forms under `profiles.<name>.fields`.
The shield script finds its inputs by their data attributes, so one script still serves forms with different names on the page.
A code policy cannot rename them.
`FormShield::fieldNames('contact')` returns the names a profile's forms use, and `fields()`, `fieldSet()`, the component and the Livewire trait use them too.
`form-shield:doctor` fails a profile whose shield names repeat or are `_token` or `_method`, and warns when one is also a scored input alias.

## Choosing the policy per request

`FormShield::policyUsing()` picks the policy for requests that name none, which is how a multi-tenant app gives each tenant its own rules.
An explicit name passed to `inspect()` or the middleware always wins.

```php
FormShield::policyUsing(fn (Request $request) => $request->route('tenant')?->shield_profile ?? 'default');
```

`FormShield::cachePrefixUsing()` prefixes every cache key the package writes (rate limits, duplicate and MX caches, exemption counts, token nonces), so tenants never share a counter:

```php
FormShield::cachePrefixUsing(fn () => 'tenant:'.tenant()->id);
```

The Blade component and `FormShield::fields()` or `fieldSet()` without a profile apply the same resolver to the request that renders the form, so its token is minted for the policy the submission will resolve to.
A token minted for `default`, from a form that names no policy, is accepted by any policy and labelled `unbound_token` (weight 0).
Between two other names the binding holds: `<x-form-shield profile="acme" />` mints for `acme`, and `inspect($request, 'acme')` refuses a token minted for another named policy.

## What a profile can override

Any top-level key that shapes a verdict: `threshold`, `challenge_above`, `quarantine_above`, `report_only`, `challenge`, `signals`, `inputs`, `min_seconds`, `max_age_seconds`, `requires_token`, `allowed_fields`, `duplicate_window_seconds`, `exemption`, `rate_limits`, `agent_policy` and `allowed_agents`.

`signals`, `inputs`, `exemption`, `rate_limits` and `challenge` are **merged** with the top-level values, so you only list what changes.
In `signals`, name a signal and list just the fields of its block you want to change.
Everything else is replaced.

A disabled signal does not run for the profile, hard signals included.
The 1.x keys (`weights`, `allowed_scripts`, `busy_network_after`, `email_dns_check`, `disposable_domains`, `content`) still work in a profile, and a 1.x `signals` list still means "run only these soft signals".
Signals added in 2.0 (`campaign`, `reputation`, `classifier` and the others) don't run for a profile with a list unless the list names them, and `form-shield:doctor` warns about each one left out.
A list never turns off `honeypot_with_js` or the weight-0 `injection_like` label.

## Forms without a token

Some forms are not rendered by your app, such as a lead form on a customer's own website.
They cannot carry the token fields, so every post would be flagged `no_token`.
Set `requires_token` to `false` on a profile for those forms:

```php
'profiles' => [
    'embedded_lead' => [
        'requires_token' => false,
        'signals' => ['excessive_links' => ['enabled' => true], 'link_markup' => ['enabled' => true]],
    ],
],
```

The default is `true`, which is the behaviour of v1.
With it off, the token, `expired` and `too_fast` checks are skipped and `no_js` never fires.
The honeypot still applies whenever its field is present in the post, and every other signal runs as usual.
Without the timing checks you lose a strong bot tell, so pair this with a rate limit and the [content signals](signals.md#content-signals).

## Undefined names fall back

`inspect($request, 'contcat')` does not throw.
A name that no profile or `FormShield::policy()` defines starts from the `default` profile, keeps its own name for tokens and rate-limit keys, and logs one warning per name per process.
Watch for that warning after a deploy, because the typo would otherwise run the wrong rules.
`php artisan form-shield:doctor` checks every profile in the config.

## Rate limits are per profile

`per_ip_per_day` is counted separately for each profile, so a visitor who subscribed to the newsletter still has their full contact-form allowance.
`global_per_ip_per_hour` counts across all profiles.
