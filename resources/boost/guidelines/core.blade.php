@verbatim
# Laravel Form Shield

- Form Shield (`itxshakil/laravel-form-shield`) stops bot submissions on public forms without a CAPTCHA. A quarantined submission looks like a success to the sender, so never show a bot an error.
- Put `<x-form-shield />` inside every public form, last, just before the submit button.
  Password managers fill the first text input, and the honeypot must not be it.
  Add `@formShieldScripts` once, at the end of the layout's `<body>`.
- Inspect after validation, not before: `$verdict = FormShield::inspect($request, 'contact');` (facade `Itxshakil\FormShield\Facades\FormShield`).
  Inspecting a request again returns the first verdict.
- Act on `$verdict->passes()` for side effects (emails, notifications, CRM sync): it is true only when the action is `Allow`.
  A quarantined or banned submission is still stored with its verdict, with the side effects skipped, or held with `$verdict->unlessSpam(fn () => ...)` until a reviewer calls `markAsHam()`.
  Store it with `Model::createWithVerdict($data, $verdict)` on a model using `Itxshakil\FormShield\Concerns\HasSpamVerdict`, or `FormShield::record($request, $verdict)` for the built-in log.
  Never spread `$verdict->toAttributes()` into `create()`: `$fillable` drops the spam columns.
- Match on `$verdict->action` (`Itxshakil\FormShield\Enums\Action`).
  On `Action::RateLimited`, return 429.
  On `Action::Expired`, send the person back with `__('form-shield::messages.expired')`; it isn't spam.
  With a challenge band, call `FormShield::respond($verdict, $request)` before any side effect when you don't use the middleware.
- Per-form settings go in `config/form-shield.php` under `profiles`, named after the form, or in a service provider with `FormShield::policy('contact')->threshold(5)`.
  Render the form with `<x-form-shield profile="contact" />`, because tokens are bound to the profile.
  Set `inputs` to the request keys the form really stores.
- Livewire: `use Itxshakil\FormShield\Livewire\WithFormShield;`, render `<x-form-shield wire />`, name the policy in a `protected function formShieldProfile(): string` (it binds the token at mount), and call `$this->inspectFormShield()`.
- SPAs, Inertia and JSON clients get fresh fields from `FormShield::fieldSet()` or the fields endpoint (`route.enabled`, which returns `names`, `values` and `expires_at`), and must post the names exactly.
- Tests: merge `$this->formShieldFields()` into the posted data (trait `Itxshakil\FormShield\Testing\InteractsWithFormShield`).
  To prove quarantine, send `$this->formShieldFields(withJs: false)` with a filled honeypot.
  `FormShield::fake()->flagAll()` makes every verdict spam, to test the quarantine path.
  Set `FORM_SHIELD_DNS_CHECK=false` in CI.
- Turn a signal off with `'enabled' => false` in its block under `signals` (or `->withoutSignal('name')` on a policy).
  Keep every weight below `threshold`.
- After setup or an upgrade, run `php artisan form-shield:doctor`.
  Measure signal precision with `php artisan form-shield:report` once people have reviewed submissions with `markAsSpam()` and `markAsHam()`.
@endverbatim
