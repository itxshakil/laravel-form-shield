@verbatim
# Laravel Form Shield

- Form Shield (`itxshakil/laravel-form-shield`) stops bot submissions on public forms without a CAPTCHA. A quarantined submission looks like a success to the sender, so never show a bot an error.
- Put `<x-form-shield />` inside every public form, last, just before the submit button. Password managers fill the first text input, and the honeypot must not be it. Add `@formShieldScripts` once, at the end of the layout's `<body>`.
- Inspect after validation, not before: `$verdict = FormShield::inspect($request, 'contact');` (facade `Itxshakil\FormShield\Facades\FormShield`). Inspecting a request again returns the first verdict.
- On `$verdict->isSpam`, still store the submission with its verdict but skip side effects (emails, notifications, CRM sync). Store it with `Model::createWithVerdict($data, $verdict)` on a model using `Itxshakil\FormShield\Concerns\HasSpamVerdict`, or `FormShield::record($request, $verdict)` for the built-in log. Never spread `$verdict->toAttributes()` into `create()`: `$fillable` drops the spam columns.
- On `$verdict->isRateLimited`, return 429. On `$verdict->isExpired`, send the person back with `__('form-shield::messages.expired')`; it isn't spam.
- Per-form settings go in `config/form-shield.php` under `profiles`, named after the form. Set `inputs` to the request keys the form really stores.
- Livewire: `use Itxshakil\FormShield\Livewire\WithFormShield;`, render `<x-form-shield wire />`, and call `$this->inspectFormShield('contact')`.
- SPAs, Inertia and JSON clients get fresh fields from `FormShield::fields()` or the fields endpoint (`route.enabled`), and must post `FormShield::fieldNames()` exactly.
- Tests: merge `$this->formShieldFields()` into the posted data (trait `Itxshakil\FormShield\Testing\InteractsWithFormShield`). To prove quarantine, send `$this->formShieldFields(withJs: false)` with a filled honeypot. `FormShield::fake()->flagAll()` makes every verdict spam, to test the quarantine path. Set `FORM_SHIELD_DNS_CHECK=false` in CI.
- Turn a signal off by setting its weight to `0` or leaving it out of the profile's `signals` list. Keep every weight below `threshold`.
- After setup or an upgrade, run `php artisan form-shield:doctor`. Measure signal precision with `php artisan form-shield:report` once people have reviewed submissions with `markAsSpam()` and `markAsHam()`.
@endverbatim
