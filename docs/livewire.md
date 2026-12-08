# Livewire

Form Shield works with Livewire 3 without any extra package.
Livewire isn't a dependency.

```php
use Itxshakil\FormShield\Livewire\WithFormShield;

class ContactForm extends Component
{
    use WithFormShield;

    public string $name = '';
    public string $email = '';
    public string $message = '';

    protected function formShieldProfile(): string
    {
        return 'contact';
    }

    public function save(): void
    {
        $this->validate([...]);

        $verdict = $this->inspectFormShield(data: [
            'name' => $this->name,
            'email' => $this->email,
            'message' => $this->message,
        ]);

        Inquiry::createWithVerdict($this->only('name', 'email', 'message'), $verdict);

        if ($verdict->passes()) {
            // side effects
        }

        $this->reset('name', 'email', 'message');
        $this->resetFormShield();   // fresh token for the next message
    }
}
```

`formShieldProfile()` names the component's policy once.
The token is bound to a policy when the component mounts, before any submission names one, so mount, `resetFormShield()` and `inspectFormShield()` all use it.
Leave the method out for the `default` policy.
`'contact'` is a profile name: define it under `profiles` in `config/form-shield.php` (`'contact' => []`), or with `FormShield::policy('contact')`.

Overriding `formShieldProfile()` is recommended, not required.
A component written for 1.x, which only passes a name to `inspectFormShield('contact')`, still works: its token was minted for `default` at mount, and that token is accepted for the name it passes.
Its tokens are then not bound to `contact`, so a token from any `default` form verifies there too; override `formShieldProfile()` to bind them.
`form-shield:upgrade` lists the components that still pass a name.
A name that differs from an overridden `formShieldProfile()` other than `default` quarantines as `no_token`.

```blade
<form wire:submit="save">
    <input wire:model="name"> ...
    <x-form-shield wire />
    <button>Send</button>
</form>
```

and `@formShieldScripts` once in your layout.

If the profile renames its shield fields under `profiles.<name>.fields`, pass it to the component too, as `<x-form-shield wire profile="contact" />`, with the name `formShieldProfile()` returns.
The component then binds the names the component's `$formShield` holds; without it, it binds the `default` names, and the renamed honeypot and marker are never read.
A 1.x component that passes a name to `inspectFormShield('webhook')`, with `formShieldProfile()` left at `default`, holds the `default` names, so it must override `formShieldProfile()` before its profile renames fields.

Call `inspectFormShield()` **after** `validate()`.
If the visitor fixes a mistake and submits the same message again, inspecting before validation would score the second attempt as a duplicate of the first.

## How it works

- `mountWithFormShield()` runs automatically on mount and fills the public `$formShield` array with fresh fields for `formShieldProfile()`.
- `<x-form-shield wire />` renders the inputs bound with `wire:model="formShield.<field>"`.
- The browser can write any key into `formShield`, so `inspectFormShield()` reads only the shield inputs from it.
  Your form values always come from `$data` or the component's own properties.
- The shield script writes the token's marker into the JS field on first interaction, and fires an `input` event so `wire:model` syncs it.
- `inspectFormShield()` scores the data you pass (or all public properties when you pass none), with the shield fields merged on top.
  Form data can't overwrite the shield fields.

With `tokens.single_use` on, a token verifies once, so call `resetFormShield()` after every inspection whose form stays on screen.
Otherwise the next submit from the same component carries a spent token and reads as `no_token`.
With `tokens.bind_session` on, the token is bound to the session id, and Laravel gives the visitor a new one when they log in or out: call `resetFormShield()` after anything that regenerates the session.

## Challenges

With a challenge band in the policy, `inspectFormShield()` returns a verdict with `Action::Challenge` for a grey-zone submission, and dispatches the `form-shield:challenge` browser event with `{parkedId, payload, url, driver, expiresAt}`.
The shield script solves the challenge, posts it, and submits the form again.
That second run, with the same input, skips the challenge band, so do the work only when `$verdict->passes()`:

```php
$verdict = $this->inspectFormShield();

if (! $verdict->passes()) {
    return; // quarantined, or a challenge is on its way to the browser
}
```

The solved pass is kept server-side, bound to the policy, the scored input and the session, and is spent once.
Nothing in the component's state can claim it, and another component in the same Livewire request can't share it.
The script resubmits the form that was submitted last, once.

The script announces `form-shield:challenge-solved` and `form-shield:challenge-failed` on `window`, for a spinner or an error message.

## Form objects

```php
$verdict = $this->inspectFormShield(data: $this->form->all());
```

## A different property name

```blade
<x-form-shield wire wire-property="shield" />
```

then declare `public array $shield` yourself and pass it into `FormShield::inspect(Submission::fromArray([...]))`.

## Rate limits and IPs

`inspectFormShield()` reads the IP and user agent from the current Livewire update request, which comes from the same browser.
