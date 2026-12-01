# Livewire

Form Shield works with Livewire 3 without any extra package. Livewire isn't a dependency.

```php
use Itxshakil\FormShield\Livewire\WithFormShield;

class ContactForm extends Component
{
    use WithFormShield;

    public string $name = '';
    public string $email = '';
    public string $message = '';

    public function save(): void
    {
        $this->validate([...]);

        $verdict = $this->inspectFormShield('contact', [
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

`'contact'` is a profile name; define it under `profiles` in `config/form-shield.php` (`'contact' => []`), or call `inspectFormShield()` with no name to use the default profile.

```blade
<form wire:submit="save">
    <input wire:model="name"> ...
    <x-form-shield wire />
    <button>Send</button>
</form>
```

and `@formShieldScripts` once in your layout.

Call `inspectFormShield()` **after** `validate()`. If the visitor fixes a mistake and submits the same message again, inspecting before validation would score the second attempt as a duplicate of the first.

## How it works

- `mountWithFormShield()` runs automatically on mount and fills the public `$formShield` array with fresh fields.
- `<x-form-shield wire />` renders the inputs bound with `wire:model="formShield.<field>"`.
- The browser can write any key into `formShield`, so `inspectFormShield()` reads only the three shield inputs from it. Your form values always come from `$data` or the component's own properties.
- The shield script copies the token into the JS marker on first interaction, and fires an `input` event so `wire:model` syncs it.
- `inspectFormShield()` scores the data you pass (or all public properties when you pass none), with the shield fields merged on top. Form data can't overwrite the shield fields.

## Challenges

With a challenge band in the policy, `inspectFormShield()` returns a verdict with `Action::Challenge` for a grey-zone submission, and dispatches the `form-shield:challenge` browser event with `{parkedId, payload, url, driver, expiresAt}`.
The shield script solves the challenge, posts it, and submits the form again.
That second run passes, so do the work only when `$verdict->passes()`:

```php
$verdict = $this->inspectFormShield('contact');

if (! $verdict->passes()) {
    return; // quarantined, or a challenge is on its way to the browser
}
```

The script announces `form-shield:challenge-solved` and `form-shield:challenge-failed` on `window`, for a spinner or an error message.

## Form objects

```php
$verdict = $this->inspectFormShield('contact', $this->form->all());
```

## A different property name

```blade
<x-form-shield wire wire-property="shield" />
```

then declare `public array $shield` yourself and pass it into `FormShield::inspect(Submission::fromArray([...]))`.

## Rate limits and IPs

`inspectFormShield()` reads the IP and user agent from the current Livewire update request, which comes from the same browser.
