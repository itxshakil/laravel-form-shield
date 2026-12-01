<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Livewire;

use Illuminate\Http\Request;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Http\Responder;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\Verdict;

/**
 * Protects a Livewire form.
 *
 *     class ContactForm extends Component
 *     {
 *         use WithFormShield;
 *
 *         protected function formShieldProfile(): string
 *         {
 *             return 'contact';
 *         }
 *
 *         public function save(): void
 *         {
 *             $verdict = $this->inspectFormShield(data: ['email' => $this->email, 'message' => $this->message]);
 *             // ...
 *         }
 *     }
 *
 * The token is bound to a policy when the component mounts, before any
 * submission names one, so formShieldProfile() names it once for mount,
 * reset and inspection.
 *
 * and render `<x-form-shield wire />` inside the component's <form>.
 *
 * With a policy that has a challenge band, a grey-zone submission gets
 * `Action::Challenge`: the trait dispatches the `form-shield:challenge`
 * browser event, the shield script solves it and submits the form again, and
 * that second run passes. So act only when `$verdict->passes()`.
 *
 * @property array<string, string> $formShield
 */
trait WithFormShield
{
    /** @var array<string, string> */
    public array $formShield = [];

    /** Where the component keeps the id of a submission parked for a challenge. */
    private const FORM_SHIELD_PARKED = '_fs_parked';

    /** Livewire calls mount<TraitName>() automatically. */
    public function mountWithFormShield(): void
    {
        $this->formShield = FormShield::fields($this->formShieldProfile());
    }

    /** The policy this component's form uses. Override it for any policy but `default`. */
    protected function formShieldProfile(): string
    {
        return 'default';
    }

    /**
     * @param  string|null  $profile  Defaults to formShieldProfile(), the policy the token was minted for.
     * @param  array<string, mixed>|null  $data  The form values to score. Defaults to the component's public properties.
     */
    protected function inspectFormShield(?string $profile = null, ?array $data = null): Verdict
    {
        $profile ??= $this->formShieldProfile();
        $data ??= $this->formShieldPayload();
        unset($data['formShield']);

        $request = request();

        // formShield is client-writable through wire:model, so only the shield
        // inputs are taken from it. Anything else there could replace a scored value.
        $shield = array_intersect_key($this->formShield, array_flip(FormShield::fieldNames()));
        $submission = Submission::fromArray([...$data, ...$shield], $request->ip(), $request->userAgent());

        // The re-run after a solved challenge. The parked id was set by the
        // server below; a client that edits it gains nothing, since the pass
        // exists only for a challenge that was solved.
        $parkedId = $this->formShield[self::FORM_SHIELD_PARKED] ?? null;
        unset($this->formShield[self::FORM_SHIELD_PARKED]);

        if (is_string($parkedId) && FormShield::challengeSolved($request, FormShield::policyName($request, $profile), $parkedId)) {
            $submission = $submission->withAttemptCounted()->withChallengeSolved();
        }

        $verdict = FormShield::inspect($submission, $profile);

        if ($verdict->action === Action::Challenge && Value::bool(config('form-shield.challenge.enabled'), true)) {
            $this->challengeFormShield($request, $verdict->profile);
        }

        return $verdict;
    }

    /**
     * Park the submission and ask the browser to solve a challenge. The shield
     * script solves it, posts the solution, then submits the form again; this
     * component's next inspectFormShield() call finds the pass and is allowed.
     * Nothing else happens on this request: the app acts only on passes().
     */
    private function challengeFormShield(Request $request, string $profile): void
    {
        $challenge = app(Responder::class)->challenge($request, $profile);

        $this->formShield[self::FORM_SHIELD_PARKED] = $challenge['parkedId'];

        self::dispatchFormShieldEvent($this, 'form-shield:challenge', $challenge);
    }

    /**
     * A Livewire browser event. Every Livewire component has dispatch(); the
     * check keeps the trait usable in a class without it.
     *
     * @param  array<string, mixed>  $params
     */
    private static function dispatchFormShieldEvent(object $component, string $event, array $params): void
    {
        if (method_exists($component, 'dispatch')) {
            $component->dispatch($event, ...$params);
        }
    }

    /** New token, e.g. after a successful submit when the form stays on screen. */
    protected function resetFormShield(): void
    {
        $this->formShield = FormShield::fields($this->formShieldProfile());
    }

    /**
     * Livewire components provide this: the public properties as an array.
     *
     * @return array<string, mixed>
     */
    abstract public function all();

    /** @return array<string, mixed> */
    protected function formShieldPayload(): array
    {
        return (array) $this->all();
    }
}
