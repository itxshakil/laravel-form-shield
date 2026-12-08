<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\View\Components;

use Illuminate\Contracts\View\Factory as ViewFactory;
use Illuminate\Contracts\View\View;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Str;
use Illuminate\View\Component;
use Itxshakil\FormShield\FormShield as ShieldManager;
use Itxshakil\FormShield\Support\Value;
use Itxshakil\FormShield\Token;

/**
 * Renders the honeypot, the signed token, the JS marker and the behaviour
 * summary the shield script fills on submit.
 *
 *     <x-form-shield />
 *     <x-form-shield profile="contact" />   (a token for that profile; without one, the policy
 *                                          FormShield::policyUsing() picks for this request, else `default`)
 *     <x-form-shield wire />           (inside a Livewire component using WithFormShield)
 */
final class FormShield extends Component
{
    public string $honeypotField;

    public string $timestampField;

    public string $jsField;

    public string $behaviourField;

    public string $token;

    public ?string $honeypotClass;

    public string $honeypotId;

    public ?string $refreshUrl = null;

    public ?int $expiresAt = null;

    public function __construct(Token $token, ShieldManager $shield, public bool $wire = false, public string $wireProperty = 'formShield', public ?string $profile = null)
    {
        $profile ??= $shield->policyName(request(), 'default');
        $this->profile = $profile;
        $names = $shield->fieldNames($profile);
        $class = Value::string(config('form-shield.honeypot_class'));

        $this->honeypotField = $names['honeypot'];
        $this->timestampField = $names['timestamp'];
        $this->jsField = $names['js'];
        $this->behaviourField = $names['behaviour'];
        $this->honeypotClass = $class === '' ? null : $class;
        $this->honeypotId = $this->honeypotField.'-'.Str::lower(Str::random(8));
        $this->token = $token->mint($profile);

        if (Value::bool(config('form-shield.route.enabled'))) {
            $name = Value::string(config('form-shield.route.name'), 'form-shield.fields');

            if (Route::has($name)) {
                $this->refreshUrl = route($name, $profile === 'default' ? [] : ['profile' => $profile]);
                $issuedAt = Token::issuedAt($this->token);
                $this->expiresAt = $issuedAt === null ? null : $issuedAt + $shield->profile($profile)->int('max_age_seconds', 43200);
            }
        }
    }

    public function render(): View
    {
        return app(ViewFactory::class)->make('form-shield::components.form-shield');
    }
}
