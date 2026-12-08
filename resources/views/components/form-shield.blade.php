{{--
    The honeypot is moved off-screen rather than hidden with display:none, which
    bots know to skip. aria-hidden and tabindex="-1" are load-bearing, not
    cosmetic: a screen-reader user who tabbed in and filled it would be
    quarantined with no feedback, because quarantine is designed to look
    exactly like success.

    Browsers and password managers ignore autocomplete="off". The data-*
    attributes are the opt-outs 1Password, LastPass, Bitwarden and Dashlane
    honour, so they don't autofill the honeypot. Render the component last,
    just before the submit button, so the honeypot is never the first text
    input, the one password managers take as the username.
--}}
<div @if ($honeypotClass) class="{{ $honeypotClass }}" @else style="position:absolute!important;left:-9999px!important;top:auto;width:1px;height:1px;overflow:hidden;" @endif aria-hidden="true">
    <label for="{{ $honeypotId }}">{{ __('form-shield::messages.leave_empty') }}</label>
    <input
        id="{{ $honeypotId }}"
        type="text"
        name="{{ $honeypotField }}"
        value=""
        tabindex="-1"
        autocomplete="off"
        data-1p-ignore
        data-lpignore="true"
        data-bwignore
        data-form-type="other"
        @if ($wire) wire:model="{{ $wireProperty }}.{{ $honeypotField }}" @endif
    />
</div>
@if ($wire)
<input type="hidden" name="{{ $timestampField }}" wire:model="{{ $wireProperty }}.{{ $timestampField }}" data-form-shield-token @if ($refreshUrl !== null && $expiresAt !== null) data-form-shield-refresh="{{ $refreshUrl }}" data-form-shield-expires="{{ $expiresAt }}" @endif />
<input type="hidden" name="{{ $jsField }}" wire:model="{{ $wireProperty }}.{{ $jsField }}" data-form-shield-js />
<input type="hidden" name="{{ $behaviourField }}" wire:model="{{ $wireProperty }}.{{ $behaviourField }}" data-form-shield-behaviour />
@else
<input type="hidden" name="{{ $timestampField }}" value="{{ $token }}" data-form-shield-token @if ($refreshUrl !== null && $expiresAt !== null) data-form-shield-refresh="{{ $refreshUrl }}" data-form-shield-expires="{{ $expiresAt }}" @endif />
<input type="hidden" name="{{ $jsField }}" value="" data-form-shield-js />
<input type="hidden" name="{{ $behaviourField }}" value="" data-form-shield-behaviour />
@endif
