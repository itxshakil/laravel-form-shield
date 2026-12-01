{{--
    hCaptcha challenge page. The widget hands its token to formShieldSolved(),
    which posts it to the challenge endpoint as the solution.
--}}
@extends('form-shield::challenge.layout', ['title' => __('form-shield::messages.challenge_title')])

@section('content')
    <h1>{{ __('form-shield::messages.challenge_title') }}</h1>
    <form method="POST" action="{{ $url }}" data-form-shield-provider="hcaptcha">
        <p role="status" aria-live="polite">{{ __('form-shield::messages.challenge_widget') }}</p>
        <div class="h-captcha" data-sitekey="{{ $challenge->payload['sitekey'] }}" data-callback="formShieldSolved"></div>
        <input type="hidden" name="solution" value="">
        <noscript><p>{{ __('form-shield::messages.challenge_noscript') }}</p></noscript>
        <p><a href="{{ $back }}">{{ __('form-shield::messages.challenge_back') }}</a></p>
    </form>
@endsection

@section('scripts')
    @php($nonce = \Illuminate\Support\Facades\Vite::cspNonce())
    @include('form-shield::challenge.provider-callback', ['nonce' => $nonce])
    <script src="https://js.hcaptcha.com/1/api.js" async defer{!! $nonce ? ' nonce="'.e($nonce).'"' : '' !!}></script>
@endsection
