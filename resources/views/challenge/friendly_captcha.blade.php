{{--
    Friendly Captcha challenge page. The widget hands its token to formShieldSolved(),
    which posts it to the challenge endpoint as the solution.
--}}
@extends('form-shield::challenge.layout', ['title' => __('form-shield::messages.challenge_title')])

@section('content')
    <h1>{{ __('form-shield::messages.challenge_title') }}</h1>
    <form method="POST" action="{{ $url }}" data-form-shield-provider="friendly_captcha">
        <p role="status" aria-live="polite">{{ __('form-shield::messages.challenge_widget') }}</p>
        <div class="frc-captcha" data-sitekey="{{ $challenge->payload['sitekey'] }}"></div>
        <input type="hidden" name="solution" value="">
        <noscript><p>{{ __('form-shield::messages.challenge_noscript') }}</p></noscript>
        <p><a href="{{ $back }}">{{ __('form-shield::messages.challenge_back') }}</a></p>
    </form>
@endsection

@section('scripts')
    @php($nonce = \Illuminate\Support\Facades\Vite::cspNonce())
    @include('form-shield::challenge.provider-callback', ['nonce' => $nonce])
    {{-- Pinned, with the hash of that exact file: a changed CDN copy is refused by the browser. --}}
    <script type="module" src="https://cdn.jsdelivr.net/npm/@friendlycaptcha/sdk@0.1.9/site.min.js" integrity="sha384-bKzehXIt3ECYSFev63IQJpx6bSLs1dU4CI3hVRiBc84p5QBmeZl/nV3i9Cs9//Wl" crossorigin="anonymous" async defer{!! $nonce ? ' nonce="'.e($nonce).'"' : '' !!}></script>
    <script{!! $nonce ? ' nonce="'.e($nonce).'"' : '' !!}>
        document.addEventListener('frc:widget.complete', function (event) {
            window.formShieldSolved(event.detail && event.detail.response);
        });
    </script>
@endsection
