{{--
    The proof-of-work challenge. The shield script finds the solution, writes
    it into the form and submits it; the endpoint then replays the original
    submission, so the browser lands wherever the form would have taken it.
--}}
@extends('form-shield::challenge.layout', ['title' => __('form-shield::messages.challenge_title')])

@section('content')
    <h1>{{ __('form-shield::messages.challenge_title') }}</h1>
    <form method="POST" action="{{ $url }}" data-form-shield-challenge="{{ json_encode($challenge->payload) }}">
        <p role="status" aria-live="polite" data-form-shield-status data-form-shield-failed="{{ __('form-shield::messages.challenge_failed') }}">{{ __('form-shield::messages.challenge_checking') }}</p>
        <progress max="{{ (int) ($challenge->payload['maxnumber'] ?? 0) }}" aria-label="{{ __('form-shield::messages.challenge_progress') }}" data-form-shield-progress></progress>
        <input type="hidden" name="solution" value="">
        <noscript><p>{{ __('form-shield::messages.challenge_noscript') }}</p></noscript>
        <p data-form-shield-back hidden><a href="{{ $back }}">{{ __('form-shield::messages.challenge_back') }}</a></p>
        <noscript><p><a href="{{ $back }}">{{ __('form-shield::messages.challenge_back') }}</a></p></noscript>
    </form>
@endsection

@section('scripts')
    {!! \Itxshakil\FormShield\FormShieldServiceProvider::scriptTag() !!}
@endsection
