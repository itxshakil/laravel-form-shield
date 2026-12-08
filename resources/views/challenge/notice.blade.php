{{-- What the challenge endpoint shows when it ends the flow itself: an upload to submit again, or a check that failed. --}}
@extends('form-shield::challenge.layout', ['title' => $title])

@section('content')
    <h1>{{ $title }}</h1>
    <p>{{ $message }}</p>
    <p><a href="{{ $back }}">{{ __('form-shield::messages.challenge_back') }}</a></p>
@endsection
