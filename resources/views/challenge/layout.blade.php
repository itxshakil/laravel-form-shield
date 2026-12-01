{{--
    The page a challenged visitor sees: plain, self-contained (no external
    assets, except a hosted provider's own widget) and readable without styles. The inline style and script carry
    the CSP nonce, like @formShieldScripts.
--}}
@php($nonce = \Illuminate\Support\Facades\Vite::cspNonce())
<!doctype html>
<html lang="{{ str_replace('_', '-', app()->getLocale()) }}">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <title>{{ $title }}</title>
    <style{!! $nonce ? ' nonce="'.e($nonce).'"' : '' !!}>
        :root { color-scheme: light dark; --fs-fg: #1f2328; --fs-muted: #59636e; --fs-bg: #ffffff; --fs-accent: #0969da; }
        @media (prefers-color-scheme: dark) { :root { --fs-fg: #e6edf3; --fs-muted: #9198a1; --fs-bg: #0d1117; --fs-accent: #4493f8; } }
        body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: var(--fs-bg); color: var(--fs-fg); font: 16px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
        main { width: 100%; max-width: 28rem; padding: 2rem 1rem; box-sizing: border-box; }
        h1 { font-size: 1.375rem; margin: 0 0 .75rem; }
        p { margin: 0 0 1rem; color: var(--fs-muted); }
        progress { display: block; width: 100%; height: .5rem; margin: 0 0 1rem; accent-color: var(--fs-accent); }
        a { color: var(--fs-accent); }
        [hidden] { display: none !important; }
    </style>
</head>
<body>
<main>
    @yield('content')
</main>
@yield('scripts')
</body>
</html>
