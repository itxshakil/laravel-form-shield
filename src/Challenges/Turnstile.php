<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Challenges;

use Illuminate\Http\Client\Response;

/**
 * Cloudflare Turnstile.
 *
 * The widget is rendered with the parked id as its `cData`, which Turnstile
 * signs into the token and siteverify returns as `cdata`. A token is accepted
 * only for the parked submission it was solved for, so a token solved for
 * one challenge can't be spent on another. A parked id is 40 letters and
 * digits, within the 255 letters, digits, `_` and `-` that `cData` allows.
 */
final class Turnstile extends SiteverifyDriver
{
    public const NAME = 'turnstile';

    public function name(): string
    {
        return self::NAME;
    }

    public function view(): string
    {
        return 'form-shield::challenge.turnstile';
    }

    protected function payload(string $parkedId): array
    {
        return [...parent::payload($parkedId), 'cdata' => $parkedId];
    }

    protected function accepts(Response $response, string $parkedId): bool
    {
        $cdata = $response->json('cdata');

        return is_string($cdata) && hash_equals($parkedId, $cdata);
    }

    protected function endpoint(): string
    {
        return 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
    }
}
