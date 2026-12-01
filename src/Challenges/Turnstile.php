<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Challenges;

/** Cloudflare Turnstile. */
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

    protected function endpoint(): string
    {
        return 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
    }
}
