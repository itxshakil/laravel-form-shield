<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Challenges;

/** hCaptcha. */
final class HCaptcha extends SiteverifyDriver
{
    public const NAME = 'hcaptcha';

    public function name(): string
    {
        return self::NAME;
    }

    public function view(): string
    {
        return 'form-shield::challenge.hcaptcha';
    }

    protected function endpoint(): string
    {
        return 'https://api.hcaptcha.com/siteverify';
    }
}
