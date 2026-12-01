<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Challenges;

use Illuminate\Http\Client\Response;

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

    protected function request(string $solution): Response
    {
        return $this->http()->asForm()->post($this->endpoint(), array_filter([
            'secret' => $this->secret(),
            'response' => $solution,
            'remoteip' => $this->remoteIp(),
        ]));
    }
}
