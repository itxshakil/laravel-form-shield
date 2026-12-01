<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Challenges;

use Illuminate\Http\Client\Response;

/** Friendly Captcha v2. The API key is the secret. */
final class FriendlyCaptcha extends SiteverifyDriver
{
    public const NAME = 'friendly_captcha';

    public function name(): string
    {
        return self::NAME;
    }

    public function view(): string
    {
        return 'form-shield::challenge.friendly_captcha';
    }

    protected function endpoint(): string
    {
        return 'https://global.frcapi.com/api/v2/captcha/siteverify';
    }

    protected function request(string $solution): Response
    {
        return $this->http()->withHeaders(['X-API-Key' => $this->secret()])->asJson()->post($this->endpoint(), [
            'response' => $solution,
            'sitekey' => $this->siteKey(),
        ]);
    }
}
