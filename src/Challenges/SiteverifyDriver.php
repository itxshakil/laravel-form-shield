<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Challenges;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Http\Client\HttpClientException;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Http;
use Itxshakil\FormShield\Contracts\ChallengeDriver;
use Itxshakil\FormShield\Support\Value;

/**
 * A hosted challenge: the provider's widget runs in the visitor's browser and
 * hands back a token, which the provider's siteverify endpoint then checks.
 *
 * Verification fails closed. On a timeout or an error response the solution
 * is refused, the submission stays parked, and the error is reported.
 * The provider spends each token, so a solution can't be replayed. When the
 * provider reports the hostname the widget was solved on, it must be this
 * request's host, so a token solved on another site that shares the site
 * key is refused.
 */
abstract class SiteverifyDriver implements ChallengeDriver
{
    private const TIMEOUT_SECONDS = 3;

    public function __construct(protected readonly Config $config) {}

    /** The `challenge.driver` value and the config block name. */
    abstract public function name(): string;

    abstract protected function endpoint(): string;

    /** Posts the token as a form, with the secret and the visitor's address, as Turnstile and hCaptcha expect. */
    protected function request(string $solution): Response
    {
        return $this->http()->asForm()->post($this->endpoint(), array_filter([
            'secret' => $this->secret(),
            'response' => $solution,
            'remoteip' => $this->remoteIp(),
        ]));
    }

    public function issue(string $parkedId): Challenge
    {
        return new Challenge($this->name(), $parkedId, $this->payload($parkedId), Carbon::now()->getTimestamp() + max(1, Value::int($this->config->get('form-shield.challenge.expires_seconds'), 600)));
    }

    /**
     * What the widget is rendered with. Public: it is sent to the client.
     *
     * @return array<string, mixed>
     */
    protected function payload(string $parkedId): array
    {
        return ['sitekey' => $this->siteKey()];
    }

    /** Whether the configured secret is the provider's documented always-pass test secret. */
    protected function testSecret(): bool
    {
        return false;
    }

    /** A provider-specific check of a successful siteverify response, for this parked submission. */
    protected function accepts(Response $response, string $parkedId): bool
    {
        return true;
    }

    /**
     * Whether the always-pass test secret is set while app.env is
     * production. It passes any token on any host, so there it is refused:
     * verify() fails, and the manager falls back to proof of work.
     */
    public function testSecretInProduction(): bool
    {
        return $this->testSecret() && Value::string($this->config->get('app.env')) === 'production';
    }

    public function verify(string $parkedId, string $solution): bool
    {
        if ($solution === '' || $this->testSecretInProduction()) {
            return false;
        }

        try {
            $response = $this->request($solution)->throw();
        } catch (HttpClientException $e) {
            report($e);

            return false;
        }

        if ($response->json('success') !== true) {
            return false;
        }

        // The provider's test secret answers for a fixed placeholder host, and
        // without the provider-specific fields, so neither can be checked.
        if ($this->testSecret()) {
            return true;
        }

        $hostname = $response->json('hostname');

        if (is_string($hostname) && $hostname !== '' && strcasecmp($hostname, request()->getHost()) !== 0) {
            return false;
        }

        return $this->accepts($response, $parkedId);
    }

    public function siteKey(): string
    {
        return $this->setting('site_key');
    }

    public function configured(): bool
    {
        return $this->siteKey() !== '' && $this->secret() !== '';
    }

    protected function secret(): string
    {
        return $this->setting('secret');
    }

    protected function http(): PendingRequest
    {
        return Http::timeout(self::TIMEOUT_SECONDS);
    }

    protected function remoteIp(): ?string
    {
        $ip = request()->ip();

        return $ip === null || $ip === '' ? null : $ip;
    }

    private function setting(string $key): string
    {
        return Value::string($this->config->get('form-shield.challenge.'.$this->name().'.'.$key));
    }
}
