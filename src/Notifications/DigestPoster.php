<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Notifications;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\RequestException;
use Illuminate\Support\Facades\Http;
use JsonException;
use RuntimeException;

/**
 * Posts the quarantine digest to a Slack incoming webhook or a webhook of
 * your own, with Laravel's HTTP client. Neither needs a package beyond the
 * framework.
 *
 * The webhook body is signed with HMAC-SHA256 over the exact bytes sent, in
 * `X-Form-Shield-Signature: sha256=<hex>`, when a secret is set.
 */
final class DigestPoster
{
    public const SIGNATURE_HEADER = 'X-Form-Shield-Signature';

    private const TIMEOUT_SECONDS = 10;

    /** @throws RuntimeException When the endpoint cannot be reached or answers with an error. */
    public function slack(QuarantineDigest $digest, string $url): void
    {
        $this->post($url, $this->encode($digest->toSlack()), []);
    }

    /** @throws RuntimeException When the endpoint cannot be reached or answers with an error. */
    public function webhook(QuarantineDigest $digest, string $url, ?string $secret): void
    {
        $body = $this->encode($digest->toWebhook());

        $this->post($url, $body, $secret !== null && $secret !== '' ? [self::SIGNATURE_HEADER => 'sha256='.hash_hmac('sha256', $body, $secret)] : []);
    }

    /** @param  array<string, string>  $headers */
    private function post(string $url, string $body, array $headers): void
    {
        try {
            Http::timeout(self::TIMEOUT_SECONDS)
                ->withHeaders($headers)
                ->withBody($body, 'application/json')
                ->post($url)
                ->throw();
        } catch (RequestException $e) {
            throw new RuntimeException(sprintf('the endpoint answered %d', $e->response->status()), 0, $e);
        } catch (ConnectionException $e) {
            throw new RuntimeException('the endpoint could not be reached', 0, $e);
        }
    }

    /** @param  array<string, mixed>  $payload */
    private function encode(array $payload): string
    {
        try {
            return json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } catch (JsonException $e) {
            throw new RuntimeException('the digest could not be encoded as JSON', 0, $e);
        }
    }
}
