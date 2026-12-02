<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Agents;

use Illuminate\Contracts\Config\Repository as Config;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Log;
use Itxshakil\FormShield\Agents\StructuredFields\ByteSequence;
use Itxshakil\FormShield\Agents\StructuredFields\InnerList;
use Itxshakil\FormShield\Agents\StructuredFields\Item;
use Itxshakil\FormShield\Agents\StructuredFields\Parser;
use Itxshakil\FormShield\Support\Value;

/**
 * Verifies a Web Bot Auth request signature: RFC 9421 HTTP message
 * signatures, as draft-ietf-webbotauth-httpsig-protocol-01 profiles them.
 *
 * A signature counts only when all of these hold:
 *
 *   - Its `tag` is `web-bot-auth`, and it carries `created`, `expires` and
 *     `keyid` (`nonce` is allowed). An `alg`, if given, is `ed25519`.
 *   - `created` is not in the future and `expires` has not passed, each
 *     with 60 seconds of clock skew, and `expires` is at most 24 hours
 *     after `created`.
 *   - It covers `@authority` or `@target-uri`, and the Signature-Agent
 *     member it is attributed to: `"signature-agent";key="<member>"` for
 *     the dictionary form, or `"signature-agent"` for the legacy bare
 *     string. A member that carries parameters is ignored.
 *   - The member is an https URL, and the key directory it names, already
 *     cached, publishes a key whose RFC 7638 thumbprint is the `keyid`.
 *     The agent's identity is the URL's host.
 *   - The Ed25519 signature verifies over the rebuilt signature base.
 *
 * Anything else, including malformed headers, is an unsigned request:
 * null, never an exception, with at most a debug log line. The first
 * signature that verifies wins.
 */
final class SignatureVerifier
{
    public const string TAG = 'web-bot-auth';

    private const int SKEW_SECONDS = 60;

    private const int MAX_LIFETIME_SECONDS = 86400;

    private const array ALLOWED_PARAMS = ['created', 'expires', 'keyid', 'tag', 'alg', 'nonce'];

    public function __construct(
        private readonly KeyDirectory $directory,
        private readonly Config $config,
    ) {}

    public function verify(Request $request): ?VerifiedAgent
    {
        if (! Value::bool($this->config->get('form-shield.agents.enabled'))) {
            return null;
        }

        $input = $this->header($request, 'Signature-Input');
        $signature = $this->header($request, 'Signature');
        $agent = $this->header($request, 'Signature-Agent');

        if ($input === null || $signature === null || $agent === null) {
            return null;
        }

        $inputs = Parser::dictionary($input);
        $signatures = Parser::dictionary($signature);
        $legacy = str_starts_with($agent, '"');
        $agents = $legacy ? null : Parser::dictionary($agent);
        $legacyAgent = $legacy ? Parser::item($agent) : null;

        if ($inputs === null || $signatures === null || ($agents === null && $legacyAgent === null)) {
            return $this->unsigned('a signature header is malformed');
        }

        foreach ($inputs as $label => $covered) {
            $value = $signatures[$label] ?? null;

            if (! $covered instanceof InnerList || ! $value instanceof Item || ! $value->value instanceof ByteSequence) {
                continue;
            }

            $verified = $this->verifyOne($request, $label, $covered, $value->value->bytes, $agents, $legacyAgent);

            if ($verified !== null) {
                return $verified;
            }
        }

        return $this->unsigned('no signature verified');
    }

    /** @param  array<string, Item|InnerList>|null  $agents */
    private function verifyOne(Request $request, string $label, InnerList $covered, string $signature, ?array $agents, ?Item $legacyAgent): ?VerifiedAgent
    {
        $params = $covered->params;

        if (($params['tag'] ?? null) !== self::TAG
            || array_diff(array_keys($params), self::ALLOWED_PARAMS) !== []
            || ! is_int($params['created'] ?? null) || ! is_int($params['expires'] ?? null)
            || ! is_string($params['keyid'] ?? null)
            || (array_key_exists('alg', $params) && $params['alg'] !== 'ed25519')
            || (array_key_exists('nonce', $params) && ! is_string($params['nonce']))
            || strlen($signature) !== SODIUM_CRYPTO_SIGN_BYTES) {
            return null;
        }

        if (! $this->fresh($params['created'], $params['expires']) || ! $this->coversTarget($covered)) {
            return null;
        }

        $member = $agents === null ? $this->legacyMember($covered, $legacyAgent) : $this->dictionaryMember($covered, $label, $agents);
        $origin = $member === null ? null : KeyDirectory::origin($member);
        $directory = $member === null ? null : KeyDirectory::url($member);

        if ($origin === null || $directory === null) {
            return null;
        }

        $key = $this->directory->keys($directory)[$params['keyid']] ?? null;
        $base = $key === null ? null : SignatureBase::build($request, $covered);

        if ($key === null || $base === null || ! sodium_crypto_sign_verify_detached($signature, $base, $key)) {
            return null;
        }

        return new VerifiedAgent(substr($origin, strlen('https://')), $params['keyid']);
    }

    private function fresh(int $created, int $expires): bool
    {
        $now = Carbon::now()->getTimestamp();

        return $created <= $now + self::SKEW_SECONDS
            && $expires >= $now - self::SKEW_SECONDS
            && $expires >= $created
            && $expires - $created <= self::MAX_LIFETIME_SECONDS;
    }

    private function coversTarget(InnerList $covered): bool
    {
        foreach ($covered->items as $component) {
            if (in_array($component->value, ['@authority', '@target-uri'], true) && $component->params === []) {
                return true;
            }
        }

        return false;
    }

    /**
     * The URL of the dictionary member the signature covers. Its key may
     * differ from the signature label, which an intermediary may change;
     * when several members are covered, the one keyed by the label wins.
     *
     * @param  array<string, Item|InnerList>  $agents
     */
    private function dictionaryMember(InnerList $covered, string $label, array $agents): ?string
    {
        $keys = [];

        foreach ($covered->items as $component) {
            if ($component->value === 'signature-agent' && is_string($component->params['key'] ?? null) && count($component->params) === 1) {
                $keys[] = $component->params['key'];
            }
        }

        if ($keys === []) {
            return null;
        }

        $key = match (true) {
            count($keys) === 1 => $keys[0],
            in_array($label, $keys, true) => $label,
            default => null,
        };

        return $key === null ? null : $this->url($agents[$key] ?? null);
    }

    /** The legacy bare-string agent, when the signature covers the whole field. */
    private function legacyMember(InnerList $covered, ?Item $agent): ?string
    {
        foreach ($covered->items as $component) {
            if ($component->value === 'signature-agent' && $component->params === []) {
                return $this->url($agent);
            }
        }

        return null;
    }

    /** A member's URL: an sf-string with no parameters. */
    private function url(Item|InnerList|null $member): ?string
    {
        return $member instanceof Item && is_string($member->value) && $member->params === [] ? $member->value : null;
    }

    /** A header's lines joined, or null when absent or too long to parse. */
    private function header(Request $request, string $name): ?string
    {
        $lines = $request->headers->all(strtolower($name));

        if ($lines === []) {
            return null;
        }

        $value = implode(', ', array_map(static fn (?string $line): string => trim((string) $line, " \t"), $lines));

        return strlen($value) > Parser::MAX_LENGTH ? null : $value;
    }

    private function unsigned(string $why): null
    {
        Log::debug('Form Shield treated a Web Bot Auth request as unsigned: '.$why.'.');

        return null;
    }
}
