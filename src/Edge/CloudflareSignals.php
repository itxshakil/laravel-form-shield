<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Edge;

use Illuminate\Contracts\Config\Repository as Config;
use Itxshakil\FormShield\Http\RequestContext;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Support\Value;

/**
 * What a Cloudflare Snippet or Transform Rule copied from `cf.bot_management`
 * into request headers. The header names are `edge.cloudflare.*`; a null name
 * leaves that part off. The headers reach the context only when the request
 * came through a trusted proxy, so nothing here trusts the client.
 */
final class CloudflareSignals
{
    private function __construct(private readonly RequestContext $context, private readonly Config $config) {}

    public static function from(RequestContext $context, Config $config): self
    {
        return new self($context, $config);
    }

    /** The bot score, 1 to 99 (lower is more bot-like), or null when absent or out of range. */
    public function score(): ?int
    {
        $value = $this->header('score_header');

        if ($value === null || preg_match('/^\d{1,2}$/D', $value) !== 1) {
            return null;
        }

        $score = (int) $value;

        return $score >= 1 ? $score : null;
    }

    public function verifiedBot(): bool
    {
        return in_array(strtolower($this->header('verified_bot_header') ?? ''), ['true', '1'], true);
    }

    /** The identity of a verified bot, `cloudflare-verified:<category>`, or null when the request is not one. */
    public function verifiedIdentity(): ?string
    {
        return $this->verifiedBot()
            ? 'cloudflare-verified:'.EdgeHeaders::slug($this->header('verified_bot_category_header'))
            : null;
    }

    /** The JA4 fingerprint as a keyed hash, truncated. Evidence only: never a signal by itself. */
    public function ja4(): ?string
    {
        $ja4 = $this->header('ja4_header');

        return $ja4 === null ? null : substr(Hasher::mac($ja4, 'ja4'), 0, 16);
    }

    private function header(string $key): ?string
    {
        $name = Value::string($this->config->get('form-shield.edge.cloudflare.'.$key));

        return $name === '' ? null : $this->context->header($name);
    }
}
