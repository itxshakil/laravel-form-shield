<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Edge;

use Illuminate\Contracts\Config\Repository as Config;
use Itxshakil\FormShield\Http\RequestContext;
use Itxshakil\FormShield\Support\Value;

/**
 * The verdict of Vercel BotID's server-side `checkBotId()`, which the app
 * forwards as a header (see docs/edge.md). `edge.vercel.bot_header` carries
 * `bot`, `human` or `verified-bot`; `edge.vercel.verified_bot_name_header`
 * optionally carries `verifiedBotName`. The headers reach the context only
 * when the request came through a trusted proxy.
 */
final class VercelBotId
{
    private function __construct(private readonly RequestContext $context, private readonly Config $config) {}

    public static function from(RequestContext $context, Config $config): self
    {
        return new self($context, $config);
    }

    private function verdict(): ?string
    {
        $verdict = strtolower($this->header('bot_header') ?? '');

        return in_array($verdict, ['bot', 'human', 'verified-bot'], true) ? $verdict : null;
    }

    public function isBot(): bool
    {
        return $this->verdict() === 'bot';
    }

    public function verifiedBot(): bool
    {
        return $this->verdict() === 'verified-bot';
    }

    /** The identity of a verified bot, `vercel-verified:<name>`, or null when the request is not one. */
    public function verifiedIdentity(): ?string
    {
        return $this->verifiedBot()
            ? 'vercel-verified:'.EdgeHeaders::slug($this->header('verified_bot_name_header'))
            : null;
    }

    private function header(string $key): ?string
    {
        $name = Value::string($this->config->get('form-shield.edge.vercel.'.$key));

        return $name === '' ? null : $this->context->header($name);
    }
}
