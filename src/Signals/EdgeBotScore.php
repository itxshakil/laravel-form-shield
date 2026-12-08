<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Illuminate\Contracts\Config\Repository as Config;
use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Edge\CloudflareSignals;
use Itxshakil\FormShield\Edge\VercelBotId;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Value;

/**
 * The edge in front of the app says the sender is a bot: a Cloudflare bot
 * score below `options.max_score` (30), or Vercel BotID's verdict `bot`.
 *
 * The headers are read only when the request came through a trusted proxy,
 * and only the ones named in `edge.*`; with none named the signal never
 * fires. A verified bot is an agent, not a suspect, and never fires. The
 * evidence holds the score's bucket (a band of ten), never the raw headers.
 * The JA4 fingerprint, when configured, is added as a keyed hash.
 */
final class EdgeBotScore implements Evaluates
{
    private const MAX_SCORE = 30;

    public function __construct(private readonly Config $config) {}

    public function name(): string
    {
        return 'edge_bot_score';
    }

    public function evaluate(Submission $submission, Policy $profile): ?Finding
    {
        $context = $submission->context();

        if ($context === null) {
            return null;
        }

        $cloudflare = CloudflareSignals::from($context, $this->config);
        $vercel = VercelBotId::from($context, $this->config);

        if ($cloudflare->verifiedBot() || $vercel->verifiedBot()) {
            return null;
        }

        $evidence = [];
        $score = $cloudflare->score();

        if ($score !== null && $score < Value::int($profile->option($this->name(), 'max_score'), self::MAX_SCORE)) {
            $low = intdiv($score, 10) * 10;
            $evidence['cloudflare_score_bucket'] = max(1, $low).'-'.($low + 9);
        }

        if ($vercel->isBot()) {
            $evidence['vercel'] = 'bot';
        }

        if ($evidence === []) {
            return null;
        }

        $ja4 = $cloudflare->ja4();

        if ($ja4 !== null) {
            $evidence['ja4'] = $ja4;
        }

        return new Finding($this->name(), $profile->weight($this->name()), evidence: $evidence);
    }
}
