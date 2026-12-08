<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Itxshakil\FormShield\Content\SimHash;
use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Reputation\ReputationStore;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Support\Value;

/**
 * Something this submission carries has a bad local reputation: its address,
 * network, email, email domain, a link's host, or a message within the
 * campaign distance of a labelled campaign has a decayed `spam - ham` score
 * of at least `min_score` (3). The reputation is learned from review labels
 * (see ReputationStore).
 *
 * The evidence lists the kinds that fired, never the keys.
 *
 * It ships in report mode. An email domain, a carrier's network or a popular
 * link host is shared by many people, and reviewers mostly look at what was
 * quarantined, so ham labels that would offset a shared key are rare. Watch
 * its precision in the report before you enforce it.
 *
 * A labelled campaign is looked for among at most `max_scan` (1000) of the
 * most recently labelled fingerprints.
 *
 * Two local queries; until the table exists the signal doesn't run.
 */
final class Reputation implements Evaluates
{
    public const MIN_SCORE = 3;

    public function __construct(private readonly ReputationStore $store) {}

    public function name(): string
    {
        return 'reputation';
    }

    public function evaluate(Submission $submission, Policy $profile): ?Finding
    {
        $message = $profile->message($submission);
        $fingerprint = count(SimHash::shingles($message)) >= Campaign::MIN_SHINGLES ? Hasher::fingerprint(SimHash::of($message)) : null;

        $scores = $this->store->scores(
            $this->store->keysFor($submission, $profile),
            $fingerprint,
            Value::int($profile->option('campaign', 'max_distance'), Campaign::MAX_DISTANCE),
            Value::int($profile->option($this->name(), 'max_scan'), ReputationStore::MAX_SCAN),
        );

        $minimum = Value::int($profile->option($this->name(), 'min_score'), self::MIN_SCORE);
        $kinds = array_keys(array_filter($scores, static fn (float $score): bool => $score >= $minimum));

        if ($kinds === []) {
            return null;
        }

        sort($kinds);

        return new Finding($this->name(), $profile->weight($this->name()), evidence: ['kinds' => $kinds]);
    }
}
