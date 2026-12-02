<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Signals;

use Illuminate\Contracts\Cache\Factory as CacheFactory;
use Illuminate\Database\ConnectionInterface;
use Illuminate\Database\DatabaseManager;
use Illuminate\Support\Carbon;
use Illuminate\Support\Lottery;
use Itxshakil\FormShield\Content\SimHash;
use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Database\ColumnProbe;
use Itxshakil\FormShield\Database\ReputationTable;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\CacheKey;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Support\Value;

/**
 * The message is one of a campaign: at least `min_members` messages to this
 * policy within `window_seconds`, this one included, whose fingerprints are
 * at most `max_distance` bits apart. Catches one template rewritten a little
 * for each target, which `duplicate` misses because no two copies match.
 *
 * Every message long enough to fingerprint is recorded in the reputation
 * table as a keyed fingerprint (see Hasher::fingerprint()), never as text.
 * The finding carries the campaign id, the stored fingerprint of the
 * earliest message it matched, and the inspector puts it on the verdict.
 *
 * One sender counts once per fingerprint: someone sending the same message
 * again is `duplicate`'s business, not a campaign. The sender is the email
 * when there is one, else the address, both as keyed hashes in the cache.
 *
 * The lookup reads the window's fingerprints for the policy, at most
 * `max_scan` (1000) of the newest, and measures the distance in PHP. The
 * stored bucket (the top 16 bits) can't narrow it: two fingerprints a few
 * bits apart often differ in those bits. The cap bounds the work under a
 * flood; a campaign spread thinner than that over the window is missed.
 *
 * Fingerprints older than the window are pruned on the way, on about one
 * write in a hundred. Until the table exists the signal doesn't run.
 */
final class Campaign implements Evaluates
{
    public const MIN_MEMBERS = 3;

    public const WINDOW_SECONDS = 86400;

    /** Tuned on tests/Fixtures/paraphrased-spam.json. Two unrelated messages land about 32 bits apart. */
    public const MAX_DISTANCE = 14;

    /** Fewer shingles (about ten words) and short messages from strangers would group by chance. */
    public const MIN_SHINGLES = 8;

    /** The most fingerprints one lookup reads: the newest of the window. */
    public const MAX_SCAN = 1000;

    private const KIND = 'fingerprint';

    public function __construct(
        private readonly DatabaseManager $db,
        private readonly CacheFactory $cache,
    ) {}

    public function name(): string
    {
        return 'campaign';
    }

    public function evaluate(Submission $submission, Policy $profile): ?Finding
    {
        $message = $profile->message($submission);

        if (count(SimHash::shingles($message)) < self::MIN_SHINGLES || ! ColumnProbe::hasTable(null, ReputationTable::NAME)) {
            return null;
        }

        $fingerprint = Hasher::fingerprint(SimHash::of($message));
        $window = max(1, Value::int($profile->option($this->name(), 'window_seconds'), self::WINDOW_SECONDS));
        $connection = $this->db->connection();
        $now = Carbon::now();

        $matches = $this->matches(
            $connection,
            $fingerprint,
            $profile,
            $now->copy()->subSeconds($window),
            Value::int($profile->option($this->name(), 'max_distance'), self::MAX_DISTANCE),
            max(1, Value::int($profile->option($this->name(), 'max_scan'), self::MAX_SCAN)),
        );
        $recorded = $this->record($connection, $submission, $profile, $fingerprint, $window, $now);

        if ($recorded) {
            Lottery::odds(1, 100)->winner(fn () => $this->prune($connection, $profile, $now->copy()->subSeconds($window)))->choose();
        }

        // A sender's own earlier copy is among the matches when this one wasn't recorded.
        $members = count($matches) + ($recorded ? 1 : 0);

        if ($matches === [] || $members < Value::int($profile->option($this->name(), 'min_members'), self::MIN_MEMBERS)) {
            return null;
        }

        return new Finding($this->name(), $profile->weight($this->name()), evidence: [
            Finding::CAMPAIGN => $matches[0],
            'members' => $members,
        ]);
    }

    /** @return list<string> The stored fingerprints within reach, earliest first, of the newest `$maxScan`. */
    private function matches(ConnectionInterface $connection, string $fingerprint, Policy $profile, Carbon $since, int $maxDistance, int $maxScan): array
    {
        $keys = $connection->table(ReputationTable::NAME)
            ->where('kind', self::KIND)
            ->where('policy', $profile->name)
            ->where('seen_at', '>=', $since)
            ->orderByDesc('seen_at')
            ->orderByDesc('id')
            ->limit($maxScan)
            ->pluck('key')
            ->reverse();

        $matches = [];

        foreach ($keys as $key) {
            if (is_string($key) && SimHash::distance($fingerprint, $key) <= $maxDistance) {
                $matches[] = $key;
            }
        }

        return $matches;
    }

    /**
     * Store the fingerprint, unless this is the replay of a solved challenge
     * (its first pass stored it) or its sender already sent it in the window.
     */
    private function record(ConnectionInterface $connection, Submission $submission, Policy $profile, string $fingerprint, int $window, Carbon $now): bool
    {
        if ($submission->challengeSolved()) {
            return false;
        }

        $email = $profile->email($submission);
        $sender = $email !== '' ? Hasher::email($email) : Hasher::ipOrNull($submission->ip());

        if ($sender !== null) {
            $store = $profile->string('cache_store');
            $key = CacheKey::make('campaign', $profile->name, hash('xxh128', $sender."\0".$fingerprint));

            if (! $this->cache->store($store === '' ? null : $store)->add($key, true, $window)) {
                return false;
            }
        }

        $connection->table(ReputationTable::NAME)->insert([
            'kind' => self::KIND,
            'key' => $fingerprint,
            'bucket' => (int) hexdec(substr($fingerprint, 0, 4)),
            'policy' => $profile->name,
            'seen_at' => $now,
            'updated_at' => $now,
        ]);

        return true;
    }

    private function prune(ConnectionInterface $connection, Policy $profile, Carbon $before): void
    {
        $connection->table(ReputationTable::NAME)
            ->where('kind', self::KIND)
            ->where('policy', $profile->name)
            ->where('seen_at', '<', $before)
            ->delete();
    }
}
