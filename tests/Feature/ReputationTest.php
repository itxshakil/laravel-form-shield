<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Database\DeadlockException;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Exceptions;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Lottery;
use Itxshakil\FormShield\Content\SimHash;
use Itxshakil\FormShield\Database\ReputationTable;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Models\ShieldSubmission;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Tests\Concerns\CreatesTables;
use Itxshakil\FormShield\Tests\Fixtures\Inquiry;
use Itxshakil\FormShield\Tests\Fixtures\ParaphrasedSpam;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;

final class ReputationTest extends TestCase
{
    use CreatesTables;

    private int $sender = 0;

    protected function setUp(): void
    {
        parent::setUp();

        $this->createTables();
        (require __DIR__.'/../../database/migrations/create_form_shield_submissions_table.php.stub')->up();
        (require __DIR__.'/../../database/migrations/create_form_shield_reputation_table.php.stub')->up();
    }

    /** A logged submission from the address, with its own email and message so only the address repeats. */
    private function logged(string $ip, ?string $email = null, ?string $message = null): ShieldSubmission
    {
        $this->sender++;
        $submission = Submission::fromArray($this->humanPayload([
            'email' => $email ?? 'sender'.$this->sender.'@example'.$this->sender.'.net',
            'message' => $message ?? 'Message number '.$this->sender.' about my order.',
        ]), $ip, 'Mozilla/5.0');

        $record = FormShield::record($submission, FormShield::inspect($submission));
        self::assertInstanceOf(ShieldSubmission::class, $record);

        return $record;
    }

    /** @param array<string, mixed> $overrides */
    private function inspect(string $ip = '192.0.2.200', array $overrides = []): Verdict
    {
        return FormShield::inspect(Submission::fromArray($this->humanPayload($overrides + [
            'email' => 'someone@unrelated.org',
            'message' => 'A message nobody has labelled yet.',
        ]), $ip, 'Mozilla/5.0'));
    }

    private function reputation(Verdict $verdict): ?Finding
    {
        foreach ($verdict->findings as $finding) {
            if ($finding->signal === 'reputation') {
                return $finding;
            }
        }

        return null;
    }

    /** @return array{spam: float, ham: float} */
    private function counters(string $kind, string $key): array
    {
        $row = DB::table(ReputationTable::NAME)->where('kind', $kind)->where('key', $key)->whereNull('policy')->sole();

        return ['spam' => (float) $row->spam, 'ham' => (float) $row->ham];
    }

    #[Test]
    public function three_spam_labels_make_an_ip_bad(): void
    {
        $this->logged('198.51.100.7')->markAsSpam();
        $this->logged('198.51.100.7')->markAsSpam();

        self::assertNull($this->reputation($this->inspect('198.51.100.7')));

        $this->logged('198.51.100.7')->markAsSpam();

        $finding = $this->reputation($this->inspect('198.51.100.7'));

        self::assertNotNull($finding);
        self::assertSame(2, $finding->weight);
        self::assertSame(['ip', 'network'], $finding->evidence['kinds']);
        self::assertNull($this->reputation($this->inspect('203.0.113.9')));
    }

    #[Test]
    public function a_ham_label_offsets_spam(): void
    {
        foreach (range(1, 3) as $label) {
            $this->logged('198.51.100.7')->markAsSpam();
        }

        $this->logged('198.51.100.7')->markAsHam();

        self::assertNull($this->reputation($this->inspect('198.51.100.7')));
        self::assertEqualsWithDelta(['spam' => 3.0, 'ham' => 1.0], $this->counters('ip', Hasher::ip('198.51.100.7')), 0.0001);
    }

    #[Test]
    public function reputation_decays(): void
    {
        foreach (range(1, 4) as $label) {
            $this->logged('198.51.100.7')->markAsSpam();
        }

        self::assertNotNull($this->reputation($this->inspect('198.51.100.7')));

        // One half-life later, 4 counts for 2.
        Carbon::setTestNow(Carbon::now()->addDays(30));

        self::assertNull($this->reputation($this->inspect('198.51.100.7')));

        // Decayed on write too: 2 left, plus one new label.
        $this->logged('198.51.100.7')->markAsSpam();

        self::assertEqualsWithDelta(['spam' => 3.0, 'ham' => 0.0], $this->counters('ip', Hasher::ip('198.51.100.7')), 0.0001);
        self::assertNotNull($this->reputation($this->inspect('198.51.100.7')));
    }

    #[Test]
    public function reputation_survives_app_key_rotation(): void
    {
        foreach (range(1, 3) as $label) {
            $this->logged('198.51.100.7')->markAsSpam();
        }

        config()->set('app.key', 'base64:'.base64_encode(str_repeat('r', 32)));
        $this->app->forgetInstance('encrypter');
        Crypt::clearResolvedInstance('encrypter');

        self::assertSame(['ip', 'network'], $this->reputation($this->inspect('198.51.100.7'))?->evidence['kinds']);
    }

    #[Test]
    public function relabel_moves_counts(): void
    {
        $record = $this->logged('198.51.100.7');
        $key = Hasher::ip('198.51.100.7');

        $record->markAsSpam();
        $record->markAsSpam();

        self::assertEqualsWithDelta(['spam' => 1.0, 'ham' => 0.0], $this->counters('ip', $key), 0.0001);

        $record->markAsHam();

        self::assertEqualsWithDelta(['spam' => 0.0, 'ham' => 1.0], $this->counters('ip', $key), 0.0001);

        $record->markAsHam();
        $record->markAsSpam();

        self::assertEqualsWithDelta(['spam' => 1.0, 'ham' => 0.0], $this->counters('ip', $key), 0.0001);
    }

    #[Test]
    public function a_relabel_takes_back_only_what_is_left_of_the_old_label(): void
    {
        $record = $this->logged('198.51.100.7');
        $record->markAsSpam();
        $this->logged('198.51.100.7')->markAsSpam();

        Carbon::setTestNow(Carbon::now()->addDays(30));
        $record->markAsHam();

        // Two spam labels decayed to 1.0; the first one's 0.5 is taken back.
        self::assertEqualsWithDelta(['spam' => 0.5, 'ham' => 1.0], $this->counters('ip', Hasher::ip('198.51.100.7')), 0.0001);
    }

    #[Test]
    public function an_app_model_teaches_its_email_domain_and_link_hosts(): void
    {
        foreach (range(1, 3) as $label) {
            Inquiry::createWithVerdict([
                'name' => 'Seller '.$label,
                'email' => 'seller'.$label.'@spammy-domain.test',
                'message' => 'Cheap followers at https://www.followers-shop.test/offer'.$label,
            ], Verdict::clean())->markAsSpam();
        }

        $verdict = $this->inspect(overrides: [
            'email' => 'other@spammy-domain.test',
            'message' => 'Have a look at http://followers-shop.test today.',
        ]);

        self::assertSame(['email_domain', 'url_host'], $this->reputation($verdict)?->evidence['kinds']);
        self::assertSame(0, DB::table(ReputationTable::NAME)->whereIn('kind', ['ip', 'network'])->count());
    }

    #[Test]
    public function an_app_model_teaches_the_address_of_its_linked_log_row(): void
    {
        foreach (range(1, 3) as $label) {
            $submission = Submission::fromArray($this->humanPayload(['email' => 'l'.$label.'@example.com', 'message' => 'Order '.$label]), '198.51.100.7');
            $verdict = FormShield::inspect($submission);
            $inquiry = Inquiry::createWithVerdict(['email' => 'l'.$label.'@example.com', 'message' => 'Order '.$label], $verdict);
            FormShield::record($submission, $verdict, $inquiry);

            $inquiry->markAsSpam();
        }

        self::assertSame(['ip', 'network'], $this->reputation($this->inspect('198.51.100.7'))?->evidence['kinds']);
    }

    #[Test]
    public function a_payload_that_no_longer_decrypts_still_teaches_the_hashes(): void
    {
        $records = array_map(fn (int $label): ShieldSubmission => $this->logged('198.51.100.7'), range(1, 3));

        config()->set('app.key', 'base64:'.base64_encode(str_repeat('r', 32)));
        $this->app->forgetInstance('encrypter');
        Crypt::clearResolvedInstance('encrypter');
        Exceptions::fake();

        foreach ($records as $record) {
            $record->markAsSpam();
        }

        Exceptions::assertReportedCount(3);
        Exceptions::assertReported(DecryptException::class);
        self::assertSame(['ip', 'network'], $this->reputation($this->inspect('198.51.100.7'))?->evidence['kinds']);
    }

    #[Test]
    public function an_email_labelled_three_times_fires(): void
    {
        foreach (range(1, 3) as $label) {
            Inquiry::createWithVerdict(['email' => 'Repeat@Example.com', 'message' => 'Order '.$label], Verdict::clean())->markAsSpam();
        }

        self::assertContains('email', $this->reputation($this->inspect(overrides: ['email' => 'repeat@example.com']))?->evidence['kinds'] ?? []);
    }

    #[Test]
    public function a_labelled_campaign_marks_its_near_copies(): void
    {
        [$first, $second] = ParaphrasedSpam::campaigns()['explainer_video'];
        $campaign = Hasher::fingerprint(SimHash::of($first));

        foreach (range(1, 3) as $label) {
            $record = Inquiry::createWithVerdict(['email' => 'c'.$label.'@example.com', 'message' => 'x'], Verdict::clean());
            $record->forceFill(['spam_campaign' => $campaign])->save();
            $record->markAsSpam();
        }

        self::assertSame(['fingerprint'], $this->reputation($this->inspect(overrides: ['message' => $second]))?->evidence['kinds']);
        self::assertNull($this->reputation($this->inspect(overrides: ['message' => ParaphrasedSpam::unrelated()[0]])));
    }

    #[Test]
    public function the_labelled_fingerprint_scan_reads_at_most_max_scan_of_the_newest(): void
    {
        [$first, $second] = ParaphrasedSpam::campaigns()['explainer_video'];
        DB::table(ReputationTable::NAME)->insert([
            'kind' => 'fingerprint',
            'key' => Hasher::fingerprint(SimHash::of($first)),
            'bucket' => 0,
            'spam' => 5,
            'ham' => 0,
            'seen_at' => Carbon::now()->subHour(),
            'updated_at' => Carbon::now()->subHour(),
        ]);

        foreach (range(1, 2) as $i) {
            DB::table(ReputationTable::NAME)->insert([
                'kind' => 'fingerprint',
                'key' => str_repeat($i === 1 ? '0' : 'f', 16),
                'bucket' => 0,
                'spam' => 5,
                'ham' => 0,
                'seen_at' => Carbon::now()->subMinutes($i),
                'updated_at' => Carbon::now()->subMinutes($i),
            ]);
        }

        self::assertSame(['fingerprint'], $this->reputation($this->inspect(overrides: ['message' => $second]))?->evidence['kinds']);

        config()->set('form-shield.signals.reputation.options.max_scan', 2);

        self::assertNull($this->reputation($this->inspect(overrides: ['message' => $second])));
    }

    #[Test]
    public function faded_reputation_rows_are_pruned_now_and_then(): void
    {
        Lottery::alwaysWin();

        try {
            $row = static fn (string $key, float $spam, float $ham, Carbon $at, ?string $policy = null): array => [
                'kind' => 'ip', 'key' => $key, 'bucket' => null, 'spam' => $spam, 'ham' => $ham, 'policy' => $policy, 'seen_at' => $at, 'updated_at' => $at,
            ];

            DB::table(ReputationTable::NAME)->insert([
                // A year at a 30-day half-life: one count is about 0.0002.
                $row('faded', 1, 1, Carbon::now()->subDays(365)),
                // Small, but not yet under 0.05.
                $row('fresh', 0.06, 0, Carbon::now()),
                // Old, but a big count still weighs about 10.
                $row('heavy', 1000, 0, Carbon::now()->subDays(300)),
                // Campaign rows belong to a policy and are pruned by their window, never here.
                $row('campaign', 0, 0, Carbon::now()->subDays(365), 'default'),
            ]);

            Inquiry::createWithVerdict(['email' => 'p@example.com', 'message' => 'x'], Verdict::clean())->markAsSpam();
        } finally {
            Lottery::determineResultNormally();
        }

        $keys = DB::table(ReputationTable::NAME)->where('kind', 'ip')->pluck('key')->all();

        self::assertNotContains('faded', $keys);
        self::assertContains('fresh', $keys);
        self::assertContains('heavy', $keys);
        self::assertContains('campaign', $keys);
        self::assertSame(1, DB::table(ReputationTable::NAME)->where('kind', 'email')->count());
    }

    #[Test]
    public function the_prune_gets_past_old_rows_that_have_not_faded(): void
    {
        $old = Carbon::now()->subDays(400);
        // More old, heavy rows than one prune looks at, all older than the faded one.
        foreach (array_chunk(range(1, 1001), 250) as $chunk) {
            DB::table(ReputationTable::NAME)->insert(array_map(static fn (int $i): array => [
                'kind' => 'ip', 'key' => 'heavy'.$i, 'spam' => 1_000_000, 'ham' => 0, 'seen_at' => $old, 'updated_at' => $old,
            ], $chunk));
        }
        $faded = Carbon::now()->subDays(200);
        DB::table(ReputationTable::NAME)->insert(['kind' => 'ip', 'key' => 'faded', 'spam' => 1, 'ham' => 0, 'seen_at' => $faded, 'updated_at' => $faded]);

        Lottery::alwaysWin();

        try {
            Inquiry::createWithVerdict(['email' => 'p@example.com', 'message' => 'x'], Verdict::clean())->markAsSpam();
        } finally {
            Lottery::determineResultNormally();
        }

        self::assertSame(0, DB::table(ReputationTable::NAME)->where('key', 'faded')->count());
        self::assertSame(1001, DB::table(ReputationTable::NAME)->where('key', 'like', 'heavy%')->count());
    }

    #[Test]
    public function the_fingerprint_scan_reads_the_most_recently_seen(): void
    {
        [$first, $second] = ParaphrasedSpam::campaigns()['explainer_video'];
        $row = static fn (string $key, Carbon $seen, Carbon $updated): array => [
            'kind' => 'fingerprint', 'key' => $key, 'bucket' => 0, 'spam' => 5, 'ham' => 0, 'seen_at' => $seen, 'updated_at' => $updated,
        ];
        DB::table(ReputationTable::NAME)->insert([
            $row(Hasher::fingerprint(SimHash::of($first)), Carbon::now()->subMinute(), Carbon::now()->subHours(2)),
            $row(str_repeat('0', 16), Carbon::now()->subHour(), Carbon::now()->subHour()),
        ]);
        config()->set('form-shield.signals.reputation.options.max_scan', 1);

        self::assertSame(['fingerprint'], $this->reputation($this->inspect(overrides: ['message' => $second]))?->evidence['kinds']);
    }

    #[Test]
    public function a_failed_prune_is_reported_and_keeps_the_review(): void
    {
        Exceptions::fake();
        Lottery::alwaysWin();
        $record = Inquiry::createWithVerdict(['email' => 'p@example.com', 'message' => 'x'], Verdict::clean());

        // The prune is the only read with a limit of its batch size. A real
        // SQL error: on Postgres it aborts the transaction it runs in.
        DB::listen(static function (QueryExecuted $query): void {
            if (str_contains($query->sql, 'limit 1000')) {
                DB::statement('select * from form_shield_no_such_table');
            }
        });

        try {
            $record->markAsSpam();
        } finally {
            Lottery::determineResultNormally();
        }

        self::assertTrue($record->fresh()?->is_spam);
        self::assertNotNull($record->fresh()?->reviewed_at);
        self::assertSame(1, DB::table(ReputationTable::NAME)->where('kind', 'email')->count());
        Exceptions::assertReportedCount(1);
    }

    #[Test]
    public function a_label_is_learned_once_its_review_commits(): void
    {
        $kept = $this->logged('198.51.100.7');
        $rolledBack = $this->logged('203.0.113.9');

        DB::transaction(function () use ($kept): void {
            $kept->markAsSpam();
            self::assertSame(0, DB::table(ReputationTable::NAME)->count());
        });
        self::assertEqualsWithDelta(['spam' => 1.0, 'ham' => 0.0], $this->counters('ip', Hasher::ip('198.51.100.7')), 0.0001);

        try {
            DB::transaction(static function () use ($rolledBack): void {
                $rolledBack->markAsSpam();

                throw new RuntimeException('rolled back');
            });
        } catch (RuntimeException) {
        }

        self::assertSame(0, DB::table(ReputationTable::NAME)->where('key', Hasher::ip('203.0.113.9'))->count());
    }

    #[Test]
    public function learning_runs_outside_the_review_transaction(): void
    {
        $record = $this->logged('198.51.100.7');
        $levels = [];
        DB::listen(static function (QueryExecuted $query) use (&$levels): void {
            if (str_contains($query->sql, ReputationTable::NAME)) {
                $levels[] = DB::transactionLevel();
            }
        });

        $record->markAsSpam();

        // Its own transaction, never nested in the review's.
        self::assertNotSame([], $levels);
        self::assertSame([1], array_values(array_unique($levels)));
    }

    #[Test]
    public function a_failed_learning_keeps_the_review_and_is_reported(): void
    {
        Exceptions::fake();
        $record = $this->logged('198.51.100.7');
        DB::listen(static function (QueryExecuted $query): void {
            if (str_contains($query->sql, 'insert into') && str_contains($query->sql, ReputationTable::NAME)) {
                throw new DeadlockException('Deadlock found when trying to get lock', 40001);
            }
        });

        $record->markAsHam();

        self::assertFalse($record->fresh()?->is_spam);
        self::assertNotNull($record->fresh()?->reviewed_at);
        Exceptions::assertReported(DeadlockException::class);
    }

    #[Test]
    public function the_keys_of_each_kind_are_locked_in_order(): void
    {
        $record = $this->logged('198.51.100.7', message: 'See https://zeta.example and https://alpha.example and https://mid.example today.');
        $locked = [];
        DB::listen(static function (QueryExecuted $query) use (&$locked): void {
            if (str_contains($query->sql, ReputationTable::NAME) && str_starts_with($query->sql, 'select') && ($query->bindings[0] ?? null) === 'url_host') {
                $locked[] = $query->bindings[1];
            }
        });

        $record->markAsSpam();

        self::assertCount(3, $locked);
        $sorted = $locked;
        sort($sorted);
        self::assertSame($sorted, $locked);
    }

    #[Test]
    public function learned_fingerprints_stay_out_of_campaign_counts(): void
    {
        $campaign = Hasher::fingerprint(SimHash::of(ParaphrasedSpam::campaigns()['explainer_video'][0]));
        $record = Inquiry::createWithVerdict(['email' => 'c@example.com', 'message' => 'x'], Verdict::clean());
        $record->forceFill(['spam_campaign' => $campaign])->save();
        $record->markAsSpam();

        self::assertSame(1, DB::table(ReputationTable::NAME)->where('kind', 'fingerprint')->whereNull('policy')->count());
        self::assertSame(0, DB::table(ReputationTable::NAME)->where('kind', 'fingerprint')->where('policy', 'default')->count());
    }

    #[Test]
    public function rows_hold_keyed_hashes_and_evidence_holds_kinds_only(): void
    {
        foreach (range(1, 3) as $label) {
            $this->logged('198.51.100.7', 'jane@leaky.test', 'See https://leaky.test/page')->markAsSpam();
        }

        $rows = json_encode(DB::table(ReputationTable::NAME)->get());
        $finding = $this->reputation($this->inspect('198.51.100.7', ['email' => 'jane@leaky.test', 'message' => 'See https://leaky.test/page']));

        self::assertIsString($rows);
        self::assertStringNotContainsString('198.51.100', $rows);
        self::assertStringNotContainsString('leaky', $rows);
        self::assertSame(['email', 'email_domain', 'ip', 'network', 'url_host'], $finding?->evidence['kinds']);
        self::assertSame(['kinds'], array_keys($finding->evidence));
    }

    #[Test]
    public function a_detector_label_is_not_learned(): void
    {
        $this->logged('198.51.100.7');

        self::assertSame(0, DB::table(ReputationTable::NAME)->count());
    }

    #[Test]
    public function the_signal_ships_in_report_mode(): void
    {
        foreach (range(1, 3) as $label) {
            $this->logged('198.51.100.7')->markAsSpam();
        }

        $verdict = $this->inspect('198.51.100.7');

        self::assertFalse($this->reputation($verdict)?->enforced());
        self::assertSame(0, $verdict->score);

        config()->set('form-shield.signals.reputation.mode', 'enforce');

        self::assertSame(2, $this->inspect('198.51.100.7', ['email' => 'second@unrelated.org'])->score);
    }

    #[Test]
    public function a_missing_table_skips_learning_and_scoring_quietly(): void
    {
        Schema::drop(ReputationTable::NAME);

        foreach (range(1, 3) as $label) {
            $record = $this->logged('198.51.100.7')->markAsSpam();
            self::assertTrue($record->fresh()?->is_spam);
        }

        $verdict = $this->inspect('198.51.100.7');

        self::assertNull($this->reputation($verdict));
        self::assertNotContains('signal_failed', array_map(static fn (Finding $finding): string => $finding->signal, $verdict->findings));
    }

    #[Test]
    public function the_doctor_warns_when_the_table_is_missing(): void
    {
        config()->set('form-shield.signals.campaign.enabled', false);

        Artisan::call('form-shield:doctor');
        self::assertMatchesRegularExpression('/Reputation table \[form_shield_reputation\] \.+ OK/', Artisan::output());

        Schema::drop(ReputationTable::NAME);

        self::assertSame(0, Artisan::call('form-shield:doctor'));
        $output = Artisan::output();
        self::assertMatchesRegularExpression('/Reputation table \[form_shield_reputation\] \.+ WARN/', $output);
        self::assertStringContainsString('reputation never fire', $output);
    }
}
