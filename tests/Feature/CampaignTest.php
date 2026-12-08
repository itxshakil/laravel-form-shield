<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Lottery;
use Itxshakil\FormShield\Content\SimHash;
use Itxshakil\FormShield\Database\ReputationTable;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Tests\Fixtures\ParaphrasedSpam;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;

final class CampaignTest extends TestCase
{
    private int $sender = 0;

    protected function setUp(): void
    {
        parent::setUp();

        (require __DIR__.'/../../database/migrations/create_form_shield_reputation_table.php.stub')->up();
    }

    protected function tearDown(): void
    {
        Lottery::determineResultNormally();

        parent::tearDown();
    }

    /** Each message from a new sender, as a campaign sends them. */
    private function send(string $message, ?string $email = null, ?Submission $submission = null): Verdict
    {
        $this->sender++;

        return FormShield::inspect($submission ?? Submission::fromArray(
            $this->humanPayload(['message' => $message, 'email' => $email ?? 'sender'.$this->sender.'@example.net']),
            '198.51.100.'.$this->sender,
            'Mozilla/5.0',
        ));
    }

    private function campaignFinding(Verdict $verdict): ?Finding
    {
        foreach ($verdict->findings as $finding) {
            if ($finding->signal === 'campaign') {
                return $finding;
            }
        }

        return null;
    }

    /** @return list<string> */
    private function campaign(string $name): array
    {
        return ParaphrasedSpam::campaigns()[$name];
    }

    #[Test]
    public function the_third_similar_message_fires(): void
    {
        [$first, $second, $third] = $this->campaign('explainer_video');

        self::assertNull($this->campaignFinding($this->send($first)));
        self::assertNull($this->campaignFinding($this->send($second)));

        $finding = $this->campaignFinding($this->send($third));

        self::assertNotNull($finding);
        self::assertSame(2, $finding->weight);
        self::assertTrue($finding->enforced());
        self::assertSame(3, $finding->evidence['members']);
    }

    /** Store unrelated fingerprints, newer than anything sent so far. */
    private function unrelated(int $count): void
    {
        for ($i = 0; $i < $count; $i++) {
            $this->travel(1)->seconds();
            DB::table(ReputationTable::NAME)->insert([
                'kind' => 'fingerprint',
                'key' => str_repeat(dechex($i % 2 === 0 ? 0 : 15), 16),
                'bucket' => 0,
                'policy' => 'default',
                'seen_at' => Carbon::now(),
                'updated_at' => Carbon::now(),
            ]);
        }

        $this->travel(1)->seconds();
    }

    #[Test]
    public function the_window_scan_reads_at_most_max_scan_of_the_newest_fingerprints(): void
    {
        [$first, $second, $third] = $this->campaign('explainer_video');
        config()->set('form-shield.signals.campaign.options.max_scan', 3);

        $this->send($first);
        $this->send($second);
        $this->unrelated(2);

        // The two earlier members are past the newest three: one is still read.
        self::assertNull($this->campaignFinding($this->send($third)));

        config()->set('form-shield.signals.campaign.options.max_scan', 1000);
        $this->unrelated(0);

        self::assertSame(4, $this->campaignFinding($this->send($third))?->evidence['members']);
    }

    #[Test]
    public function max_scan_defaults_to_1000(): void
    {
        self::assertSame(1000, config('form-shield.signals.campaign.options.max_scan'));
    }

    #[Test]
    public function the_campaign_id_is_on_the_verdict(): void
    {
        [$first, $second, $third] = $this->campaign('explainer_video');

        self::assertNull($this->send($first)->campaign);
        self::assertNull($this->send($second)->campaign);

        $verdict = $this->send($third);
        $expected = Hasher::fingerprint(SimHash::of($first));

        self::assertSame($expected, $verdict->campaign);
        self::assertSame($expected, $this->campaignFinding($verdict)?->evidence['campaign']);
        self::assertSame($expected, $verdict->toV2Attributes()['spam_campaign']);
    }

    #[Test]
    public function every_campaign_in_the_fixture_is_caught_by_its_last_message(): void
    {
        foreach (ParaphrasedSpam::campaigns() as $name => $messages) {
            $verdicts = array_map(fn (string $message): Verdict => $this->send($message), $messages);

            self::assertNotNull($this->campaignFinding(end($verdicts)), $name);
        }
    }

    #[Test]
    public function unrelated_messages_never_fire(): void
    {
        foreach ([...ParaphrasedSpam::unrelated(), ...array_map(static fn (array $messages): string => $messages[0], ParaphrasedSpam::campaigns())] as $message) {
            self::assertNull($this->campaignFinding($this->send($message)), $message);
        }
    }

    #[Test]
    public function one_sender_repeating_a_message_is_one_member(): void
    {
        $message = $this->campaign('guest_post')[0];

        foreach (range(1, 4) as $attempt) {
            $verdict = $this->send($message, email: 'repeat@example.net');
        }

        self::assertNull($this->campaignFinding($verdict));
        self::assertSame(1, DB::table(ReputationTable::NAME)->count());
    }

    #[Test]
    public function one_sender_editing_a_message_is_one_member(): void
    {
        [$first, $second, $third] = $this->campaign('explainer_video');

        $this->send($first, email: 'editor@example.net');
        $this->send($second, email: 'editor@example.net');
        self::assertNull($this->campaignFinding($this->send($third, email: 'editor@example.net')));

        $finding = $this->campaignFinding($this->send($third, email: 'other@example.net'));
        self::assertNull($finding);

        $finding = $this->campaignFinding($this->send($second, email: 'third@example.net'));
        self::assertNotNull($finding);
        self::assertSame(3, $finding->evidence['members']);
    }

    #[Test]
    public function a_long_message_that_never_matches_a_pattern_is_inspected_quickly(): void
    {
        $started = microtime(true);
        $this->send(str_repeat('a.', 30_000));

        self::assertLessThan(1.0, microtime(true) - $started);
    }

    #[Test]
    public function only_the_keyed_fingerprint_is_stored(): void
    {
        $message = $this->campaign('domain_expiry')[0];

        $this->send($message);

        $row = (array) DB::table(ReputationTable::NAME)->sole();
        $key = Hasher::fingerprint(SimHash::of($message));

        self::assertSame('fingerprint', $row['kind']);
        self::assertSame($key, $row['key']);
        self::assertNotSame(SimHash::of($message), $row['key']);
        self::assertSame(hexdec(substr($key, 0, 4)), (int) $row['bucket']);
        self::assertSame('default', $row['policy']);
        self::assertSame(Hasher::email('sender1@example.net'), $row['sender']);
        self::assertStringNotContainsStringIgnoringCase('listing', (string) json_encode($row));
    }

    #[Test]
    public function a_short_message_is_not_fingerprinted(): void
    {
        foreach (range(1, 3) as $attempt) {
            self::assertNull($this->campaignFinding($this->send('Please call me back about the quote.')));
        }

        self::assertSame(0, DB::table(ReputationTable::NAME)->count());
    }

    #[Test]
    public function messages_outside_the_window_do_not_count(): void
    {
        [$first, $second, $third] = $this->campaign('business_funding');

        $this->send($first);
        $this->send($second);
        Carbon::setTestNow(Carbon::now()->addSeconds(86401));

        self::assertNull($this->campaignFinding($this->send($third)));
    }

    #[Test]
    public function fingerprints_older_than_the_window_are_pruned(): void
    {
        [$first, $second, $third] = $this->campaign('business_funding');

        $this->send($first);
        $this->send($second);
        Carbon::setTestNow(Carbon::now()->addSeconds(86401));
        Lottery::alwaysWin();

        $this->send($third);

        self::assertSame(1, DB::table(ReputationTable::NAME)->count());
    }

    #[Test]
    public function a_report_mode_campaign_leaves_the_verdict_alone(): void
    {
        config()->set('form-shield.signals.campaign.mode', 'report');

        [$first, $second, $third] = $this->campaign('explainer_video');

        $this->send($first);
        $this->send($second);
        $verdict = $this->send($third);

        self::assertFalse($this->campaignFinding($verdict)?->enforced());
        self::assertNull($verdict->campaign);
        self::assertSame(0, $verdict->score);
    }

    #[Test]
    public function the_replay_of_a_solved_challenge_is_not_counted_again(): void
    {
        [$first, $second] = $this->campaign('explainer_video');

        $this->send($first);
        $payload = $this->humanPayload(['message' => $second, 'email' => 'solver@example.net']);
        $this->send($second, submission: Submission::fromArray($payload, '203.0.113.50', 'Mozilla/5.0'));

        $replay = $this->send($second, submission: Submission::fromArray($payload, '203.0.113.50', 'Mozilla/5.0')->withChallengeSolved());

        self::assertNull($this->campaignFinding($replay));
        self::assertSame(2, DB::table(ReputationTable::NAME)->count());
    }

    #[Test]
    public function a_missing_table_skips_the_signal_quietly(): void
    {
        Schema::drop(ReputationTable::NAME);

        foreach ($this->campaign('explainer_video') as $message) {
            $verdict = $this->send($message);

            self::assertNull($this->campaignFinding($verdict));
            self::assertNotContains('signal_failed', array_map(static fn (Finding $finding): string => $finding->signal, $verdict->findings));
        }
    }

    #[Test]
    public function the_doctor_warns_when_the_table_is_missing(): void
    {
        Artisan::call('form-shield:doctor');
        self::assertMatchesRegularExpression('/Reputation table \[form_shield_reputation\] \.+ OK/', Artisan::output());

        Schema::drop(ReputationTable::NAME);

        self::assertSame(0, Artisan::call('form-shield:doctor'));
        $output = Artisan::output();
        self::assertMatchesRegularExpression('/Reputation table \[form_shield_reputation\] \.+ WARN/', $output);
        self::assertStringContainsString('campaign and reputation never fire', $output);
    }

    #[Test]
    public function the_upgrade_migration_creates_the_table_once(): void
    {
        Schema::drop(ReputationTable::NAME);
        (require __DIR__.'/../../database/migrations/create_form_shield_submissions_table.php.stub')->up();

        $upgrade = require __DIR__.'/../../database/migrations/upgrade_form_shield_to_v2.php.stub';
        $upgrade->up();
        $upgrade->up();

        self::assertTrue(Schema::hasColumns(ReputationTable::NAME, ['kind', 'key', 'bucket', 'spam', 'ham', 'policy', 'seen_at', 'updated_at']));
        self::assertTrue(Schema::hasIndex(ReputationTable::NAME, ['kind', 'bucket']));
        self::assertTrue(Schema::hasIndex(ReputationTable::NAME, ['kind', 'key']));
        self::assertTrue(Schema::hasIndex(ReputationTable::NAME, ['kind', 'policy', 'seen_at']));
    }
}
