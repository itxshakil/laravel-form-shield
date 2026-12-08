<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Cache\RateLimiter;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Route;
use InvalidArgumentException;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Notifications\QuarantineDigest;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\RateLimiting\BanList;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\CacheKey;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Tests\Concerns\CreatesTables;
use Itxshakil\FormShield\Tests\Fixtures\Inquiry;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;

final class ReportOnlyTest extends TestCase
{
    use CreatesTables;

    private int $n = 0;

    protected function setUp(): void
    {
        parent::setUp();

        Policy::flushWarnings();
        $this->createTables();
        config()->set('form-shield.profiles.contact', []);
    }

    private function submit(string $ip = '198.51.100.7', bool $spam = false, bool $noJs = false): Verdict
    {
        $this->n++;
        $overrides = ['message' => "Message number {$this->n} about hosting."];

        if ($spam) {
            $overrides += ['form_reference' => 'bot', '_fs_js' => ''];
        }

        $payload = $this->humanPayload($overrides, profile: 'contact');

        if ($noJs) {
            $payload[FormShield::fieldNames()['js']] = '';
        }

        return FormShield::inspect(Submission::fromArray($payload, $ip, 'Mozilla/5.0'), 'contact');
    }

    private function finding(Verdict $verdict, string $signal): ?Finding
    {
        foreach ($verdict->findings as $finding) {
            if ($finding->signal === $signal) {
                return $finding;
            }
        }

        return null;
    }

    #[Test]
    public function report_only_with_no_arguments_covers_everything(): void
    {
        $policy = FormShield::policy('contact')->reportOnly();

        foreach (['challenge', 'ban', 'rate_limit'] as $what) {
            self::assertTrue($policy->reportsOnly($what));
        }

        self::assertFalse(FormShield::policy('other')->reportsOnly('ban'));
        self::assertTrue(FormShield::policy('third')->reportOnly('ban')->reportsOnly('ban'));
        self::assertFalse(FormShield::policy('third')->reportsOnly('rate_limit'));
    }

    #[Test]
    public function report_only_rejects_an_unknown_name(): void
    {
        $this->expectException(InvalidArgumentException::class);

        FormShield::policy('contact')->reportOnly('quarantine');
    }

    #[Test]
    public function report_only_comes_from_config_profiles(): void
    {
        config()->set('form-shield.profiles.contact', ['report_only' => ['ban']]);

        self::assertTrue(FormShield::profile('contact')->reportsOnly('ban'));
        self::assertFalse(FormShield::profile('contact')->reportsOnly('challenge'));
    }

    #[Test]
    public function a_report_only_cap_never_rejects(): void
    {
        config()->set('form-shield.profiles.contact', ['rate_limits' => ['per_ip_per_day' => 2]]);
        FormShield::policy('contact')->reportOnly('rate_limit');

        $first = $this->submit();
        $second = $this->submit();
        $third = $this->submit();
        $fourth = $this->submit();

        foreach ([$first, $second, $third, $fourth] as $verdict) {
            self::assertTrue($verdict->passes());
            self::assertFalse($verdict->isRateLimited);
        }

        self::assertNull($this->finding($second, 'would_rate_limit'));

        $would = $this->finding($third, 'would_rate_limit');
        self::assertInstanceOf(Finding::class, $would);
        self::assertSame(0, $would->weight);
        self::assertFalse($would->hard);
        self::assertSame(Finding::REPORT, $would->mode);
        self::assertGreaterThan(0, $would->evidence['retry_after']);
        self::assertNotNull($this->finding($fourth, 'would_rate_limit'));

        // Over-cap attempts are counted like any other: nothing is given back.
        self::assertSame(4, app(RateLimiter::class)->attempts(CacheKey::make('day', 'contact', Hasher::ip('198.51.100.7'))));
    }

    #[Test]
    public function a_report_only_cap_never_rejects_behind_the_middleware(): void
    {
        config()->set('form-shield.profiles.contact', ['rate_limits' => ['per_ip_per_day' => 1]]);
        FormShield::policy('contact')->reportOnly('rate_limit');
        Route::post('/contact', static function (Request $request) {
            $verdict = $request->spamVerdict();

            return response()->json([
                'action' => $verdict?->action->value,
                'would' => array_values(array_map(static fn (Finding $f): string => $f->signal, array_filter($verdict?->findings ?? [], static fn (Finding $f): bool => $f->isWouldHave()))),
            ]);
        })->middleware('form-shield:contact');

        $this->post('/contact', $this->humanPayload(['message' => 'First message about hosting.'], profile: 'contact'), ['User-Agent' => 'Mozilla/5.0'])
            ->assertOk()->assertJsonPath('action', 'allow')->assertJsonPath('would', []);

        $this->post('/contact', $this->humanPayload(['message' => 'Second message about hosting.'], profile: 'contact'), ['User-Agent' => 'Mozilla/5.0'])
            ->assertOk()->assertJsonPath('action', 'allow')->assertJsonPath('would', ['would_rate_limit']);
    }

    #[Test]
    public function a_report_only_ban_never_turns_the_caps_off(): void
    {
        config()->set('form-shield.profiles.contact', ['rate_limits' => ['per_ip_per_day' => 4]]);
        FormShield::policy('contact')->banAfter(1, 3600)->reportOnly('ban');

        // Banned before report-only was switched on, so the ban is in force.
        app(BanList::class)->strike(Hasher::ip('198.51.100.7'), Hasher::network('198.51.100.7', FormShield::profile('contact')), FormShield::policy('enforcing')->banAfter(1, 3600));

        for ($i = 0; $i < 4; $i++) {
            self::assertFalse($this->submit()->isRateLimited);
        }

        self::assertTrue($this->submit()->isRateLimited);
    }

    #[Test]
    public function an_enforced_cap_still_rejects_and_gives_the_attempt_back(): void
    {
        config()->set('form-shield.profiles.contact', ['rate_limits' => ['per_ip_per_day' => 2]]);

        $this->submit();
        $this->submit();

        self::assertTrue($this->submit()->isRateLimited);
        self::assertSame(2, app(RateLimiter::class)->attempts(CacheKey::make('day', 'contact', Hasher::ip('198.51.100.7'))));
    }

    #[Test]
    public function a_report_only_ban_strikes_but_never_bans(): void
    {
        FormShield::policy('contact')->banAfter(2, 3600)->reportOnly('ban');

        $first = $this->submit(spam: true);
        $second = $this->submit(spam: true);
        $third = $this->submit(spam: true);
        $clean = $this->submit();

        self::assertSame(Action::Quarantine, $first->action);
        self::assertSame(Action::Quarantine, $second->action);
        self::assertSame(Action::Quarantine, $third->action);
        self::assertSame(Action::Allow, $clean->action);

        self::assertNull($this->finding($first, 'would_ban'));

        $would = $this->finding($second, 'would_ban');
        self::assertInstanceOf(Finding::class, $would);
        self::assertSame(Finding::REPORT, $would->mode);
        self::assertSame(0, $would->weight);
        self::assertSame(3600, $would->evidence['seconds']);
        self::assertSame('ip', $would->evidence['scope']);

        // Strikes kept counting after the would-be ban, so the next pair would ban again.
        self::assertNull($this->finding($third, 'would_ban'));
        self::assertNotNull($this->finding($this->submit(spam: true), 'would_ban'));
    }

    #[Test]
    public function a_ban_set_before_report_only_was_switched_on_is_reported_not_applied(): void
    {
        FormShield::policy('contact')->banAfter(2, 3600);
        $this->submit(spam: true);
        $this->submit(spam: true);
        self::assertSame(Action::Ban, $this->submit()->action);

        FormShield::policy('contact')->reportOnly('ban');

        $verdict = $this->submit();

        self::assertSame(Action::Allow, $verdict->action);
        self::assertGreaterThan(0, $this->finding($verdict, 'would_ban')?->evidence['seconds_left']);
    }

    #[Test]
    public function a_report_only_band_does_not_challenge(): void
    {
        FormShield::policy('contact')->challengeAbove(2)->quarantineAbove(6);

        self::assertSame(Action::Challenge, $this->submit(noJs: true)->action);

        FormShield::policy('contact')->reportOnly('challenge');

        $verdict = $this->submit(noJs: true);

        self::assertSame(Action::Allow, $verdict->action);
        self::assertSame(2, $verdict->score);
        $would = $this->finding($verdict, 'would_challenge');
        self::assertInstanceOf(Finding::class, $would);
        self::assertSame(2, $would->evidence['score']);
        self::assertSame(2, $would->evidence['challenge_above']);
        self::assertNull($this->finding($this->submit(), 'would_challenge'));
    }

    #[Test]
    public function would_have_findings_are_stored_on_the_row(): void
    {
        FormShield::policy('contact')->challengeAbove(2)->quarantineAbove(6)->reportOnly('challenge');

        $inquiry = Inquiry::createWithVerdict([], $this->submit(noJs: true));

        self::assertSame(['no_js' => 2, 'would_challenge' => 0], $inquiry->spam_signals);
        self::assertSame(Finding::REPORT, Verdict::fromRecord($inquiry)->findings[1]->mode);
        self::assertSame(2, Verdict::fromRecord($inquiry)->score);
    }

    #[Test]
    public function a_signal_in_report_mode_is_stored_with_its_weight_and_round_trips(): void
    {
        config()->set('form-shield.signals.no_js.mode', 'report');

        $verdict = $this->submit(noJs: true);
        $inquiry = Inquiry::createWithVerdict([], $verdict);

        self::assertSame(0, $verdict->score);
        self::assertSame(['would_no_js' => 2], $inquiry->spam_signals);
        self::assertSame(0, $inquiry->spam_score);

        $rebuilt = Verdict::fromRecord($inquiry);
        $finding = $this->finding($rebuilt, 'no_js');

        self::assertInstanceOf(Finding::class, $finding);
        self::assertSame(Finding::REPORT, $finding->mode);
        self::assertSame(2, $finding->weight);
        self::assertSame(0, $rebuilt->score);
        self::assertSame([], $rebuilt->signals);
        self::assertSame(['would_no_js' => 2], $rebuilt->toAttributes()['spam_signals']);
    }

    #[Test]
    public function would_have_findings_appear_in_the_report(): void
    {
        $this->store(Verdict::clean(['no_js' => 2, 'would_challenge' => 0], 2), false);
        $this->store(Verdict::clean(['no_js' => 2, 'would_challenge' => 0], 2), true);
        $this->store(Verdict::clean(['would_challenge' => 0, 'would_rate_limit' => 0]));
        $this->store(Verdict::flagged('score', ['no_js' => 2, 'busy_network' => 2, 'would_ban' => 0], 4), true);
        $this->store(Verdict::clean());

        Artisan::call('form-shield:report', ['model' => Inquiry::class]);
        $output = Artisan::output();

        self::assertStringContainsString('Would have', $output);
        self::assertMatchesRegularExpression('/would_challenge\s*\|\s*3\s*\|\s*2\s*\|\s*1\s*\|\s*50\.0%/', $output);
        self::assertMatchesRegularExpression('/would_ban\s*\|\s*1\s*\|\s*1\s*\|\s*0\s*\|\s*100\.0%/', $output);
        self::assertMatchesRegularExpression('/would_rate_limit\s*\|\s*1\s*\|\s*0\s*\|\s*0\s*\|\s*-/', $output);

        // They are not signals: no weight, no row in the signal table.
        self::assertDoesNotMatchRegularExpression('/would_challenge\s*\|\s*hard/', $output);

        Artisan::call('form-shield:report', ['model' => Inquiry::class, '--json' => true]);
        $report = json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR);

        self::assertSame(['no_js', 'busy_network'], array_column($report['signals'], 'signal'));
        $byName = array_column($report['would_have'], null, 'finding');
        self::assertSame(
            ['finding' => 'would_challenge', 'fired' => 3, 'reviewed' => 2, 'reviewed_as_ham' => 1, 'precision' => 0.5],
            $byName['would_challenge'],
        );
        self::assertNull($byName['would_rate_limit']['precision']);
    }

    #[Test]
    public function the_report_has_an_empty_would_have_list_when_nothing_fired(): void
    {
        $this->store(Verdict::clean(['no_js' => 2], 2));

        Artisan::call('form-shield:report', ['model' => Inquiry::class, '--json' => true]);
        $report = json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR);

        self::assertSame([], $report['would_have']);

        Artisan::call('form-shield:report', ['model' => Inquiry::class]);
        self::assertStringNotContainsString('Would have', Artisan::output());
    }

    #[Test]
    public function the_digest_counts_would_have_findings_in_one_line(): void
    {
        Notification::fake();
        config()->set('form-shield.digest.to', ['owner@example.com']);
        $this->store(Verdict::flagged('score', ['no_js' => 2, 'busy_network' => 2, 'would_ban' => 0], 4));
        $this->store(Verdict::clean(['would_challenge' => 0]));
        $this->store(Verdict::clean(['would_challenge' => 0]));

        Artisan::call('form-shield:digest', ['model' => Inquiry::class]);

        $digest = null;
        Notification::assertSentOnDemand(QuarantineDigest::class, function (QuarantineDigest $notification) use (&$digest): bool {
            $digest = $notification;

            return true;
        });

        self::assertInstanceOf(QuarantineDigest::class, $digest);
        self::assertSame(['would_challenge' => 2, 'would_ban' => 1], $digest->wouldHave);
        self::assertContains(
            'Report-only, not applied: would_challenge (2), would_ban (1).',
            array_map(strval(...), $digest->toMail(null)->introLines),
        );
    }

    #[Test]
    public function the_digest_has_no_would_have_line_without_any(): void
    {
        Notification::fake();
        config()->set('form-shield.digest.to', ['owner@example.com']);
        $this->store(Verdict::flagged('score', ['no_js' => 2, 'busy_network' => 2], 4));

        Artisan::call('form-shield:digest', ['model' => Inquiry::class]);

        Notification::assertSentOnDemand(QuarantineDigest::class, static function (QuarantineDigest $digest): bool {
            foreach ($digest->toMail(null)->introLines as $line) {
                if (str_contains((string) $line, 'Report-only')) {
                    return false;
                }
            }

            return $digest->wouldHave === [];
        });
    }

    private function store(Verdict $verdict, ?bool $reviewAs = null): Inquiry
    {
        $inquiry = Inquiry::createWithVerdict([], $verdict);

        if ($reviewAs === true) {
            $inquiry->markAsSpam('admin');
        } elseif ($reviewAs === false) {
            $inquiry->markAsHam('admin');
        }

        return $inquiry;
    }
}
