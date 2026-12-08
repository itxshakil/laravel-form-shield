<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Itxshakil\FormShield\Tests\Concerns\CreatesTables;
use Itxshakil\FormShield\Tests\Fixtures\HidingInquiry;
use Itxshakil\FormShield\Tests\Fixtures\Inquiry;
use Itxshakil\FormShield\Tests\Fixtures\User;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;

final class ReportCommandTest extends TestCase
{
    use CreatesTables;

    protected function setUp(): void
    {
        parent::setUp();

        $this->createTables();
    }

    private function store(Verdict $verdict, ?bool $reviewAs = null, ?Carbon $at = null): Inquiry
    {
        $inquiry = Inquiry::createWithVerdict([], $verdict);

        if ($at !== null) {
            $inquiry->forceFill(['created_at' => $at])->save();
        }

        if ($reviewAs === true) {
            $inquiry->markAsSpam('admin');
        } elseif ($reviewAs === false) {
            $inquiry->markAsHam('admin');
        }

        return $inquiry;
    }

    private function report(string $model = Inquiry::class, array $options = []): string
    {
        Artisan::call('form-shield:report', ['model' => $model, ...$options]);

        return Artisan::output();
    }

    #[Test]
    public function it_measures_precision_against_reviewed_rows_only(): void
    {
        // no_js fired 4 times: 2 reviewed spam, 1 reviewed ham, 1 unreviewed.
        $this->store(Verdict::flagged('score', ['no_js' => 2, 'duplicate' => 3], 5), true);
        $this->store(Verdict::flagged('score', ['no_js' => 2, 'url_in_name' => 3], 5), true);
        $this->store(Verdict::flagged('score', ['no_js' => 2, 'disposable_email' => 2], 4), false);
        $this->store(Verdict::clean(['no_js' => 2], 2));

        // Hard flag, confirmed.
        $this->store(Verdict::flagged('honeypot'), true);

        // A miss: passed, then marked spam.
        $this->store(Verdict::clean(), true);

        // Known-sender marker must not appear as a signal.
        $this->store(Verdict::clean(['known_sender' => 0]));

        $output = $this->report();

        self::assertMatchesRegularExpression('/no_js\s*\|\s*2\s*\|\s*4\s*\|\s*3\s*\|\s*1\s*\|\s*66\.7%/', $output);
        self::assertMatchesRegularExpression('/honeypot\s*\|\s*hard\s*\|\s*1\s*\|\s*1\s*\|\s*0\s*\|\s*100\.0%/', $output);
        self::assertMatchesRegularExpression('/disposable_email\s*\|\s*2\s*\|\s*1\s*\|\s*1\s*\|\s*1\s*\|\s*0\.0%/', $output);
        self::assertStringNotContainsString('known_sender', $output);

        self::assertMatchesRegularExpression('/Quarantined:\s+4/', $output);
        self::assertMatchesRegularExpression('/Reviewed:\s+5/', $output);
        self::assertMatchesRegularExpression('/False positives:\s+1/', $output);
        self::assertMatchesRegularExpression('/Missed spam:\s+1/', $output);
    }

    #[Test]
    public function it_prints_json_for_scripts(): void
    {
        $this->store(Verdict::flagged('score', ['no_js' => 2, 'duplicate' => 3], 5), true);
        $this->store(Verdict::flagged('score', ['no_js' => 2, 'disposable_email' => 2], 4), false);
        $this->store(Verdict::flagged('honeypot'), true);

        $report = json_decode($this->report(options: ['--json' => true]), true, flags: JSON_THROW_ON_ERROR);

        self::assertSame(3, $report['submissions']);
        self::assertSame(3, $report['reviewed']);
        self::assertSame(1, $report['false_positives']);
        self::assertSame(
            ['signal' => 'no_js', 'weight' => 2, 'fired' => 2, 'reviewed' => 2, 'reviewed_as_ham' => 1, 'precision' => 0.5],
            $report['signals'][0],
        );
        self::assertNull(collect($report['signals'])->firstWhere('signal', 'honeypot')['weight']);
    }

    #[Test]
    public function report_mode_findings_are_listed_apart_from_enforced_signals(): void
    {
        // header_mismatch ships in report mode: stored as would_header_mismatch, it never moved a score.
        $this->store(Verdict::flagged('score', ['no_js' => 2, 'duplicate' => 3, 'would_header_mismatch' => 1], 5), true);
        $this->store(Verdict::clean(['would_header_mismatch' => 1], 0));

        $output = $this->report();
        [$enforced, $reported] = explode('Report mode', $output, 2) + [1 => ''];

        self::assertStringContainsString('no_js', $enforced);
        self::assertStringNotContainsString('header_mismatch', $enforced);
        self::assertMatchesRegularExpression('/header_mismatch\s*\|\s*1\s*\|\s*2\s*\|\s*1\s*\|\s*0\s*\|\s*100\.0%/', $reported);

        $report = json_decode($this->report(options: ['--json' => true]), true, flags: JSON_THROW_ON_ERROR);

        self::assertNull(collect($report['signals'])->firstWhere('signal', 'header_mismatch'));
        self::assertSame(
            ['signal' => 'header_mismatch', 'weight' => 1, 'fired' => 2, 'reviewed' => 1, 'reviewed_as_ham' => 0, 'precision' => 1],
            $report['report_mode'][0],
        );
    }

    #[Test]
    public function it_shows_which_policies_receive_tokens_from_unbound_forms(): void
    {
        $this->store(Verdict::clean(['unbound_token' => 0], profile: 'contact'));
        $this->store(Verdict::clean(['unbound_token' => 0], profile: 'contact'));
        $this->store(Verdict::clean(profile: 'contact'));
        $this->store(Verdict::clean(['unbound_token' => 0], profile: 'signup'));
        $this->store(Verdict::clean());

        $report = json_decode($this->report(options: ['--json' => true]), true, flags: JSON_THROW_ON_ERROR);

        self::assertSame(['contact' => 2, 'signup' => 1], $report['unbound_tokens']);
        // A weight-0 label, never a signal.
        self::assertNull(collect($report['signals'])->firstWhere('signal', 'unbound_token'));

        $output = $this->report();
        self::assertMatchesRegularExpression('/contact\s*\|\s*2/', $output);
        self::assertStringContainsString('profile', $output);
    }

    #[Test]
    public function json_output_is_valid_with_no_rows(): void
    {
        $report = json_decode($this->report(options: ['--json' => true]), true, flags: JSON_THROW_ON_ERROR);

        self::assertSame(0, $report['submissions']);
        self::assertSame([], $report['signals']);
    }

    #[Test]
    public function it_respects_the_days_window(): void
    {
        $this->store(Verdict::flagged('honeypot'), true, Carbon::now()->subDays(40));

        self::assertStringContainsString('No submissions in the last 30 days', $this->report());
        self::assertStringContainsString('honeypot', $this->report(options: ['--days' => 60]));
    }

    #[Test]
    public function it_warns_when_nothing_has_been_reviewed(): void
    {
        $this->store(Verdict::flagged('score', ['no_js' => 2, 'duplicate' => 3], 5));

        self::assertStringContainsString('No reviewed rows yet', $this->report());
    }

    #[Test]
    public function it_reads_rows_a_global_scope_hides_only_when_asked(): void
    {
        $this->store(Verdict::flagged('honeypot'), true);
        $this->store(Verdict::flagged('score', ['no_js' => 2, 'duplicate' => 3], 5));

        self::assertStringContainsString('No submissions in the last 30 days', $this->report(HidingInquiry::class));

        $output = $this->report(HidingInquiry::class, ['--without-global-scopes' => true]);

        self::assertMatchesRegularExpression('/honeypot\s*\|\s*hard\s*\|\s*1\s*\|\s*1\s*\|\s*0\s*\|\s*100\.0%/', $output);
        self::assertMatchesRegularExpression('/Quarantined:\s+2/', $output);
        self::assertMatchesRegularExpression('/Reviewed:\s+1/', $output);
    }

    #[Test]
    public function it_rejects_models_without_the_trait(): void
    {
        self::assertSame(1, Artisan::call('form-shield:report', ['model' => User::class]));
        self::assertSame(1, Artisan::call('form-shield:report', ['model' => 'App\\Nope']));
    }
}
