<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Facades\Artisan;
use Itxshakil\FormShield\Actor;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Enums\SignalMode;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Reporting\Precision;
use Itxshakil\FormShield\Tests\Concerns\CreatesTables;
use Itxshakil\FormShield\Tests\Fixtures\Inquiry;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;

final class TuneCommandTest extends TestCase
{
    use CreatesTables;

    private string $root;

    private const OVERRIDES = "<?php\n\nreturn [\n    'min_seconds' => env('FORM_SHIELD_MIN_SECONDS', 5),\n];\n";

    protected function setUp(): void
    {
        parent::setUp();

        $this->root = sys_get_temp_dir().'/form-shield-tune-'.bin2hex(random_bytes(4));
        mkdir($this->root.'/config', 0777, true);
        $this->app->setBasePath($this->root);

        $this->createTables();
    }

    protected function tearDown(): void
    {
        (new Filesystem)->deleteDirectory($this->root);
        (new Filesystem)->deleteDirectory(storage_path('app/form-shield'));

        parent::tearDown();
    }

    /** Wires the app the way form-shield:upgrade leaves it. */
    private function withOverrides(string $source = self::OVERRIDES): void
    {
        file_put_contents($this->root.'/form-shield.v1-overrides.php', $source);
        file_put_contents($this->root.'/config/form-shield.php', "<?php\n\n// loads form-shield.v1-overrides.php\nreturn [];\n");
    }

    /** Rows where $signal fired, $spam labelled spam and $ham labelled ham by a reviewer. */
    private function fire(string $signal, int $weight, int $spam, int $ham = 0, string $policy = 'default'): void
    {
        for ($i = 0; $i < $spam; $i++) {
            Inquiry::createWithVerdict([], Verdict::flagged('score', [$signal => $weight], 5, $policy))->markAsSpam('admin');
        }

        for ($i = 0; $i < $ham; $i++) {
            Inquiry::createWithVerdict([], Verdict::clean([$signal => $weight], 2, $policy))->markAsHam('admin');
        }
    }

    /** @return array<string, mixed> */
    private function tune(array $options = []): array
    {
        $exit = Artisan::call('form-shield:tune', ['model' => Inquiry::class, '--json' => true, ...$options]);
        $json = json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR);
        $json['exit'] = $exit;

        return $json;
    }

    private function overrides(): string
    {
        return (string) file_get_contents($this->root.'/form-shield.v1-overrides.php');
    }

    #[Test]
    public function a_precise_signal_is_proposed_up(): void
    {
        $this->fire('no_js', 2, 40);

        $json = $this->tune();

        self::assertCount(1, $json['proposals']);
        self::assertEquals(
            ['policy' => 'default', 'key' => 'signals.no_js.weight', 'from' => 2, 'to' => 3, 'precision' => 1.0, 'reviewed' => 40, 'reason' => 'raise', 'blocked' => null],
            $json['proposals'][0],
        );

        Artisan::call('form-shield:tune', ['model' => Inquiry::class]);

        self::assertMatchesRegularExpression('/signals\.no_js\.weight: 2 -> 3\s+precision 100\.0% over 40 reviewed/', Artisan::output());
    }

    #[Test]
    public function an_imprecise_signal_is_proposed_down(): void
    {
        $this->fire('no_js', 2, 20, 10);

        $json = $this->tune();

        self::assertSame('signals.no_js.weight', $json['proposals'][0]['key']);
        self::assertSame(1, $json['proposals'][0]['to']);
        self::assertSame(0.6667, $json['proposals'][0]['precision']);
        self::assertSame(30, $json['proposals'][0]['reviewed']);
    }

    #[Test]
    public function nothing_changes_without_write(): void
    {
        $this->withOverrides();
        $this->fire('no_js', 2, 40);

        $json = $this->tune();

        self::assertCount(1, $json['proposals']);
        self::assertNull($json['written']);
        self::assertSame(0, $json['exit']);
        self::assertSame(self::OVERRIDES, $this->overrides());
        self::assertDirectoryDoesNotExist(storage_path('app/form-shield'));
        self::assertSame("<?php\n\n// loads form-shield.v1-overrides.php\nreturn [];\n", file_get_contents($this->root.'/config/form-shield.php'));
    }

    #[Test]
    public function write_backs_up_and_updates_overrides(): void
    {
        $this->withOverrides();
        $this->fire('no_js', 2, 40);

        $json = $this->tune(['--write' => true]);

        self::assertSame(0, $json['exit']);
        self::assertStringStartsWith('storage/app/form-shield/form-shield.v1-overrides.backup-', $json['written']['backup']);
        self::assertSame(self::OVERRIDES, file_get_contents(storage_path('app/form-shield/'.basename($json['written']['backup']))));

        $loaded = require $this->root.'/form-shield.v1-overrides.php';

        self::assertSame(3, $loaded['signals']['no_js']['weight']);
        self::assertSame(5, $loaded['min_seconds']);
        self::assertStringContainsString("env('FORM_SHIELD_MIN_SECONDS', 5)", $this->overrides());
    }

    #[Test]
    public function write_refuses_without_a_wired_overrides_file(): void
    {
        $this->fire('no_js', 2, 40);

        $json = $this->tune(['--write' => true]);

        self::assertSame(1, $json['exit']);
        self::assertNull($json['written']);
        self::assertStringContainsString('form-shield.v1-overrides.php', $json['error']);
        self::assertFileDoesNotExist($this->root.'/form-shield.v1-overrides.php');
        self::assertFileDoesNotExist($this->root.'/config/form-shield.php');

        file_put_contents($this->root.'/form-shield.v1-overrides.php', self::OVERRIDES);
        file_put_contents($this->root.'/config/form-shield.php', "<?php\n\nreturn [];\n");

        self::assertSame(1, $this->tune(['--write' => true])['exit']);
        self::assertSame(self::OVERRIDES, $this->overrides());
    }

    #[Test]
    public function write_does_not_touch_a_value_bound_to_env(): void
    {
        $this->withOverrides("<?php\n\nreturn [\n    'signals' => [\n        'no_js' => ['weight' => env('NO_JS_WEIGHT', 2)],\n    ],\n];\n");
        $this->fire('no_js', 2, 40);

        $json = $this->tune(['--write' => true]);

        self::assertSame(1, $json['exit']);
        self::assertStringContainsString('env()', $json['error']);
        self::assertStringContainsString("env('NO_JS_WEIGHT', 2)", $this->overrides());
    }

    #[Test]
    public function never_reaches_the_threshold(): void
    {
        // threshold 4: a weight of 3 raised by 1 would decide alone.
        config()->set('form-shield.signals.no_js.weight', 3);
        $this->fire('no_js', 3, 40);

        self::assertSame([], $this->tune()['proposals']);

        // A custom quarantine band moves the ceiling.
        config()->set('form-shield.quarantine_above', 6);

        self::assertSame(4, $this->tune()['proposals'][0]['to']);
    }

    #[Test]
    public function a_weight_is_never_lowered_below_zero(): void
    {
        config()->set('form-shield.signals.no_js.weight', 0);
        $this->fire('no_js', 1, 5, 25);

        self::assertSame([], $this->tune()['proposals']);
    }

    #[Test]
    public function too_few_reviewed_rows_propose_nothing(): void
    {
        $this->fire('no_js', 2, 29);

        self::assertSame([], $this->tune()['proposals']);
        self::assertCount(1, $this->tune(['--min-reviewed' => 20])['proposals']);
    }

    #[Test]
    public function a_hard_signal_is_never_proposed(): void
    {
        for ($i = 0; $i < 40; $i++) {
            Inquiry::createWithVerdict([], Verdict::flagged('honeypot'))->markAsSpam('admin');
        }

        self::assertSame([], $this->tune()['proposals']);
    }

    #[Test]
    public function a_named_policy_gets_its_own_proposal(): void
    {
        config()->set('form-shield.profiles.contact', ['signals' => ['no_js' => ['weight' => 1]]]);
        $this->withOverrides();
        $this->fire('no_js', 1, 40, 0, 'contact');
        $this->fire('no_js', 2, 10, 20, 'newsletter');

        $json = $this->tune(['--write' => true]);
        $keys = array_column($json['proposals'], 'key', 'policy');

        self::assertSame('profiles.contact.signals.no_js.weight', $keys['contact']);
        self::assertSame('profiles.newsletter.signals.no_js.weight', $keys['newsletter']);
        self::assertArrayNotHasKey('default', $keys);

        $loaded = require $this->root.'/form-shield.v1-overrides.php';

        self::assertSame(2, $loaded['profiles']['contact']['signals']['no_js']['weight']);
        self::assertSame(1, $loaded['profiles']['newsletter']['signals']['no_js']['weight']);
    }

    #[Test]
    public function write_refuses_to_add_a_weight_to_a_1x_signals_list(): void
    {
        config()->set('form-shield.profiles.contact', ['signals' => ['no_js', 'gibberish']]);
        $this->withOverrides();
        $this->fire('no_js', 2, 40, 0, 'contact');

        $json = $this->tune(['--write' => true]);

        self::assertSame('profiles.contact.signals.no_js.weight', $json['proposals'][0]['key']);
        self::assertStringContainsString('1.x', (string) $json['proposals'][0]['blocked']);
        self::assertSame(1, $json['exit']);
        self::assertStringContainsString('profiles.contact.signals', $json['error']);
        self::assertSame(self::OVERRIDES, $this->overrides());
    }

    #[Test]
    public function the_default_policy_is_written_under_profiles_default_when_it_exists(): void
    {
        // A 1.x upgrade keeps its default profile: a top-level value would be ignored.
        config()->set('form-shield.profiles.default', ['threshold' => 5, 'report_only' => ['challenge']]);
        $this->withOverrides();
        $this->fire('no_js', 2, 40);

        for ($i = 0; $i < 31; $i++) {
            Inquiry::createWithVerdict([], Verdict::flagged('score', [Finding::WOULD_CHALLENGE => 0], 5))->markAsSpam('admin');
        }

        $json = $this->tune(['--write' => true]);
        $keys = array_column($json['proposals'], 'key');

        self::assertSame(['profiles.default.signals.no_js.weight', 'profiles.default.report_only'], $keys);
        self::assertSame(0, $json['exit'], (string) $json['error']);

        $loaded = require $this->root.'/form-shield.v1-overrides.php';
        self::assertSame(3, $loaded['profiles']['default']['signals']['no_js']['weight']);
        self::assertSame([], $loaded['profiles']['default']['report_only']);
        self::assertArrayNotHasKey('signals', $loaded);
    }

    #[Test]
    public function write_refuses_a_policy_that_would_lose_what_it_inherits_from_profiles_default(): void
    {
        config()->set('form-shield.profiles.default', ['threshold' => 6]);
        $this->withOverrides();
        $this->fire('no_js', 2, 40, 0, 'contact');

        $json = $this->tune(['--write' => true]);

        self::assertStringContainsString('profiles.default', (string) $json['proposals'][0]['blocked']);
        self::assertSame(1, $json['exit']);
        self::assertSame(self::OVERRIDES, $this->overrides());
    }

    #[Test]
    public function write_refuses_a_change_the_resolved_policy_would_ignore(): void
    {
        // The overrides file holds a profiles.default the loaded config doesn't
        // show: a top-level weight would be outranked once the file loads.
        $this->withOverrides("<?php\n\nreturn [\n    'profiles' => [\n        'default' => ['signals' => ['no_js' => ['weight' => 2]]],\n    ],\n];\n");
        $this->fire('no_js', 2, 40);

        $json = $this->tune(['--write' => true]);

        self::assertSame(1, $json['exit']);
        self::assertStringContainsString('would leave policy [default] at 2', $json['error']);
        self::assertStringNotContainsString("'weight' => 3", $this->overrides());
    }

    #[Test]
    public function write_refuses_a_policy_declared_in_code(): void
    {
        \Itxshakil\FormShield\Facades\FormShield::policy('contact')->signal('no_js', weight: 2);
        $this->withOverrides();
        $this->fire('no_js', 2, 40, 0, 'contact');
        $this->fire('no_js', 2, 40);

        $json = $this->tune(['--write' => true]);
        $blocked = array_column($json['proposals'], 'blocked', 'policy');

        self::assertStringContainsString('FormShield::policy', (string) $blocked['contact']);
        self::assertNull($blocked['default']);
        // The rest is still written.
        self::assertSame(0, $json['exit']);
        $loaded = require $this->root.'/form-shield.v1-overrides.php';
        self::assertSame(3, $loaded['signals']['no_js']['weight']);
        self::assertArrayNotHasKey('profiles', $loaded);

        Artisan::call('form-shield:tune', ['model' => Inquiry::class]);
        self::assertStringContainsString('not writable', Artisan::output());
    }

    #[Test]
    public function report_mode_signal_proposed_for_enforce(): void
    {
        config()->set('form-shield.profiles.contact', [
            'challenge_above' => 2,
            'report_only' => ['challenge', 'ban'],
        ]);
        $this->withOverrides();

        for ($i = 0; $i < 31; $i++) {
            Inquiry::createWithVerdict([], Verdict::flagged('score', [Finding::WOULD_CHALLENGE => 0], 5, 'contact'))->markAsSpam('admin');
        }

        $json = $this->tune(['--write' => true]);

        self::assertEquals(
            ['policy' => 'contact', 'key' => 'profiles.contact.report_only', 'from' => ['challenge', 'ban'], 'to' => ['ban'], 'precision' => 1.0, 'reviewed' => 31, 'reason' => 'enforce challenge', 'blocked' => null],
            $json['proposals'][0],
        );
        self::assertSame(['ban'], (require $this->root.'/form-shield.v1-overrides.php')['profiles']['contact']['report_only']);
    }

    #[Test]
    public function a_signal_in_report_mode_is_proposed_for_enforce(): void
    {
        config()->set('form-shield.signals.no_js.mode', 'report');
        $this->fire('no_js', 2, 40);

        $proposal = $this->tune()['proposals'][0];

        self::assertSame('signals.no_js.mode', $proposal['key']);
        self::assertSame(['report', 'enforce'], [$proposal['from'], $proposal['to']]);
    }

    /** Rows where $signal ran in report mode: stored as would_<signal>, never scored. */
    private function fireInReport(string $signal, int $weight, int $spam, int $ham = 0): void
    {
        $verdict = static fn (): Verdict => Verdict::make(Action::Allow, Actor::unknown(), [new Finding($signal, $weight, mode: Finding::REPORT)], 'default');

        for ($i = 0; $i < $spam; $i++) {
            Inquiry::createWithVerdict([], $verdict())->markAsSpam('admin');
        }

        for ($i = 0; $i < $ham; $i++) {
            Inquiry::createWithVerdict([], $verdict())->markAsHam('admin');
        }
    }

    #[Test]
    public function report_mode_signal_precision_is_measured(): void
    {
        config()->set('form-shield.signals.no_js.mode', 'report');
        $this->fireInReport('no_js', 2, 3, 1);

        $rows = Precision::measure(Inquiry::class)->signals();

        self::assertCount(1, $rows);
        self::assertSame('no_js', $rows[0]->signal);
        self::assertSame(SignalMode::Report, $rows[0]->mode);
        self::assertSame(4, $rows[0]->fired);
        self::assertSame(4, $rows[0]->reviewed);
        self::assertSame(3, $rows[0]->confirmedSpam);
        self::assertSame(0.75, $rows[0]->precision());
        self::assertSame([], Precision::measure(Inquiry::class)->wouldHave());
    }

    #[Test]
    public function tune_proposes_enforce_for_precise_report_signal(): void
    {
        config()->set('form-shield.signals.no_js.mode', 'report');
        $this->fireInReport('no_js', 2, 40);

        $json = $this->tune();

        self::assertCount(1, $json['proposals']);
        self::assertEquals(
            ['policy' => 'default', 'key' => 'signals.no_js.mode', 'from' => 'report', 'to' => 'enforce', 'precision' => 1.0, 'reviewed' => 40, 'reason' => 'enforce', 'blocked' => null],
            $json['proposals'][0],
        );
    }

    #[Test]
    public function precision_reports_per_policy_and_overall(): void
    {
        $this->fire('no_js', 2, 3, 1, 'contact');
        $this->fire('no_js', 2, 1, 0, 'newsletter');

        $precision = Precision::measure(Inquiry::class);

        self::assertSame(['contact', 'newsletter'], $precision->policies());
        self::assertSame(0.75, $precision->signals('contact')[0]->precision());
        self::assertSame(5, $precision->signals()[0]->reviewed);
        self::assertSame(4, $precision->signals()[0]->confirmedSpam);
        self::assertSame(5, $precision->totals()['reviewed']);
        self::assertNull(Precision::measure(Inquiry::class, policy: 'missing')->signals()[0] ?? null);
    }
}
