<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Support\Facades\Event;
use Itxshakil\FormShield\Contracts\Evaluates;
use Itxshakil\FormShield\Contracts\Signal;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Events\SignalFailed;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Tests\Concerns\CreatesTables;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;
use Throwable;

final class SignalFailureTest extends TestCase
{
    use CreatesTables;

    protected function setUp(): void
    {
        parent::setUp();

        $this->createTables();
    }

    /** @param array<string, mixed> $data */
    private function inspect(array $data, string $profile = 'default'): Verdict
    {
        return FormShield::inspect(Submission::fromArray($data, '198.51.100.7', 'Mozilla/5.0'), $profile);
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
    public function a_throwing_signal_fails_open(): void
    {
        FormShield::extend('boom', fn () => throw new RuntimeException('cache down'), 3);
        Event::fake([SignalFailed::class]);

        $verdict = $this->inspect($this->humanPayload());

        self::assertTrue($verdict->passes());
        self::assertSame(0, $verdict->score);
        Event::assertDispatched(SignalFailed::class, static fn (SignalFailed $e): bool => $e->signal === 'boom'
            && $e->error->getMessage() === 'cache down'
            && $e->profile === 'default');

        $finding = $this->finding($verdict, 'signal_failed');
        self::assertNotNull($finding);
        self::assertSame(0, $finding->weight);
        self::assertFalse($finding->hard);
        self::assertSame('report', $finding->mode);
        self::assertSame(['signal' => 'boom', 'error' => RuntimeException::class], $finding->evidence);
    }

    #[Test]
    public function a_failing_hard_or_deferred_signal_fails_open_too(): void
    {
        FormShield::extendHard('hard_boom', fn () => throw new RuntimeException('x'));
        FormShield::extend('deferred_boom', new class implements Signal
        {
            public function name(): string
            {
                return 'deferred_boom';
            }

            public function fires(Submission $submission, Profile $profile): bool
            {
                throw new RuntimeException('y');
            }
        });

        $verdict = $this->inspect($this->humanPayload());

        self::assertTrue($verdict->passes());
        self::assertCount(2, array_filter($verdict->findings, static fn (Finding $f): bool => $f->signal === 'signal_failed'));
    }

    #[Test]
    public function a_failure_is_reported_to_the_exception_handler(): void
    {
        $reported = [];
        $this->app->instance(ExceptionHandler::class, new class($reported) implements ExceptionHandler
        {
            /** @param list<Throwable> $reported */
            public function __construct(private array &$reported) {}

            public function report(Throwable $e): void
            {
                $this->reported[] = $e;
            }

            public function shouldReport(Throwable $e): bool
            {
                return true;
            }

            public function render($request, Throwable $e): never
            {
                throw $e;
            }

            public function renderForConsole($output, Throwable $e): void {}
        });
        FormShield::extend('boom', fn () => throw new RuntimeException('cache down'));

        $this->inspect($this->humanPayload());

        self::assertCount(1, $reported);
        self::assertSame('cache down', $reported[0]->getMessage());
    }

    #[Test]
    public function no_event_is_dispatched_when_events_are_off(): void
    {
        config()->set('form-shield.events', false);
        FormShield::extend('boom', fn () => throw new RuntimeException('x'));
        Event::fake([SignalFailed::class]);

        $this->inspect($this->humanPayload());

        Event::assertNotDispatched(SignalFailed::class);
    }

    #[Test]
    public function a_disabled_signal_never_runs(): void
    {
        $calls = 0;
        FormShield::extend('counted', function () use (&$calls): bool {
            $calls++;

            return true;
        }, 1);
        config()->set('form-shield.signals.counted', ['enabled' => false]);

        $verdict = $this->inspect($this->humanPayload());

        self::assertSame(0, $calls);
        self::assertNull($this->finding($verdict, 'counted'));
    }

    #[Test]
    public function a_disabled_hard_signal_never_runs(): void
    {
        FormShield::extendHard('blocked', fn (): bool => true);
        config()->set('form-shield.profiles.open', ['signals' => ['blocked' => ['enabled' => false]]]);

        self::assertSame('blocked', $this->inspect($this->humanPayload())->reason);
        self::assertTrue($this->inspect($this->humanPayload(profile: 'open'), 'open')->passes());
    }

    #[Test]
    public function a_report_mode_signal_is_recorded_but_not_scored(): void
    {
        config()->set('form-shield.signals.no_js.mode', 'report');
        config()->set('form-shield.signals.no_js.weight', 9);

        $verdict = $this->inspect($this->humanPayload(['_fs_js' => '']));

        self::assertTrue($verdict->passes());
        self::assertSame(0, $verdict->score);
        self::assertSame([], $verdict->signals);
        $finding = $this->finding($verdict, 'no_js');
        self::assertNotNull($finding);
        self::assertSame('report', $finding->mode);
        self::assertSame(9, $finding->weight);
    }

    #[Test]
    public function a_report_mode_hard_signal_is_recorded_but_does_not_quarantine(): void
    {
        FormShield::extendHard('banned_word', fn (Submission $s): bool => str_contains($s->string('message'), 'viagra'));
        config()->set('form-shield.signals.banned_word.mode', 'report');

        $verdict = $this->inspect($this->humanPayload(['message' => 'cheap viagra']));

        self::assertSame(Action::Allow, $verdict->action);
        $finding = $this->finding($verdict, 'banned_word');
        self::assertNotNull($finding);
        self::assertTrue($finding->hard);
        self::assertSame('report', $finding->mode);
    }

    #[Test]
    public function extend_stores_the_weight_in_the_registry_not_in_config(): void
    {
        FormShield::extend('mentions_crypto', fn (Submission $s): bool => str_contains($s->string('message'), 'crypto'), 3);

        self::assertNull(config('form-shield.weights.mentions_crypto'));
        self::assertNull(config('form-shield.signals.mentions_crypto'));
        self::assertSame(['mentions_crypto' => 3], $this->inspect($this->humanPayload(['message' => 'crypto time']))->signals);
    }

    #[Test]
    public function config_beats_the_weight_given_to_extend(): void
    {
        FormShield::extend('mentions_crypto', fn (Submission $s): bool => str_contains($s->string('message'), 'crypto'), 3);
        config()->set('form-shield.signals.mentions_crypto', ['weight' => 1]);

        self::assertSame(['mentions_crypto' => 1], $this->inspect($this->humanPayload(['message' => 'crypto time']))->signals);

        config()->set('form-shield.profiles.p', ['weights' => ['mentions_crypto' => 2]]);
        self::assertSame(['mentions_crypto' => 2], $this->inspect($this->humanPayload(['message' => 'crypto time'], profile: 'p'), 'p')->signals);
    }

    #[Test]
    public function a_1x_signal_class_is_wrapped_and_scored_with_its_configured_weight(): void
    {
        FormShield::extend('legacy_one', new class implements Signal
        {
            public function name(): string
            {
                return 'legacy_one';
            }

            public function fires(Submission $submission, Profile $profile): bool
            {
                return true;
            }
        }, 1);
        config()->set('form-shield.weights.legacy_one', 2);

        self::assertSame(['legacy_one' => 2], $this->inspect($this->humanPayload())->signals);
    }

    #[Test]
    public function a_v2_signal_returns_its_own_finding_with_evidence(): void
    {
        FormShield::extend('evident', new class implements Evaluates
        {
            public function name(): string
            {
                return 'evident';
            }

            public function evaluate(Submission $submission, Policy $profile): ?Finding
            {
                return new Finding('evident', $profile->weight('evident'), evidence: ['why' => 'because']);
            }
        });
        config()->set('form-shield.signals.evident.weight', 3);

        $finding = $this->finding($this->inspect($this->humanPayload()), 'evident');

        self::assertNotNull($finding);
        self::assertSame(3, $finding->weight);
        self::assertSame(['why' => 'because'], $finding->evidence);
    }

    #[Test]
    public function a_signal_that_cannot_be_built_fails_open(): void
    {
        Event::fake([SignalFailed::class]);
        FormShield::extend('unbuildable', UnbuildableSignal::class, weight: 5);

        $verdict = $this->inspect($this->humanPayload());

        self::assertTrue($verdict->passes());
        self::assertSame('unbuildable', $this->finding($verdict, 'signal_failed')?->evidence['signal']);
        Event::assertDispatched(SignalFailed::class);
    }

    #[Test]
    public function an_exempt_known_sender_keeps_the_findings_already_made(): void
    {
        config()->set('form-shield.exemption.enabled', true);
        \Itxshakil\FormShield\Tests\Fixtures\User::query()->create(['email' => 'jane@example.com']);
        FormShield::extendHard('flaky_hard', static fn (): bool => throw new RuntimeException('down'));
        FormShield::extendHard('watched', static fn (): bool => true);
        FormShield::policy('default')->signal('watched', mode: \Itxshakil\FormShield\Enums\SignalMode::Report);

        $verdict = $this->inspect($this->humanPayload());

        self::assertTrue($verdict->passes());
        self::assertNotNull($this->finding($verdict, 'known_sender'));
        self::assertNotNull($this->finding($verdict, 'signal_failed'));
        self::assertSame(Finding::REPORT, $this->finding($verdict, 'watched')?->mode);
    }
}

final class UnbuildableSignal implements Evaluates
{
    public function __construct()
    {
        throw new RuntimeException('missing dependency');
    }

    public function name(): string
    {
        return 'unbuildable';
    }

    public function evaluate(Submission $submission, Policy $profile): ?Finding
    {
        return null;
    }
}
