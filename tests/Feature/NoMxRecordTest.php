<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Support\Facades\Event;
use Itxshakil\FormShield\Contracts\MxResolver;
use Itxshakil\FormShield\Dns\LookupFailed;
use Itxshakil\FormShield\Dns\NativeMxResolver;
use Itxshakil\FormShield\Events\SignalFailed;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;

/** A domain that can't receive mail, against a resolver that can't say. */
final class NoMxRecordTest extends TestCase
{
    private int $order = 0;

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('form-shield.signals.no_mx', ['enabled' => true, 'weight' => 2, 'mode' => 'enforce', 'options' => ['inline' => true, 'reason' => 'test']]);
    }

    #[Test]
    public function a_failed_lookup_is_neither_scored_nor_remembered(): void
    {
        Event::fake([SignalFailed::class]);
        $this->mx->isDown = true;

        self::assertArrayNotHasKey('no_mx', $this->inspect()->signals);
        Event::assertDispatched(SignalFailed::class, static fn (SignalFailed $event): bool => $event->error instanceof LookupFailed);

        $this->mx->isDown = false;
        $this->inspect();
        self::assertSame(['shop.example', 'shop.example'], $this->mx->lookups, 'The next submission asks again.');
    }

    #[Test]
    public function a_domain_that_exists_is_remembered_for_a_day(): void
    {
        $this->inspect();
        $this->travel(23)->hours();
        $this->inspect();

        self::assertCount(1, $this->mx->lookups);
    }

    #[Test]
    public function a_dead_domain_is_scored_and_asked_again_after_an_hour(): void
    {
        $this->mx->deadDomains = ['shop.example'];

        self::assertArrayHasKey('no_mx', $this->inspect()->signals);
        $this->travel(30)->minutes();
        self::assertArrayHasKey('no_mx', $this->inspect()->signals);
        self::assertCount(1, $this->mx->lookups);

        $this->mx->deadDomains = [];
        $this->travel(31)->minutes();
        self::assertArrayNotHasKey('no_mx', $this->inspect()->signals);
    }

    #[Test]
    public function the_native_resolver_tells_no_records_from_no_answer(): void
    {
        $answers = ['mail.example' => [['type' => 'MX']], 'only-a.example' => [], 'dead.example' => [], 'down.example' => false];
        $resolver = new NativeMxResolver(static fn (string $host, int $type): array|false => $host === 'only-a.example.' && $type === DNS_A ? [['type' => 'A']] : $answers[rtrim($host, '.')]);

        self::assertTrue($resolver->hasMxRecord('mail.example'));
        self::assertTrue($resolver->hasMxRecord('only-a.example'));
        self::assertFalse($resolver->hasMxRecord('dead.example'));

        $this->expectException(LookupFailed::class);
        $resolver->hasMxRecord('down.example');
    }

    #[Test]
    public function the_native_resolver_is_the_default(): void
    {
        $this->app->forgetInstance(MxResolver::class);

        self::assertInstanceOf(NativeMxResolver::class, $this->app->make(MxResolver::class));
    }

    private function inspect(): Verdict
    {
        // A new message each time, so the duplicate check stays out of it.
        return FormShield::inspect(Submission::fromArray($this->humanPayload([
            'email' => 'jane@shop.example',
            'message' => 'Hello there, a quote please for order '.++$this->order,
        ]), '198.51.100.7', 'Mozilla/5.0'));
    }
}
