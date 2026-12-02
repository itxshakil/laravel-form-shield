<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Http\Request;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\Event;
use Itxshakil\FormShield\Events\SubmissionInspected;
use Itxshakil\FormShield\Events\SubmissionQuarantined;
use Itxshakil\FormShield\Events\SubmissionThrottled;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Models\ShieldSubmission;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\SubmissionSnapshot;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Tests\Concerns\CreatesTables;
use Itxshakil\FormShield\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;

final class EventsV2Test extends TestCase
{
    use CreatesTables;

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('form-shield.hash_key', 'test-hash-key');
    }

    private function request(array $extra = [], array $files = []): Request
    {
        return Request::create('/contact', 'POST', [...$this->humanPayload(), ...$extra], files: $files, server: ['REMOTE_ADDR' => '203.0.113.9', 'HTTP_USER_AGENT' => 'Mozilla/5.0']);
    }

    #[Test]
    public function events_serialise_with_an_uploaded_file(): void
    {
        Event::fake();

        FormShield::inspect($this->request(['password' => 'hunter2'], ['cv' => UploadedFile::fake()->create('cv.pdf')]), 'default');

        Event::assertDispatched(SubmissionInspected::class, static fn (SubmissionInspected $e): bool => is_string(serialize($e))
            && ! array_key_exists('password', $e->submission->input)
            && is_string($e->submission->input['cv']));
    }

    #[Test]
    public function the_snapshot_redacts_caps_and_hashes(): void
    {
        $submission = Submission::fromArray(['user' => ['password' => 'x', 'name' => 'Jane'], 'big' => str_repeat('a', 20000), 'form_reference' => '', '_token' => 't'], '203.0.113.9', 'UA');

        $snapshot = SubmissionSnapshot::fromSubmission($submission, FormShield::profile());

        self::assertSame(['user' => ['name' => 'Jane'], 'big' => str_repeat('a', 10000)], $snapshot->input);
        self::assertSame(Hasher::ip('203.0.113.9'), $snapshot->ipHash);
        self::assertSame('UA', $snapshot->userAgent);
        self::assertNull(SubmissionSnapshot::fromSubmission(Submission::fromArray([]), FormShield::profile())->ipHash);
    }

    #[Test]
    public function events_fire_after_the_record_is_saved(): void
    {
        $this->createTables();
        (require __DIR__.'/../../database/migrations/create_form_shield_submissions_table.php.stub')->up();
        config()->set('form-shield.store.auto', true);
        Event::fake();

        FormShield::inspect($this->request(['form_reference' => 'bot', '_fs_js' => '']), 'default');

        Event::assertDispatched(SubmissionInspected::class, static fn (SubmissionInspected $e): bool => $e->record instanceof ShieldSubmission && $e->record->exists);
        Event::assertDispatched(SubmissionQuarantined::class, static fn (SubmissionQuarantined $e): bool => $e->record instanceof ShieldSubmission && $e->record->exists);
    }

    #[Test]
    public function the_record_is_null_when_nothing_was_stored(): void
    {
        Event::fake();

        FormShield::inspect($this->request(), 'default');

        Event::assertDispatched(SubmissionInspected::class, static fn (SubmissionInspected $e): bool => $e->record === null && $e->verdict->passes());
    }

    #[Test]
    public function throttling_fires_submission_throttled(): void
    {
        config()->set('form-shield.rate_limits.per_ip_per_day', 1);
        Event::fake([SubmissionThrottled::class]);

        FormShield::inspect($this->request(), 'default');
        FormShield::inspect($this->request(['message' => 'again please']), 'default');

        Event::assertDispatchedTimes(SubmissionThrottled::class, 1);
        Event::assertDispatched(SubmissionThrottled::class, static fn (SubmissionThrottled $e): bool => $e->profile === 'default'
            && $e->retryAfter > 0
            && $e->ipHash === Hasher::ip('203.0.113.9'));
    }

    #[Test]
    public function the_middleware_throttle_fires_submission_throttled(): void
    {
        config()->set('form-shield.rate_limits.per_ip_per_day', 1);
        Event::fake([SubmissionThrottled::class]);

        FormShield::throttle($this->request(), 'default');
        self::assertNotNull(FormShield::throttle($this->request(), 'default'));

        Event::assertDispatchedTimes(SubmissionThrottled::class, 1);
    }

    #[Test]
    public function events_can_be_turned_off_entirely(): void
    {
        config()->set('form-shield.events', false);
        config()->set('form-shield.rate_limits.per_ip_per_day', 1);
        Event::fake();

        FormShield::inspect($this->request(), 'default');
        FormShield::inspect($this->request(['message' => 'again please']), 'default');

        Event::assertNotDispatched(SubmissionInspected::class);
        Event::assertNotDispatched(SubmissionThrottled::class);
    }

    #[Test]
    public function events_set_to_the_string_false_are_off(): void
    {
        $this->createTables();
        config()->set('form-shield.events', 'false');
        config()->set('form-shield.rate_limits.per_ip_per_day', 1);
        config()->set('form-shield.signals.no_js.mode', 'enforce');
        FormShield::extend('explodes', static fn (): never => throw new RuntimeException('boom'), weight: 1);
        $events = [
            \Itxshakil\FormShield\Events\SignalFailed::class,
            SubmissionInspected::class,
            SubmissionQuarantined::class,
            \Itxshakil\FormShield\Events\SubmissionReviewed::class,
            SubmissionThrottled::class,
        ];
        Event::fake($events);

        FormShield::inspect($this->request(), 'default');
        FormShield::inspect($this->request(['message' => 'again please']), 'default');
        $row = \Itxshakil\FormShield\Tests\Fixtures\Inquiry::createWithVerdict([], \Itxshakil\FormShield\Verdict::flagged('honeypot'));
        $row->markAsHam('admin');

        foreach ($events as $event) {
            Event::assertNotDispatched($event);
        }
    }

    #[Test]
    public function the_fake_does_not_dispatch(): void
    {
        Event::fake();
        FormShield::fake();

        FormShield::inspect($this->request(), 'default');

        Event::assertNotDispatched(SubmissionInspected::class);
    }
}
