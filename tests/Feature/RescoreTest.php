<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Closure;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Events\TransactionCommitting;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Queue;
use Illuminate\Support\Facades\Schema;
use Itxshakil\FormShield\Contracts\DeferredSignal;
use Itxshakil\FormShield\Contracts\Recorder;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Events\SubmissionRescored;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Inspector;
use Itxshakil\FormShield\Jobs\RescoreSubmission;
use Itxshakil\FormShield\Models\ShieldSubmission;
use Itxshakil\FormShield\Policy;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Tests\Concerns\CreatesTables;
use Itxshakil\FormShield\Tests\Fixtures\ChildInquiry;
use Itxshakil\FormShield\Tests\Fixtures\Inquiry;
use Itxshakil\FormShield\Tests\Fixtures\ScopedInquiry;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;
use ReflectionMethod;
use RuntimeException;

final class RescoreTest extends TestCase
{
    use CreatesTables;

    protected function setUp(): void
    {
        parent::setUp();

        $this->createTables();
        (require __DIR__.'/../../database/migrations/create_form_shield_submissions_table.php.stub')->up();
    }

    private function submit(array $overrides = []): Submission
    {
        return Submission::fromArray($this->humanPayload($overrides), '198.51.100.7', 'Mozilla/5.0');
    }

    #[Test]
    public function no_mx_runs_after_the_response(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);
        $this->mx->deadDomains = ['nowhere.test'];

        $verdict = FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));

        self::assertSame([], $this->mx->lookups);
        self::assertTrue($verdict->passes());
        Queue::assertPushed(RescoreSubmission::class, 1);
        Queue::assertPushed(RescoreSubmission::class, static fn (RescoreSubmission $job): bool => $job->record instanceof ShieldSubmission
            && $job->policy === 'default'
            && $job->snapshot->input['email'] === 'a@nowhere.test');
    }

    #[Test]
    public function without_a_record_deferred_signals_do_not_run_by_default(): void
    {
        Queue::fake();
        $this->mx->deadDomains = ['nowhere.test'];

        $verdict = FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));

        self::assertSame([], $verdict->signals);
        self::assertSame([], $this->mx->lookups);
        self::assertTrue($verdict->hasDeferredPending());
        Queue::assertNothingPushed();
    }

    #[Test]
    public function a_deferred_signal_opted_inline_runs_before_the_response(): void
    {
        Queue::fake();
        config()->set('form-shield.signals.no_mx.options.inline', true);
        $this->mx->deadDomains = ['nowhere.test'];

        $verdict = FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));

        self::assertSame(['no_mx' => 2], $verdict->signals);
        self::assertFalse($verdict->hasDeferredPending());
        Queue::assertNothingPushed();
    }

    #[Test]
    public function auto_store_with_a_recorder_that_keeps_nothing_runs_no_deferred_signal(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);
        $this->app->instance(Recorder::class, new class implements Recorder
        {
            public function record(Submission $submission, Verdict $verdict, Policy $policy, ?Model $subject = null): ?Model
            {
                return null;
            }

            public function shouldRecord(Verdict $verdict): bool
            {
                return true;
            }
        });
        $this->mx->deadDomains = ['nowhere.test'];

        $verdict = FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));

        self::assertSame([], $this->mx->lookups);
        self::assertSame([], $verdict->signals);
        Queue::assertNothingPushed();
    }

    #[Test]
    public function the_job_carries_a_redacted_snapshot_and_no_raw_address(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);

        FormShield::inspect($this->submit(['email' => 'jane@nowhere.test', 'password' => 'hunter2', 'message' => str_repeat('m', 12000)]));

        Queue::assertPushed(RescoreSubmission::class, static function (RescoreSubmission $job): bool {
            $serialised = serialize($job);

            return ! str_contains($serialised, '198.51.100.7')
                && ! str_contains($serialised, 'hunter2')
                && ! str_contains($serialised, '_fs_started')
                && $job->snapshot->ipHash === Hasher::ip('198.51.100.7')
                && $job->snapshot->userAgent === 'Mozilla/5.0'
                && mb_strlen((string) $job->snapshot->input['message']) === 10000;
        });
    }

    #[Test]
    public function a_custom_deferred_signal_sees_the_message_on_the_rescore(): void
    {
        config()->set('queue.default', 'sync');
        config()->set('form-shield.store.auto', true);
        FormShield::extend('slow_words', new class implements DeferredSignal
        {
            public function name(): string
            {
                return 'slow_words';
            }

            public function fires(Submission $submission, Profile $profile): bool
            {
                return str_contains($profile->message($submission), 'casino') && $submission->userAgent() === 'Mozilla/5.0';
            }
        }, weight: 5);

        FormShield::inspect($this->submit(['message' => 'Hello, about the casino hosting quote please.']));

        $row = ShieldSubmission::query()->firstOrFail();
        self::assertTrue($row->is_spam);
        self::assertArrayHasKey('slow_words', $row->spam_signals);
    }

    #[Test]
    public function a_rescore_never_overwrites_a_reviewer(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);
        config()->set('form-shield.threshold', 2);
        $this->mx->deadDomains = ['nowhere.test'];

        FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));
        $row = ShieldSubmission::query()->firstOrFail();
        $row->markAsHam('reviewer-1');

        Queue::pushedJobs()[RescoreSubmission::class][0]['job']->handle(app(Inspector::class), config(), app('events'), app('cache'));

        $row->refresh();
        self::assertFalse($row->is_spam);
        self::assertSame('reviewer', $row->spam_source->value);
        self::assertSame('reviewer-1', $row->reviewed_by);
        self::assertSame([], $this->mx->lookups);
    }

    #[Test]
    public function a_rescore_run_again_on_its_own_result_changes_nothing(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);
        $this->mx->deadDomains = ['nowhere.test'];

        FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));
        $job = Queue::pushedJobs()[RescoreSubmission::class][0]['job'];
        $row = ShieldSubmission::query()->firstOrFail();

        $job->handle(app(Inspector::class), config(), app('events'), app('cache'));
        $first = $row->fresh()?->only(['is_spam', 'spam_score', 'spam_signals', 'spam_action', 'spam_reason']);
        self::assertSame(['no_mx' => 2], $first['spam_signals'] ?? null);

        // A redelivery after the claim has gone: the result must not stack on itself.
        Cache::flush();
        $job->handle(app(Inspector::class), config(), app('events'), app('cache'));

        self::assertSame($first, $row->fresh()?->only(['is_spam', 'spam_score', 'spam_signals', 'spam_action', 'spam_reason']));
    }

    #[Test]
    public function a_redelivered_rescore_is_a_no_op(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);
        $this->mx->deadDomains = ['nowhere.test'];
        Event::fake([SubmissionRescored::class]);

        FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));
        $job = Queue::pushedJobs()[RescoreSubmission::class][0]['job'];

        $job->handle(app(Inspector::class), config(), app('events'), app('cache'));
        $job->handle(app(Inspector::class), config(), app('events'), app('cache'));

        self::assertSame(['nowhere.test'], $this->mx->lookups);
        Event::assertDispatchedTimes(SubmissionRescored::class, 1);
    }

    #[Test]
    public function a_new_pending_verdict_on_the_same_record_is_rescored(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);
        $this->mx->deadDomains = ['nowhere.test'];
        Event::fake([SubmissionRescored::class]);

        FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));
        $first = Queue::pushedJobs()[RescoreSubmission::class][0]['job'];
        $first->handle(app(Inspector::class), config(), app('events'), app('cache'));

        // The app inspects the same record again, say after an edit.
        $this->travel(1)->seconds();
        $row = ShieldSubmission::query()->firstOrFail();
        $row->applyVerdict(FormShield::inspect($this->submit(['email' => 'b@elsewhere.test'])))->save();
        $second = collect(Queue::pushedJobs()[RescoreSubmission::class])
            ->map(static fn (array $pushed): RescoreSubmission => $pushed['job'])
            ->first(static fn (RescoreSubmission $job): bool => $job->record->is($row) && $job !== $first);
        self::assertInstanceOf(RescoreSubmission::class, $second);

        $second->handle(app(Inspector::class), config(), app('events'), app('cache'));
        $second->handle(app(Inspector::class), config(), app('events'), app('cache'));

        self::assertSame(['nowhere.test', 'elsewhere.test'], $this->mx->lookups);
        Event::assertDispatchedTimes(SubmissionRescored::class, 2);
    }

    #[Test]
    public function a_stale_rescore_that_arrives_after_a_newer_verdict_is_skipped(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);
        $this->mx->deadDomains = ['nowhere.test'];
        Event::fake([SubmissionRescored::class]);

        FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));
        $stale = Queue::pushedJobs()[RescoreSubmission::class][0]['job'];

        // The app inspects the same record again before the first job runs.
        $this->travel(1)->seconds();
        $row = ShieldSubmission::query()->firstOrFail();
        $row->applyVerdict(FormShield::inspect($this->submit(['email' => 'b@elsewhere.test'])))->save();
        $newer = collect(Queue::pushedJobs()[RescoreSubmission::class])
            ->map(static fn (array $pushed): RescoreSubmission => $pushed['job'])
            ->first(static fn (RescoreSubmission $job): bool => $job->record->is($row) && $job !== $stale);
        self::assertInstanceOf(RescoreSubmission::class, $newer);
        self::assertNotSame($stale->pendingHash, $newer->pendingHash);

        $newer->handle(app(Inspector::class), config(), app('events'), app('cache'));
        $after = $row->fresh()?->only(['is_spam', 'spam_score', 'spam_signals', 'spam_action', 'spam_reason']);
        $stale->handle(app(Inspector::class), config(), app('events'), app('cache'));

        self::assertSame(['elsewhere.test'], $this->mx->lookups);
        self::assertSame($after, $row->fresh()?->only(['is_spam', 'spam_score', 'spam_signals', 'spam_action', 'spam_reason']));
        Event::assertDispatchedTimes(SubmissionRescored::class, 1);
    }

    #[Test]
    public function a_rescore_is_skipped_once_a_verdict_with_nothing_pending_replaced_it(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);
        $this->mx->deadDomains = ['nowhere.test'];

        FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));
        $stale = Queue::pushedJobs()[RescoreSubmission::class][0]['job'];
        $row = ShieldSubmission::query()->firstOrFail();
        $row->applyVerdict(Verdict::clean())->save();

        $stale->handle(app(Inspector::class), config(), app('events'), app('cache'));

        self::assertSame([], $this->mx->lookups);
        self::assertSame([], $row->fresh()?->spam_signals);
    }

    #[Test]
    public function a_rescore_overtaken_during_its_lookup_leaves_the_newer_verdict_to_its_own_job(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);
        $this->mx->deadDomains = ['nowhere.test', 'elsewhere.test'];
        Event::fake([SubmissionRescored::class]);

        FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));
        $stale = Queue::pushedJobs()[RescoreSubmission::class][0]['job'];
        $row = ShieldSubmission::query()->firstOrFail();
        $columns = ['is_spam', 'spam_score', 'spam_signals', 'spam_action', 'spam_reason'];
        $saved = null;

        // A newer verdict is saved on the record while the first job waits on DNS.
        $this->mx->onLookup = function () use ($row, $columns, &$saved): void {
            $this->travel(1)->seconds();
            $fresh = $row->fresh();
            $fresh?->applyVerdict(FormShield::inspect($this->submit(['email' => 'b@elsewhere.test'])))->save();
            $saved = $fresh?->fresh()?->only($columns);
        };

        $stale->handle(app(Inspector::class), config(), app('events'), app('cache'));

        self::assertSame($saved, $row->fresh()?->only($columns));
        Event::assertNotDispatched(SubmissionRescored::class);

        $newer = collect(Queue::pushedJobs()[RescoreSubmission::class])
            ->map(static fn (array $pushed): RescoreSubmission => $pushed['job'])
            ->first(static fn (RescoreSubmission $job): bool => $job->record->is($row) && $job !== $stale);
        self::assertInstanceOf(RescoreSubmission::class, $newer);

        $newer->handle(app(Inspector::class), config(), app('events'), app('cache'));

        self::assertSame(['nowhere.test', 'elsewhere.test'], $this->mx->lookups);
        self::assertSame(['no_mx' => 2], $row->fresh()?->spam_signals);
        Event::assertDispatchedTimes(SubmissionRescored::class, 1);
    }

    #[Test]
    public function a_review_made_during_the_lookup_stands(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);
        config()->set('form-shield.threshold', 2);
        $this->mx->deadDomains = ['nowhere.test'];
        Event::fake([SubmissionRescored::class]);

        FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));
        $job = Queue::pushedJobs()[RescoreSubmission::class][0]['job'];
        $this->mx->onLookup = static function (): void {
            ShieldSubmission::query()->firstOrFail()->markAsHam('reviewer-1');
        };

        $job->handle(app(Inspector::class), config(), app('events'), app('cache'));

        $row = ShieldSubmission::query()->firstOrFail();
        self::assertSame(['nowhere.test'], $this->mx->lookups);
        self::assertFalse($row->is_spam);
        self::assertSame('reviewer', $row->spam_source->value);
        self::assertSame('reviewer-1', $row->reviewed_by);
        Event::assertNotDispatched(SubmissionRescored::class);
    }

    #[Test]
    public function a_verdict_changed_during_the_lookup_is_kept_even_before_its_note_lands(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);
        $this->mx->deadDomains = ['nowhere.test'];

        FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));
        $job = Queue::pushedJobs()[RescoreSubmission::class][0]['job'];
        $this->mx->onLookup = static function (): void {
            DB::table('form_shield_submissions')->update(['spam_score' => 1, 'spam_signals' => json_encode(['other' => 1])]);
        };

        $job->handle(app(Inspector::class), config(), app('events'), app('cache'));

        $row = ShieldSubmission::query()->firstOrFail();
        self::assertSame(1, $row->spam_score);
        self::assertSame(['other' => 1], $row->spam_signals);
    }

    #[Test]
    public function a_rescore_that_fails_before_saving_can_run_again(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);
        $this->mx->deadDomains = ['nowhere.test'];

        FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));
        $job = Queue::pushedJobs()[RescoreSubmission::class][0]['job'];

        ShieldSubmission::saving(static fn (): bool => throw new RuntimeException('database went away'));

        try {
            $job->handle(app(Inspector::class), config(), app('events'), app('cache'));
            self::fail('The save should have thrown.');
        } catch (RuntimeException) {
        }

        ShieldSubmission::flushEventListeners();
        $job->handle(app(Inspector::class), config(), app('events'), app('cache'));

        self::assertSame(['no_mx' => 2], ShieldSubmission::query()->firstOrFail()->spam_signals);
    }

    #[Test]
    public function a_rescore_whose_commit_fails_after_noting_restores_the_note_and_the_row(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);
        $this->mx->deadDomains = ['nowhere.test'];

        FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));
        $job = Queue::pushedJobs()[RescoreSubmission::class][0]['job'];
        $row = ShieldSubmission::query()->firstOrFail();
        $before = $row->getAttributes();
        $key = Closure::bind(static fn (Model $record): string => self::currentKey($record), null, RescoreSubmission::class)($row);
        self::assertSame($job->pendingHash, Cache::get($key));

        // The database rolls the transaction back and the commit throws, once
        // the job has noted its result.
        $noted = null;
        Event::listen(TransactionCommitting::class, static function (TransactionCommitting $event) use ($key, &$noted): void {
            $noted = Cache::get($key);
            $event->connection->getPdo()->rollBack();

            throw new RuntimeException('commit failed');
        });

        try {
            $job->handle(app(Inspector::class), config(), app('events'), app('cache'));
            self::fail('The commit should have thrown.');
        } catch (RuntimeException $e) {
            self::assertSame('commit failed', $e->getMessage());
        }

        self::assertSame('none', $noted);
        self::assertSame($job->pendingHash, Cache::get($key));
        self::assertEquals($before, $row->fresh()?->getAttributes());

        Event::forget(TransactionCommitting::class);
        $job->handle(app(Inspector::class), config(), app('events'), app('cache'));

        self::assertSame(['no_mx' => 2], $row->fresh()?->spam_signals);
    }

    #[Test]
    public function a_rescore_in_the_challenge_band_keeps_the_stored_action(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);
        FormShield::policy('banded')->challengeAbove(2)->quarantineAbove(5);
        $this->mx->deadDomains = ['nowhere.test'];

        $verdict = FormShield::inspect(Submission::fromArray($this->humanPayload(['email' => 'a@nowhere.test'], profile: 'banded'), '198.51.100.7', 'Mozilla/5.0'), 'banded');
        self::assertSame(Action::Allow, $verdict->action);
        Queue::pushedJobs()[RescoreSubmission::class][0]['job']->handle(app(Inspector::class), config(), app('events'), app('cache'));

        // The visitor has gone: nobody is left to solve a challenge.
        $row = ShieldSubmission::query()->firstOrFail();
        self::assertSame('allow', $row->spam_action);
        self::assertFalse($row->is_spam);
        self::assertSame(['no_mx' => 2, 'would_challenge' => 0], $row->spam_signals);
    }

    #[Test]
    public function the_rescore_is_queued_only_once_the_record_is_committed(): void
    {
        config()->set('queue.default', 'sync');
        config()->set('form-shield.store.auto', true);

        DB::transaction(function (): void {
            FormShield::inspect($this->submit());
            self::assertSame([], $this->mx->lookups);
        });
        self::assertSame(['example.com'], $this->mx->lookups);

        try {
            DB::transaction(function (): void {
                FormShield::inspect($this->submit(['email' => 'john@example.org']));

                throw new RuntimeException('rolled back');
            });
        } catch (RuntimeException) {
        }

        self::assertSame(['example.com'], $this->mx->lookups);
    }

    #[Test]
    public function the_rescore_uses_the_policy_it_was_queued_for(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);
        FormShield::policy('strict')->threshold(2);
        $this->mx->deadDomains = ['nowhere.test'];

        FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));
        $row = ShieldSubmission::query()->firstOrFail();
        $row->forceFill(['spam_profile' => 'default'])->save();
        $job = Queue::pushedJobs()[RescoreSubmission::class][0]['job'];

        (new RescoreSubmission($row, 'strict', $job->snapshot))->handle(app(Inspector::class), config(), app('events'), app('cache'));

        $row->refresh();
        self::assertTrue($row->is_spam);
        self::assertSame('strict', $row->spam_profile);
    }

    #[Test]
    public function nothing_is_queued_when_the_verdict_is_already_decided(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);

        FormShield::inspect($this->submit(['form_reference' => 'bot', '_fs_js' => '']));

        Queue::assertNothingPushed();
    }

    #[Test]
    public function a_rescore_can_quarantine_a_clean_record(): void
    {
        config()->set('queue.default', 'sync');
        config()->set('form-shield.store.auto', true);
        config()->set('form-shield.threshold', 2);
        $this->mx->deadDomains = ['nowhere.test'];
        Event::fake([SubmissionRescored::class]);

        $verdict = FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));

        self::assertTrue($verdict->passes());
        $row = ShieldSubmission::query()->firstOrFail();
        self::assertTrue($row->is_spam);
        self::assertSame('quarantine', $row->spam_action);
        self::assertSame(['no_mx' => 2], $row->spam_signals);
        self::assertSame('score', $row->spam_reason);

        Event::assertDispatched(SubmissionRescored::class, static fn (SubmissionRescored $e): bool => $e->record->is($row)
            && $e->before->action === Action::Allow
            && $e->after->action === Action::Quarantine
            && $e->after->signals === ['no_mx' => 2]);
    }

    #[Test]
    public function a_rescore_that_finds_nothing_leaves_the_record_clean(): void
    {
        config()->set('queue.default', 'sync');
        config()->set('form-shield.store.auto', true);

        FormShield::inspect($this->submit());

        $row = ShieldSubmission::query()->firstOrFail();
        self::assertFalse($row->is_spam);
        self::assertSame(['example.com'], $this->mx->lookups);
    }

    #[Test]
    public function the_rescore_event_respects_the_events_switch(): void
    {
        config()->set('queue.default', 'sync');
        config()->set('form-shield.store.auto', true);
        config()->set('form-shield.events', false);
        Event::fake([SubmissionRescored::class]);

        FormShield::inspect($this->submit());

        Event::assertNotDispatched(SubmissionRescored::class);
    }

    #[Test]
    public function an_explicit_record_dispatches_the_rescore(): void
    {
        Queue::fake();
        $verdict = FormShield::inspect($this->submit(['email' => 'a@nowhere.test']));
        Queue::assertNothingPushed();

        $other = FormShield::record($this->submit(['email' => 'a@nowhere.test']), $verdict);
        Queue::assertPushed(RescoreSubmission::class, 1);

        config()->set('form-shield.store.auto', true);
        $verdict = FormShield::inspect($this->submit(['email' => 'a@nowhere.test', 'name' => 'John Roe']));
        Queue::assertPushed(RescoreSubmission::class, 2);

        $other = FormShield::record($this->submit(), $verdict);
        Queue::assertPushed(RescoreSubmission::class, 3);
        self::assertInstanceOf(ShieldSubmission::class, $other);
    }

    #[Test]
    public function create_with_verdict_dispatches_the_rescore_for_the_app_model(): void
    {
        Queue::fake();
        config()->set('form-shield.store.auto', true);

        $verdict = FormShield::inspect($this->submit());
        $inquiry = Inquiry::createWithVerdict(['email' => 'jane@example.com'], $verdict);

        Queue::assertPushed(RescoreSubmission::class, static fn (RescoreSubmission $job): bool => $job->record instanceof Inquiry && $job->record->is($inquiry));

        $inquiry->save();
        Queue::assertPushed(RescoreSubmission::class, 2);
    }

    #[Test]
    public function a_rescore_saves_on_an_app_model_whose_global_scope_hides_the_row(): void
    {
        Queue::fake();
        $this->mx->deadDomains = ['nowhere.test'];

        $inquiry = ScopedInquiry::createWithVerdict(['email' => 'a@nowhere.test'], FormShield::inspect($this->submit(['email' => 'a@nowhere.test'])));
        $job = collect(Queue::pushedJobs()[RescoreSubmission::class])
            ->map(static fn (array $pushed): RescoreSubmission => $pushed['job'])
            ->first(static fn (RescoreSubmission $job): bool => $job->record instanceof ScopedInquiry);
        self::assertInstanceOf(RescoreSubmission::class, $job);

        $job->handle(app(Inspector::class), config(), app('events'), app('cache'));

        self::assertSame(['no_mx' => 2], ScopedInquiry::query()->withoutGlobalScopes()->findOrFail($inquiry->getKey())->spam_signals);
    }

    #[Test]
    public function a_rescore_saves_on_a_model_that_inherits_the_trait(): void
    {
        Queue::fake();
        $this->mx->deadDomains = ['nowhere.test'];

        $inquiry = ChildInquiry::createWithVerdict(['email' => 'a@nowhere.test'], FormShield::inspect($this->submit(['email' => 'a@nowhere.test'])));
        $job = collect(Queue::pushedJobs()[RescoreSubmission::class])
            ->map(static fn (array $pushed): RescoreSubmission => $pushed['job'])
            ->first(static fn (RescoreSubmission $job): bool => $job->record instanceof ChildInquiry);
        self::assertInstanceOf(RescoreSubmission::class, $job);

        $job->handle(app(Inspector::class), config(), app('events'), app('cache'));

        self::assertSame(['no_mx' => 2], ChildInquiry::query()->findOrFail($inquiry->getKey())->spam_signals);
    }

    #[Test]
    public function applying_a_rescored_verdict_is_not_part_of_the_model_api(): void
    {
        self::assertFalse((new ReflectionMethod(Inquiry::class, 'applyRescoredVerdict'))->isPublic());
    }

    #[Test]
    public function foreign_script_is_off_by_default(): void
    {
        $config = require __DIR__.'/../../config/form-shield.php';

        self::assertFalse($config['signals']['foreign_script']['enabled']);
        self::assertSame([], $config['signals']['foreign_script']['options']['scripts']);

        $verdict = FormShield::inspect($this->submit(['message' => 'Привет, купите наши услуги продвижения сайта прямо сейчас']));

        self::assertArrayNotHasKey('foreign_script', $verdict->signals);
    }

    #[Test]
    public function a_published_allowed_scripts_still_turns_foreign_script_on(): void
    {
        config()->set('form-shield.allowed_scripts', ['Latin']);

        $verdict = FormShield::inspect($this->submit(['message' => 'Привет, купите наши услуги продвижения сайта прямо сейчас']));

        self::assertArrayHasKey('foreign_script', $verdict->signals);
    }

    #[Test]
    public function the_queued_job_does_not_hold_the_message_in_clear_text(): void
    {
        Schema::create('jobs', static function (Blueprint $table): void {
            $table->id();
            $table->string('queue')->index();
            $table->longText('payload');
            $table->unsignedTinyInteger('attempts');
            $table->unsignedInteger('reserved_at')->nullable();
            $table->unsignedInteger('available_at');
            $table->unsignedInteger('created_at');
        });
        config()->set('queue.default', 'database');
        config()->set('queue.connections.database', ['driver' => 'database', 'table' => 'jobs', 'queue' => 'default', 'retry_after' => 90]);
        $this->mx->deadDomains = ['dead.example'];

        $verdict = FormShield::inspect($this->submit(['email' => 'jane@dead.example', 'message' => 'A private question.']));
        $record = Inquiry::createWithVerdict(['name' => 'Jane'], $verdict);

        $payload = DB::table('jobs')->value('payload');
        self::assertIsString($payload);
        self::assertStringNotContainsString('A private question.', $payload);
        self::assertStringNotContainsString('jane@dead.example', $payload);

        Artisan::call('queue:work', ['connection' => 'database', '--once' => true]);

        self::assertArrayHasKey('no_mx', $record->fresh()->spam_signals ?? [], 'The worker still reads and runs it.');
    }
}
