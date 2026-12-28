<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Bus;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Itxshakil\FormShield\Actor;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Events\SubmissionReleased;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\HeldActions;
use Itxshakil\FormShield\Models\ShieldSubmission;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Tests\Concerns\CreatesTables;
use Itxshakil\FormShield\Tests\Fixtures\HeldJob;
use Itxshakil\FormShield\Tests\Fixtures\Inquiry;
use Itxshakil\FormShield\Tests\Fixtures\OldLead;
use Itxshakil\FormShield\Tests\Fixtures\ScopedInquiry;
use Itxshakil\FormShield\Tests\Fixtures\TrashableInquiry;
use Itxshakil\FormShield\Tests\Fixtures\User;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use PHPUnit\Framework\Attributes\Test;
use RuntimeException;

final class HeldActionsTest extends TestCase
{
    use CreatesTables;

    /** @var list<string> */
    private static array $ran = [];

    protected function setUp(): void
    {
        parent::setUp();

        self::$ran = [];
        $this->createTables();
        (require __DIR__.'/../../database/migrations/create_form_shield_submissions_table.php.stub')->up();
        HeldActions::flush();
    }

    private function verdict(Action $action): Verdict
    {
        return Verdict::make($action, Actor::unknown(), $action === Action::Allow ? [] : [new Finding('no_js', 4)], 'default');
    }

    #[Test]
    public function a_clean_verdict_runs_the_action_now(): void
    {
        $verdict = $this->verdict(Action::Allow)->unlessSpam(static function (): void {
            self::$ran[] = 'now';
        });

        self::assertSame(['now'], self::$ran);

        $record = Inquiry::createWithVerdict([], $verdict);

        self::assertNull($record->spam_held);
    }

    #[Test]
    public function a_quarantined_action_runs_on_mark_as_ham(): void
    {
        Event::fake([SubmissionReleased::class]);

        $verdict = $this->verdict(Action::Quarantine);
        $verdict = $verdict->unlessSpam(static function (): void {
            self::$ran[] = 'released';
        });
        $record = Inquiry::createWithVerdict(['name' => 'a'], $verdict);

        self::assertSame([], self::$ran);
        self::assertCount(1, $record->fresh()->spam_held);
        self::assertSame('closure', $record->fresh()->spam_held[0]['type']);

        $record->fresh()->markAsHam();

        self::assertSame(['released'], self::$ran);
        self::assertNull($record->fresh()->spam_held);
        Event::assertDispatched(SubmissionReleased::class, static fn (SubmissionReleased $e): bool => $e->actions === 1 && $e->record->is($record));
    }

    #[Test]
    public function a_held_job_is_dispatched_on_release(): void
    {
        Bus::fake();

        $record = Inquiry::createWithVerdict([], $this->verdict(Action::Quarantine)->unlessSpam(new HeldJob('x')));

        self::assertSame('job', $record->fresh()->spam_held[0]['type']);
        Bus::assertNotDispatched(HeldJob::class);

        $record->fresh()->markAsHam();

        Bus::assertDispatched(HeldJob::class, static fn (HeldJob $job): bool => $job->label === 'x');
    }

    #[Test]
    public function release_runs_actions_once(): void
    {
        $record = Inquiry::createWithVerdict([], $this->verdict(Action::Quarantine)->unlessSpam(static function (): void {
            self::$ran[] = 'once';
        }));

        $copy = Inquiry::query()->find($record->getKey());

        $record->fresh()->markAsHam();
        $copy->markAsHam();
        $record->fresh()->markAsHam();

        self::assertSame(['once'], self::$ran);
    }

    #[Test]
    public function a_stale_instance_releases_once_and_disarms_the_row(): void
    {
        $record = Inquiry::createWithVerdict([], $this->verdict(Action::Quarantine));
        $stale = Inquiry::query()->findOrFail($record->getKey());
        self::assertNull($stale->spam_held);

        // The row is armed after this instance was read, so it still holds null.
        Inquiry::query()->findOrFail($record->getKey())->forceFill(['spam_held' => HeldActions::encode([static function (): void {
            self::$ran[] = 'once';
        }])])->save();

        $stale->markAsHam();

        self::assertSame(['once'], self::$ran);
        self::assertNull($record->fresh()->spam_held);

        $stale->markAsHam();

        self::assertSame(['once'], self::$ran);
    }

    #[Test]
    public function mark_as_ham_on_a_trashed_record_releases_once_and_disarms_the_row(): void
    {
        Schema::table('inquiries', static fn ($table) => $table->softDeletes());

        $record = TrashableInquiry::createWithVerdict([], $this->verdict(Action::Quarantine)->unlessSpam(static function (): void {
            self::$ran[] = 'once';
        }));
        $record->delete();

        $trashed = TrashableInquiry::onlyTrashed()->findOrFail($record->getKey());
        $trashed->markAsHam();

        self::assertSame(['once'], self::$ran);
        self::assertNull(Inquiry::query()->findOrFail($record->getKey())->spam_held);

        $trashed->markAsHam();

        self::assertSame(['once'], self::$ran);
    }

    #[Test]
    public function mark_as_ham_on_a_row_hidden_by_a_global_scope_releases_once_and_disarms_the_row(): void
    {
        $record = ScopedInquiry::createWithVerdict([], $this->verdict(Action::Quarantine)->unlessSpam(static function (): void {
            self::$ran[] = 'once';
        }));

        $record->markAsHam();

        self::assertSame(['once'], self::$ran);
        self::assertNull(Inquiry::query()->findOrFail($record->getKey())->spam_held);

        $record->markAsHam();

        self::assertSame(['once'], self::$ran);
    }

    #[Test]
    public function mark_as_spam_discards_held_actions(): void
    {
        $record = Inquiry::createWithVerdict([], $this->verdict(Action::Quarantine)->unlessSpam(static function (): void {
            self::$ran[] = 'never';
        }));

        $record->fresh()->markAsSpam();

        self::assertNull($record->fresh()->spam_held);

        $record->fresh()->markAsHam();

        self::assertSame([], self::$ran);
    }

    #[Test]
    public function a_failing_action_leaves_it_and_the_rest_held_and_reports_the_error(): void
    {
        $reported = [];
        $this->app->make(\Illuminate\Contracts\Debug\ExceptionHandler::class)->reportable(function (RuntimeException $e) use (&$reported): void {
            $reported[] = $e->getMessage();
        });

        $verdict = $this->verdict(Action::Quarantine)
            ->unlessSpam(static function (): void {
                self::$ran[] = 'first';
            })
            ->unlessSpam(static function (): void {
                throw new RuntimeException('boom');
            })
            ->unlessSpam(static function (): void {
                self::$ran[] = 'third';
            });
        $record = Inquiry::createWithVerdict([], $verdict);

        $record->fresh()->markAsHam();

        self::assertSame(['first'], self::$ran);
        self::assertSame(['boom'], $reported);
        self::assertCount(2, $record->fresh()->spam_held);
        self::assertFalse($record->fresh()->is_spam);
    }

    #[Test]
    public function a_released_action_runs_after_the_review_is_committed(): void
    {
        $record = Inquiry::createWithVerdict([], $this->verdict(Action::Quarantine)->unlessSpam(static function (): void {
            self::$ran[] = 'level '.DB::transactionLevel();
        }));

        $record->fresh()->markAsHam();

        self::assertSame(['level 0'], self::$ran);
        self::assertNull($record->fresh()->spam_held);
        self::assertNotNull($record->fresh()->reviewed_at);
    }

    #[Test]
    public function a_tampered_held_entry_is_reported_and_skipped(): void
    {
        $reported = [];
        $this->app->make(\Illuminate\Contracts\Debug\ExceptionHandler::class)->reportable(function (RuntimeException $e) use (&$reported): void {
            $reported[] = $e->getMessage();
        });

        $record = Inquiry::createWithVerdict([], $this->verdict(Action::Quarantine)->unlessSpam(new HeldJob('real')));
        $held = $record->fresh()->spam_held;
        $held[0]['payload'] = serialize(new HeldJob('forged'));
        DB::table('inquiries')->where('id', $record->getKey())->update(['spam_held' => json_encode($held)]);
        Bus::fake();

        $record->fresh()->markAsHam();

        Bus::assertNotDispatched(HeldJob::class);
        self::assertCount(1, $reported);
        self::assertStringContainsString('signature', $reported[0]);
        // Kept, unrun, for someone to look at: never dropped without a trace.
        self::assertCount(1, $record->fresh()->spam_held);
        self::assertSame(serialize(new HeldJob('forged')), $record->fresh()->spam_held[0]['payload']);
    }

    #[Test]
    public function an_unsigned_held_entry_is_reported_and_skipped(): void
    {
        $reported = [];
        $this->app->make(\Illuminate\Contracts\Debug\ExceptionHandler::class)->reportable(function (RuntimeException $e) use (&$reported): void {
            $reported[] = $e->getMessage();
        });

        $record = Inquiry::createWithVerdict([], $this->verdict(Action::Quarantine));
        DB::table('inquiries')->where('id', $record->getKey())->update(['spam_held' => json_encode([['type' => 'job', 'payload' => serialize(new HeldJob('mass-assigned'))]])]);
        Bus::fake();

        $record->fresh()->markAsHam();

        Bus::assertNotDispatched(HeldJob::class);
        self::assertCount(1, $reported);
        self::assertCount(1, $record->fresh()->spam_held);
    }

    #[Test]
    public function a_tampered_entry_stays_held_while_the_good_ones_run(): void
    {
        Bus::fake();
        $record = Inquiry::createWithVerdict([], $this->verdict(Action::Quarantine)->unlessSpam(new HeldJob('first'))->unlessSpam(new HeldJob('second')));
        $held = $record->fresh()->spam_held;
        $held[0]['payload'] = serialize(new HeldJob('forged'));
        DB::table('inquiries')->where('id', $record->getKey())->update(['spam_held' => json_encode($held)]);
        $this->app->make(\Illuminate\Contracts\Debug\ExceptionHandler::class)->reportable(static fn (RuntimeException $e) => false);

        $record->fresh()->markAsHam();

        Bus::assertDispatched(HeldJob::class, static fn (HeldJob $job): bool => $job->label === 'second');
        Bus::assertNotDispatched(HeldJob::class, static fn (HeldJob $job): bool => $job->label !== 'second');
        self::assertCount(1, $record->fresh()->spam_held);
    }

    #[Test]
    public function each_held_entry_is_signed(): void
    {
        $record = Inquiry::createWithVerdict([], $this->verdict(Action::Quarantine)->unlessSpam(new HeldJob)->unlessSpam(static function (): void {}));

        foreach ($record->fresh()->spam_held as $entry) {
            self::assertSame(64, strlen($entry['mac']));
        }
    }

    #[Test]
    public function the_action_can_be_added_after_the_record_is_built(): void
    {
        $verdict = $this->verdict(Action::Quarantine);
        $held = $verdict->unlessSpam(static function (): void {
            self::$ran[] = 'late';
        });

        self::assertSame([], $verdict->heldActions());
        self::assertCount(1, $held->heldActions());

        Inquiry::createWithVerdict([], $held)->fresh()->markAsHam();

        self::assertSame(['late'], self::$ran);
    }

    #[Test]
    public function challenge_rate_limited_and_expired_never_run_or_store_the_action(): void
    {
        foreach ([Action::Challenge, Action::RateLimited, Action::Expired] as $action) {
            $verdict = $this->verdict($action)->unlessSpam(static function (): void {
                self::$ran[] = 'no';
            });

            self::assertSame([], $verdict->heldActions());
        }

        self::assertSame([], self::$ran);
    }

    #[Test]
    public function the_log_record_holds_the_action_too(): void
    {
        $verdict = $this->verdict(Action::Quarantine)->unlessSpam(static function (): void {
            self::$ran[] = 'logged';
        });

        $record = FormShield::record(Submission::fromArray(['email' => 'a@example.com']), $verdict);

        self::assertInstanceOf(ShieldSubmission::class, $record);
        self::assertCount(1, $record->fresh()->spam_held);

        $record->fresh()->markAsHam();

        self::assertSame(['logged'], self::$ran);
    }

    #[Test]
    public function record_on_an_auto_stored_request_keeps_the_held_action(): void
    {
        config()->set('form-shield.store.auto', true);
        $request = Request::create('/contact', 'POST', ['email' => 'jane@example.com', 'message' => 'Hello there, a quote please.'], server: ['REMOTE_ADDR' => '198.51.100.7']);

        $verdict = FormShield::inspect($request)->unlessSpam(static function (): void {
            self::$ran[] = 'released';
        });

        $row = FormShield::record($request, $verdict);

        self::assertSame(Action::Quarantine, $verdict->action);
        self::assertSame(1, ShieldSubmission::query()->count());
        self::assertCount(1, ShieldSubmission::query()->firstOrFail()->spam_held);

        $row->markAsHam();
        self::assertSame(['released'], self::$ran);
    }

    #[Test]
    public function a_held_action_lives_on_the_subject_not_twice(): void
    {
        $request = Request::create('/contact', 'POST', ['email' => 'jane@example.com', 'message' => 'Hello there, a quote please.'], server: ['REMOTE_ADDR' => '198.51.100.7']);
        $verdict = FormShield::inspect($request)->unlessSpam(static function (): void {
            self::$ran[] = 'released';
        });

        $inquiry = Inquiry::createWithVerdict(['name' => 'Jane'], $verdict);
        $row = FormShield::record($request, $verdict, $inquiry);

        self::assertNull($row->fresh()->spam_held);
        self::assertCount(1, $inquiry->fresh()->spam_held);
    }

    #[Test]
    public function without_the_column_the_action_is_dropped_with_one_warning(): void
    {
        Schema::create('old_leads', static function ($table): void {
            $table->id();
            $table->boolean('is_spam')->default(false);
            $table->string('spam_reason')->nullable();
            $table->integer('spam_score')->default(0);
            $table->json('spam_signals')->nullable();
            $table->string('spam_source')->nullable();
            $table->timestamp('reviewed_at')->nullable();
            $table->string('reviewed_by')->nullable();
            $table->timestamps();
        });

        Log::shouldReceive('warning')->once();

        $verdict = $this->verdict(Action::Quarantine)->unlessSpam(static fn () => null);
        OldLead::createWithVerdict([], $verdict);
        OldLead::createWithVerdict([], $verdict);

        self::assertSame(2, OldLead::query()->count());
    }

    #[Test]
    public function doctor_warns_when_held_actions_cannot_be_stored(): void
    {
        config()->set('form-shield.store.auto', true);
        Schema::table('form_shield_submissions', static fn ($table) => $table->dropColumn('spam_held'));

        Artisan::call('form-shield:doctor');
        $output = Artisan::output();

        self::assertStringContainsString('spam_held', $output);
        self::assertStringContainsString('WARN', $output);
    }

    #[Test]
    public function a_subject_that_does_not_hold_the_action_leaves_it_on_the_log_row(): void
    {
        foreach ([false, true] as $auto) {
            self::$ran = [];
            config()->set('form-shield.store.auto', $auto);
            $request = Request::create('/contact', 'POST', ['email' => 'jane@example.com', 'message' => 'Hello there, a quote please.'], server: ['REMOTE_ADDR' => '198.51.100.7']);
            $verdict = FormShield::inspect($request)->unlessSpam(static function (): void {
                self::$ran[] = 'released';
            });

            $user = User::query()->create(['email' => 'customer'.(int) $auto.'@example.com']);
            $row = FormShield::record($request, $verdict, $user);

            self::assertInstanceOf(ShieldSubmission::class, $row);
            self::assertTrue($row->fresh()->subject->is($user));
            self::assertCount(1, $row->fresh()->spam_held ?? [], $auto ? 'store.auto on' : 'store.auto off');

            $row->fresh()->markAsHam();
            self::assertSame(['released'], self::$ran);
        }
    }

    #[Test]
    public function an_action_its_subject_already_ran_is_not_held_again(): void
    {
        $request = Request::create('/contact', 'POST', ['email' => 'jane@example.com', 'message' => 'Hello there, a quote please.'], server: ['REMOTE_ADDR' => '198.51.100.7']);
        $verdict = FormShield::inspect($request)->unlessSpam(static function (): void {
            self::$ran[] = 'released';
        });
        $inquiry = Inquiry::createWithVerdict(['name' => 'Jane'], $verdict)->markAsHam();

        $row = FormShield::record($request, $verdict, $inquiry);

        self::assertNull($row->fresh()->spam_held);
        self::assertSame(['released'], self::$ran);
    }
}
