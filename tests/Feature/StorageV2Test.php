<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Http\Request;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use InvalidArgumentException;
use Itxshakil\FormShield\Actor;
use Itxshakil\FormShield\Concerns\HasSpamVerdict;
use Itxshakil\FormShield\Contracts\Recorder;
use Itxshakil\FormShield\Contracts\ReviewsSpam;
use Itxshakil\FormShield\Database\ColumnProbe;
use Itxshakil\FormShield\Enums\Action;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Finding;
use Itxshakil\FormShield\Models\ShieldSubmission;
use Itxshakil\FormShield\Storage\SubmissionRecorder;
use Itxshakil\FormShield\Support\Hasher;
use Itxshakil\FormShield\Tests\Concerns\CreatesTables;
use Itxshakil\FormShield\Tests\Fixtures\Inquiry;
use Itxshakil\FormShield\Tests\Fixtures\OldLead;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use LogicException;
use PHPUnit\Framework\Attributes\Test;

final class StorageV2Test extends TestCase
{
    use CreatesTables;

    protected function setUp(): void
    {
        parent::setUp();

        config()->set('form-shield.hash_key', 'test-hash-key');
        config()->set('form-shield.profiles.contact', []);

        $this->createTables();
        (require __DIR__.'/../../database/migrations/create_form_shield_submissions_table.php.stub')->up();
    }

    private function request(): Request
    {
        return Request::create('/contact', 'POST', $this->humanPayload(profile: 'contact'), server: ['REMOTE_ADDR' => '203.0.113.9']);
    }

    private function legacyLogTable(string $name = 'form_shield_submissions'): void
    {
        Schema::dropIfExists($name);
        Schema::create($name, static function (Blueprint $table): void {
            $table->id();
            $table->string('profile', 64)->index();
            $table->string('email')->nullable()->index();
            $table->longText('payload')->nullable();
            $table->string('ip', 45)->nullable();
            $table->string('user_agent', 512)->nullable();
            $table->nullableMorphs('subject');
            $table->boolean('is_spam')->default(false)->index();
            $table->string('spam_reason', 64)->nullable();
            $table->unsignedSmallInteger('spam_score')->default(0);
            $table->json('spam_signals')->nullable();
            $table->string('spam_source', 16)->default('detector');
            $table->timestamp('reviewed_at')->nullable();
            $table->string('reviewed_by')->nullable();
            $table->timestamps();
        });
    }

    #[Test]
    public function the_log_stores_hashes_not_raw_identifiers(): void
    {
        $request = $this->request();
        $record = FormShield::record($request, FormShield::inspect($request, 'contact'))->fresh();

        self::assertNotNull($record);
        self::assertNull($record->ip);
        self::assertNull($record->email);
        self::assertSame(Hasher::ip('203.0.113.9'), $record->ip_hash);
        self::assertSame(Hasher::network('203.0.113.9', FormShield::policy('contact')), $record->network_hash);
        self::assertSame(Hasher::email('jane@example.com'), $record->email_hash);
        self::assertSame('allow', $record->spam_action);
        self::assertSame('contact', $record->spam_profile);
        self::assertSame('human', $record->spam_actor);
        self::assertStringNotContainsString('203.0.113.9', (string) json_encode($record->getAttributes()));
    }

    #[Test]
    public function raw_identifiers_are_opt_in(): void
    {
        config()->set('form-shield.store.raw_identifiers', true);

        $request = $this->request();
        $record = FormShield::record($request, FormShield::inspect($request, 'contact'))->fresh();

        self::assertSame('203.0.113.9', $record?->ip);
        self::assertSame('jane@example.com', $record?->email);
        self::assertSame(Hasher::ip('203.0.113.9'), $record?->ip_hash);
    }

    #[Test]
    public function the_recorder_is_a_bound_contract(): void
    {
        self::assertInstanceOf(SubmissionRecorder::class, app(Recorder::class));
    }

    #[Test]
    public function an_unmigrated_log_table_keeps_saving(): void
    {
        $this->legacyLogTable();
        ColumnProbe::flush();
        config()->set('form-shield.store.raw_identifiers', true);

        $request = $this->request();
        $record = FormShield::record($request, FormShield::inspect($request, 'contact'))->fresh();

        self::assertSame('203.0.113.9', $record?->ip);
        self::assertFalse(Schema::hasColumn('form_shield_submissions', 'ip_hash'));
    }

    #[Test]
    public function from_record_rebuilds_the_verdict(): void
    {
        $verdict = Verdict::make(
            Action::Quarantine,
            Actor::agent('gptbot'),
            [new Finding('honeypot', 0, true), new Finding('no_js', 2), new Finding('duplicate', 3)],
            'contact',
            campaign: 'c-42',
        );

        $row = Inquiry::createWithVerdict([], $verdict)->fresh();
        self::assertNotNull($row);
        $rebuilt = Verdict::fromRecord($row);

        self::assertSame(Action::Quarantine, $rebuilt->action);
        self::assertSame('agent:gptbot', (string) $rebuilt->actor);
        self::assertSame('contact', $rebuilt->profile);
        self::assertSame('c-42', $rebuilt->campaign);
        self::assertSame(['no_js' => 2, 'duplicate' => 3], $rebuilt->signals);
        self::assertSame('honeypot', $rebuilt->reason);
        self::assertSame(5, $rebuilt->score);
        self::assertSame(1.0, $rebuilt->confidence);
    }

    #[Test]
    public function reasons_list_the_enforced_findings_in_stored_order_and_round_trip(): void
    {
        $verdict = Verdict::make(
            Action::Quarantine,
            Actor::human(),
            [
                new Finding('honeypot', 0, true),
                new Finding('no_js', 2),
                new Finding('busy_network', 2, mode: Finding::REPORT),
                new Finding('duplicate', 3),
                new Finding(Finding::WOULD_BAN, 0, mode: Finding::REPORT),
            ],
            'contact',
        );

        self::assertSame(['honeypot', 'no_js', 'duplicate'], $verdict->reasons());

        $row = Inquiry::createWithVerdict([], $verdict)->fresh();
        self::assertNotNull($row);

        self::assertSame($verdict->reasons(), Verdict::fromRecord($row)->reasons());
        self::assertSame(['no_js'], Verdict::make(Action::Allow, Actor::human(), [new Finding('no_js', 2)], 'contact')->reasons());
        self::assertSame([], Verdict::make(Action::Allow, Actor::human(), [], 'contact')->reasons());
    }

    #[Test]
    public function weight_zero_labels_are_not_reasons(): void
    {
        $verdict = Verdict::make(Action::Allow, Actor::human(), [
            new Finding('injection_like', 0),
            new Finding('no_js', 2),
            new Finding(Finding::UNBOUND_TOKEN, 0),
            new Finding('known_sender', 0),
        ], 'contact');

        self::assertSame(['no_js'], $verdict->reasons());
        self::assertSame(['no_js'], Verdict::fromRecord(Inquiry::createWithVerdict([], $verdict)->fresh() ?? throw new LogicException)->reasons());
    }

    #[Test]
    public function from_record_derives_the_action_for_rows_without_one(): void
    {
        $row = new Inquiry;
        $row->forceFill(['is_spam' => true, 'spam_reason' => 'score', 'spam_signals' => ['no_js' => 4]]);
        $rebuilt = Verdict::fromRecord($row);

        self::assertSame(Action::Quarantine, $rebuilt->action);
        self::assertSame('score', $rebuilt->reason);
        self::assertSame('unknown', (string) $rebuilt->actor);

        $row->forceFill(['is_spam' => false, 'spam_reason' => null, 'spam_signals' => []]);
        self::assertSame(Action::Allow, Verdict::fromRecord($row)->action);
    }

    #[Test]
    public function report_profile_filters_rows(): void
    {
        Inquiry::createWithVerdict([], Verdict::make(Action::Quarantine, Actor::unknown(), [new Finding('no_js', 4)], 'contact'));
        Inquiry::createWithVerdict([], Verdict::make(Action::Allow, Actor::unknown(), [], 'signup'));
        Inquiry::createWithVerdict([], Verdict::make(Action::Allow, Actor::unknown(), [], 'signup'));

        Artisan::call('form-shield:report', ['model' => Inquiry::class, '--profile' => 'contact', '--json' => true]);
        $contact = json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR);

        Artisan::call('form-shield:report', ['model' => Inquiry::class, '--json' => true]);
        $all = json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR);

        self::assertSame(1, $contact['submissions']);
        self::assertSame(3, $all['submissions']);
    }

    #[Test]
    public function report_profile_notes_when_the_table_has_no_profile_column(): void
    {
        Schema::create('legacy_leads', static function (Blueprint $table): void {
            $table->id();
            $table->boolean('is_spam')->default(false);
            $table->string('spam_reason', 64)->nullable();
            $table->unsignedSmallInteger('spam_score')->default(0);
            $table->json('spam_signals')->nullable();
            $table->string('spam_source', 16)->default('detector');
            $table->timestamp('reviewed_at')->nullable();
            $table->timestamps();
        });

        $model = new class extends Model
        {
            use HasSpamVerdict;

            protected $table = 'legacy_leads';
        };
        $model::createWithVerdict([], Verdict::clean());

        $this->artisan('form-shield:report', ['model' => $model::class, '--profile' => 'contact'])
            ->expectsOutputToContain('has no spam_profile column')
            ->assertSuccessful();
    }

    #[Test]
    public function a_negative_score_saves(): void
    {
        $verdict = Verdict::make(Action::Allow, Actor::human(), [new Finding('known_sender', -3)], 'default');

        $row = Inquiry::createWithVerdict([], $verdict)->fresh();

        self::assertSame(-3, $row?->spam_score);
    }

    #[Test]
    public function the_upgrade_migration_adds_v2_columns_and_keeps_rows(): void
    {
        $this->legacyLogTable();
        DB::table('form_shield_submissions')->insert([
            'profile' => 'contact', 'email' => 'old@example.com', 'ip' => '198.51.100.1',
            'is_spam' => true, 'spam_reason' => 'score', 'spam_score' => 5,
            'created_at' => Carbon::now(), 'updated_at' => Carbon::now(),
        ]);

        $migration = require __DIR__.'/../../database/migrations/upgrade_form_shield_to_v2.php.stub';
        $migration->up();
        $migration->up();

        foreach (['ip_hash', 'network_hash', 'email_hash', 'spam_action', 'spam_actor', 'spam_profile', 'spam_campaign', 'spam_held'] as $column) {
            self::assertTrue(Schema::hasColumn('form_shield_submissions', $column), $column);
        }

        self::assertTrue(Schema::hasIndex('form_shield_submissions', ['network_hash']));
        self::assertTrue(Schema::hasIndex('form_shield_submissions', ['email_hash']));
        self::assertTrue(Schema::hasIndex('form_shield_submissions', ['spam_profile']));
        self::assertTrue(Schema::hasIndex('form_shield_submissions', ['spam_campaign']));
        self::assertTrue(Schema::hasIndex('form_shield_submissions', ['created_at']));

        $row = DB::table('form_shield_submissions')->first();
        self::assertSame('old@example.com', $row->email);
        self::assertSame(5, (int) $row->spam_score);

        DB::table('form_shield_submissions')->insert([
            'profile' => 'contact', 'spam_score' => -2, 'spam_reason' => str_repeat('x', 100),
            'created_at' => Carbon::now(), 'updated_at' => Carbon::now(),
        ]);
        self::assertSame(2, DB::table('form_shield_submissions')->count());
    }

    #[Test]
    public function upgraded_rows_keep_their_1x_outcome_and_profile(): void
    {
        $this->legacyLogTable();
        DB::table('form_shield_submissions')->insert([
            ['profile' => 'contact', 'is_spam' => true, 'spam_reason' => 'score', 'spam_score' => 5, 'created_at' => Carbon::now(), 'updated_at' => Carbon::now()],
            ['profile' => 'signup', 'is_spam' => false, 'spam_reason' => null, 'spam_score' => 0, 'created_at' => Carbon::now(), 'updated_at' => Carbon::now()],
        ]);

        (require __DIR__.'/../../database/migrations/upgrade_form_shield_to_v2.php.stub')->up();
        ColumnProbe::flush();

        $spam = ShieldSubmission::query()->where('profile', 'contact')->firstOrFail();
        $clean = ShieldSubmission::query()->where('profile', 'signup')->firstOrFail();

        self::assertSame(Action::Quarantine, Verdict::fromRecord($spam)->action);
        self::assertSame(Action::Allow, Verdict::fromRecord($clean)->action);
        self::assertSame('contact', $spam->spam_profile);
        self::assertSame('signup', $clean->spam_profile);
    }

    #[Test]
    public function the_upgrade_macro_checks_the_table_on_its_own_connection(): void
    {
        config()->set('database.connections.second', ['driver' => 'sqlite', 'database' => ':memory:', 'prefix' => '']);
        Schema::connection('second')->create('leads', static function (Blueprint $table): void {
            $table->id();
            $table->spamColumns();
        });

        Schema::connection('second')->table('leads', static fn (Blueprint $table) => $table->upgradeSpamColumns());

        self::assertTrue(Schema::connection('second')->hasColumn('leads', 'spam_held'));
    }

    #[Test]
    public function the_drop_macro_works_on_a_table_without_the_v2_columns(): void
    {
        Schema::create('old_table', static function (Blueprint $table): void {
            $table->id();
            $table->boolean('is_spam')->default(false)->index();
            $table->string('spam_reason', 64)->nullable();
            $table->unsignedSmallInteger('spam_score')->default(0);
            $table->json('spam_signals')->nullable();
            $table->string('spam_source', 16)->default('detector');
            $table->timestamp('reviewed_at')->nullable();
            $table->string('reviewed_by')->nullable();
        });

        Schema::table('old_table', static fn (Blueprint $table) => $table->dropSpamColumns());

        self::assertFalse(Schema::hasColumn('old_table', 'is_spam'));
        self::assertTrue(Schema::hasColumn('old_table', 'id'));
    }

    #[Test]
    public function the_upgraded_table_records_v2_columns(): void
    {
        $this->legacyLogTable();
        (require __DIR__.'/../../database/migrations/upgrade_form_shield_to_v2.php.stub')->up();
        ColumnProbe::flush();

        $request = $this->request();
        $record = FormShield::record($request, FormShield::inspect($request, 'contact'))->fresh();

        self::assertSame('contact', $record?->spam_profile);
        self::assertSame(Hasher::email('jane@example.com'), $record?->email_hash);
    }

    #[Test]
    public function hashes_do_not_change_when_app_key_rotates(): void
    {
        $before = [Hasher::ip('203.0.113.9'), Hasher::email('jane@example.com')];

        config()->set('app.key', 'base64:'.base64_encode(str_repeat('z', 32)));

        self::assertSame($before, [Hasher::ip('203.0.113.9'), Hasher::email('jane@example.com')]);
    }

    #[Test]
    public function the_columns_command_upgrades_an_existing_app_table(): void
    {
        $directory = sys_get_temp_dir().'/form-shield-'.bin2hex(random_bytes(4));
        $this->app->useDatabasePath($directory);

        Schema::create('leads', static function (Blueprint $table): void {
            $table->id();
            $table->boolean('is_spam')->default(false)->index();
            $table->string('spam_reason', 64)->nullable();
            $table->unsignedSmallInteger('spam_score')->default(0);
            $table->json('spam_signals')->nullable();
            $table->string('spam_source', 16)->default('detector');
            $table->timestamp('reviewed_at')->nullable();
            $table->string('reviewed_by')->nullable();
            $table->timestamps();
        });

        $this->artisan('form-shield:columns', ['table' => 'leads', '--upgrade' => true, '--no-interaction' => true])->assertSuccessful();

        $files = glob($directory.'/migrations/*_add_spam_v2_columns_to_leads_table.php') ?: [];
        self::assertCount(1, $files);

        $migration = require $files[0];
        $migration->up();
        $migration->up();

        self::assertTrue(Schema::hasColumns('leads', ['spam_action', 'spam_actor', 'spam_profile', 'spam_campaign', 'spam_held']));
        self::assertTrue(Schema::hasIndex('leads', ['spam_profile']));

        $this->artisan('form-shield:columns', ['table' => 'leads', '--upgrade' => true, '--no-interaction' => true])
            ->expectsOutputToContain('already has')
            ->assertFailed();

        (new Filesystem)->deleteDirectory($directory);
    }

    #[Test]
    public function the_installer_generates_a_hash_key_only_when_missing(): void
    {
        $directory = sys_get_temp_dir().'/form-shield-env-'.bin2hex(random_bytes(4));
        mkdir($directory);
        file_put_contents($directory.'/.env', "APP_NAME=Test\n");
        $this->app->useEnvironmentPath($directory);
        $this->app->useDatabasePath($directory);

        $this->artisan('form-shield:install', ['--no-interaction' => true])->assertSuccessful();

        $env = (string) file_get_contents($directory.'/.env');
        self::assertMatchesRegularExpression('/^FORM_SHIELD_HASH_KEY=base64:[A-Za-z0-9+\/=]{40,}$/m', $env);

        $this->artisan('form-shield:install', ['--no-interaction' => true])->assertSuccessful();

        self::assertSame($env, (string) file_get_contents($directory.'/.env'));

        (new Filesystem)->deleteDirectory($directory);
        @unlink(config_path('form-shield.php'));
    }

    #[Test]
    public function doctor_warns_when_the_hash_key_is_unset(): void
    {
        config()->set('form-shield.hash_key', null);

        $this->artisan('form-shield:doctor')->expectsOutputToContain('Not set, so identifier hashes')->assertSuccessful();

        config()->set('form-shield.hash_key', 'set');
        $this->artisan('form-shield:doctor')->doesntExpectOutputToContain('Not set, so identifier hashes')->assertSuccessful();
    }

    protected function tearDown(): void
    {
        ColumnProbe::flush();
        parent::tearDown();
    }

    #[Test]
    public function actor_type_scopes_rows_by_the_stored_actor(): void
    {
        foreach ([Inquiry::class, ShieldSubmission::class] as $class) {
            $ids = [];

            foreach (['human' => Actor::human(), 'agent' => Actor::agent('gptbot'), 'unknown' => Actor::unknown()] as $kind => $actor) {
                $row = $class === Inquiry::class ? new Inquiry : new ShieldSubmission(['profile' => 'contact']);
                $row->applyVerdict(Verdict::make(Action::Allow, $actor, [], 'contact'))->save();
                $ids[$kind] = $row->getKey();
            }

            $odd = $class === Inquiry::class ? new Inquiry : new ShieldSubmission(['profile' => 'contact']);
            $odd->applyVerdict(Verdict::make(Action::Allow, Actor::human(), [], 'contact'));
            $odd->forceFill(['spam_actor' => 'agent:'])->save();
            $null = $class === Inquiry::class ? new Inquiry : new ShieldSubmission(['profile' => 'contact']);
            $null->applyVerdict(Verdict::make(Action::Allow, Actor::human(), [], 'contact'));
            $null->forceFill(['spam_actor' => null])->save();

            self::assertSame([$ids['human']], $class::query()->actorType('human')->pluck('id')->all(), $class);
            self::assertSame([$ids['agent']], $class::query()->actorType('agent')->pluck('id')->all(), $class);
            self::assertSame([$ids['unknown'], $odd->getKey(), $null->getKey()], $class::query()->actorType('unknown')->orderBy('id')->pluck('id')->all(), $class);
        }

        $this->expectException(InvalidArgumentException::class);
        Inquiry::query()->actorType('robot');
    }

    #[Test]
    public function the_review_models_implement_reviews_spam(): void
    {
        self::assertInstanceOf(ReviewsSpam::class, new ShieldSubmission);
        self::assertInstanceOf(ReviewsSpam::class, new Inquiry);
    }

    #[Test]
    public function actor_type_reads_every_row_as_unknown_without_the_actor_column(): void
    {
        Schema::create('old_leads', static function (Blueprint $table): void {
            $table->id();
            $table->boolean('is_spam')->default(false);
            $table->string('spam_reason', 64)->nullable();
            $table->unsignedSmallInteger('spam_score')->default(0);
            $table->json('spam_signals')->nullable();
            $table->string('spam_source', 16)->default('detector');
            $table->timestamp('reviewed_at')->nullable();
            $table->string('reviewed_by')->nullable();
            $table->timestamps();
        });

        OldLead::createWithVerdict([], Verdict::make(Action::Allow, Actor::human(), [], 'default'));

        self::assertSame(0, OldLead::query()->actorType('human')->count());
        self::assertSame(1, OldLead::query()->actorType('unknown')->count());
    }

    #[Test]
    public function a_model_without_v2_columns_keeps_saving(): void
    {
        Schema::create('old_leads', static function (Blueprint $table): void {
            $table->id();
            $table->boolean('is_spam')->default(false);
            $table->string('spam_reason', 64)->nullable();
            $table->unsignedSmallInteger('spam_score')->default(0);
            $table->json('spam_signals')->nullable();
            $table->string('spam_source', 16)->default('detector');
            $table->timestamp('reviewed_at')->nullable();
            $table->string('reviewed_by')->nullable();
            $table->timestamps();
        });

        $model = new class extends Model
        {
            use HasSpamVerdict;

            protected $table = 'old_leads';
        };

        $saved = $model::createWithVerdict([], Verdict::flagged('honeypot'));

        self::assertTrue($saved->fresh()?->is_spam);
        self::assertNull($saved->getAttribute('spam_action'));
    }
}
