<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Itxshakil\FormShield\Events\SubmissionInspected;
use Itxshakil\FormShield\Pulse\FormShieldCard;
use Itxshakil\FormShield\SubmissionSnapshot;
use Itxshakil\FormShield\Tests\TestCase;
use Itxshakil\FormShield\Verdict;
use Laravel\Pulse\Facades\Pulse;
use Laravel\Pulse\PulseServiceProvider;
use Livewire\Livewire;
use Livewire\LivewireServiceProvider;
use PDO;
use PHPUnit\Framework\Attributes\Test;
use ReflectionClass;

final class PulseTest extends TestCase
{
    protected function setUp(): void
    {
        if (! class_exists(PulseServiceProvider::class)) {
            self::markTestSkipped('laravel/pulse is not installed.');
        }

        parent::setUp();

    }

    protected function defineDatabaseMigrations(): void
    {
        $connection = DB::connection();

        // Pulse's own migration hashes a generated column with md5(), which MySQL 9 refuses.
        if ($connection->getDriverName() === 'mysql' && version_compare((string) $connection->getPdo()->getAttribute(PDO::ATTR_SERVER_VERSION), '9.0', '>=')) {
            self::markTestSkipped('laravel/pulse\'s migration does not run on MySQL 9.');
        }

        parent::defineDatabaseMigrations();

        $this->loadMigrationsFrom(dirname((string) (new ReflectionClass(PulseServiceProvider::class))->getFileName(), 2).'/database/migrations');
    }

    /** @return list<class-string> */
    protected function getPackageProviders($app)
    {
        return [...parent::getPackageProviders($app), LivewireServiceProvider::class, PulseServiceProvider::class];
    }

    private function inspected(Verdict $verdict): void
    {
        Event::dispatch(new SubmissionInspected($verdict, new SubmissionSnapshot([], null, null)));
    }

    #[Test]
    public function actions_are_recorded(): void
    {
        $this->inspected(Verdict::flagged('honeypot', profile: 'contact'));
        $this->inspected(Verdict::flagged('honeypot', profile: 'contact'));
        $this->inspected(Verdict::clean(profile: 'contact'));

        Pulse::ingest();

        $actions = Pulse::aggregate('form_shield_action', 'count', \Carbon\CarbonInterval::hour())->pluck('count', 'key');

        self::assertSame(2, (int) $actions['contact:quarantine']);
        self::assertSame(1, (int) $actions['contact:allow']);

        $reasons = Pulse::aggregate('form_shield_reason', 'count', \Carbon\CarbonInterval::hour())->pluck('count', 'key');

        self::assertSame(2, (int) $reasons['honeypot']);
    }

    #[Test]
    public function weight_zero_labels_are_not_top_reasons(): void
    {
        $this->inspected(Verdict::clean(['injection_like' => 0, 'unbound_token' => 0, 'no_js' => 2], 2, 'contact'));

        Pulse::ingest();

        $reasons = Pulse::aggregate('form_shield_reason', 'count', \Carbon\CarbonInterval::hour())->pluck('count', 'key');

        self::assertSame(['no_js'], array_keys($reasons->all()));
    }

    #[Test]
    public function the_card_renders(): void
    {
        $this->inspected(Verdict::flagged('honeypot', profile: 'contact'));
        $this->inspected(Verdict::flagged('score', ['no_js' => 4], 4, profile: 'signup'));

        Pulse::ingest();

        Livewire::withoutLazyLoading()->test(FormShieldCard::class)
            ->assertSee('Form Shield')
            ->assertSee('contact')
            ->assertSee('quarantine')
            ->assertSee('honeypot')
            ->assertSee('no_js');
    }

    #[Test]
    public function the_card_compiles_with_the_views(): void
    {
        self::assertTrue(view()->exists('form-shield::pulse.card'));

        try {
            self::assertSame(0, Artisan::call('view:cache'), Artisan::output());
        } finally {
            Artisan::call('view:clear');
        }
    }
}
