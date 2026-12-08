<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Itxshakil\FormShield\FormShield;
use Itxshakil\FormShield\FormShieldServiceProvider;
use Itxshakil\FormShield\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;

/**
 * A published config is a snapshot of the version it was published from.
 * Its maps must still pick up keys added by later versions.
 */
final class ConfigMergeTest extends TestCase
{
    /** Registers the provider again over a config published before `busy_network` and `network_prefix` existed. */
    private function registerOver(array $published): void
    {
        config()->set('form-shield', $published);

        (new FormShieldServiceProvider($this->app))->register();
    }

    #[Test]
    public function a_published_1x_weights_map_still_applies_and_the_rest_fall_back_to_the_package(): void
    {
        $this->registerOver(['weights' => ['no_js' => 5]]);

        $profile = $this->app->make(FormShield::class)->profile();

        // As since 1.3, which laid a published map over the package's.
        self::assertSame(5, $profile->weight('no_js'));
        self::assertSame(2, $profile->weight('busy_network'));
        self::assertSame(3, $profile->weight('duplicate'));
        self::assertSame(3, $profile->weight('honeypot_with_js'));
    }

    #[Test]
    public function a_published_agents_block_gets_the_descriptions_switch_off(): void
    {
        $this->registerOver(['agents' => ['enabled' => true, 'origins' => ['https://agent.example']]]);

        self::assertTrue(config('form-shield.agents.enabled'));
        self::assertFalse(config('form-shield.agents.descriptions.enabled'));
        self::assertSame(300, config('form-shield.agents.descriptions.max_age'));
    }

    #[Test]
    public function signals_missing_from_a_published_block_fall_back_to_the_package(): void
    {
        $this->registerOver(['signals' => ['no_js' => ['weight' => 5], 'busy_network' => ['options' => ['after' => 9]]]]);

        self::assertSame(5, config('form-shield.signals.no_js.weight'));
        self::assertTrue(config('form-shield.signals.no_js.enabled'));
        self::assertSame(3, config('form-shield.signals.duplicate.weight'));
        self::assertSame(2, config('form-shield.signals.busy_network.weight'));
        self::assertSame(9, config('form-shield.signals.busy_network.options.after'));
    }

    #[Test]
    public function a_published_block_wins_over_the_1x_keys_beside_it(): void
    {
        $this->registerOver(['weights' => ['no_js' => 1, 'duplicate' => 1], 'signals' => ['no_js' => ['weight' => 3]]]);

        $profile = $this->app->make(FormShield::class)->profile();

        self::assertSame(3, $profile->weight('no_js'));
        self::assertSame(1, $profile->weight('duplicate'));
    }

    #[Test]
    public function nested_maps_pick_up_new_keys(): void
    {
        $this->registerOver(['rate_limits' => ['per_ip_per_day' => 50]]);

        self::assertSame(50, config('form-shield.rate_limits.per_ip_per_day'));
        self::assertSame(['ipv4' => 24, 'ipv6' => 64], config('form-shield.rate_limits.network_prefix'));
    }

    #[Test]
    public function lists_and_profiles_are_left_as_published(): void
    {
        $this->registerOver([
            'disposable_domains' => ['only.test'],
            'profiles' => ['contact' => ['threshold' => 6]],
        ]);

        self::assertSame(['only.test'], config('form-shield.disposable_domains'));
        self::assertSame(['contact' => ['threshold' => 6]], config('form-shield.profiles'));
    }

    #[Test]
    public function a_published_zero_weight_still_turns_a_signal_off(): void
    {
        $this->registerOver(['signals' => ['busy_network' => ['weight' => 0]]]);

        self::assertSame(0, config('form-shield.signals.busy_network.weight'));
    }
}
