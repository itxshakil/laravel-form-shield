<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Unit;

use Itxshakil\FormShield\Enums\SignalMode;
use Itxshakil\FormShield\Profile;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class SignalConfigTest extends TestCase
{
    /** @return array<string, mixed> */
    private function packageConfig(): array
    {
        return require __DIR__.'/../../config/form-shield.php';
    }

    #[Test]
    public function the_package_config_ships_one_block_per_signal(): void
    {
        $config = $this->packageConfig();

        self::assertArrayNotHasKey('weights', $config);
        self::assertArrayNotHasKey('allowed_scripts', $config);
        self::assertArrayNotHasKey('busy_network_after', $config);
        self::assertSame(
            ['enabled' => true, 'weight' => 2, 'mode' => 'enforce', 'options' => []],
            $config['signals']['no_js'],
        );
        self::assertSame([], $config['signals']['foreign_script']['options']['scripts']);
        self::assertSame(5, $config['signals']['busy_network']['options']['after']);
        self::assertFalse($config['signals']['excessive_links']['enabled']);
    }

    #[Test]
    public function legacy_top_level_keys_are_read_into_signal_blocks(): void
    {
        $profile = Profile::resolve('default', [
            ...$this->packageConfig(),
            'weights' => ['no_js' => 1],
            'allowed_scripts' => ['Latin', 'Cyrillic'],
            'busy_network_after' => 9,
            'email_dns_check' => false,
            'disposable_domains' => ['only.test'],
            'disposable_domains_file' => '/tmp/list.txt',
            'content' => ['signals' => true, 'max_links' => 4, 'phrases' => ['buy now please']],
        ]);

        self::assertSame(1, $profile->weight('no_js'));
        self::assertSame(['Latin', 'Cyrillic'], $profile->options('foreign_script')['scripts']);
        self::assertSame(9, $profile->options('busy_network')['after']);
        self::assertFalse($profile->enabled('no_mx'));
        self::assertSame(['only.test'], $profile->options('disposable_email')['domains']);
        self::assertSame('/tmp/list.txt', $profile->options('disposable_email')['file']);

        foreach (['excessive_links', 'link_markup', 'blocked_phrase'] as $signal) {
            self::assertTrue($profile->enabled($signal), $signal);
        }

        self::assertSame(4, $profile->options('excessive_links')['max_links']);
        self::assertSame(['buy now please'], $profile->options('blocked_phrase')['phrases']);
    }

    #[Test]
    public function a_null_or_empty_allowed_scripts_turns_foreign_script_off(): void
    {
        self::assertFalse(Profile::resolve('default', [...$this->packageConfig(), 'allowed_scripts' => null])->enabled('foreign_script'));
        self::assertFalse(Profile::resolve('default', [...$this->packageConfig(), 'allowed_scripts' => []])->enabled('foreign_script'));
    }

    #[Test]
    public function a_published_1x_config_with_weights_and_no_signals_behaves_as_before(): void
    {
        $profile = Profile::resolve('default', ['weights' => ['no_js' => 2, 'duplicate' => 3], 'threshold' => 4]);

        self::assertSame(['no_js' => 2, 'duplicate' => 3], $profile->weights());
        self::assertTrue($profile->enabled('anything'));
    }

    #[Test]
    public function a_1x_weights_map_sets_the_weights_it_lists_and_keeps_the_rest(): void
    {
        // As since 1.3, which laid a published map over the package's.
        $config = $this->packageConfig();
        $config['weights'] = ['no_js' => 1, 'gibberish' => 0];

        $profile = Profile::resolve('default', $config);

        self::assertSame(1, $profile->weight('no_js'));
        self::assertSame(0, $profile->weight('gibberish'));
        self::assertSame(3, $profile->weight('duplicate'));
        self::assertSame(3, $profile->weight('honeypot_with_js'));
    }

    #[Test]
    public function a_profile_1x_weights_map_merges_over_the_top_level_as_in_1x(): void
    {
        $config = $this->packageConfig();
        $config['weights'] = ['no_js' => 2, 'gibberish' => 1];
        $config['profiles']['quiet'] = ['weights' => ['no_js' => 1]];

        self::assertSame(1, Profile::resolve('quiet', $config)->weight('no_js'));
        self::assertSame(1, Profile::resolve('quiet', $config)->weight('gibberish'));
        self::assertSame(3, Profile::resolve('quiet', $config)->weight('url_in_name'));
    }

    #[Test]
    public function the_v2_block_wins_over_the_legacy_keys(): void
    {
        $config = $this->packageConfig();
        $config['weights'] = ['no_js' => 1];
        $config['signals']['no_js']['weight'] = 3;

        self::assertSame(3, Profile::resolve('default', $config)->weight('no_js'));

        $config['profiles']['strict'] = ['weights' => ['duplicate' => 1], 'signals' => ['duplicate' => ['weight' => 2]]];

        self::assertSame(2, Profile::resolve('strict', $config)->weight('duplicate'));
    }

    #[Test]
    public function a_profile_signal_block_overrides_one_signal_and_keeps_the_rest(): void
    {
        $config = $this->packageConfig();
        $config['profiles']['news'] = ['signals' => [
            'no_js' => ['weight' => 1, 'mode' => 'report'],
            'foreign_script' => ['options' => ['scripts' => ['Arabic']]],
        ]];

        $profile = Profile::resolve('news', $config);

        self::assertSame(1, $profile->weight('no_js'));
        self::assertSame(SignalMode::Report, $profile->mode('no_js'));
        self::assertSame(['Arabic'], $profile->options('foreign_script')['scripts']);
        self::assertSame(2, $profile->weight('foreign_script'));
        self::assertSame(SignalMode::Enforce, $profile->mode('duplicate'));
    }

    #[Test]
    public function a_profile_signals_list_enables_only_the_listed_signals_for_that_profile(): void
    {
        $config = $this->packageConfig();
        $config['profiles']['contact'] = ['signals' => ['no_js', 'excessive_links']];

        $profile = Profile::resolve('contact', $config);

        self::assertTrue($profile->runsSignal('no_js'));
        self::assertFalse($profile->runsSignal('duplicate'));
        self::assertFalse($profile->runsSignal('excessive_links'), 'listing does not turn on a signal the config has off');
        self::assertTrue(Profile::resolve('default', $config)->runsSignal('duplicate'));
    }

    #[Test]
    public function a_profile_signals_list_never_turns_off_the_labels_1x_had_no_name_for(): void
    {
        $config = $this->packageConfig();
        $config['profiles']['contact'] = ['signals' => ['no_js']];

        $profile = Profile::resolve('contact', $config);

        self::assertTrue($profile->runsSignal('injection_like'));
        self::assertTrue($profile->runsSignal('honeypot_with_js'));
        self::assertFalse($profile->runsSignal('campaign'));
        self::assertContains('campaign', $profile->listedOut());
        self::assertNotContains('injection_like', $profile->listedOut());
        self::assertNotContains('no_js', $profile->listedOut());
        self::assertNotContains('gibberish', $profile->listedOut(), 'a 1.x signal left out was the list\'s choice');
        self::assertSame([], Profile::resolve('default', $config)->listedOut());
    }

    #[Test]
    public function profile_level_legacy_keys_override_the_top_level(): void
    {
        $config = $this->packageConfig();
        $config['profiles']['quiet'] = ['busy_network_after' => 1, 'content' => ['signals' => true], 'weights' => ['no_js' => 1]];

        $profile = Profile::resolve('quiet', $config);

        self::assertSame(1, $profile->options('busy_network')['after']);
        self::assertTrue($profile->enabled('blocked_phrase'));
        self::assertSame(1, $profile->weight('no_js'));
        self::assertSame(3, $profile->weight('duplicate'));
    }
}
