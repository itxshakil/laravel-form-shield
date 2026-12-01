<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Feature;

use Itxshakil\FormShield\Database\ColumnProbe;
use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\FormShieldServiceProvider;
use Itxshakil\FormShield\Submission;
use Itxshakil\FormShield\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;

final class OctaneSafetyTest extends TestCase
{
    private string $file;

    protected function setUp(): void
    {
        parent::setUp();

        $this->file = tempnam(sys_get_temp_dir(), 'fs-disposable-');
        config()->set('form-shield.signals.disposable_email.options.file', $this->file);
    }

    protected function tearDown(): void
    {
        @unlink($this->file);
        @unlink(public_path('vendor/form-shield/form-shield.js'));

        parent::tearDown();
    }

    /** @return list<string> */
    private function findings(string $email): array
    {
        $verdict = FormShield::inspect(Submission::fromArray($this->humanPayload(['email' => $email]), '198.51.100.7', 'Mozilla/5.0'));

        return array_map(static fn ($finding): string => $finding->signal, $verdict->findings);
    }

    #[Test]
    public function an_edited_disposable_file_is_reread(): void
    {
        file_put_contents($this->file, "throwaway.test\n");
        touch($this->file, time() - 100);
        self::assertContains('disposable_email', $this->findings('a@throwaway.test'));

        file_put_contents($this->file, "other.test\n");
        touch($this->file, time() - 50);

        self::assertNotContains('disposable_email', $this->findings('a@throwaway.test'));
        self::assertContains('disposable_email', $this->findings('a@other.test'));
    }

    #[Test]
    public function an_unreadable_file_is_retried(): void
    {
        unlink($this->file);
        self::assertNotContains('disposable_email', $this->findings('a@throwaway.test'));

        file_put_contents($this->file, "throwaway.test\n");

        self::assertContains('disposable_email', $this->findings('a@throwaway.test'));
    }

    #[Test]
    public function signals_are_resolved_fresh_each_inspection(): void
    {
        $registry = FormShield::signals();

        self::assertNotSame($registry->soft()['disposable_email'], $registry->soft()['disposable_email']);
    }

    #[Test]
    public function the_script_tag_uses_the_published_asset(): void
    {
        $path = public_path('vendor/form-shield/form-shield.js');
        @mkdir(dirname($path), 0777, true);
        file_put_contents($path, 'window.__published = 1;');
        touch($path, time() - 100);

        self::assertStringContainsString('window.__published = 1;', FormShieldServiceProvider::scriptTag());

        file_put_contents($path, 'window.__published = 2;');
        touch($path, time() - 50);

        self::assertStringContainsString('window.__published = 2;', FormShieldServiceProvider::scriptTag());

        unlink($path);

        self::assertStringContainsString('data-form-shield-token', FormShieldServiceProvider::scriptTag());
    }

    #[Test]
    public function a_missing_column_is_probed_again(): void
    {
        $model = new class extends \Illuminate\Database\Eloquent\Model
        {
            protected $table = 'fs_probe_tmp';
        };

        \Illuminate\Support\Facades\Schema::dropIfExists('fs_probe_tmp');
        \Illuminate\Support\Facades\Schema::create('fs_probe_tmp', static fn ($t) => $t->id());

        self::assertFalse(ColumnProbe::has($model, 'later'));

        \Illuminate\Support\Facades\Schema::table('fs_probe_tmp', static fn ($t) => $t->string('later')->nullable());

        self::assertTrue(ColumnProbe::has($model, 'later'));
    }
}
