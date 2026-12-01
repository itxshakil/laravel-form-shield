<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Unit;

use Illuminate\Support\Facades\Blade;
use Itxshakil\FormShield\Tests\TestCase;
use PHPUnit\Framework\Attributes\Test;

/** Laravel Boost renders package guidelines as Blade. */
final class BoostGuidelineTest extends TestCase
{
    #[Test]
    public function the_guideline_renders_its_blade_snippets_as_text(): void
    {
        $rendered = Blade::render((string) file_get_contents(__DIR__.'/../../resources/boost/guidelines/core.blade.php'));

        self::assertStringStartsWith('# Laravel Form Shield', trim($rendered));
        self::assertStringContainsString('`<x-form-shield />`', $rendered);
        self::assertStringContainsString('`@formShieldScripts`', $rendered);
        self::assertStringContainsString('`<x-form-shield wire />`', $rendered);
    }
}
