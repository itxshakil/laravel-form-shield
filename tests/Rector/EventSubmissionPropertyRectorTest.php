<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Tests\Rector;

use Iterator;
use PHPUnit\Framework\Attributes\DataProvider;
use Rector\Testing\PHPUnit\AbstractRectorTestCase;

final class EventSubmissionPropertyRectorTest extends AbstractRectorTestCase
{
    #[DataProvider('provideData')]
    public function test(string $filePath): void
    {
        $this->doTestFile($filePath);
    }

    public static function provideData(): Iterator
    {
        return self::yieldFilesFromDirectory(__DIR__.'/Fixture/EventSubmission');
    }

    public function provideConfigFilePath(): string
    {
        return __DIR__.'/config/event_submission.php';
    }
}
