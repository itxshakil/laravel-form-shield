<?php

declare(strict_types=1);

use Itxshakil\FormShield\Rector\Rules\EventSubmissionPropertyRector;
use Itxshakil\FormShield\Rector\Rules\ExtendSignatureRector;
use Itxshakil\FormShield\Rector\Rules\IsSpamToActionRector;
use Rector\Config\RectorConfig;

return static function (RectorConfig $rectorConfig): void {
    $rectorConfig->rules([
        IsSpamToActionRector::class,
        EventSubmissionPropertyRector::class,
        ExtendSignatureRector::class,
    ]);
};
