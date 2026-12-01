<?php

declare(strict_types=1);

use Itxshakil\FormShield\Rector\Rules\EventSubmissionPropertyRector;
use Rector\Config\RectorConfig;

return RectorConfig::configure()->withRules([EventSubmissionPropertyRector::class]);
