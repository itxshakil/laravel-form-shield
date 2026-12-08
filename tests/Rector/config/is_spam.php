<?php

declare(strict_types=1);

use Itxshakil\FormShield\Rector\Rules\IsSpamToActionRector;
use Rector\Config\RectorConfig;

return RectorConfig::configure()->withRules([IsSpamToActionRector::class]);
