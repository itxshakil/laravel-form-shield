<?php

declare(strict_types=1);

use Itxshakil\FormShield\Rector\Rules\ExtendSignatureRector;
use Rector\Config\RectorConfig;

return RectorConfig::configure()->withRules([ExtendSignatureRector::class]);
