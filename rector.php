<?php

declare(strict_types=1);

use Itxshakil\FormShield\Rector\FormShieldSetList;
use Rector\Config\RectorConfig;

return RectorConfig::configure()->withSets([FormShieldSetList::V2]);
