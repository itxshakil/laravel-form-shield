<?php

declare(strict_types=1);

namespace Itxshakil\FormShield\Dns;

use RuntimeException;

/**
 * The DNS server gave no answer, which says nothing about the domain.
 */
final class LookupFailed extends RuntimeException {}
