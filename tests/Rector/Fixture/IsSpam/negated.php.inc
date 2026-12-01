<?php

namespace Itxshakil\FormShield\Tests\Rector\Fixture\IsSpam;

use Itxshakil\FormShield\Verdict;

final class Negated
{
    public function store(Verdict $verdict): string
    {
        if (! $verdict->isSpam) {
            return 'saved';
        }

        return 'quarantined';
    }
}

?>
-----
<?php

namespace Itxshakil\FormShield\Tests\Rector\Fixture\IsSpam;

use Itxshakil\FormShield\Verdict;

final class Negated
{
    public function store(Verdict $verdict): string
    {
        if ($verdict->passes()) {
            return 'saved';
        }

        return 'quarantined';
    }
}

?>
