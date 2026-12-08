<?php

namespace Itxshakil\FormShield\Tests\Rector\Fixture\IsSpam;

use Itxshakil\FormShield\Verdict;

final class Plain
{
    public function flag(Verdict $verdict): bool
    {
        return $verdict->isSpam;
    }
}

?>
-----
<?php

namespace Itxshakil\FormShield\Tests\Rector\Fixture\IsSpam;

use Itxshakil\FormShield\Verdict;

final class Plain
{
    public function flag(Verdict $verdict): bool
    {
        return $verdict->action->isQuarantinedOrBanned();
    }
}

?>
