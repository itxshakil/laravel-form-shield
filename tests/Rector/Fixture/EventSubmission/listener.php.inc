<?php

namespace Itxshakil\FormShield\Tests\Rector\Fixture\EventSubmission;

use Itxshakil\FormShield\Events\SubmissionQuarantined;

final class Listener
{
    public function handle(SubmissionQuarantined $event): void
    {
        $email = $event->submission->email();
        logger($email);
    }
}

?>
-----
<?php

namespace Itxshakil\FormShield\Tests\Rector\Fixture\EventSubmission;

use Itxshakil\FormShield\Events\SubmissionQuarantined;

final class Listener
{
    public function handle(SubmissionQuarantined $event): void
    {
        // TODO(form-shield 2.0): $event->submission is a SubmissionSnapshot
        $email = $event->submission->email();
        logger($email);
    }
}

?>
