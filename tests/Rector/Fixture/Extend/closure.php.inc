<?php

namespace Itxshakil\FormShield\Tests\Rector\Fixture\Extend;

use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\Submission;

FormShield::extend('shouting', function (Submission $submission, Profile $profile): bool {
    return true;
}, 2);

?>
-----
<?php

namespace Itxshakil\FormShield\Tests\Rector\Fixture\Extend;

use Itxshakil\FormShield\Facades\FormShield;
use Itxshakil\FormShield\Profile;
use Itxshakil\FormShield\Submission;

FormShield::extend('shouting', function (Submission $submission, \Itxshakil\FormShield\Policy $profile): bool {
    return true;
}, 2);

?>
