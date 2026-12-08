<?php
// Overwrite the retired LAN scan endpoint on installations upgraded in place.
http_response_code(410);
exit;
