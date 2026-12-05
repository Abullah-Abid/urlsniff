<?php
// phpcs:ignoreFile -- Test helper, not shipped in the plugin package.
header( 'Content-Type: text/plain' );
echo 'host=' . ( $_SERVER['HTTP_HOST'] ?? '' );
