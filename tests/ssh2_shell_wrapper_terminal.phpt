--TEST--
SSH2 shell wrapper uses the terminal type from a URL without a trailing slash
--SKIPIF--
<?php
require 'ssh2_skip.inc';
ssh2t_needs_auth();
?>
--FILE--
<?php
require 'ssh2_test.inc';

$session = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
if ($session === false || !ssh2t_auth($session)) {
    throw new RuntimeException('Failed to connect to the SSH fixture.');
}

$shell = fopen('ssh2.shell://' . (int) $session . '/xterm', 'r+');
var_dump(is_resource($shell));

stream_set_blocking($shell, true);
fwrite($shell, 'echo "TERM=[$TERM]"; exit' . PHP_EOL);
var_dump(str_contains(stream_get_contents($shell), 'TERM=[xterm]'));
fclose($shell);
?>
--EXPECT--
bool(true)
bool(true)
