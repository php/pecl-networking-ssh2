--TEST--
SSH2 shell and exec wrappers read terminal options without changing the context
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

// Runtime multi-byte strings are refcounted, unlike interned literals or single-char strings, and the contexts keep the only references
[$width, $height, $units] = explode(' ', '100 24 00');
$options = ['term_width' => $width, 'term_height' => $height, 'term_units' => $units];
$shellContext = stream_context_create(['ssh2' => $options]);
$execContext = stream_context_create(['ssh2' => ['term' => 'xterm'] + $options]);
unset($width, $height, $units, $options);

$shell = fopen('ssh2.shell://' . (int) $session . '/xterm/', 'r+', false, $shellContext);
stream_set_blocking($shell, true);
fwrite($shell, 'stty size; exit' . PHP_EOL);
var_dump(str_contains(stream_get_contents($shell), '24 100'));
fclose($shell);

$exec = fopen('ssh2.exec://' . (int) $session . '/stty size', 'r', false, $execContext);
stream_set_blocking($exec, true);
var_dump(trim(stream_get_contents($exec)));
fclose($exec);

var_dump(stream_context_get_options($shellContext)['ssh2']);
var_dump(stream_context_get_options($execContext)['ssh2']);
?>
--EXPECT--
bool(true)
string(6) "24 100"
array(3) {
  ["term_width"]=>
  string(3) "100"
  ["term_height"]=>
  string(2) "24"
  ["term_units"]=>
  string(2) "00"
}
array(4) {
  ["term"]=>
  string(5) "xterm"
  ["term_width"]=>
  string(3) "100"
  ["term_height"]=>
  string(2) "24"
  ["term_units"]=>
  string(2) "00"
}
