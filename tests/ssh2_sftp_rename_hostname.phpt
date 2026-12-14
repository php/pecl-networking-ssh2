--TEST--
SFTP hostname renames require matching destination host and port
--SKIPIF--
<?php
require 'ssh2_skip.inc';
ssh2t_writes_remote();
if (!TEST_SSH2_USER) {
    echo 'skip TEST_SSH2_USER not set';
} elseif (!TEST_SSH2_PASS && (!TEST_SSH2_PUB_KEY || !TEST_SSH2_PRIV_KEY)) {
    echo 'skip requires TEST_SSH2_PASS or TEST_SSH2_PUB_KEY/TEST_SSH2_PRIV_KEY';
}
?>
--FILE--
<?php
require 'ssh2_test.inc';

$options = ['username' => TEST_SSH2_USER];
if (TEST_SSH2_PUB_KEY && TEST_SSH2_PRIV_KEY) {
    $options['pubkey_file'] = TEST_SSH2_PUB_KEY;
    $options['privkey_file'] = TEST_SSH2_PRIV_KEY;
} else {
    $options['password'] = TEST_SSH2_PASS;
}
$context = stream_context_create(['ssh2' => $options]);

$host = TEST_SSH2_HOSTNAME;
$port = (int) TEST_SSH2_PORT;
$otherPort = $port === 22 ? 2222 : 22;
$path = ssh2t_tempnam();
$base = sprintf('ssh2.sftp://%s:%d', $host, $port);
$otherPortBase = sprintf('ssh2.sftp://%s:%d', $host, $otherPort);
$otherHostBase = sprintf('ssh2.sftp://other-host.invalid:%d', $port);

file_put_contents("{$base}{$path}-a", 'data', 0, $context);

var_dump(rename("{$base}{$path}-a", sprintf('ssh2.sftp://%s:%d%s-b', strtoupper($host), $port, $path), $context));
var_dump(file_get_contents("{$base}{$path}-b", false, $context));

var_dump(rename("{$base}{$path}-b", "{$otherPortBase}{$path}-c", $context));
var_dump(file_get_contents("{$base}{$path}-b", false, $context));
var_dump(@file_get_contents("{$base}{$path}-c", false, $context));

var_dump(rename("{$base}{$path}-b", "{$otherHostBase}{$path}-d", $context));
var_dump(file_get_contents("{$base}{$path}-b", false, $context));
var_dump(@file_get_contents("{$base}{$path}-d", false, $context));

unlink("{$base}{$path}-b", $context);
?>
--EXPECTF--
bool(true)
string(4) "data"

Warning: rename(): Cannot rename to a different SSH connection in %s on line %d
bool(false)
string(4) "data"
bool(false)

Warning: rename(): Cannot rename to a different SSH connection in %s on line %d
bool(false)
string(4) "data"
bool(false)
