--TEST--
ssh2_auth_password() - returns false when the connection is lost before authentication
--SKIPIF--
<?php
require('ssh2_skip.inc');
if (!function_exists('proc_open')) {
    die("skip proc_open() not available");
}
?>
--FILE--
<?php require('ssh2_test.inc');

/* The relay forwards the SSH handshake, then drops the connection once it is idle. */
$proc = proc_open(
    [PHP_BINARY, '-n', __DIR__ . '/ssh2_relay.inc', TEST_SSH2_HOSTNAME, TEST_SSH2_PORT],
    [1 => ['pipe', 'w']],
    $pipes
);
$addr = trim(fgets($pipes[1]));
[$host, $port] = explode(':', $addr);

$ssh = ssh2_connect($host, (int) $port);
var_dump(is_resource($ssh));

sleep(3); /* the relay has closed the connection by now */

/* Used to return true: libssh2_userauth_list() returns NULL on error, which
 * was treated like a successful "none" authentication. */
var_dump(ssh2_auth_password($ssh, 'nobody', 'invalid'));

fclose($pipes[1]);
proc_terminate($proc);
proc_close($proc);
--EXPECTF--
bool(true)

Warning: ssh2_auth_password(): Unable to retrieve authentication methods for nobody in %s on line %d
bool(false)
