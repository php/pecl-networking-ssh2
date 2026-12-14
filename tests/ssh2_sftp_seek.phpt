--TEST--
SFTP seeks before the start of a file fail
--SKIPIF--
<?php
require 'ssh2_skip.inc';
ssh2t_needs_auth();
ssh2t_writes_remote();
?>
--FILE--
<?php
require 'ssh2_test.inc';

$session = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
if ($session === false || !ssh2t_auth($session)) {
    throw new RuntimeException('Failed to connect to the SSH fixture.');
}

$sftp = ssh2_sftp($session);
if ($sftp === false) {
    throw new RuntimeException('Failed to open the SFTP subsystem.');
}

$path = ssh2t_tempnam();
$url = 'ssh2.sftp://' . (int) $sftp . $path;

file_put_contents($url, 'abcdef');

$stream = fopen($url, 'rb');
var_dump(fseek($stream, -100, SEEK_END), ftell($stream), fread($stream, 3));
var_dump(fseek($stream, -100, SEEK_END), ftell($stream));
var_dump(fseek($stream, -2, SEEK_END), ftell($stream), fread($stream, 2));
fclose($stream);

ssh2_sftp_unlink($sftp, $path);
?>
--EXPECT--
int(-1)
int(0)
string(3) "abc"
int(-1)
int(3)
int(0)
int(4)
string(2) "ef"
