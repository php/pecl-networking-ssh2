--TEST--
SFTP URLs without a path do not leak parsed URL memory
--SKIPIF--
<?php
if (!extension_loaded('ssh2')) {
    echo 'skip extension not loaded';
}
?>
--FILE--
<?php
@file_exists('ssh2.sftp://1');

$before = memory_get_usage();
for ($i = 0; $i < 1000; $i++) {
    @file_exists('ssh2.sftp://1');
}
$growth = memory_get_usage() - $before;

var_dump($growth < 16384);
?>
--EXPECT--
bool(true)
