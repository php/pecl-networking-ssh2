--TEST--
Channel streams preserve and respect ssh2_set_timeout()
--SKIPIF--
<?php
require('ssh2_skip.inc');
ssh2t_needs_auth();
if (!function_exists('ssh2_set_timeout')) {
    die('skip ssh2_set_timeout not available');
}
?>
--FILE--
<?php
require('ssh2_test.inc');

function measure_blocking_read($ssh, string $cmd): float {
    $stream = ssh2_exec($ssh, $cmd);
    stream_set_blocking($stream, true);
    $start = microtime(true);
    fread($stream, 1024);
    $elapsed = microtime(true) - $start;
    fclose($stream);
    return $elapsed;
}

$ssh = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
ssh2t_auth($ssh);

// 1. Blocking read without stream_set_timeout() honors ssh2_set_timeout()
ssh2_set_timeout($ssh, 0, 500000);
var_dump(measure_blocking_read($ssh, 'sleep 4') < 2.0);

// 2. Blocking read without stream_set_timeout() preserves ssh2_set_timeout()
ssh2_set_timeout($ssh, 0, 500000);
$stream = ssh2_exec($ssh, 'echo ok');
stream_set_blocking($stream, true);
var_dump(trim(stream_get_contents($stream)));
fclose($stream);
var_dump(measure_blocking_read($ssh, 'sleep 4') < 2.0);

// 3. Blocking write without stream_set_timeout() preserves ssh2_set_timeout()
ssh2_set_timeout($ssh, 0, 500000);
$stream = ssh2_exec($ssh, 'cat >/dev/null');
stream_set_blocking($stream, true);
var_dump(fwrite($stream, 'hello'));
fflush($stream);
ssh2_send_eof($stream);
fclose($stream);
var_dump(measure_blocking_read($ssh, 'sleep 4') < 2.0);

// 4. stream_set_timeout() returns true on repeated calls and restores ssh2_set_timeout()
ssh2_set_timeout($ssh, 0, 500000);
$stream = ssh2_exec($ssh, 'cat');
stream_set_blocking($stream, true);
var_dump(stream_set_timeout($stream, 1));
var_dump(stream_set_timeout($stream, 3));
var_dump(fwrite($stream, 'hi'));
fflush($stream);
ssh2_send_eof($stream);
var_dump(stream_get_contents($stream));
fclose($stream);
var_dump(measure_blocking_read($ssh, 'sleep 4') < 2.0);

// 5. stream_set_timeout() still overrides a longer ssh2_set_timeout() on read and close
ssh2_set_timeout($ssh, 10);
$stream = ssh2_exec($ssh, 'sleep 4');
stream_set_blocking($stream, true);
stream_set_timeout($stream, 0, 500000);
$start = microtime(true);
fread($stream, 1024);
$readElapsed = microtime(true) - $start;
$start = microtime(true);
fclose($stream);
$closeElapsed = microtime(true) - $start;
var_dump($readElapsed < 2.0, $closeElapsed < 2.0);

ssh2_disconnect($ssh);

// 6. Closing a stream with stream_set_timeout() after ssh2_disconnect() does not error
$ssh2 = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
ssh2t_auth($ssh2);
$stream = ssh2_exec($ssh2, 'echo bye');
stream_set_timeout($stream, 1);
ssh2_disconnect($ssh2);
var_dump(fclose($stream));
?>
--EXPECT--
bool(true)
string(2) "ok"
bool(true)
int(5)
bool(true)
bool(true)
bool(true)
int(2)
string(2) "hi"
bool(true)
bool(true)
bool(true)
bool(true)
