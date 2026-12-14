--TEST--
ssh2_exec() and ssh2_shell() streams wait for remote exit status before EOF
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

// 1. Blocking ssh2_exec(): stdout/stderr close before delayed non-zero exit (with unread stderr)
$startedAt = microtime(true);
$blocking = ssh2_exec($session, 'printf blocking; printf ignored >&2; exec 1>&- 2>&-; sleep 1; exit 7');
stream_set_blocking($blocking, true);
var_dump(stream_get_contents($blocking));
var_dump(microtime(true) - $startedAt >= 0.5);
var_dump(feof($blocking));
var_dump(stream_get_meta_data($blocking)['exit_status']);
fclose($blocking);

// 2. Non-blocking ssh2_exec() with both stdout and stderr
$nonblocking = ssh2_exec($session, 'printf stdout; printf stderr >&2; exec 1>&- 2>&-; sleep 1; exit 7');
$stderr = ssh2_fetch_stream($nonblocking, SSH2_STREAM_STDERR);
stream_set_blocking($nonblocking, false);
stream_set_blocking($stderr, false);

$stdoutContents = '';
$stderrContents = '';
$deadline = microtime(true) + 5;
while (!feof($nonblocking) || !feof($stderr)) {
    if (!feof($nonblocking)) {
        $chunk = fread($nonblocking, 8192);
        if ($chunk === false) {
            throw new RuntimeException('Failed to read stdout.');
        }
        $stdoutContents .= $chunk;
    }
    if (!feof($stderr)) {
        $chunk = fread($stderr, 8192);
        if ($chunk === false) {
            throw new RuntimeException('Failed to read stderr.');
        }
        $stderrContents .= $chunk;
    }
    if (microtime(true) >= $deadline) {
        throw new RuntimeException('Timed out draining nonblocking exec channel.');
    }
    usleep(10000);
}
var_dump($stdoutContents);
var_dump($stderrContents);
var_dump(stream_get_meta_data($nonblocking)['exit_status']);
fclose($stderr);
fclose($nonblocking);

// 3. Blocking ssh2_exec() timeout during completion does not publish premature EOF and is retryable
$timed = ssh2_exec($session, 'exec 1>&- 2>&-; sleep 1; exit 7');
stream_set_blocking($timed, true);
stream_set_timeout($timed, 0, 300000);
$startedAt = microtime(true);
var_dump(fread($timed, 1));
$elapsed = microtime(true) - $startedAt;
var_dump($elapsed >= 0.2 && $elapsed < 0.9);
var_dump(feof($timed));

stream_set_timeout($timed, 3);
var_dump(stream_get_contents($timed));
var_dump(feof($timed));
var_dump(stream_get_meta_data($timed)['exit_status']);
fclose($timed);

// 4. Blocking ssh2_shell(): terminal descriptors close before delayed non-zero exit
$shell = ssh2_shell($session, 'vanilla');
stream_set_blocking($shell, true);
fwrite($shell, "exec sh -c 'exec 0<&- 1>&- 2>&-; sleep 1; exit 23'\n");
stream_get_contents($shell);
var_dump(feof($shell));
var_dump(stream_get_meta_data($shell)['exit_status']);
fclose($shell);

// 5. feof() loop terminates cleanly with unread stderr and reports exit status
$withStderr = ssh2_exec($session, 'printf out; printf err >&2; exit 3');
stream_set_blocking($withStderr, true);
$out = '';
$deadline = microtime(true) + 5;
while (!feof($withStderr)) {
    $chunk = fread($withStderr, 8192);
    if ($chunk === false) {
        throw new RuntimeException('Failed to read stdout.');
    }
    $out .= $chunk;
    if (microtime(true) >= $deadline) {
        throw new RuntimeException('feof() loop spun with unread stderr.');
    }
}
var_dump($out);
var_dump(stream_get_meta_data($withStderr)['exit_status']);
fclose($withStderr);

ssh2_disconnect($session);
?>
--EXPECT--
string(8) "blocking"
bool(true)
bool(true)
int(7)
string(6) "stdout"
string(6) "stderr"
int(7)
bool(false)
bool(true)
bool(false)
string(0) ""
bool(true)
int(7)
bool(true)
int(23)
string(3) "out"
int(3)
