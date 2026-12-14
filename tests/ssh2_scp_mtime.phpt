--TEST--
ssh2_scp_send() preserves file timestamps and completes the SCP handshake
--SKIPIF--
<?php
require('ssh2_skip.inc');
ssh2t_needs_auth();
ssh2t_writes_remote();
?>
--FILE--
<?php
require('ssh2_test.inc');

$ssh = ssh2_connect(TEST_SSH2_HOSTNAME, TEST_SSH2_PORT);
ssh2t_auth($ssh);
$sftp = ssh2_sftp($ssh);

$mtime = 978307200; // 2001-01-01 00:00:00 UTC
$local = tempnam(sys_get_temp_dir(), 'php-ssh2-scp-send-');
$downloaded = tempnam(sys_get_temp_dir(), 'php-ssh2-scp-recv-');
$remote = ssh2t_tempnam();

try {
    foreach (['hello scp', ''] as $payload) {
        file_put_contents($local, $payload);
        touch($local, $mtime, $mtime);
        clearstatcache(true, $local);

        var_dump(ssh2_scp_send($ssh, $local, $remote));
        $stat = ssh2_sftp_stat($sftp, $remote);
        var_dump($stat['mtime'] === $mtime);

        var_dump(ssh2_scp_recv($ssh, $remote, $downloaded));
        var_dump(file_get_contents($downloaded) === $payload);

        ssh2_sftp_unlink($sftp, $remote);
    }
} finally {
    @unlink($local);
    @unlink($downloaded);
    @ssh2_sftp_unlink($sftp, $remote);
}
?>
--EXPECT--
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
