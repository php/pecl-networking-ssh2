--TEST--
ssh2_scp_recv() and ssh2_scp_send() handle early remote exit, errors, and timeouts
--SKIPIF--
<?php
if (!extension_loaded('ssh2')) {
    echo 'skip extension not loaded';
} elseif (DIRECTORY_SEPARATOR !== '/') {
    echo 'skip requires POSIX OpenSSH sshd';
} elseif (!function_exists('proc_open')) {
    echo 'skip proc_open not available';
} else {
    $sshd = is_executable('/usr/sbin/sshd') ? '/usr/sbin/sshd' : trim((string) shell_exec('command -v sshd 2>/dev/null'));
    $keygen = trim((string) shell_exec('command -v ssh-keygen 2>/dev/null'));
    $user = getenv('USER');
    if ($user === false || $user === '') {
        $user = trim((string) shell_exec('id -un 2>/dev/null'));
    }
    if ($sshd === '' || !is_executable($sshd)) {
        echo 'skip sshd not available';
    } elseif ($keygen === '' || !is_executable($keygen)) {
        echo 'skip ssh-keygen not available';
    } elseif ($user === '') {
        echo 'skip unable to determine current user';
    }
}
?>
--FILE--
<?php
$sshd = is_executable('/usr/sbin/sshd') ? '/usr/sbin/sshd' : trim((string) shell_exec('command -v sshd 2>/dev/null'));
$keygen = trim((string) shell_exec('command -v ssh-keygen 2>/dev/null'));
$user = getenv('USER');
if ($user === false || $user === '') {
    $user = trim((string) shell_exec('id -un 2>/dev/null'));
}

$dir = sys_get_temp_dir() . '/php-ssh2-scp-exit-' . uniqid('', true);
if (!mkdir($dir, 0700)) {
    throw new RuntimeException('Failed to create temporary directory.');
}

$proc = null;
try {
    foreach (['host_key', 'client_key'] as $key) {
        $cmd = sprintf('%s -q -t ed25519 -N "" -f %s', escapeshellarg($keygen), escapeshellarg("{$dir}/{$key}"));
        exec($cmd, $out, $code);
        if ($code !== 0) {
            throw new RuntimeException("Failed to generate {$key}.");
        }
        chmod("{$dir}/{$key}", 0600);
    }
    copy("{$dir}/client_key.pub", "{$dir}/authorized_keys");
    chmod("{$dir}/authorized_keys", 0600);

    // Emit stderr both before the handshake and mid-transfer to ensure unread stderr cannot mask EOF
    $script = <<<'SH'
#!/bin/sh
printf 'startup warning\n' >&2
case "${SSH_ORIGINAL_COMMAND:-}" in
    'scp -pf '*changed*)
        dd bs=1 count=1 of=/dev/null 2>/dev/null
        printf 'T0 0 0 0\n'
        dd bs=1 count=1 of=/dev/null 2>/dev/null
        printf 'C0644 10 changed.txt\n'
        dd bs=1 count=1 of=/dev/null 2>/dev/null
        printf '0123456789'
        printf '\001scp: /changed.txt: Broken pipe\n'
        ;;
    'scp -pf '*)
        dd bs=1 count=1 of=/dev/null 2>/dev/null
        printf 'T0 0 0 0\n'
        dd bs=1 count=1 of=/dev/null 2>/dev/null
        printf 'C0644 10 truncated.txt\n'
        dd bs=1 count=1 of=/dev/null 2>/dev/null
        printf 'read warning\n' >&2
        printf 'abc'
        ;;
    'scp -pt '*full*)
        printf '\0'
        IFS= read -r _
        printf '\0'
        IFS= read -r _
        printf '\0'
        dd bs=1 count=10 of=/dev/null 2>/dev/null
        if [ "$(dd bs=1 count=1 2>/dev/null | od -An -tx1 | tr -d ' \n')" = "00" ]; then
            printf '\001scp: /full.bin: No space left on device\n'
        else
            printf '\001missing trailing status byte\n'
        fi
        ;;
    'scp -pt '*stall*)
        printf '\0'
        IFS= read -r _
        printf '\0'
        IFS= read -r _
        printf '\0'
        dd bs=1024 count=10 of=/dev/null 2>/dev/null
        sleep 3
        ;;
    'scp -pt '*)
        printf '\0'
        IFS= read -r _
        printf '\0'
        IFS= read -r _
        printf '\0'
        dd bs=1024 count=10 of=/dev/null 2>/dev/null
        printf 'write warning\n' >&2
        printf '\001scp: /upload.bin: No space left on device\n'
        sleep 1
        exit 1
        ;;
    *)
        exit 1
        ;;
esac
SH;
    file_put_contents("{$dir}/fake_scp.sh", $script . "\n");
    chmod("{$dir}/fake_scp.sh", 0700);

    $probe = stream_socket_server('tcp://127.0.0.1:0');
    if ($probe === false) {
        throw new RuntimeException('Failed to allocate loopback port.');
    }
    $name = stream_socket_get_name($probe, false);
    $port = (int) substr($name, strrpos($name, ':') + 1);
    fclose($probe);

    $config = implode("\n", [
        "Port {$port}",
        'ListenAddress 127.0.0.1',
        "HostKey {$dir}/host_key",
        "PidFile {$dir}/sshd.pid",
        "AuthorizedKeysFile {$dir}/authorized_keys",
        'PubkeyAuthentication yes',
        'PasswordAuthentication no',
        'KbdInteractiveAuthentication no',
        'UsePAM no',
        'StrictModes no',
        "AllowUsers {$user}",
        "ForceCommand {$dir}/fake_scp.sh",
    ]) . "\n";
    file_put_contents("{$dir}/sshd_config", $config);

    $proc = proc_open(
        [$sshd, '-D', '-e', '-f', "{$dir}/sshd_config"],
        [0 => ['file', '/dev/null', 'r'], 1 => ['file', "{$dir}/sshd.log", 'w'], 2 => ['file', "{$dir}/sshd.log", 'a']],
        $pipes,
    );
    if (!is_resource($proc)) {
        throw new RuntimeException('Failed to start sshd.');
    }

    $ready = false;
    for ($i = 0; $i < 50; $i++) {
        $conn = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.1);
        if ($conn !== false) {
            fclose($conn);
            $ready = true;
            break;
        }
        usleep(100000);
    }
    if (!$ready) {
        $log = is_file("{$dir}/sshd.log") ? trim((string) file_get_contents("{$dir}/sshd.log")) : '';
        throw new RuntimeException('sshd did not start in time.' . ($log !== '' ? "\n{$log}" : ''));
    }

    $session = ssh2_connect('127.0.0.1', $port);
    if ($session === false || !ssh2_auth_pubkey_file($session, $user, "{$dir}/client_key.pub", "{$dir}/client_key")) {
        throw new RuntimeException('Failed to authenticate to local sshd.');
    }

    $receivedFile = "{$dir}/received.txt";
    var_dump(ssh2_scp_recv($session, '/truncated.txt', $receivedFile));
    var_dump(file_get_contents($receivedFile));

    $changedFile = "{$dir}/changed.txt";
    var_dump(ssh2_scp_recv($session, '/changed.txt', $changedFile));

    $smallFile = "{$dir}/small.bin";
    file_put_contents($smallFile, '0123456789');
    var_dump(ssh2_scp_send($session, $smallFile, '/full.bin'));

    // Larger than OpenSSH's 2 MiB channel window so the write must wait for window space
    $uploadFile = "{$dir}/upload.bin";
    file_put_contents($uploadFile, str_repeat('a', 4 * 1024 * 1024));
    var_dump(ssh2_scp_send($session, $uploadFile, '/upload.bin'));

    ssh2_set_timeout($session, 1);
    var_dump(ssh2_scp_send($session, $uploadFile, '/stall.bin'));
    ssh2_set_timeout($session, 0);

    ssh2_disconnect($session);
} finally {
    if (is_resource($proc)) {
        proc_terminate($proc);
        proc_close($proc);
    }
    foreach (glob("{$dir}/*") ?: [] as $file) {
        @unlink($file);
    }
    @rmdir($dir);
}
?>
--EXPECTF--
Warning: ssh2_scp_recv(): Error reading from remote file in %s on line %d
bool(false)
string(3) "abc"

Warning: ssh2_scp_recv(): scp: /changed.txt: Broken pipe in %s on line %d
bool(false)

Warning: ssh2_scp_send(): scp: /full.bin: No space left on device in %s on line %d
bool(false)

Warning: ssh2_scp_send(): The channel has been closed in %s on line %d
bool(false)

Warning: ssh2_scp_send(): Operation timed out in %s on line %d
bool(false)
