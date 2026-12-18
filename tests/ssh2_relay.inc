<?php
/* Test helper: forwards one TCP connection to the real SSH server until it has
 * been idle for one second (i.e. the handshake is over), then closes both ends,
 * so the client sees the server drop the connection after the handshake. Usage: php ssh2_relay.inc <host> <port> */
[, $host, $port] = $argv;

$srv = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
echo stream_socket_get_name($srv, false), "\n";
fflush(STDOUT);

$client = stream_socket_accept($srv, 10);
$upstream = stream_socket_client("tcp://$host:$port", $errno, $errstr, 10);
if (!$client || !$upstream) {
    exit(1);
}

$last = $start = microtime(true);
while (microtime(true) - $last < 1.0 && microtime(true) - $start < 30) {
    $read = [$client, $upstream];
    $write = $except = null;
    if (stream_select($read, $write, $except, 0, 100000) < 1) {
        continue;
    }
    foreach ($read as $from) {
        $data = fread($from, 8192);
        if ($data === '' || $data === false) {
            break 2;
        }
        fwrite($from === $client ? $upstream : $client, $data);
        $last = microtime(true);
    }
}
fclose($client);
fclose($upstream);
