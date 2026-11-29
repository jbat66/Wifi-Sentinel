<?php
// Run on pfSense via SSH. Emit only IPv4 lease and reservation fields.
date_default_timezone_set('UTC');

function dhcpRow($mac, $ip, $hostname, $iface = '', $description = '', $start = 0, $end = 0) {
    if (!preg_match('/^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/iD', $mac) ||
        ($ip !== '' && !filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4))) {
        return null;
    }
    return [
        'mac' => strtoupper($mac), 'ip' => $ip, 'hostname' => substr($hostname, 0, 253),
        'iface' => substr($iface, 0, 80), 'description' => substr($description, 0, 200),
        'start' => $start, 'end' => $end,
    ];
}

function keaLeases() {
    $socket = @stream_socket_client('unix:///var/run/kea/kea4-ctrl-socket', $errno, $reason, 2);
    if (!$socket) {
        return ['error' => 'The SSH user could not open the Kea IPv4 lease socket.'];
    }
    stream_set_timeout($socket, 2);
    $query = '{"command":"lease4-get-all"}';
    if (fwrite($socket, $query) !== strlen($query)) {
        fclose($socket);
        return ['error' => 'The read-only Kea lease query could not be sent.'];
    }
    $response = stream_get_contents($socket, 4000000);
    $timedOut = stream_get_meta_data($socket)['timed_out'];
    fclose($socket);
    $json = is_string($response) && !$timedOut ? json_decode($response, true) : null;
    $result = $json[0] ?? $json;
    if (($result['result'] ?? null) === 3) {
        return ['rows' => []];
    }
    if (($result['result'] ?? null) !== 0 || !is_array($result['arguments']['leases'] ?? null)) {
        return ['error' => 'Kea did not return a usable IPv4 lease list.'];
    }
    $rows = [];
    foreach ($result['arguments']['leases'] as $lease) {
        $start = (int) ($lease['cltt'] ?? 0);
        $end = $start + (int) ($lease['valid-lft'] ?? 0);
        if (($lease['state'] ?? 0) !== 0 || !$start || $end <= time()) {
            continue;
        }
        $row = dhcpRow($lease['hw-address'] ?? '', $lease['ip-address'] ?? '', $lease['hostname'] ?? '',
            '', '', $start, $end);
        if ($row && $row['ip'] !== '') {
            $rows[] = $row;
        }
    }
    return ['rows' => $rows];
}

function iscLeases() {
    $file = @fopen('/var/dhcpd/var/db/dhcpd.leases', 'r');
    if (!$file) {
        return ['error' => 'The SSH user could not read the ISC IPv4 lease file.'];
    }
    $rows = [];
    $depth = 0;
    $lease = [];
    while (($line = fgets($file)) !== false) {
        if ($depth === 0) {
            if (preg_match('/^lease\s+(\d+\.\d+\.\d+\.\d+)\s+\{\s*$/', $line, $match)) {
                $depth = 1;
                $lease = ['ip' => $match[1]];
            }
            continue;
        }
        $line = trim($line);
        if ($line === '}') {
            if (--$depth !== 0) {
                continue;
            }
            $ip = $lease['ip'];
            unset($rows[$ip]); // Later records supersede earlier assignments.
            if (($lease['state'] ?? '') === 'active' && ($lease['end'] ?? 0) > time()) {
                $row = dhcpRow($lease['mac'] ?? '', $ip, $lease['hostname'] ?? '', '', '',
                    $lease['start'] ?? 0, $lease['end']);
                if ($row) {
                    $rows[$ip] = $row;
                }
            }
        } elseif (str_ends_with($line, '{')) {
            $depth++;
        } elseif ($depth === 1) {
            if (preg_match('/^binding state (\w+);$/', $line, $match)) {
                $lease['state'] = $match[1];
            } elseif (preg_match('/^hardware ethernet ([0-9a-f:]+);$/i', $line, $match)) {
                $lease['mac'] = $match[1];
            } elseif (preg_match('/^client-hostname "([^"]*)";$/', $line, $match)) {
                $lease['hostname'] = $match[1];
            } elseif (preg_match('/^(starts|ends)\s+(?:\d+\s+([\d\/]+ [\d:]+)|epoch\s+(\d+));$/', $line, $match)) {
                $lease[$match[1] === 'starts' ? 'start' : 'end'] = empty($match[3])
                    ? (int) strtotime($match[2]) : (int) $match[3];
            } elseif ($line === 'ends never;') {
                $lease['end'] = 253402300799;
            }
        }
    }
    fclose($file);
    return ['rows' => array_values($rows)];
}

function reservations($config) {
    if (!$config) {
        return ['error' => 'The SSH user could not read the pfSense DHCP reservations.'];
    }
    $rows = [];
    if (!isset($config->dhcpd)) {
        return ['rows' => $rows];
    }
    foreach ($config->dhcpd->children() as $id => $scope) {
        if (!isset($scope->enable)) {
            continue;
        }
        $iface = (string) ($config->interfaces->{$id}->descr ?? '');
        foreach ($scope->staticmap as $mapping) {
            $row = dhcpRow((string) $mapping->mac, (string) $mapping->ipaddr, (string) $mapping->hostname,
                $iface ?: strtoupper($id), (string) $mapping->descr);
            if ($row) {
                $rows[] = $row;
            }
        }
    }
    return ['rows' => $rows];
}

$config = function_exists('simplexml_load_file')
    ? (@simplexml_load_file('/conf/config.xml', 'SimpleXMLElement', LIBXML_NONET) ?:
        @simplexml_load_file('/cf/conf/config.xml', 'SimpleXMLElement', LIBXML_NONET))
    : false;
$backend = $config ? (string) $config->dhcpbackend : '';
$useKea = $backend === 'kea' || ($backend === '' && file_exists('/var/run/kea/kea4-ctrl-socket'));
$leases = $useKea ? keaLeases() : iscLeases();
$maps = reservations($config);
$limitError = ['error' => 'The DHCP result exceeds the collection limit.'];
if (count($leases['rows'] ?? []) > 4096) {
    $leases = $limitError;
}
if (count($maps['rows'] ?? []) > 4096) {
    $maps = $limitError;
}
echo json_encode(['backend' => $useKea ? 'Kea' : 'ISC DHCP', 'leases' => $leases, 'reservations' => $maps],
    JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR), "\n";
