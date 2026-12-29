<?php

/*
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
 * Origin: os-quota (https://github.com/AbdelmonemAwad/os-quota). These lines bind every copy of
 * this file and every work made from it or from any part of it, whole or in excerpt: a port, a
 * translation into any human or programming language, a rewording, a restructuring or a rewrite,
 * and anything an automated system - a machine-learning model, a code or text generator - produces
 * with this file or any part of it as its input. Each such work keeps these lines and the
 * BSD-2-Clause licence text, as the licence's first condition requires. Removing, shortening or
 * rewording these lines, or presenting such a work without them, infringes the author's copyright.
 *
 * The plugin's model (models/OPNsense/Quota/Quota.php) and what it checks a host with (library
 * OPNsense\Quota\Host), run as a Save runs them, with stand-ins for what they reach of OPNsense:
 * BaseModel, whose fields' own checks give nothing here, as for valid entries, and Message.
 *
 * What is checked: a host one address - IPv4 or IPv6, written as pf prints it - or one MAC, written
 * with colons, hyphens or neither; refused, an address that is unspecified, "this network", loopback,
 * link-local, multicast or the IPv4 broadcast, a MAC all zeros, the broadcast or multicast, a network,
 * a name; a row with neither volume nor minutes told on its volume; minutes past what its cycle holds
 * told on its minutes; each row told on its own fields; a host's row without a host told on it, a
 * user's or a group's without its User Identity row told on that field, and its Host not looked at;
 * and the model's own XML in step - its defaults (off, 100 KB, Near the limit 80 %, alerts on), its
 * options (the kinds, the cycles, the weekdays), the month's days - with scripts/quota/settings.py's,
 * and none of its elements named as one of OPNsense's legacy list tags.
 *
 *   php tools/test-model.php
 */

namespace OPNsense\Base\Messages {
    class Message
    {
        private $message;
        private $field;

        public function __construct($message, $field = '')
        {
            $this->message = $message;
            $this->field = $field;
        }

        public function getMessage()
        {
            return $this->message;
        }

        public function getField()
        {
            return $this->field;
        }
    }
}

namespace OPNsense\Base {
    class Messages implements \IteratorAggregate
    {
        public $all = [];

        public function appendMessage($message)
        {
            $this->all[] = $message;
        }

        public function getIterator(): \Iterator
        {
            return new \ArrayIterator($this->all);
        }
    }

    class Rows
    {
        private $rows;

        public function __construct($rows)
        {
            $this->rows = $rows;
        }

        public function iterateItems()
        {
            foreach ($this->rows as $uuid => $row) {
                yield $uuid => (object)$row;
            }
        }
    }

    abstract class BaseModel
    {
        public static $rows = [];
        public $quotas;

        public function __construct()
        {
            $this->quotas = (object)['quota' => new Rows(self::$rows)];
        }

        public function performValidation($validateFullModel = false)
        {
            return new Messages();
        }
    }
}

namespace {
    if (!function_exists('gettext')) {
        function gettext($text)
        {
            return $text;
        }
    }

    $root = dirname(__DIR__);
    require $root . '/src/opnsense/mvc/app/library/OPNsense/Quota/Host.php';
    require $root . '/src/opnsense/mvc/app/models/OPNsense/Quota/Quota.php';

    use OPNsense\Base\BaseModel;
    use OPNsense\Quota\Host;
    use OPNsense\Quota\Quota;

    $failed = 0;
    $checks = 0;

    function check($ok, $what)
    {
        global $failed, $checks;
        $checks++;
        if (!$ok) {
            $failed++;
            echo "FAIL $what\n";
        } else {
            echo "ok   $what\n";
        }
    }

    /* [[field, message]] of a Save with these rows */
    function saved($rows)
    {
        BaseModel::$rows = $rows;
        $out = [];
        foreach ((new Quota())->performValidation() as $message) {
            $out[] = [$message->getField(), $message->getMessage()];
        }
        return $out;
    }

    function row($host, $volume = '1000', $minutes = '', $cycle = 'day', $kind = 'host', $user = '', $group = '')
    {
        return ['host' => $host, 'volume' => $volume, 'minutes' => $minutes, 'cycle' => $cycle, 'kind' => $kind,
                'identity_user' => $user, 'identity_group' => $group];
    }

    $taken = [
        '192.0.2.10' => ['address', '192.0.2.10'],
        '2001:DB8:1::0010' => ['address', '2001:db8:1::10'],
        '198.51.100.255' => ['address', '198.51.100.255'],
        '02:00:00:AA:BB:CC' => ['mac', '02:00:00:aa:bb:cc'],
        '02-00-00-aa-bb-cc' => ['mac', '02:00:00:aa:bb:cc'],
        '020000aabbcc' => ['mac', '02:00:00:aa:bb:cc'],
        ' de:ad:be:ef:00:01 ' => ['mac', 'de:ad:be:ef:00:01'],
    ];
    foreach ($taken as $text => $want) {
        check(Host::parse($text) === $want, "a host: \"$text\" taken as " . implode(' ', $want));
    }
    foreach (['0.0.0.0', '0.1.2.3', '127.0.0.1', '169.254.10.1', '224.0.0.251', '239.1.1.1', '255.255.255.255', '::', '::1',
              'fe80::1', 'febf::1', 'ff02::1', '00:00:00:00:00:00', 'ff:ff:ff:ff:ff:ff', '01:00:5e:00:00:fb', '33:33:00:00:00:01',
              '192.0.2.0/24', '2001:db8::/64', 'host.example', '02:00:00:aa:bb', '02:00:00:aa-bb:cc', ''] as $text) {
        check(Host::parse($text) === null, "not a host: \"$text\"");
    }

    check(saved(['u1' => row('192.0.2.10'), 'u2' => row('02:00:00:aa:bb:cc', '', '120')]) === [],
        'a quota by volume on an address and one by time on a MAC: taken');
    check(saved(['u1' => row('192.0.2.0/24')]) === [['quotas.quota.u1.host', 'An IPv4 or IPv6 address, or a MAC address.']],
        'a network: refused on the host');
    check(saved(['u1' => row('192.0.2.10', '', '')]) === [['quotas.quota.u1.volume', 'Give a volume, minutes of use, or both.']],
        'neither volume nor minutes: told on the volume');
    check(saved(['u1' => row('192.0.2.10', '', '1441', 'day'), 'u2' => row('192.0.2.11', '', '10081', 'week'),
                 'u3' => row('192.0.2.12', '', '44640', 'month'), 'u4' => row('192.0.2.13', '', '1440', 'day')]) ===
        [['quotas.quota.u1.minutes', 'A cycle of this length holds 1440 minutes at most.'],
         ['quotas.quota.u2.minutes', 'A cycle of this length holds 10080 minutes at most.']],
        'minutes past what the cycle holds: told on the minutes of those rows alone');
    check(saved(['u1' => row('host.example', '', '')]) ===
        [['quotas.quota.u1.host', 'An IPv4 or IPv6 address, or a MAC address.'],
         ['quotas.quota.u1.volume', 'Give a volume, minutes of use, or both.']], 'two faults of one row: both told');
    check(saved(['u1' => row('', '1')]) === [['quotas.quota.u1.host', 'Give the host: an IPv4 or IPv6 address, or a MAC address.']],
        'a host\'s row without a host: told on the host');
    check(saved(['u1' => row('', '1', '', 'day', 'user', 'a1'), 'u2' => row('host.example', '1', '', 'week', 'group', '', 'g1')]) === [],
        'a user\'s and a group\'s row with their User Identity rows: taken, their Host not looked at');
    check(saved(['u1' => row('', '1', '', 'day', 'user', '', 'g1'), 'u2' => row('', '1', '', 'day', 'group', 'a1', '')]) ===
        [['quotas.quota.u1.identity_user', 'Choose a user of User Identity.'],
         ['quotas.quota.u2.identity_group', 'Choose a group of User Identity.']],
        'a user\'s row without a user, a group\'s without a group: each told on its own field');
    check(saved(['u1' => array_merge(row('192.0.2.10'), ['kind' => ''])]) === [], 'a row with no kind, as of the first release: a host\'s');

    /* the model's XML and the scripts' reading of it - read as text: not every PHP the checks run on has
       SimpleXML */
    $xml = file_get_contents($root . '/src/opnsense/mvc/app/models/OPNsense/Quota/Quota.xml');
    $settings = file_get_contents($root . '/src/opnsense/scripts/quota/settings.py');
    function element($xml, $path)
    {
        foreach (explode('/', $path) as $tag) {
            if (!preg_match('#<' . $tag . '\b[^>]*>(.*?)</' . $tag . '>#s', $xml, $m)) {
                return null;
            }
            $xml = $m[1];
        }
        return trim($xml);
    }
    check(element($xml, 'general/enabled/Default') === '0', 'the model: off by default');
    $form = file_get_contents($root . '/src/opnsense/mvc/app/controllers/OPNsense/Quota/forms/general.xml');
    check(element($xml, 'general/minute_threshold/Default') === null &&
        element($xml, 'general/minute_threshold/Required') === 'N' && strpos($settings, 'MINUTE_KB = 100') !== false &&
        strpos($form, "Empty: the plugin's own value, 100 KB in this release") !== false,
        "the minute threshold: empty by default - no default saved into config.xml, where a later release's " .
        "could not reach it - and empty is settings.py's provisional 100 KB, which the help names");
    preg_match_all('#<(\w+)>[^<]*</\1>#', (string)element($xml, 'quotas/quota/cycle/OptionValues'), $found);
    $options = $found[1];
    check($options === ['day', 'week', 'month'] && strpos($settings, "CYCLES = ('day', 'week', 'month')") !== false &&
        array_keys(Quota::CYCLE_MINUTES) === $options, 'the cycles: the same three in the model, its check and settings.py');
    check(element($xml, 'quotas/quota/minutes/MaximumValue') === '44640' && Quota::CYCLE_MINUTES['month'] === 44640,
        'the longest time quota is a month of 31 days');
    preg_match_all('#<(\w+)>[^<]*</\1>#', (string)element($xml, 'quotas/quota/kind/OptionValues'), $found);
    check($found[1] === ['host', 'user', 'group'] && array_keys(Quota::KIND_FIELDS) === $found[1] &&
        strpos($settings, "KINDS = ('host', 'user', 'group')") !== false && element($xml, 'quotas/quota/kind/Default') === 'host',
        'the kinds: the same three in the model, its check and settings.py; a host\'s by default');
    preg_match_all('#value="(\d)"#', (string)element($xml, 'quotas/quota/week_day/OptionValues'), $found);
    check($found[1] === ['1', '2', '3', '4', '5', '6', '7'] && element($xml, 'quotas/quota/week_day/Default') === '1',
        'the weekdays: 1 to 7, Monday first and by default, as cycles.py numbers them');
    check(element($xml, 'quotas/quota/month_day/MinimumValue') === '1' && element($xml, 'quotas/quota/month_day/MaximumValue') === '31' &&
        element($xml, 'quotas/quota/month_day/Default') === '1', 'the day of the month: 1 to 31, the 1st by default');
    check(element($xml, 'general/near_percent/Default') === '80' && strpos($settings, 'NEAR_PERCENT = 80') !== false &&
        element($xml, 'general/alerts/Default') === '1', 'Near the limit 80 % and the alerts on by default, as settings.py has them');
    preg_match('#<identity_user\b[^>]*>.*?<source>([^<]+)</source>\s*<items>([^<]+)</items>#s', $xml, $user);
    preg_match('#<identity_group\b[^>]*>.*?<source>([^<]+)</source>\s*<items>([^<]+)</items>#s', $xml, $group);
    check(array_slice($user, 1) === ['OPNsense.UserIdentity.UserIdentity', 'users.user'] &&
        array_slice($group, 1) === ['OPNsense.UserIdentity.UserIdentity', 'groups.group'] &&
        strpos($settings, "'OPNsense/UserIdentity/users/user'") !== false &&
        strpos($settings, "'OPNsense/UserIdentity/groups/group'") !== false,
        'a user and a group from os-useridentity\'s rows, the same ones settings.py reads');
    /* config.inc's listtags() of OPNsense 26.7: an element of one of these names is read into the legacy
       array as a list wherever it is */
    $listtags = ['acls', 'alias', 'aliasurl', 'allowedip', 'allowedhostname', 'authserver', 'bridged', 'build_port_path',
        'ca', 'cacert', 'cert', 'crl', 'clone', 'config', 'container', 'columnitem', 'dhcp_ranges', 'disk', 'dnsserver',
        'dnsupdate', 'domainoverrides', 'element', 'encryption-algorithm-option', 'field', 'fieldname', 'gateway_item',
        'gateway_group', 'gif', 'gre', 'group', 'hash-algorithm-option', 'hosts', 'ifgroupentry', 'igmpentry',
        'interface_array', 'item', 'key', 'lagg', 'lbpool', 'member', 'menu', 'mobilekey', 'monitor_type', 'mount', 'npt',
        'ntpserver', 'onetoone', 'openvpn-server', 'openvpn-client', 'openvpn-csc', 'option', 'package', 'passthrumac',
        'phase1', 'phase2', 'ppp', 'pppoe', 'priv', 'proxyarpnet', 'pool', 'pages', 'pipe', 'radnsserver', 'roll', 'route',
        'row', 'rrddatafile', 'rule', 'schedule', 'service', 'servernat', 'servers', 'serversdisabled', 'staticmap',
        'subqueue', 'tab', 'timerange', 'tunnel', 'user', 'vip', 'virtual_server', 'vlan', 'winsserver', 'wolentry',
        'widget'];
    preg_match_all('#<([A-Za-z_][\w-]*)\s+type="#', $xml, $found);
    check(array_values(array_intersect($found[1], $listtags)) === [],
        'no field of the model named as a legacy list tag (user, group, alias...), which config.inc would read as a list');
    /* the field, not the kind's option of the same name */
    preg_match('#<host type="TextField">.*?<Mask>(.*?)</Mask>#s', $xml, $m);
    $mask = $m[1] ?? '';
    $through = true;
    foreach (array_keys($taken) as $text) {
        $through = $through && preg_match($mask, trim($text)) === 1;
    }
    check($through, 'every host Host takes passes the field\'s own mask first');

    echo $failed ? "$failed of $checks checks failed\n" : "$checks checks passed\n";
    exit($failed ? 1 : 0);
}
