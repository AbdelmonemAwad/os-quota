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
 * The block of the hosts over their quota, registered at every filter reload - never among the owner's
 * rules in Firewall: Rules, so turning the plugin off or removing it leaves nothing behind there, as
 * os-blocklists' block rules. Priority 1, quick, floating, both families, on the table quota_over
 * (scripts/quota/enforce.py fills it). Every one of them a block:
 *
 *   block in from <quota_over> to ! (self)                everything it sends past the firewall
 *   block in proto tcp from <quota_over> to (self) port   every TCP port of the firewall but DNS's and
 *                                                         the web GUI's, a range a rule
 *   block in proto udp from <quota_over> to (self) port   every UDP port of it but DNS's
 *   block in proto icmp (ipv6-icmp) from <quota_over>     ICMP to the firewall, and IP in IP (4), IPv6
 *            to (self), and proto 4, 41, 47, 50, 51       in IP (41), GRE (47), ESP (50) and AH (51)
 *   block in to <quota_over>                              and every new connection to it
 *
 * What a host over its quota keeps (settled point 7's starred choice) is DNS and the web GUI on the
 * firewall itself, and nothing else but the logon path below - kept, not given: those are left out of
 * the block, so what decides them is what decided them before the host went over - core's anti-lockout
 * rule (priority 5, its one interface, none when "Disable anti-lockout" is set) and the owner's own
 * rules. So nobody - the owner on his own PC among them - is locked out by a quota, and a host the
 * owner's rules keep away from the firewall or a domain controller (a guest network) is not let in by
 * going over one. A pass here would come before both: at priority 1 it would open them on every
 * interface.
 *
 * Core's own priority-1 rules come first - DHCP and IPv6's neighbour discovery among them - so the host
 * keeps its address and its link. The web GUI's ports are core's own anti-lockout choice without SSH: its
 * port, or 443 or 80 by its protocol, and 80 too when HTTPS redirects from it. TCP and UDP port 0 is
 * blocked by core's own rule. Another protocol addressed to the firewall itself is left to the owner's
 * rules: none of them takes a host's traffic further, as a tunnel's would.
 *
 * A port forward whose filter rule association is Pass is written "rdr pass": pf checks no filter rule
 * for it, these blocks among them, so what such a forward lets in is outside the block (README).
 *
 * The logon path, while a quota of a user or a group is on: kept the same way, not given. A blocked
 * address that cannot log on keeps its old user - the next user at that PC logs on with cached
 * credentials or not at all, the domain controller writes no event, and os-useridentity moves nothing
 * until the mapping's lifetime ends (480 minutes by default) - so what it sends to the domain controllers
 * os-useridentity names, and to the captive portal's own ports while os-useridentity takes the portal's
 * sessions, is left out of the block, and the owner's rules decide it as they did before it went over:
 *
 *   block in from <quota_over> to ! (self) tag QUOTA_OVER         not quick: marks what it sends past
 *   block in from <quota_over> to <domain controller> tag         the firewall, then what of that goes
 *            QUOTA_LOGON                                          to a domain controller
 *   block in quick from <quota_over> to ! (self) tagged           the block past the firewall, of the
 *            QUOTA_OVER                                           first mark only
 *
 * pf's tags are sticky (pf.conf(5)): a rule that is not the last to match still tags, and a later one
 * replaces the tag. Neither marking rule is quick, so neither decides: a packet no later rule passes is
 * blocked, as OPNsense's own default rule blocks it. The domain controllers are IPv4 (os-useridentity's
 * field), so IPv6 keeps the one block. The portal's ports - core's own, 8000 and 9000 plus each zone's
 * number, to which its redirect sends a client not logged on yet - are left out of the TCP blocks, as the
 * web GUI's are.
 *
 * A block stops new connections only; the ones already open are cut by the plugin's run (enforce.py).
 *
 * Registered only while the plugin is on and the alias quota_over is its own - External, switched on,
 * described 'Quotas:'. One of that name that is the owner's is never blocked: its addresses are his.
 * A rule this hook cannot register must not stop the ruleset from loading (os-xgs-npu issue 969): the hook
 * runs inside filter_configure_sync(), and at boot an error escaping it leaves the machine at a
 * single-user prompt. So anything that goes wrong is said in the system log and the reload goes on.
 * Settings are read out of $config, not through the plugin's model, as os-useridentity's hook reads its
 * own; the alias through OPNsense's Alias model, as os-blocklists' hook does.
 */

function quota_general()
{
    global $config;

    $general = $config['OPNsense']['Quota']['general'] ?? [];
    return is_array($general) ? $general : [];
}

function quota_enabled()
{
    return (quota_general()['enabled'] ?? '0') === '1';
}

/*
 * A value of config.xml's legacy array as its text: one the parser took as a list (an element named as
 * one of its list tags) is a list of one.
 */
function quota_text($value)
{
    if (is_array($value)) {
        $value = count($value) === 1 && isset($value[0]) && !is_array($value[0]) ? $value[0] : '';
    }
    return trim((string)$value);
}

/*
 * The rows of a list in the legacy array: one row is the row itself there, several a list of rows.
 */
function quota_rows($rows)
{
    if (!is_array($rows) || $rows === []) {
        return [];
    }
    return array_values(array_filter(isset($rows[0]) ? $rows : [$rows], 'is_array'));
}

/*
 * Whether a quota of a user or a group is switched on.
 */
function quota_people_on()
{
    global $config;

    foreach (quota_rows($config['OPNsense']['Quota']['quotas']['quota'] ?? []) as $row) {
        $on = !isset($row['enabled']) || quota_text($row['enabled']) === '1';
        if ($on && in_array(quota_text($row['kind'] ?? 'host'), ['user', 'group'], true)) {
            return true;
        }
    }
    return false;
}

/*
 * os-useridentity's settings while it is installed and switched on, or null.
 */
function quota_identity()
{
    global $config;

    $general = $config['OPNsense']['UserIdentity']['general'] ?? null;
    return is_array($general) && quota_text($general['enabled'] ?? '0') === '1' ? $general : null;
}

/*
 * The domain controllers os-useridentity names, each an IPv4 address (what is not one, its hook says in
 * the system log and leaves out).
 */
function quota_logon_servers(array $identity)
{
    $out = [];
    $text = quota_text($identity['domain_controllers'] ?? '');
    foreach (preg_split('/[\s,;]+/', $text, -1, PREG_SPLIT_NO_EMPTY) as $dc) {
        if (filter_var($dc, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            $out[$dc] = true;
        }
    }
    return array_keys($out);
}

/*
 * The captive portal's own ports on the firewall, while os-useridentity takes the portal's sessions: for
 * each zone switched on, core's 8000 plus its number (HTTPS) and 9000 plus it (HTTP), as
 * captiveportal.inc gives them.
 */
function quota_portal_ports(array $identity)
{
    global $config;

    if (quota_text($identity['portal'] ?? '0') !== '1') {
        return [];
    }
    $out = [];
    foreach (quota_rows($config['OPNsense']['captiveportal']['zones']['zone'] ?? []) as $zone) {
        $id = quota_text($zone['zoneid'] ?? '');
        if ((isset($zone['enabled']) && quota_text($zone['enabled']) !== '1') || !ctype_digit($id) || (int)$id > 19) {
            continue;
        }
        $out[] = (string)(8000 + (int)$id);
        $out[] = (string)(9000 + (int)$id);
    }
    return $out;
}

/*
 * The web GUI's ports, as core's filter_core_get_antilockout() gives them, without SSH's.
 */
function quota_gui_ports()
{
    global $config;

    $webgui = $config['system']['webgui'] ?? [];
    $webgui = is_array($webgui) ? $webgui : [];
    $https = ($webgui['protocol'] ?? '') == 'https';
    $ports = [empty($webgui['port']) ? ($https ? '443' : '80') : (string)$webgui['port']];
    if ($https && !isset($webgui['disablehttpredirect'])) {
        $ports[] = '80';
    }
    $ports = array_filter($ports, function ($port) {
        return ctype_digit($port) && (int)$port >= 1 && (int)$port <= 65535;
    });
    return array_values(array_unique($ports));
}

/*
 * Whether quota_over is the plugin's own alias, External and switched on.
 */
function quota_alias_ready()
{
    if (!class_exists('OPNsense\Firewall\Alias')) {
        return false;
    }
    foreach ((new \OPNsense\Firewall\Alias())->aliases->alias->iterateItems() as $alias) {
        if ((string)$alias->name !== 'quota_over') {
            continue;
        }
        return strpos((string)$alias->description, 'Quotas:') === 0 && (string)$alias->enabled === '1' &&
            (string)$alias->type === 'external';
    }
    return false;
}

/*
 * The ports of 1 to 65535 that are not among $kept, as OPNsense's FilterRule takes them - one port, or
 * one range 'from:to', a rule - in order.
 */
function quota_other_ports(array $kept)
{
    $kept = array_values(array_unique(array_map('intval', $kept)));
    sort($kept);
    $out = [];
    $from = 1;
    foreach ($kept as $port) {
        if ($port < $from || $port > 65535) {
            continue;
        }
        if ($port > $from) {
            $out[] = $port - 1 > $from ? $from . ':' . ($port - 1) : (string)$from;
        }
        $from = $port + 1;
    }
    if ($from <= 65535) {
        $out[] = $from < 65535 ? $from . ':65535' : '65535';
    }
    return $out;
}

/*
 * One of the blocks: priority 1, inbound, quick, floating, its family, described.
 */
function quota_block($fw, $family, array $rule, $descr)
{
    $fw->registerFilterRule(1, array_merge([
        'ipprotocol' => $family,
        'direction' => 'in',
        'type' => 'block',
        'quick' => true,
    ], $rule, ['descr' => 'Quotas: ' . $descr]));
}

function quota_firewall($fw)
{
    if (!quota_enabled()) {
        return $fw;
    }
    try {
        if (!quota_alias_ready()) {
            syslog(LOG_NOTICE, 'quota: the alias quota_over is not this plugin\'s, or not there yet - Apply makes it: no host is blocked');
            return $fw;
        }
        $from = ['from' => '<quota_over>'];
        $self = $from + ['to' => '(self)'];
        $identity = quota_people_on() ? quota_identity() : null;
        $logon = $identity !== null ? quota_logon_servers($identity) : [];
        $portal = $identity !== null ? quota_portal_ports($identity) : [];
        $tcp = quota_other_ports(array_merge(['53'], quota_gui_ports(), $portal));
        $udp = quota_other_ports(['53']);
        foreach (['inet', 'inet6'] as $family) {
            $past = $self + ['to_not' => true];
            if ($family == 'inet' && !empty($logon)) {
                quota_block($fw, $family, $past + ['quick' => false, 'tag' => 'QUOTA_OVER'],
                    'a host over its quota, past the firewall (a mark, not quick)');
                foreach ($logon as $dc) {
                    quota_block($fw, $family, $from + ['to' => $dc, 'quick' => false, 'tag' => 'QUOTA_LOGON'],
                        'a host over its quota, to a domain controller of User Identity: the owner\'s rules decide');
                }
                $past['tagged'] = 'QUOTA_OVER';
            }
            quota_block($fw, $family, $past, 'a host over its quota');
            foreach ($tcp as $ports) {
                quota_block($fw, $family, $self + ['protocol' => 'tcp', 'to_port' => $ports],
                    'a host over its quota, to the firewall but DNS and the web GUI');
            }
            foreach ($udp as $ports) {
                quota_block($fw, $family, $self + ['protocol' => 'udp', 'to_port' => $ports],
                    'a host over its quota, to the firewall but DNS');
            }
            /* ICMP; IP in IP, IPv6 in IP, GRE, ESP and AH - a tunnel to the firewall would carry it on. pf looks
             * through AH and filters what it carries, so AH meets the rule of the protocol inside; its own rule
             * meets only a fragment pf cannot look into (measured on the XGS 136, 2026-11-20) */
            foreach ([$family == 'inet' ? 'icmp' : 'ipv6-icmp', '4', '41', '47', '50', '51'] as $protocol) {
                quota_block($fw, $family, $self + ['protocol' => $protocol],
                    'a host over its quota, to the firewall');
            }
            quota_block($fw, $family, ['to' => '<quota_over>'], 'to a host over its quota');
        }
    } catch (\Throwable $e) {
        $GLOBALS['quota_selfcheck_error'] = $e->getMessage();   /* the self-check's dry run fails on it */
        syslog(LOG_ERR, 'quota: the block rules were left out: ' . $e->getMessage());
    }

    return $fw;
}
