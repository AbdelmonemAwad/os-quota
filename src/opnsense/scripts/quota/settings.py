#!/usr/local/bin/python3
#-
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-quota (https://github.com/AbdelmonemAwad/os-quota). These lines bind every copy of this
# file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
#
"""Quotas' settings, read straight out of config.xml by element name: the plugin's own
(models/OPNsense/Quota/Quota.xml - the names here are not free), the alias it owns in Firewall:
Aliases, what it reads of os-xgs-npu's XGS: Settings - the cut list, and whether the hardware's counts
are given to pf - and os-useridentity's users and groups, whose pf tables hold the addresses a quota
for a user or a group counts.

Nothing here writes. A config.xml that cannot be read gives the defaults with read False, and every
caller does nothing it would regret on them: the plugin is off by default. One that is being saved is
waited for first (tree()).

    settings.py enabled    {"enabled": ..., "read": ...} - for the installer and the package's scripts
"""

import ipaddress
import json
import re
import sys
import time
import xml.etree.ElementTree as ET

CONFIG = '/conf/config.xml'
SAVE_WAIT = 5.0         # seconds a save of config.xml under way is waited for, at most
SAVE_LOOK = 0.1         # and between two looks at it meanwhile

# A minute of use is a minute in which the host moved more than this many kilobytes (1 KB = 1,000
# bytes), both ways together. PROVISIONAL: it is to come from a lab measurement of an idle real
# device on both appliances, which has not been taken yet (the first lab's machine had no way out, so it
# sent nothing). Settings' "Minute of use above" is empty unless the owner types a value, and empty is
# this number - so a release that changes it changes it on every firewall left at the plugin's own value.
# forms/general.xml's help names it.
MINUTE_KB = 100

# The pf table of the hosts over their quota: an External alias in Firewall: Aliases, written by
# aliases.php, so XGS: Settings' cut list can name it.
ALIAS = 'quota_over'
DESCRIPTION = 'Quotas: hosts over their quota'
OWNED = 'Quotas:'

CYCLES = ('day', 'week', 'month')
KINDS = ('host', 'user', 'group')
MB = 1000 * 1000

# The page's "near the limit", and the alert before the limit: this share of a quota or more.
NEAR_PERCENT = 80

# os-useridentity's tables: an External alias each, named uid_ (its model's mask), whose pf table of the
# same name holds the addresses of the user or the group now.
IDENTITY_TABLE = re.compile(r'^uid_[A-Za-z0-9_]{1,27}$')

MAC = re.compile(r'^[0-9a-f]{2}([:-]?)[0-9a-f]{2}(\1[0-9a-f]{2}){4}$')


def _text(node, tag, default=''):
    if node is None:
        return default
    found = node.findtext(tag)
    return default if found is None else found.strip()


def _int(text, default, low, high):
    try:
        value = int(text)
    except (TypeError, ValueError):
        return default
    return value if low <= value <= high else default


def mac(text):
    """The MAC in one form - six pairs of lower-case digits joined by colons - or None."""
    text = (text or '').strip().lower()
    if not MAC.match(text):
        return None
    digits = re.sub(r'[:-]', '', text)
    return ':'.join(digits[i:i + 2] for i in range(0, 12, 2))


def usable(address):
    """Whether an address can be a host's: not unspecified, loopback, link-local, multicast or the IPv4
    broadcast - those are never one device's traffic through the firewall."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.is_unspecified or ip.is_loopback or ip.is_link_local or ip.is_multicast:
        return False
    # IPv4: the broadcast, and 0.0.0.0/8 - "this network", never a host's own source
    return not (ip.version == 4 and (int(ip) == 0xffffffff or int(ip) >> 24 == 0))


def host(text):
    """What a quota's Host names: ('address', the address as pf prints it) for an IPv4 or IPv6 address,
    ('mac', the MAC in lower case with colons - 02:00:00:aa:bb:cc) for a MAC, None for anything else.
    Quota.php refuses the same."""
    text = (text or '').strip()
    found = mac(text)
    if found:
        first = int(found[:2], 16)
        if found in ('00:00:00:00:00:00', 'ff:ff:ff:ff:ff:ff') or first & 1:
            return None
        return ('mac', found)
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if not usable(str(ip)):
        return None
    return ('address', ip.compressed)


def identities(root):
    """({uuid: {'kind', 'name', 'enabled', 'table'}}, whether os-useridentity is on): its users and
    groups, table the name of the row's alias when it is one of its tables, else None."""
    found = {}
    for path, kind in (('OPNsense/UserIdentity/users/user', 'user'), ('OPNsense/UserIdentity/groups/group', 'group')):
        for node in root.findall(path):
            table = _text(node, 'alias')
            found[node.get('uuid') or ''] = {
                'kind': kind, 'name': _text(node, 'name'), 'enabled': _text(node, 'enabled', '1') == '1',
                'table': table if IDENTITY_TABLE.match(table) else None,
            }
    general = root.find('OPNsense/UserIdentity/general')
    return found, general is not None and _text(general, 'enabled', '0') == '1'


def quota_rows(root):
    """The quota rows, each with its uuid, in config order; a row the scripts cannot read is kept with
    host None (a host's) or who None (a user's or a group's) so the page can say so.

    A quota is a host's (kind host, as every row of the first release), or a user's or a group's of os-useridentity:
    who is then that row of its Users or Groups - its name, whether it is on there, and its pf table - or
    None when os-useridentity has no such row (taken out, or os-useridentity not installed). A group's
    quota is the group's own: what all the addresses its table holds move, together."""
    out = []
    people, identity_on = identities(root)
    for node in root.findall('OPNsense/Quota/quotas/quota'):
        volume = _int(_text(node, 'volume'), 0, 1, 1000000000)
        minutes = _int(_text(node, 'minutes'), 0, 1, 44640)
        cycle = _text(node, 'cycle', 'day')
        kind = _text(node, 'kind', 'host')
        kind = kind if kind in KINDS else 'host'
        ref = _text(node, 'identity_' + kind) if kind != 'host' else ''
        who = people.get(ref) if ref else None
        if who is not None and who['kind'] != kind:
            who = None
        if who is not None:
            who = dict(who, uuid=ref, on=identity_on and who['enabled'])
        out.append({
            'uuid': node.get('uuid') or '',
            'enabled': _text(node, 'enabled', '1') == '1',
            'kind': kind,
            'host_text': _text(node, 'host') if kind == 'host' else (who['name'] if who else ''),
            'host': host(_text(node, 'host')) if kind == 'host' else None,
            'ref': ref,
            'who': who,
            'volume': volume * MB if volume else None,
            'minutes': minutes or None,
            'cycle': cycle if cycle in CYCLES else 'day',
            'week_day': _int(_text(node, 'week_day'), 1, 1, 7),
            'month_day': _int(_text(node, 'month_day'), 1, 1, 31),
            'description': _text(node, 'description'),
        })
    return out


def tree(path=None):
    """config.xml's root element, or None when it cannot be read.

    OPNsense saves the file in place: Config::save() empties it, builds the new text and then writes it,
    each save of a page and write_config()'s alike, so a read that meets a save finds nothing in it, or a
    text without its end. Neither parses, and neither is a broken configuration (issue 21): the file is looked
    at again until it is whole, SAVE_WAIT seconds at most, and only then is it unreadable. Its lock is not
    waited for: a page's action holds it from its start, over a file that is whole. It is read in one piece,
    as a save between two pieces would spoil what began whole. A file that is not there is not being saved."""
    give_up = time.monotonic() + SAVE_WAIT
    while True:
        try:
            with open(path or CONFIG, 'rb') as handle:
                text = handle.read()
            return ET.fromstring(text)
        except OSError:
            return None
        except ET.ParseError:
            if time.monotonic() >= give_up:
                return None
        time.sleep(SAVE_LOOK)


def read(path=None):
    return settings_in(tree(path))


def both(path=None):
    """read() and alias() of one reading: what the two say is then of one configuration."""
    root = tree(path)
    return settings_in(root), alias_in(root)


def settings_in(root):
    out = {
        'read': False, 'enabled': False, 'minute_bytes': MINUTE_KB * 1000, 'quotas': [],
        'near': NEAR_PERCENT / 100.0, 'alerts': True, 'xgs': False, 'cut_lists': [], 'count_to_pf': None, 'cut_in_hardware': None, 'cut_added': [],
    }
    if root is None:
        return out
    out['read'] = True
    general = root.find('OPNsense/Quota/general')
    if general is not None:
        out['enabled'] = _text(general, 'enabled', '0') == '1'
        # empty, or nothing there: the plugin's own value
        out['minute_bytes'] = _int(_text(general, 'minute_threshold'), MINUTE_KB, 0, 1000000) * 1000
        out['cut_added'] = [u for u in _text(general, 'cut_added').split(',') if u.strip()]
        out['near'] = _int(_text(general, 'near_percent'), NEAR_PERCENT, 1, 99) / 100.0
        out['alerts'] = _text(general, 'alerts', '1') != '0'
    out['quotas'] = quota_rows(root)
    xgs = root.find('OPNsense/XGS/general')
    out['xgs'] = xgs is not None
    if xgs is not None:
        out['cut_lists'] = [u.strip() for u in _text(xgs, 'cut_lists').split(',') if u.strip()]
        out['count_to_pf'] = _text(xgs, 'count_to_pf', '1') != '0'
        out['cut_in_hardware'] = _text(xgs, 'cut_in_hardware', '1') != '0'
    return out


def alias(path=None):
    """The alias named quota_over in Firewall: Aliases: {'uuid', 'enabled', 'type', 'ours'}, or None when
    there is none. It is the plugin's when its description says so (aliases.php writes it). None too when
    config.xml cannot be read: whoever acts on there being none asks both() instead."""
    return alias_in(tree(path))


def alias_in(root):
    if root is None:
        return None
    for node in root.findall('OPNsense/Firewall/Alias/aliases/alias'):
        if _text(node, 'name') != ALIAS:
            continue
        return {
            'uuid': node.get('uuid') or '',
            'enabled': _text(node, 'enabled', '1') == '1',
            'type': _text(node, 'type'),
            'ours': _text(node, 'description').startswith(OWNED),
        }
    return None


def main(argv):
    if argv[1:2] == ['enabled']:
        conf = read()
        print(json.dumps({'enabled': conf['enabled'], 'read': conf['read']}))
        return 0
    print('usage: settings.py enabled', file=sys.stderr)
    print('settings.py, from os-quota (https://github.com/AbdelmonemAwad/os-quota)', file=sys.stderr)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
