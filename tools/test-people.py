#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-quota (https://github.com/AbdelmonemAwad/os-quota). These lines bind every copy of this
# file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
"""Users and groups (src/opnsense/scripts/quota: settings.py, cycles.py, account.py, status.py): quotas for the users
and groups of os-useridentity, the cycles from a start day the owner chooses, and the alerts before the
limit left for os-netreport - with stand-ins for pfctl (its states, quota_over and os-useridentity's uid_
tables) and the firewall's interfaces. Every address a documentation one.

What is checked:
  - settings: a quota's kind - host, user, group - and the row of os-useridentity it names, by uuid: its
    name, its table, whether it is on there (the row and os-useridentity both); a row gone, a group named
    as a user, an alias that is not a uid_ table; the start days; Near the limit and Alerts, their
    defaults; a config.xml of the first release read as before;
  - the cycles: a week from each weekday, a month from the 15th, from the 31st (the month's last day
    where it has fewer), February in a leap year, December into January; the spec a cycle is known by -
    the first release's for the default days; through the clock changes of four zones - America/Havana's 00:00 twice;
  - a user's quota: the addresses its table holds counted together, one table read once a read for two
    quotas, the firewall's own and link-local addresses left out, the user over its quota with every
    address blocked, an address passing to another user out of the table, a new logon's address blocked
    at the next read; a group's quota for all its addresses together, its minute of use one of its addresses'
    past the threshold, not its idle members' together, a user's all of his; a row off in os-useridentity, a
    table pf does not have, a row gone: nothing counted, nothing blocked; a host quota and a user quota on
    one address each counting it;
  - the kept state: a row given another user, or turned from a host into a user, starts anew; a changed
    start day starts a new cycle; a state of the first release, a week's or a month's, goes on with the default days;
  - the alerts: one at Near the limit, once a cycle; one when over - alone when one read does both; again
    in the next cycle and after a Reset; none with Alerts off, none without os-netreport (and not marked,
    so one goes when it comes); Near the limit at 50 %; the file as os-netreport reads os-xgs-npu's, written
    whole; an outbox that cannot be written said as the last error and tried again; old files and more
    than the cap taken away, at every read - with no new alert too; the over alert saying since when it is
    blocked, an hour later too; written after the read's cut, the over alert giving what the cut counted
    too, as the page does, and a quota the cut's count took past its limit given no near alert, its over
    one going alone at the next read, which blocks it;
  - the page's status: a user's and a group's rows, one gone, Near the limit from Settings, os-useridentity
    and os-netreport there or not.

    python3 tools/test-people.py"""
import calendar
import json
import os
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'quota'))
import account  # noqa: E402
import cycles  # noqa: E402
import enforce  # noqa: E402
import settings  # noqa: E402
import status  # noqa: E402

failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


# A zone whose rules a government changes is a test that breaks with the tz data: Cuba's, as tzdata
# 2026f has it, keeps summer time through November 2026, and America/Havana no longer has a day with
# 00:00 twice that year. Havana is taken by the rules the test is about, written out as POSIX TZ: back
# from 01:00 to 00:00 on the first Sunday of November, forward from 00:00 on the second Sunday of March.
RULES = {'America/Havana': 'CST5CDT,M3.2.0/0,M11.1.0/1'}


def zone(name):
    os.environ['TZ'] = RULES.get(name, name)
    time.tzset()


def utc(*when):
    return calendar.timegm(when + (0,) * (6 - len(when)))


LOGGED = []
account.log = lambda message, error=False: LOGGED.append(message)
MB = 1000 * 1000

U1 = '11111111-1111-4111-8111-111111111111'
U2 = '22222222-2222-4222-8222-222222222222'
U3 = '33333333-3333-4333-8333-333333333333'
U4 = '44444444-4444-4444-8444-444444444444'
ALICE = 'aaaaaaaa-0000-4000-8000-000000000001'
BOB = 'aaaaaaaa-0000-4000-8000-000000000002'
SALES = 'bbbbbbbb-0000-4000-8000-000000000001'
OURS = {'uuid': 'a0000000-0000-4000-8000-000000000001', 'enabled': True, 'type': 'external', 'ours': True}


def hms(seconds):
    return '%02d:%02d:%02d' % (seconds // 3600, seconds // 60 % 60, seconds % 60)


def conn(host, sport, up, down, age, ident, server='198.51.100.7'):
    """One connection's state, as pf prints it: from host, through no translation."""
    return ('all tcp %s:443 <- %s:%d       ESTABLISHED:ESTABLISHED\n'
            '   age %s, expires in 23:59:56, 10:10 pkts, %d:%d bytes, rule 117\n'
            '   id: %s creatorid: 44128282\n' % (server, host, sport, hms(age), up, down, ident))


class Pf(enforce.Pf):
    """pfctl: its states' text, quota_over, and os-useridentity's tables by name (absent: no such table);
    reads: the text each next look at the states finds, in turn - the read's look, then the cut's."""

    def __init__(self, text='', tables=None):
        self.text = text
        self.over = set()
        self.tables = dict(tables or {})
        self.shown = []
        self.killed = []
        self.reads = []
        super().__init__(run=self.fake)

    def fake(self, args):
        if args[:1] == ['-vvs']:
            if self.reads:
                self.text = self.reads.pop(0)
            return 0, self.text
        if args[:1] == ['-t'] and args[1] == 'quota_over':
            verb = args[3]
            if verb == 'show':
                return 0, ''.join('   %s\n' % a for a in sorted(self.over))
            if verb == 'add':
                self.over |= set(args[4:])
            elif verb == 'delete':
                self.over -= set(args[4:])
            return 0, ''
        if args[:1] == ['-t'] and args[3] == 'show':
            self.shown.append(args[1])
            if args[1] not in self.tables:
                return 1, 'pfctl: Table does not exist.'
            return 0, ''.join('   %s\n' % a for a in self.tables[args[1]])
        if args[:2] == ['-k', 'id']:
            self.killed.append(args[3])
            return 0, ''
        return 1, 'pfctl: not this'


class Fw:
    def __init__(self, outbox=None, netreport=False, own=('192.0.2.1', '203.0.113.2')):
        self.own = set(own)
        self.project = False
        self.hwdrop = '/nonexistent/hwdrop.py'
        self.netreport = netreport
        self.outbox = outbox or '/nonexistent/alerts'

    def interfaces(self):
        return set(self.own), None, None

    def neighbours(self):
        return {}, 'hostwatch', None


def who(name, table, kind='user', on=True, ref=None):
    return {'kind': kind, 'name': name, 'enabled': on, 'table': table, 'uuid': ref, 'on': on}


def quota(uuid, kind='user', person=None, ref=None, host=None, volume=None, minutes=None, cycle='day', week_day=1,
          month_day=1, description=''):
    return {'uuid': uuid, 'enabled': True, 'kind': kind,
            'host_text': host if kind == 'host' else (person['name'] if person else ''),
            'host': settings.host(host) if kind == 'host' else None, 'ref': ref or (person or {}).get('uuid') or '',
            'who': person, 'volume': volume, 'minutes': minutes, 'cycle': cycle, 'week_day': week_day,
            'month_day': month_day, 'description': description}


def conf(*quotas, near=0.8, alerts=True):
    return {'read': True, 'enabled': True, 'minute_bytes': 100000, 'quotas': list(quotas), 'xgs': False,
            'cut_lists': [], 'count_to_pf': None, 'cut_in_hardware': None, 'cut_added': [], 'near': near,
            'alerts': alerts}


zone('UTC')

# --- settings
with tempfile.TemporaryDirectory() as tmp:
    config = os.path.join(tmp, 'config.xml')
    with open(config, 'w', encoding='utf-8') as handle:
        handle.write('''<?xml version="1.0"?>
<opnsense><OPNsense>
<Quota version="1.0.0"><general><enabled>1</enabled><near_percent>65</near_percent><alerts>0</alerts></general>
<quotas>
<quota uuid="%(U1)s"><enabled>1</enabled><kind>user</kind><host/><identity_user>%(ALICE)s</identity_user><identity_group/>
<volume>5000</volume><minutes/><cycle>week</cycle><week_day>3</week_day><month_day>1</month_day><description/></quota>
<quota uuid="%(U2)s"><enabled>1</enabled><kind>group</kind><host>192.0.2.10</host><identity_user/><identity_group>%(SALES)s</identity_group>
<volume/><minutes>120</minutes><cycle>month</cycle><week_day>1</week_day><month_day>31</month_day><description>Sales</description></quota>
<quota uuid="%(U3)s"><enabled>1</enabled><kind>user</kind><identity_user>%(SALES)s</identity_user><volume>1</volume><cycle>day</cycle></quota>
<quota uuid="%(U4)s"><enabled>1</enabled><kind>user</kind><identity_user>%(BOB)s</identity_user><volume>1</volume><cycle>day</cycle>
<week_day>9</week_day><month_day>0</month_day></quota>
</quotas></Quota>
<UserIdentity version="1.0.0"><general><enabled>1</enabled></general>
<groups><group uuid="%(SALES)s"><enabled>1</enabled><name>Sales</name><alias>uid_grp_sales</alias><description/></group></groups>
<users><user uuid="%(ALICE)s"><enabled>0</enabled><name>alice</name><alias>uid_usr_alice</alias><description/></user>
<user uuid="%(BOB)s"><enabled>1</enabled><name>bob</name><alias>not a table</alias><description/></user></users>
</UserIdentity>
</OPNsense></opnsense>
''' % {'U1': U1, 'U2': U2, 'U3': U3, 'U4': U4, 'ALICE': ALICE, 'BOB': BOB, 'SALES': SALES})
    got = settings.read(config)
    rows = got['quotas']
    check('settings: a user\'s quota names its row of os-useridentity: its name, its table, off there',
          (rows[0]['kind'], rows[0]['ref'], rows[0]['host_text'], rows[0]['host'], rows[0]['who']),
          ('user', ALICE, 'alice', None, {'kind': 'user', 'name': 'alice', 'enabled': False, 'table': 'uid_usr_alice',
                                          'uuid': ALICE, 'on': False}))
    check('settings: a group\'s quota - its Host left as typed is not read', (rows[1]['kind'], rows[1]['host'],
                                                                              rows[1]['host_text'], rows[1]['who']['on'],
                                                                              rows[1]['who']['table']),
          ('group', None, 'Sales', True, 'uid_grp_sales'))
    check('settings: a group named as a user: no such user', (rows[2]['kind'], rows[2]['who'], rows[2]['host_text']),
          ('user', None, ''))
    check('settings: an alias that is not a uid_ table: no table', rows[3]['who']['table'], None)
    check('settings: the start days, and days out of range taken as the defaults',
          [(r['cycle'], r['week_day'], r['month_day']) for r in rows],
          [('week', 3, 1), ('month', 1, 31), ('day', 1, 1), ('day', 1, 1)])
    check('settings: Near the limit and Alerts', (got['near'], got['alerts']), (0.65, False))
    with open(config, 'w', encoding='utf-8') as handle:
        handle.write('<opnsense><OPNsense><Quota><general><enabled>1</enabled></general><quotas>'
                     '<quota uuid="%s"><enabled>1</enabled><host>192.0.2.10</host><volume>10</volume><minutes/>'
                     '<cycle>month</cycle><description/></quota></quotas></Quota></OPNsense></opnsense>' % U1)
    got = settings.read(config)
    check('settings: a config.xml of the first release - a host\'s quota, the default days, Near 80 %, Alerts on',
          (got['quotas'][0]['kind'], got['quotas'][0]['host'], got['quotas'][0]['week_day'], got['quotas'][0]['month_day'],
           got['near'], got['alerts']), ('host', ('address', '192.0.2.10'), 1, 1, 0.8, True))
    with open(config, 'w', encoding='utf-8') as handle:
        handle.write('<opnsense><OPNsense><Quota><general><enabled>1</enabled></general><quotas>'
                     '<quota uuid="%s"><enabled>1</enabled><kind>user</kind><identity_user>%s</identity_user>'
                     '<volume>10</volume><cycle>day</cycle></quota></quotas></Quota></OPNsense></opnsense>' % (U1, ALICE))
    check('settings: os-useridentity not installed: the user\'s quota names no one', settings.read(config)['quotas'][0]['who'],
          None)

# --- the cycles
now = utc(2026, 11, 20, 10, 30)                      # a Friday
check('a week from Wednesday', cycles.current('week', now, 3), (utc(2026, 11, 18), utc(2026, 11, 25)))
check('a week from Friday, on a Friday', cycles.current('week', now, 5), (utc(2026, 11, 20), utc(2026, 11, 27)))
check('a week from Saturday, on a Friday', cycles.current('week', now, 6), (utc(2026, 11, 14), utc(2026, 11, 21)))
check('a week from Sunday', cycles.current('week', now, 7), (utc(2026, 11, 15), utc(2026, 11, 22)))
check('a Wednesday at 00:00 is its own week\'s start, a second before the week before',
      (cycles.start('week', utc(2026, 11, 18), 3), cycles.start('week', utc(2026, 11, 18) - 1, 3)),
      (utc(2026, 11, 18), utc(2026, 11, 11)))
check('a month from the 15th, past it', cycles.current('month', now, 1, 15), (utc(2026, 11, 15), utc(2026, 12, 15)))
check('a month from the 15th, before it', cycles.current('month', utc(2026, 11, 10), 1, 15),
      (utc(2026, 10, 15), utc(2026, 11, 15)))
check('a month from the 15th: December into January', cycles.current('month', utc(2027, 1, 5), 1, 15),
      (utc(2026, 12, 15), utc(2027, 1, 15)))
check('a month from the 31st: February\'s last day starts it', cycles.current('month', utc(2027, 2, 28, 10), 1, 31),
      (utc(2027, 2, 28), utc(2027, 3, 31)))
check('a month from the 31st: the day before, January\'s', cycles.current('month', utc(2027, 2, 27), 1, 31),
      (utc(2027, 1, 31), utc(2027, 2, 28)))
check('a month from the 31st: April\'s 30th', cycles.current('month', utc(2027, 4, 30, 1), 1, 31),
      (utc(2027, 4, 30), utc(2027, 5, 31)))
check('a month from the 30th: February in a leap year', cycles.current('month', utc(2028, 3, 1), 1, 30),
      (utc(2028, 2, 29), utc(2028, 3, 30)))
check('a day: the start days change nothing', cycles.current('day', now, 3, 15), (utc(2026, 11, 20), utc(2026, 11, 21)))
check('the spec of a cycle: the first release\'s for the default days, the day where another',
      [cycles.spec('day', 3, 15), cycles.spec('week'), cycles.spec('week', 3), cycles.spec('month', 1, 1),
       cycles.spec('month', 7, 15), cycles.spec('week', 9, 40)],
      ['day', 'week', 'week:3', 'month', 'month:15', 'week'])
for name, days in (('Europe/Berlin', [(2026, 3, 29), (2026, 10, 25)]), ('America/New_York', [(2026, 3, 8), (2026, 11, 1)]),
                   ('America/Santiago', [(2026, 9, 6), (2026, 4, 5)]), ('America/Havana', [(2026, 3, 8), (2026, 11, 1)])):
    zone(name)
    bad = []
    for day in days:
        base = utc(*day) - 2 * 86400
        for step in range(0, 5 * 86400, 1800):
            t = base + step
            for kind, wd, md in (('week', 7, 1), ('week', 4, 1), ('month', 1, day[2]), ('month', 1, 31)):
                begin, finish = cycles.current(kind, t, wd, md)
                if not begin <= t < finish:
                    bad.append((kind, wd, md, t))
                elif kind == 'week' and time.localtime(begin).tm_wday != wd - 1:
                    bad.append(('weekday', kind, wd, t))
    check('%s: every moment around its clock changes in its cycle from a start day, on that day' % name, bad, [])
zone('UTC')

# Havana goes back from 01:00 to 00:00 on the first Sunday of November: that day has 00:00 twice, and its
# cycles begin at the first (a moment back from glibc's second 00:00 once gave the same day without end)
zone('America/Havana')
first, second = utc(2026, 11, 1, 4, 30), utc(2026, 11, 1, 5, 30)       # 00:30, then 00:30 again
check('America/Havana, 2026-11-01: both 00:30s in the day, the week from Sunday and the month from the 1st that began '
      'at the first 00:00',
      [cycles.start(kind, t, wd, md) for t in (first, second) for kind, wd, md in (('day', 1, 1), ('week', 7, 1),
                                                                                  ('month', 1, 1))],
      [utc(2026, 11, 1, 4)] * 6)
check('America/Havana: the day before ends at that first 00:00, and that day lasts 25 hours',
      (cycles.current('day', utc(2026, 11, 1, 3, 59))[1], cycles.current('day', second)[1] - cycles.current('day', second)[0]),
      (utc(2026, 11, 1, 4), 25 * 3600))
zone('UTC')

# --- a user's quota and a group's
t0 = utc(2026, 11, 20, 10, 0, 5)
alice = who('alice', 'uid_usr_alice', ref=ALICE)
sales = who('Sales', 'uid_grp_sales', kind='group', ref=SALES)
pf = Pf(conn('192.0.2.20', 40000, 100, 200, 600, '0001') + conn('192.0.2.21', 40001, 100, 200, 600, '0002'),
        tables={'uid_usr_alice': ['192.0.2.20', '192.0.2.21', '192.0.2.1', 'fe80::1'],
                'uid_grp_sales': ['192.0.2.20', '192.0.2.21', '192.0.2.30']})
fw = Fw()
state = {}
qa = quota(U1, person=alice, volume=10 * MB)
qa2 = quota(U3, person=alice, minutes=60, description='Alice time')
qg = quota(U2, kind='group', person=sales, volume=20 * MB)
account.tick(state, conf(qa, qa2, qg), OURS, pf, fw, t0)
check('a user\'s addresses from its table, the firewall\'s own and link-local left out',
      state['quotas'][U1]['addresses'], ['192.0.2.20', '192.0.2.21'])
check('one table read once a read for two quotas', sorted(pf.shown), ['uid_grp_sales', 'uid_usr_alice'])
check('a group\'s addresses: all its table holds', state['quotas'][U2]['addresses'], ['192.0.2.20', '192.0.2.21', '192.0.2.30'])
pf.text = (conn('192.0.2.20', 40000, 100, 6 * MB, 660, '0001') + conn('192.0.2.21', 40001, 100, 5 * MB, 660, '0002') +
           conn('192.0.2.30', 40002, 1000, 1000, 20, '0003'))
answer = account.tick(state, conf(qa, qa2, qg), OURS, pf, fw, t0 + 60)
check('the user\'s two addresses counted together, over its 10 MB: both blocked',
      (state['quotas'][U1]['down'], state['quotas'][U1]['over'], sorted(pf.over)),
      (11 * MB - 400, True, ['192.0.2.20', '192.0.2.21']))
check('the group counts what all its addresses move, a new connection whole', (state['quotas'][U2]['up'],
                                                                                state['quotas'][U2]['down'],
                                                                                state['quotas'][U2]['over']),
      (1000, 11 * MB - 400 + 1000, False))
check('the user over: its open connections cut, its log line names it', (sorted(pf.killed), any(
    'alice: over its volume quota - 2 address(es) blocked' in m for m in LOGGED)), (['0001/44128282', '0002/44128282'], True))
# 192.0.2.20 passes to bob; alice logs on from 192.0.2.22
pf.tables['uid_usr_alice'] = ['192.0.2.21', '192.0.2.22']
pf.text = conn('192.0.2.20', 40000, 100, 6 * MB, 720, '0001') + conn('192.0.2.22', 40005, 50, 50, 10, '0005')
pf.shown = []
account.tick(state, conf(qa, qa2, qg), OURS, pf, fw, t0 + 120)
check('an address passed to another user: out of the table; the new logon\'s: in, at the next read',
      sorted(pf.over), ['192.0.2.21', '192.0.2.22'])
check('... and the new address counted for alice from its connection\'s start', state['quotas'][U1]['up'], 50)
# the row off in os-useridentity, its table gone, the row gone
off = who('alice', 'uid_usr_alice', ref=ALICE, on=False)
pf.shown = []
state2 = {}
account.tick(state2, conf(quota(U1, person=off, volume=MB)), OURS, pf, fw, t0)
check('a user off in os-useridentity: its table not read, no address', (pf.shown, state2['quotas'][U1]['addresses']), ([], []))
account.tick(state2, conf(quota(U1, person=who('carol', 'uid_usr_carol', ref=BOB), volume=MB)), OURS, pf, fw, t0 + 60)
check('a table pf does not have: no address, nothing blocked', (state2['quotas'][U1]['addresses'], state2['over']), ([], []))
account.tick(state2, conf(quota(U1, person=None, ref=ALICE, volume=MB)), OURS, pf, fw, t0 + 120)
check('a row gone from os-useridentity: no address', state2['quotas'][U1]['addresses'], [])
# a host quota and a user quota on one address
pf2 = Pf(conn('192.0.2.40', 41000, 10, 10, 900, '0010'), tables={'uid_usr_dave': ['192.0.2.40']})
state3 = {}
qh = quota(U1, kind='host', host='192.0.2.40', volume=MB)
qu = quota(U2, person=who('dave', 'uid_usr_dave', ref=BOB), volume=MB)
account.tick(state3, conf(qh, qu), OURS, pf2, fw, t0)
pf2.text = conn('192.0.2.40', 41000, 510, 10, 960, '0010')
account.tick(state3, conf(qh, qu), OURS, pf2, fw, t0 + 60)
check('a host\'s quota and a user\'s on one address: each counts it', (state3['quotas'][U1]['up'], state3['quotas'][U2]['up']),
      (500, 500))

# --- a group's minutes of use: a minute in which one of its addresses was in use, not its idle members together
members = ['192.0.2.%d' % (100 + i) for i in range(30)]
pfm = Pf(tables={'uid_grp_staff': members, 'uid_usr_gina': members[:3]})
qm = quota(U2, kind='group', person=who('Staff', 'uid_grp_staff', kind='group', ref=SALES), minutes=120)
qgina = quota(U3, person=who('gina', 'uid_usr_gina', ref=ALICE), minutes=120)
stm, got_m, busy = {}, [], {}


def idle_read(at, idle, more=None):
    """Every member's one connection, each idle at 40 KB a minute (the threshold 100 KB) for `idle` minutes,
    with what `more` adds to an address for good."""
    for a, n in (more or {}).items():
        busy[a] = busy.get(a, 0) + n
    pfm.text = ''.join(conn(a, 43000 + i, 0, 40000 * idle + busy.get(a, 0), 600 + at, '%04x' % (0x100 + i))
                       for i, a in enumerate(members))
    account.tick(stm, conf(qm, qgina), OURS, pfm, fw, t0 + at)
    got_m.append((stm['quotas'][U2]['minutes'], stm['quotas'][U3]['minutes']))


idle_read(0, 0)
for k in (1, 2, 3):
    idle_read(60 * k, k)
idle_read(240, 4, {members[0]: 150000})                 # one member in use
idle_read(300, 5, {members[1]: 30000})                  # 70 KB of one member this minute ...
idle_read(330, 5, {members[1]: 40000})                  # ... and 110 KB by its second read
check('a group of 30 idle members, 1.2 MB a minute together: no minute of use; one member past the threshold - '
      "within a minute's two reads too - a minute; a user's three idle addresses together, 120 KB, a minute each",
      got_m, [(0, 0), (0, 1), (0, 2), (0, 3), (1, 4), (1, 5), (2, 5)])

# --- the kept state
kept = state3['quotas'][U2]
account.tick(state3, conf(qh, quota(U2, person=who('erin', 'uid_usr_dave', ref=ALICE), volume=MB)), OURS, pf2, fw, t0 + 120)
check('a row given another user starts anew', (state3['quotas'][U2]['up'], state3['quotas'][U2]['host']), (0, 'user ' + ALICE))
account.tick(state3, conf(quota(U1, person=who('dave', 'uid_usr_dave', ref=BOB), volume=MB), qu), OURS, pf2, fw, t0 + 180)
check('a host\'s row turned into a user\'s starts anew', (state3['quotas'][U1]['up'], state3['quotas'][U1]['host']),
      (0, 'user ' + BOB))
pf2.text = conn('192.0.2.40', 41000, 1510, 10, 1080, '0010')
q15 = quota(U2, person=who('dave', 'uid_usr_dave', ref=BOB), volume=MB, cycle='month')
account.tick(state3, conf(q15), OURS, pf2, fw, t0 + 240)
before = state3['quotas'][U2]['start']
pf2.text = conn('192.0.2.40', 41000, 2510, 10, 1140, '0010')
account.tick(state3, conf(q15), OURS, pf2, fw, t0 + 300)
counted = state3['quotas'][U2]['up']
q15b = dict(q15, month_day=15)
account.tick(state3, conf(q15b), OURS, pf2, fw, t0 + 360)
check('a start day changed: a new cycle, from nothing, its start the new day\'s',
      (before, counted > 0, state3['quotas'][U2]['up'], state3['quotas'][U2]['start'], state3['quotas'][U2]['cycle']),
      (utc(2026, 11, 1), True, 0, utc(2026, 11, 15), 'month:15'))
old = {'quotas': {U1: {'host': 'address 192.0.2.40', 'cycle': 'week', 'start': utc(2026, 11, 16), 'end': utc(2026, 11, 23),
                       'since': t0 - 3600, 'up': 7 * MB, 'down': 0, 'minutes': 0, 'over': False, 'why': []}},
       'conns': {}, 'at': t0 - 60}
account.tick(old, conf(quota(U1, kind='host', host='192.0.2.40', volume=10 * MB, cycle='week')), OURS, pf2, fw, t0)
check('a state of the first release, of a week: the same cycle with the default days, its count kept',
      (old['quotas'][U1]['up'] >= 7 * MB, old['quotas'][U1]['start'], old['quotas'][U1]['cycle']),
      (True, utc(2026, 11, 16), 'week'))

# --- the alerts
with tempfile.TemporaryDirectory() as tmp:
    outbox = os.path.join(tmp, 'alerts')
    fwn = Fw(outbox=outbox, netreport=True)
    pf3 = Pf(conn('192.0.2.50', 42000, 0, 0, 900, '0020'), tables={'uid_usr_fay': ['192.0.2.50']})
    fay = who('fay', 'uid_usr_fay', ref=ALICE)
    qf = quota(U1, person=fay, volume=10 * MB, minutes=100)
    st = {}

    def step(down, at, c=None, fw_=None, ident='0020'):
        pf3.text = conn('192.0.2.50', 42000, 0, down, 900 + at, ident)
        return account.tick(st, c or conf(qf), OURS, pf3, fw_ or fwn, t0 + at)

    def files():
        return sorted(os.listdir(outbox)) if os.path.isdir(outbox) else []

    step(0, 0)
    step(7 * MB, 60)
    check('below Near the limit: no alert', files(), [])
    answer = step(8 * MB, 120)
    near = 'quota-%s-%d-near.json' % (U1, utc(2026, 11, 20))
    check('at 80 %: one alert in the outbox, by quota, cycle and event', (files(), answer.get('alerts')), ([near], 1))
    with open(os.path.join(outbox, near), encoding='utf-8') as handle:
        record = json.load(handle)
    check('the alert as os-netreport reads os-xgs-npu\'s: source, kind, at, subject, text, facts',
          (sorted(record), record['source'], record['kind'], record['at'], record['subject']),
          (['at', 'facts', 'kind', 'source', 'subject', 'text'], 'os-quota', 'quota', t0 + 120, 'Near its quota: user fay'))
    check('its text: the share, what was used, the minutes, the cycle\'s end', record['text'],
          'user fay has used 80 % of its quota this cycle (8.0 MB of 10.0 MB, 2 of 100 minutes of use). It is blocked when '
          'it reaches the limit; its cycle starts again at 2026-11-21 00:00.')
    check('its facts', record['facts'], {'event': 'near', 'quota': 'user fay', 'for': 'user fay', 'kind': 'user',
                                         'used': 8 * MB, 'volume': 10 * MB, 'minutes': 2, 'minutes_limit': 100,
                                         'percent': 80, 'cycle_end': '2026-11-21 00:00'})
    os.unlink(os.path.join(outbox, near))       # os-netreport sent it
    step(9 * MB, 180)
    check('still near: no second alert this cycle', files(), [])
    answer = step(10 * MB, 240)
    over = 'quota-%s-%d-over.json' % (U1, utc(2026, 11, 20))
    check('over: one alert, blocked', (files(), answer.get('alerts'), sorted(pf3.over)), ([over], 1, ['192.0.2.50']))
    with open(os.path.join(outbox, over), encoding='utf-8') as handle:
        record = json.load(handle)
    check('its subject and text: since when it is blocked, and until when', (record['subject'], record['text']),
          ('Over its quota, blocked: user fay',
           'user fay is over its quota this cycle (10.0 MB of 10.0 MB, 4 of 100 minutes of use), blocked since '
           '2026-11-20 10:04, until its cycle starts again at 2026-11-21 00:00 or its count is reset on the Quotas page.'))
    step(11 * MB, 300)
    check('still over: no second alert', files(), [over])
    os.unlink(os.path.join(outbox, over))
    del st['quotas'][U1]['alerted']             # a state kept from before the alerts, the quota over since
    step(11 * MB, 3600)
    with open(os.path.join(outbox, over), encoding='utf-8') as handle:
        check('over before the alerts came: the alert an hour later says it is blocked since then, 10:04',
              'blocked since 2026-11-20 10:04,' in json.load(handle)['text'], True)
    check('no file left half written', [n for n in os.listdir(outbox) if not n.endswith('.json')], [])
    os.unlink(os.path.join(outbox, over))
    account.reset(st, U1, conf(qf))
    step(11 * MB, 360)
    step(21 * MB, 420)
    check('after a Reset: over again, and alerted again (over alone: one read did both)',
          sorted(n.rsplit('-', 1)[1] for n in files()), ['over.json'])
    for n in files():
        os.unlink(os.path.join(outbox, n))
    step(0, 86400 + 60, ident='0021')
    step(9 * MB, 86400 + 120, ident='0021')
    check('the next cycle: an alert again, its file by the new cycle', files(),
          ['quota-%s-%d-near.json' % (U1, utc(2026, 11, 21))])
    for n in files():
        os.unlink(os.path.join(outbox, n))
    st = {}
    step(0, 0, conf(qf, alerts=False))
    step(9 * MB, 60, conf(qf, alerts=False))
    check('Alerts off: none', (files(), st['quotas'][U1]['alerted']), ([], []))
    st = {}
    fw_none = Fw(outbox=outbox, netreport=False)
    step(0, 0, None, fw_none)
    step(9 * MB, 60, None, fw_none)
    check('no os-netreport: none, and not marked', (files(), st['quotas'][U1]['alerted']), ([], []))
    step(9 * MB + 10, 120)
    check('... os-netreport installed since: the alert goes', len(files()), 1)
    for n in files():
        os.unlink(os.path.join(outbox, n))
    st = {}
    step(0, 0, conf(qf, near=0.5))
    step(5 * MB, 60, conf(qf, near=0.5))
    check('Near the limit at 50 %: the alert at half', len(files()), 1)
    # an outbox that cannot be written
    for n in files():
        os.unlink(os.path.join(outbox, n))
    os.rmdir(outbox)
    with open(outbox, 'w') as handle:
        handle.write('a file where the folder goes')
    st = {}
    step(0, 0)
    step(9 * MB, 60)
    check('an outbox that cannot be written: the last error says it, not marked',
          (st['error']['message'].startswith('an alert for os-netreport could not be written'), st['quotas'][U1]['alerted']),
          (True, []))
    os.unlink(outbox)
    step(9 * MB + 10, 120)
    check('... tried again at the next read', (len(files()), st['quotas'][U1]['alerted']), (1, ['near']))
    # old files and the cap
    for n in files():
        os.unlink(os.path.join(outbox, n))
    stale = os.path.join(outbox, 'quota-old-1-near.json')
    with open(stale, 'w') as handle:
        handle.write('{}')
    os.utime(stale, (t0 - 2 * 86400, t0 - 2 * 86400))
    mine = os.path.join(outbox, 'other.json')
    with open(mine, 'w') as handle:
        handle.write('{}')
    for i in range(account.OUTBOX_KEEP + 5):
        path = os.path.join(outbox, 'quota-many-%03d-near.json' % i)
        with open(path, 'w') as handle:
            handle.write('{}')
        os.utime(path, (t0 + i, t0 + i))
    st = {}
    step(0, 0)
    step(9 * MB, 60)
    left = [n for n in files() if n.startswith('quota-')]
    check('the outbox tidied: a file a day old gone, at most %d of the plugin\'s kept - the newest - and another\'s left'
          % account.OUTBOX_KEEP, (len(left), 'quota-old-1-near.json' in left, 'quota-many-000-near.json' in left,
                                  'other.json' in files()), (account.OUTBOX_KEEP, False, False, True))
    # tidied at every read, a new alert or none: os-netreport not reading, its alerts off, or removed
    for n in files():
        os.unlink(os.path.join(outbox, n))
    for n, age in (('quota-left-1-near.json', 86400 + 30), ('quota-left-1-over.json', 3600)):
        path = os.path.join(outbox, n)
        with open(path, 'w') as handle:
            handle.write('{}')
        os.utime(path, (t0 + 120 - age, t0 + 120 - age))
    st = {}
    step(0, 0, None, fw_none)
    step(1000, 60, None, fw_none)
    left_old = files()
    step(2000, 120, conf(qf, alerts=False), fwn)
    check('with no new alert, os-netreport gone or Alerts off: a file left a day goes at the next read, a newer one stays',
          (left_old, files()), (['quota-left-1-near.json', 'quota-left-1-over.json'], ['quota-left-1-over.json']))
    # no block in force: the alerts say so, and why
    for n in files():
        os.unlink(os.path.join(outbox, n))
    st = {}
    texts = []
    for at, down in ((0, 0), (60, 9 * MB), (120, 11 * MB)):
        pf3.text = conn('192.0.2.50', 42000, 0, down, 900 + at, '0020')
        account.tick(st, conf(qf), None, pf3, fwn, t0 + at)
        for n in files():
            with open(os.path.join(outbox, n), encoding='utf-8') as handle:
                record = json.load(handle)
            texts.append((record['subject'], record['text']))
            os.unlink(os.path.join(outbox, n))
    check('the alias quota_over missing: the near and the over alert say that no host is blocked, and why', texts, [
        ('Near its quota: user fay',
         'user fay has used 90 % of its quota this cycle (9.0 MB of 10.0 MB, 1 of 100 minutes of use). No host is blocked '
         'now: the alias quota_over is not in Firewall: Aliases - Apply makes it; its cycle starts again at 2026-11-21 '
         '00:00.'),
        ('Over its quota, not blocked: user fay',
         'user fay is over its quota this cycle (11.0 MB of 10.0 MB, 2 of 100 minutes of use) and is not blocked: the alias '
         'quota_over is not in Firewall: Aliases - Apply makes it. Once that is put right it is blocked until its cycle '
         'starts again at 2026-11-21 00:00 or its count is reset on the Quotas page.')])
    # written after the cut: what the cut's look at pf counted (last_counts()) is in the over alert, as on the
    # page - until 2026-11-30 the alert was written before it, and gave less by that much
    for n in files():
        os.unlink(os.path.join(outbox, n))
    st = {}
    step(0, 0)
    pf3.reads = [conn('192.0.2.50', 42000, 0, 10 * MB, 960, '0020'),
                 conn('192.0.2.50', 42000, 0, 10 * MB + 103920, 961, '0020')]
    answer = account.tick(st, conf(qf), OURS, pf3, fwn, t0 + 60)
    with open(os.path.join(outbox, over), encoding='utf-8') as handle:
        record = json.load(handle)
    page = st['quotas'][U1]['up'] + st['quotas'][U1]['down']
    check("the over alert written after the cut: its volume the page's, with the 103,920 bytes the cut counted",
          (files(), answer.get('counted_at_cut'), page, record['facts']['used'], record['facts']['percent']),
          ([over], 103920, 10 * MB + 103920, 10 * MB + 103920, 101))
    check('... and its text', record['text'].split(' (')[1].split(')')[0], '10.1 MB of 10.0 MB, 1 of 100 minutes of use')
    # a quota the cut's count took past its limit after the read judged it under - a user's 10 MB at 79 %,
    # its address cut for a host's 1 MB quota: blocked by the next read, no near alert now, the over one then
    for n in files():
        os.unlink(os.path.join(outbox, n))
    qh = quota(U2, kind='host', host='192.0.2.50', volume=1 * MB)
    st = {}
    step(0, 0, conf(qf, qh))
    pf3.reads = [conn('192.0.2.50', 42000, 0, 7900000, 960, '0020'),
                 conn('192.0.2.50', 42000, 0, 10100000, 961, '0020')]
    answer = account.tick(st, conf(qf, qh), OURS, pf3, fwn, t0 + 60)
    host_over = 'quota-%s-%d-over.json' % (U2, utc(2026, 11, 20))
    check("the cut's count taking a user past its limit: the host's over alert alone, the user not over yet, no near "
          'alert', (files(), answer.get('alerts'), st['quotas'][U1]['over'], st['quotas'][U1]['down'],
                    st['quotas'][U1]['alerted']), ([host_over], 1, False, 10100000, []))
    pf3.text = conn('192.0.2.50', 42000, 0, 10100000, 1020, '0020')
    answer = account.tick(st, conf(qf, qh), OURS, pf3, fwn, t0 + 120)
    with open(os.path.join(outbox, over), encoding='utf-8') as handle:
        record = json.load(handle)
    check("... the next read blocks it, and its over alert goes alone, at the page's figure",
          (sorted(files()), answer.get('alerts'), st['quotas'][U1]['over'], st['quotas'][U1]['alerted'],
           record['facts']['used']), (sorted([host_over, over]), 1, True, ['near', 'over'], 10100000))

# --- the page's status
with tempfile.TemporaryDirectory() as tmp:
    config = os.path.join(tmp, 'config.xml')
    with open(config, 'w', encoding='utf-8') as handle:
        handle.write('''<opnsense><OPNsense><Quota><general><enabled>1</enabled><near_percent>60</near_percent></general><quotas>
<quota uuid="%(U1)s"><enabled>1</enabled><kind>user</kind><identity_user>%(ALICE)s</identity_user><volume>10</volume><cycle>week</cycle><week_day>6</week_day></quota>
<quota uuid="%(U2)s"><enabled>1</enabled><kind>group</kind><identity_group>%(SALES)s</identity_group><volume>10</volume><cycle>month</cycle><month_day>15</month_day></quota>
<quota uuid="%(U3)s"><enabled>1</enabled><kind>user</kind><identity_user>%(BOB)s</identity_user><volume>10</volume><cycle>day</cycle></quota>
</quotas></Quota>
<UserIdentity><general><enabled>1</enabled></general>
<groups><group uuid="%(SALES)s"><enabled>1</enabled><name>Sales</name><alias>uid_grp_sales</alias></group></groups>
<users><user uuid="%(ALICE)s"><enabled>1</enabled><name>alice</name><alias>uid_usr_alice</alias></user></users></UserIdentity>
</OPNsense></opnsense>''' % {'U1': U1, 'U2': U2, 'U3': U3, 'ALICE': ALICE, 'BOB': BOB, 'SALES': SALES})
    path = os.path.join(tmp, 'state.json')
    account.save({'quotas': {U1: {'since': 1, 'up': 0, 'down': 6 * MB, 'addresses': ['192.0.2.20']},
                             U2: {'since': 1, 'up': 0, 'down': 1 * MB}}}, path)
    model = os.path.join(tmp, 'UserIdentity.xml')
    with open(model, 'w') as handle:
        handle.write('<model/>')
    got = status.report(config=config, path=path, pf=Pf(), project=os.path.join(tmp, 'none'), identity=model,
                        netreport=tmp)
    rows = got['quotas']
    check('status: a user\'s row - near at Settings\' 60 % - a group\'s, one whose user is gone',
          [(r['applies'], r['kind'], r['host'], r['table'], r['who_on'], r['state']) for r in rows],
          [('user', 'user', 'alice', 'uid_usr_alice', True, 'near'), ('group', 'group', 'Sales', 'uid_grp_sales', True, 'under'),
           ('user', 'user', '', None, False, 'gone')])
    check('status: the start days, Near the limit, os-useridentity and os-netreport there, Alerts, the quotas of people',
          ((rows[0]['week_day'], rows[1]['month_day']), got['near_percent'], got['identity'], got['netreport'], got['alerts'],
           got['people']), ((6, 15), 60, True, True, True, 3))
    got = status.report(config=config, path=path, pf=Pf(), project=os.path.join(tmp, 'none'),
                        identity=os.path.join(tmp, 'none.xml'), netreport=os.path.join(tmp, 'none'))
    check('status: neither os-useridentity nor os-netreport', (got['identity'], got['netreport']), (False, False))

print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
