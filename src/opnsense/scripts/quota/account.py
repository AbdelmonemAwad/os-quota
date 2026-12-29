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
"""The quotas' count, once a minute from cron (what a minute misses
is measured, not guessed), and when the page's Apply or Reset asks.

Each read:

  1. which addresses each quota's host has now: the address itself, or a MAC's addresses as OPNsense's
     host discovery has them (hosts.py); for a quota of a user or a group, the addresses os-useridentity's
     table of that user or group holds now (pfctl -t uid_... -T show) - never one of the firewall's own.
     An address is counted for the user its table held it for at this read: one that passes to another
     user between two reads is counted for the new one from the last read on;
  2. pf's states read once (states.py), one count per connection, only those of a watched address;
  3. what each connection moved since the last read added to each quota whose host is one of its ends -
     every byte, to and from the firewall itself too. A connection the last read did
     not see counts whole when it began since then; one older than that - there before the quota was, or
     before the plugin was turned on - counts from here on, never what it carried before;
  4. a minute of use (the time quota) is a minute of the clock in which the host moved more than the
     threshold Settings gives, both ways together - PROVISIONAL default, see settings.MINUTE_KB;
  5. a quota whose cycle has turned starts again from nothing: its host passes again. A cycle is a day, a
     week from the weekday the owner chose, or a month from the day of the month he chose (cycles.py);
     changing a quota's cycle or its start day starts its count again, as a new cycle;
  6. the addresses of every host over a quota put in the table, the others taken out (enforce.py) - the log
     says who went over, and that they are blocked only where the table holds them - and
     the connections such a host has open cut by this read, at once: on the coprocessor
     first where os-xgs-npu is installed, and taken out of hardware there with their pf states still
     standing where its "Count hardware traffic in pf" is on, which gives those states the coprocessor's
     last counts; then pf's states read again, what the connections gained since step 2 counted
     (last_counts()), and their states killed - with os-xgs-npu or without it, but not where the owner
     took quota_over out of XGS: Settings' cut list (cut_here()); and where os-xgs-npu is installed, what
     the coprocessor dropped for an address the table has lost handed back to the host - a cycle started
     again, a Reset, a quota changed or removed, the plugin off (hand_back());
  7. an alert for os-netreport, where it is installed and Settings' Alerts are on: one when a quota reaches
     Settings' "Near the limit" share (80 % by default) and one when it goes over, once a cycle each,
     written after step 6, so an over alert gives what the cut counted too - a JSON file in
     /var/db/os-quota/alerts/, which os-netreport's alert layer sends by mail, a webhook or ntfy and
     removes, as it does os-xgs-npu's (leave_alert()).

Everything is kept in /var/db/os-quota/state.json after each read - the counts of the cycle, the last
read's per-connection counts - so a restart or a boot in the middle of a cycle loses no count and counts
nothing twice; a boot then fills the table again (rc.syshook.d/start/70-quota).

On a CARP backup nothing is counted or blocked: the master counts.
Off, nothing is counted and the table is emptied; the cycle's counts are kept. The table is emptied only
when it is the plugin's: no alias of its name, or the plugin's own - an alias quota_over that is the
owner's holds his addresses, never touched here.

    account.py                    one read: count, then block (cron, the page's Apply)
    account.py --reset UUID|all   a quota's counts of this cycle back to nothing, then a read
    account.py --flush            the table emptied, when it is the plugin's, and the counting paused (the
                                  plugin off); what it held handed back from hardware
    account.py --leave            the same for the plugin's removal, and every hand-back done once - what
                                  the table held and what was kept to try again - as no read follows
    account.py --gone             the table taken out of pf once its alias is gone (Apply, removal)

Each prints one JSON object and exits 0: it never fails its caller; what it could not do is in its answer,
in the page's Last error and in the system log.
"""

import fcntl
import json
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cycles                                                            # noqa: E402
import enforce                                                           # noqa: E402
import hosts                                                             # noqa: E402
import settings                                                          # noqa: E402
import states                                                            # noqa: E402

try:
    import syslog
except ImportError:                     # not on every system the tests run on
    syslog = None

STATE_DIR = '/var/db/os-quota'
STATE = STATE_DIR + '/state.json'
LOCK = STATE_DIR + '/account.lock'
OUTBOX = STATE_DIR + '/alerts'                   # read by os-netreport's alert layer
PROJECT = '/usr/local/opnsense/scripts/xgs'      # os-xgs-npu's scripts, its hwdrop.py among them
NETREPORT = '/usr/local/opnsense/scripts/netreport'
OUTBOX_KEEP = 100       # alert files kept at most, and for at most OUTBOX_AGE seconds: an os-netreport
OUTBOX_AGE = 86400      # that does not read this outbox - an older release - never fills the disk
SLACK = 2               # seconds: pf prints a state's age in whole seconds
NEAR = settings.NEAR_PERCENT / 100.0     # the page's "near the limit" when Settings gives no other
WAIT = 50               # seconds a read waits for another one to end
CLOCK = 3600            # seconds: a kept cycle that begins further than this ahead of the clock was begun by a
                        # clock that ran ahead
ERROR_STANDS = 86400    # seconds the page's last error stays after it last came
UUID = re.compile(r'^[0-9a-fA-F-]{36}$')


def log(message, error=False):
    if syslog is None:
        return
    try:
        syslog.openlog('quota', 0, syslog.LOG_DAEMON)
        syslog.syslog(syslog.LOG_ERR if error else syslog.LOG_NOTICE, message)
    except OSError:
        pass


def load(path=STATE):
    try:
        with open(path, encoding='utf-8') as handle:
            found = json.load(handle)
    except (OSError, ValueError):
        return {}
    return found if isinstance(found, dict) else {}


def save(state, path=STATE):
    os.makedirs(os.path.dirname(path), mode=0o750, exist_ok=True)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as handle:
        json.dump(state, handle, sort_keys=True)
    os.replace(tmp, path)


def keep(state, answer, path):
    """The state written. Where it cannot be - the disk is full - the answer and the system log say so, and the next
    read goes on from the state before: the table is made from the counts all the same, and a reset is not done."""
    try:
        save(state, path)
    except OSError as error:
        answer.pop('reset', None)
        answer.update(status='failed', message='the counts could not be kept: %s' % error)
        log(answer['message'], error=True)


class Firewall:
    """What a read asks of the firewall beside pf: its interfaces, its neighbours, whether os-xgs-npu is
    there, and where its hwdrop.py is. Stand-ins replace it in the tests."""

    def __init__(self, project=PROJECT, netreport=NETREPORT, outbox=OUTBOX):
        self.project = os.path.isdir(project)
        self.hwdrop = os.path.join(project, 'hwdrop.py')
        self.netreport = os.path.isdir(netreport)
        self.outbox = outbox

    def interfaces(self):
        return hosts.interfaces()

    def neighbours(self):
        return hosts.neighbours()


def name(q):
    """How the log names a quota: its description, or its host - or its user or group."""
    return q['description'] or label(q) or q['uuid']


def label(q):
    """What a quota is for, as the log and an alert say it: the host, or 'user alice', 'group Sales'."""
    kind = q.get('kind', 'host')
    if kind == 'host':
        return q['host_text']
    return '%s %s' % (kind, q['host_text']) if q['host_text'] else ''


def ident(q):
    """What a quota's state is kept for: its host as read - or its user or group of os-useridentity, by
    that row's uuid - so another host, user or group in the same row starts anew."""
    kind = q.get('kind', 'host')
    if kind != 'host':
        return '%s %s' % (kind, q['ref']) if q.get('ref') else ''
    return '%s %s' % q['host'] if q['host'] else ''


def cycle_of(q):
    """(kind, week day, month day, spec) of a quota's cycle."""
    wd, md = q.get('week_day', 1), q.get('month_day', 1)
    return q['cycle'], wd, md, cycles.spec(q['cycle'], wd, md)


def owned(alias):
    """Whether the pf table quota_over is this plugin's to empty: there is no alias of that name, or it is
    the plugin's own External one. One of that name that is the owner's - or the plugin's made another kind
    by hand - holds his addresses, and the plugin never touches them."""
    return alias is None or (alias['ours'] and alias['type'] == 'external')


def pause(state):
    """Counting stopped - the plugin off, this firewall a CARP backup: the last read's connections are
    forgotten, and each quota counts again from the read that finds it on, never what passed meanwhile.
    Nothing here blocks meanwhile either, so the read that finds it on looks at every host it blocks."""
    state['conns'] = {}
    state['at'] = None
    state['blocking'] = False
    for qs in (state.get('quotas') or {}).values():
        qs['since'] = None


def fresh(q, begin, finish, now):
    return {'host': ident(q), 'cycle': cycle_of(q)[3], 'start': begin, 'end': finish, 'since': now,
            'up': 0, 'down': 0, 'minutes': 0, 'minute': None, 'minute_bytes': 0, 'minute_counted': False,
            'minute_each': {}, 'over': False, 'over_at': None, 'why': [], 'addresses': [], 'own': False, 'reset_at': None,
            'last_cycle': None, 'alerted': []}


def zero(qs):
    qs.update(up=0, down=0, minutes=0, minute_bytes=0, minute_counted=False, minute_each={}, over=False, over_at=None,
              why=[], alerted=[])


def quota_state(state, q, now):
    """The quota's kept state, made for a row new or given another host, and started again when its cycle
    has turned - only forward: a clock set back does not start a cycle again.

    A clock that ran ahead and has come back is the one case where a cycle goes back: when the cycle kept
    begins more than CLOCK ahead of the clock, and the clock is inside the cycle the kept one followed,
    that cycle goes on with its counts and what was counted since - so the turn the clock made early gives
    neither a cycle for free nor one that does not turn at its real end. A clock further behind - a
    real-time clock that lost its time, until NTP sets it - changes nothing: the cycle kept goes on.

    A cycle is known by its spec (cycles.spec()): a quota whose cycle or start day the owner changed
    starts a new cycle from nothing, as one whose cycle turned."""
    kind, wd, md, spec = cycle_of(q)
    begin, finish = cycles.current(kind, now, wd, md)
    qs = state['quotas'].get(q['uuid'])
    if not isinstance(qs, dict) or qs.get('host') != ident(q):
        qs = state['quotas'][q['uuid']] = fresh(q, begin, finish, now)
    elif qs.get('cycle') != spec or begin > (qs.get('start') or 0):
        if qs.get('over'):
            log('%s: a new cycle - passes again' % name(q))
        left = {'cycle': qs.get('cycle'), 'start': qs.get('start'), 'up': qs.get('up', 0),
                'down': qs.get('down', 0), 'minutes': qs.get('minutes', 0)}
        zero(qs)
        qs.update(cycle=spec, start=begin, end=finish, last_cycle=left)
    elif ((qs.get('start') or 0) - now > CLOCK and isinstance(qs.get('last_cycle'), dict) and
          qs['last_cycle'].get('cycle') == spec and qs['last_cycle'].get('start') == begin):
        left = qs['last_cycle']
        log('%s: the clock is back in the cycle it had left early - that cycle goes on, with its counts' % name(q))
        qs.update(start=begin, up=qs.get('up', 0) + left.get('up', 0), down=qs.get('down', 0) + left.get('down', 0),
                  minutes=qs.get('minutes', 0) + left.get('minutes', 0), last_cycle=None)
    # on again - or a clock set back past it, which would otherwise stop the count until it came round
    if qs.get('since') is None or qs['since'] > now:
        qs['since'] = now
    qs['end'] = cycles.end(kind, qs['start'], wd, md)
    return qs


def moved(addresses, conns, before, after, now, each=None):
    """(up, down): what the host of these addresses moved since the last read - up from it, down to it. A
    connection the last read held counts what it gained since; one it did not hold counts whole when it
    began at or after `after`, and nothing yet when it began before. Given a dict as each, what each of the
    addresses moved, both ways, is added to it by address - a connection between two of them to both."""
    up = down = 0
    for key, c in conns.items():
        ini = c['initiator'] in addresses
        if not ini and c['responder'] not in addresses:
            continue
        prev = before.get(key)
        if isinstance(prev, dict) and c['ids'] & set(prev.get('ids') or ()):
            d0, d1 = max(0, c['up'] - prev.get('up', 0)), max(0, c['down'] - prev.get('down', 0))
        elif now - c['age'] >= after - SLACK:
            d0, d1 = c['up'], c['down']
        else:
            continue
        if ini:
            up, down = up + d0, down + d1
        else:
            up, down = up + d1, down + d0
        if each is not None:
            for end in {c['initiator'], c['responder']}:
                if end in addresses:
                    each[end] = each.get(end, 0) + d0 + d1
    return up, down


def snapshot(conns, before):
    """What the next read compares with: each connection's ids and counts. A connection that goes on keeps
    the larger of its counts each way, so a state of it that ends first is never counted again."""
    out = {}
    for key, c in conns.items():
        up, down = c['up'], c['down']
        prev = before.get(key)
        if isinstance(prev, dict) and c['ids'] & set(prev.get('ids') or ()):
            up, down = max(up, prev.get('up', 0)), max(down, prev.get('down', 0))
        out[key] = {'ids': sorted(c['ids']), 'up': up, 'down': down}
    return out


def minute(qs, nbytes, threshold, now, each=None):
    """The time quota: the bytes of this minute of the clock, and the minute counted once they pass the
    threshold. Two reads in one minute make one minute; a minute no read fell in counts with the next.

    A group's (each: what each of its addresses moved, by address) is counted once one of its addresses
    passes the threshold in the minute, not its members' together: the threshold is one device's in use,
    and the idle background of many members would add up past it every minute. A host's - a MAC's IPv4
    and IPv6 are one device - and a user's count all their addresses together."""
    this = int(now // 60)
    if qs.get('minute') != this:
        qs.update(minute=this, minute_bytes=0, minute_counted=False, minute_each={})
    qs['minute_bytes'] += nbytes
    reached = qs['minute_bytes']
    if each is not None:
        kept = qs.get('minute_each')
        kept = kept if isinstance(kept, dict) else {}
        for address, n in each.items():
            kept[address] = kept.get(address, 0) + n
        qs['minute_each'] = kept
        reached = max(kept.values(), default=0)
    if not qs['minute_counted'] and reached > threshold:
        qs['minutes'] += 1
        qs['minute_counted'] = True


def share(q, qs):
    """How much of its quota the host has used: the larger of its volume's and its minutes' shares."""
    shares = []
    if q['volume']:
        shares.append((qs.get('up', 0) + qs.get('down', 0)) / q['volume'])
    if q['minutes']:
        shares.append(qs.get('minutes', 0) / q['minutes'])
    return max(shares) if shares else 0.0


def size(n):
    """Bytes as the page shows them: 1 KB = 1,000 bytes."""
    value, unit = float(n), 'B'
    for unit in ('B', 'KB', 'MB', 'GB', 'TB', 'PB'):
        if value < 1000 or unit == 'PB':
            break
        value /= 1000
    return '%d B' % n if unit == 'B' else '%.*f %s' % (0 if value >= 100 else 1, value, unit)


def alert_record(q, qs, event, now, held_up=''):
    """One alert for os-netreport's outbox: {"source", "kind", "at", "subject", "text", "facts"}, the form
    it takes from os-xgs-npu's. held_up: why its host is not blocked, '' where the block holds."""
    used = qs.get('up', 0) + qs.get('down', 0)
    parts = []
    if q['volume']:
        parts.append('%s of %s' % (size(used), size(q['volume'])))
    if q['minutes']:
        parts.append('%d of %d minutes of use' % (qs.get('minutes', 0), q['minutes']))
    what = ', '.join(parts)
    until = time.strftime('%Y-%m-%d %H:%M', time.localtime(qs['end']))
    percent = int(share(q, qs) * 100)
    if event == 'over' and held_up:
        subject = 'Over its quota, not blocked: %s' % name(q)
        text = ('%s is over its quota this cycle (%s) and is not blocked: %s. Once that is put right it is blocked until '
                'its cycle starts again at %s or its count is reset on the Quotas page.' % (name(q), what, held_up, until))
    elif event == 'over':
        subject = 'Over its quota, blocked: %s' % name(q)
        since = time.strftime('%Y-%m-%d %H:%M', time.localtime(qs.get('over_at') or now))
        text = ('%s is over its quota this cycle (%s), blocked since %s, until its cycle starts again at %s or its '
                'count is reset on the Quotas page.' % (name(q), what, since, until))
    else:
        subject = 'Near its quota: %s' % name(q)
        then = 'No host is blocked now: %s' % held_up if held_up else 'It is blocked when it reaches the limit'
        text = ('%s has used %d %% of its quota this cycle (%s). %s; its cycle starts again at %s.'
                % (name(q), percent, what, then, until))
    return {'source': 'os-quota', 'kind': 'quota', 'at': int(now), 'subject': subject, 'text': text,
            'facts': {'event': event, 'quota': name(q), 'for': label(q), 'kind': q.get('kind', 'host'),
                      'used': used, 'volume': q['volume'] or 0, 'minutes': qs.get('minutes', 0),
                      'minutes_limit': q['minutes'] or 0, 'percent': percent, 'cycle_end': until}}


def tidy_outbox(outbox, now, room=0):
    """The plugin's alert files no older than OUTBOX_AGE, OUTBOX_KEEP at most - the newest kept, and room
    left for that many more. Done at every read, so a file os-netreport leaves - one that does not read
    this outbox, its alerts turned off, or removed - goes after a day whether or not a new alert comes."""
    try:
        names = sorted(n for n in os.listdir(outbox) if n.startswith('quota-') and n.endswith('.json'))
    except OSError:
        return
    found = []
    for n in names:
        path = os.path.join(outbox, n)
        try:
            found.append((os.lstat(path).st_mtime, path))
        except OSError:
            continue
    found.sort()
    for i, (mtime, path) in enumerate(found):
        if now - mtime >= OUTBOX_AGE or i < len(found) - OUTBOX_KEEP + room:
            try:
                os.unlink(path)
            except OSError:
                pass


def leave_alert(fw, q, qs, event, now, held_up=''):
    """The alert written to the outbox, whole or not at all (a temporary file renamed, as os-netreport
    takes only *.json). Its name holds the quota, the cycle and the event, so it is one a cycle."""
    os.makedirs(fw.outbox, mode=0o750, exist_ok=True)
    tidy_outbox(fw.outbox, now, room=1)
    base = 'quota-%s-%d-%s' % (q['uuid'], int(qs.get('start') or 0), event)
    tmp = os.path.join(fw.outbox, '.' + base + '.tmp')
    with open(tmp, 'w', encoding='utf-8') as handle:
        json.dump(alert_record(q, qs, event, now, held_up), handle, sort_keys=True)
    os.replace(tmp, os.path.join(fw.outbox, base + '.json'))


def alerts(state, conf, fw, q, qs, now, held_up=''):
    """Settings' Alerts, where os-netreport is installed to send them: when the quota first reaches the
    near share this cycle, and when it first goes over - the over one alone when one read does both. An
    alert is marked sent once it is in the outbox; one that could not be written is tried at the next
    read and said as the page's Last error.

    Called after the read's cut (tick()'s step 7), so the figures are those the cut's count gave. A quota
    that count took past its limit after the read judged it under is blocked by the next read, as
    last_counts() says: no near alert now, and the next read's over alert goes alone, as when one read
    does both."""
    if not conf.get('alerts', True) or not getattr(fw, 'netreport', False):
        return 0
    done = qs.setdefault('alerted', [])
    if qs['over']:
        event = 'over' if 'over' not in done else None
    elif judge(q, qs):
        event = None
    else:
        event = 'near' if 'near' not in done and share(q, qs) >= conf.get('near', NEAR) else None
    if event is None:
        return 0
    try:
        leave_alert(fw, q, qs, event, now, held_up)
    except OSError as error:
        note_error(state, 'an alert for os-netreport could not be written: %s' % error, now)
        return 0
    done.extend(['near', 'over'] if event == 'over' else ['near'])
    log('%s: %s - an alert left for os-netreport' % (name(q), 'over its quota' if event == 'over' else 'near its quota'))
    return 1


def judge(q, qs):
    """Which of the quota's limits its host has reached: ['volume'], ['time'], both or none."""
    why = []
    if q['volume'] and qs['up'] + qs['down'] >= q['volume']:
        why.append('volume')
    if q['minutes'] and qs['minutes'] >= q['minutes']:
        why.append('time')
    return why


def note_error(state, message, now):
    """The page's Last error. Said in the system log when it is new, or an hour after it last was: a
    fault that stays is not written there every minute."""
    last = state.get('error') if isinstance(state.get('error'), dict) else {}
    logged = last.get('logged') or 0
    if last.get('message') != message or now - logged >= 3600:
        log(message, error=True)
        logged = int(now)
    state['error'] = {'at': int(now), 'message': message, 'logged': logged}


def forget_error(state, now):
    """An error that has not come again for a day is over. The page kept the last one for as long as no other
    came: with quotas off, one of 2026-11-29 still stood on the lab's XGS 3300 on 2026-12-27."""
    last = state.get('error')
    at = last.get('at') if isinstance(last, dict) else None
    if last is not None and not (isinstance(at, (int, float)) and at - CLOCK <= now <= at + ERROR_STANDS):
        state.pop('error')


def cut_here(fresh, conf, alias, project):
    """Which of `fresh` - addresses the table has just gained, or holds on the first read after a pause -
    this read cuts: every one, at once, with os-xgs-npu or without it - on the
    coprocessor first where it is installed (enforce.drop_in_hardware()).

    With os-xgs-npu, XGS: Settings' cut list holds quota_over too, and lists_cut.py cuts what it takes as
    new at its next minute: by then nothing, or what came in between - a connection cut twice costs
    nothing. Until 2026-11-20 this read left the cut to it wherever it would take the address as new, and
    that minute was the cost: in the lab the cut came 60 s after the block, and the second XGS 3300 at
    3 Gbit/s let 31.5 GB pass after the limit, the XGS 136 9.5 GB.

    Where the owner took quota_over out of the list after the plugin put it there - its uuid in the
    plugin's record of it (cut_added), not in the list - nothing is cut: his choice stands, and the page
    says so."""
    fresh = set(fresh)
    if project and fresh and alias['uuid'] not in conf['cut_lists'] and alias['uuid'] in conf['cut_added']:
        return set()
    return fresh


def hand_back(state, answer, fw, left, held, leaving=False):
    """What the coprocessor dropped for the addresses quota_over has lost - `left`, and those an earlier
    read could not hand back (state['release']) - handed back to the host where os-xgs-npu is installed,
    but not for an address the table holds again (`held`): how many, in the answer as 'released', and the
    system log says it when there were some. A step left at its deadline or failed keeps its addresses for
    the next read, as os-blocklists' cut.py keeps its entries; nothing is kept without os-xgs-npu, or with a
    hwdrop.py that cannot hand back by address.

    leaving: the plugin's removal (--leave). No read follows, so nothing is kept, and the log says what
    is true of what the step did not hand back (enforce.release_in_hardware())."""
    pending = (set(state.pop('release', None) or ()) | set(left)) - set(held)
    if not pending or not fw.project:
        return
    addresses = sorted(pending)
    released = enforce.release_in_hardware(addresses, fw.hwdrop, log, later=not leaving)
    if released is None:
        return
    answer['released'] = released
    if released == enforce.UNKNOWN:
        if not leaving:
            state['release'] = addresses
    elif released and leaving:
        log('%d connection(s) of %d host address(es) handed back from hardware: Quotas is being removed'
            % (released, len(addresses)))
    elif released:
        log('%d connection(s) of %d host address(es) no longer blocked handed back from hardware'
            % (released, len(addresses)))


def over_said(q, why, addresses, held_up):
    """The system log's line for a quota a read finds over: its addresses blocked - or those the table does not
    hold, and why (held_up)."""
    return '%s: over its %s quota - %d address(es) %s' % (
        name(q), ' and '.join(why), len(addresses),
        'not blocked: %s' % held_up if held_up else 'blocked until its cycle starts again')


def cut_said(cut, hosts, dropped, taken=None, counted=0):
    """The system log's line for a cut: how many connections of how many addresses, how many the
    coprocessor dropped first where os-xgs-npu's hwdrop was asked (dropped None: it was not), how many
    were taken out of hardware with their last counts (taken None: not asked), and the bytes the cut's
    look at pf counted beyond the read's (last_counts())."""
    line = '%d open connection(s) of %d host address(es) over their quota cut' % (cut, hosts)
    if dropped == enforce.UNKNOWN:
        line += ', how many were dropped in hardware first is not known'
    elif dropped is not None:
        line += ', %d dropped in hardware first' % dropped
    if taken == enforce.UNKNOWN:
        line += ', how many were taken out of hardware with their last counts is not known'
    elif taken is not None:
        line += ', %d taken out of hardware with their last counts' % taken
    if counted:
        line += '; %s more counted before their states went' % size(counted)
    return line


def last_counts(state, conf, on, wanted, text, cut, now, at):
    """What the connections being cut gained since this read looked at pf's states (step 2), counted
    before their states are killed: `text` is pf's states read again for the cut at `at`, after the
    hardware steps; `now` is the read's time. A killed state takes what it holds with it, and until
    2026-11-30 that was lost: the bytes of the seconds between the two looks and, for a connection in
    hardware, what the coprocessor had counted that pf did not have yet at the read - os-xgs-npu's
    drivers give pf the counts at their visits, every 5 s on the XGS 3300, and at a take-out
    (enforce.take_out_in_hardware()). Measured on the second XGS 3300 on 2026-11-29: a stream cut at
    1 MB/s counted 17.0 % short of what crossed the firewall.

    Read as the read reads (moved()): a connection the read held counts what it gained since, one begun
    since counts whole; only the connections with an end among the addresses cut, each for every quota
    whose host is one of its ends - the quotas the read counted, not one it found new and only started.
    The snapshot the next read compares with is made to hold their last counts, so a state the kill
    misses is not counted again. A quota this takes past its limit is blocked by the next read, as one a
    read finds over. Returns the bytes counted, each connection once whatever the quotas it counts for."""
    conns, _ = states.parse(text, set(cut))
    before = state.get('conns') or {}
    counted = set()
    for q in on:
        qs = state['quotas'].get(q['uuid'])
        if not isinstance(qs, dict) or qs.get('since') is None or qs['since'] >= now:
            continue
        counted |= wanted[q['uuid']]
        each = {} if q.get('kind') == 'group' else None
        up, down = moved(wanted[q['uuid']], conns, before, now, at, each)
        if up or down:
            qs['up'] += up
            qs['down'] += down
            minute(qs, up + down, conf['minute_bytes'], now, each)
    up, down = moved(counted, conns, before, now, at)
    kept = dict(before)
    kept.update(snapshot(conns, before))
    state['conns'] = kept
    return up + down


def tick(state, conf, alias, pf, fw, now):
    """One read, on the state kept (changed in place): what it found, as the JSON answer."""
    state.setdefault('quotas', {})
    for uuid in [u for u in state['quotas'] if u not in {q['uuid'] for q in conf['quotas']}]:
        del state['quotas'][uuid]
    answer = {'status': 'ok', 'at': int(now)}
    if getattr(fw, 'outbox', None):
        tidy_outbox(fw.outbox, now)

    if not conf['enabled']:
        pause(state)
        state['role'] = None
        emptied = None
        if state.get('over') and owned(alias):
            emptied = enforce.flush(pf)
        state['over'] = []
        # what was in the table, and what an earlier read could not hand back: off, nothing is blocked
        hand_back(state, answer, fw, emptied or (), ())
        answer['status'] = 'off'
        return answer

    mine, role, error = fw.interfaces()
    state['role'] = role
    if error:
        note_error(state, 'the firewall\'s own addresses could not be read (%s): nothing counted or changed this minute'
                   % error, now)
        answer['status'] = 'failed'
        return answer
    if role == 'backup':
        pause(state)
        answer['status'] = 'backup'
        return answer

    on = [q for q in conf['quotas'] if q['enabled']]
    for q in conf['quotas']:
        if not q['enabled'] and isinstance(state['quotas'].get(q['uuid']), dict):
            state['quotas'][q['uuid']].update(since=None, over=False, over_at=None, why=[])

    # 1. each host's addresses now - a user's or a group's from os-useridentity's table, read once a table
    macs = {q['host'][1] for q in on if q['host'] and q['host'][0] == 'mac'}
    table, where, note = ({}, None, None)
    if macs:
        table, where, note = fw.neighbours()
    resolved = hosts.addresses_of(macs, table, mine)
    people = {}
    for q in on:
        who = q.get('who')
        if q.get('kind', 'host') != 'host' and who and who.get('on') and who.get('table') and who['table'] not in people:
            people[who['table']] = identity_addresses(pf.show(who['table']), mine)
    wanted = {}
    for q in on:
        if q.get('kind', 'host') != 'host':
            who = q.get('who')
            wanted[q['uuid']] = set(people.get(who['table'], ())) if who and who.get('on') and who.get('table') else set()
        elif not q['host']:
            wanted[q['uuid']] = set()
        elif q['host'][0] == 'mac':
            wanted[q['uuid']] = resolved.get(q['host'][1], set())
        else:
            wanted[q['uuid']] = {q['host'][1]} - mine
    watched = set().union(*wanted.values()) if wanted else set()

    # 2. pf's states, once - not at all when no host has an address to watch
    started = time.monotonic()
    conns = None if watched else {}
    if not watched:
        # nothing to read, but this is the minute's read all the same: the page's "last read" says when
        # the plugin last looked, not when a host last had an address (a group switched off left it at
        # the read before, minutes old, in the lab)
        state['last'] = {'at': int(now), 'states': 0, 'connections': 0, 'took': 0.0, 'neighbours': where}
    if watched:
        text = pf.states()
        if text is None:
            note_error(state, 'pf\'s states could not be read: nothing counted this minute', now)
            answer['status'] = 'failed'
        else:
            conns, read = states.parse(text, watched)
            answer['states'] = read
            answer['connections'] = len(conns)
            state['last'] = {'at': int(now), 'states': read, 'connections': len(conns),
                             'took': round(time.monotonic() - started, 3), 'neighbours': where}

    # 3-5. the counts, the minutes, the cycles
    before = state.get('conns') or {}
    previous = state.get('at')
    if previous and previous > now:
        previous = None             # a clock set back: the last read's time says nothing of what is new
    over = set()
    newly = []                      # the quotas this read finds over, and the limits they reached
    for q in on:
        qs = quota_state(state, q, now)
        qs['addresses'] = sorted(wanted[q['uuid']])
        qs['own'] = bool(q['host'] and q['host'][0] == 'address' and q['host'][1] in mine)
        # the read that finds a quota new, or on again, only starts it: what came before it is not its own
        if conns is not None and qs['since'] < now:
            after = max(qs['since'], previous or qs['since'])
            each = {} if q.get('kind') == 'group' else None
            up, down = moved(wanted[q['uuid']], conns, before, after, now, each)
            qs['up'] += up
            qs['down'] += down
            minute(qs, up + down, conf['minute_bytes'], now, each)
        why = judge(q, qs)
        if why and not qs['over']:
            qs['over_at'] = int(now)
            newly.append((q, why))
        qs['over'] = bool(why)
        qs['why'] = why
        if why:
            over |= wanted[q['uuid']]
        else:
            qs['over_at'] = None
    if conns is not None:
        state['conns'] = snapshot(conns, before)
        state['at'] = int(now)
    if note and macs:
        answer['neighbours'] = note
    over -= mine

    # 6. the block, and the cut where this plugin does it. state['over'] is what the plugin put in the table
    # - the addresses it empties when turned off - so only a table it wrote changes it; state['blocking'],
    # whether the last read's table and rules were in force. holds: which of the hosts over their quota that
    # table holds, None where no host is blocked; held_up: why one it does not hold is not blocked.
    resumed = not state.get('blocking')
    state['blocking'] = False
    holds, held_up = None, ''
    if alias is None:
        held_up = 'the alias %s is not in Firewall: Aliases - Apply makes it' % settings.ALIAS
    elif not alias['ours']:
        state['over'] = []
        held_up = 'an alias named %s that is not this plugin\'s is in Firewall: Aliases' % settings.ALIAS
    elif not alias['enabled'] or alias['type'] != 'external':
        held_up = 'the alias %s is switched off or no longer External' % settings.ALIAS
    else:
        known = len(pf.errors)
        result = enforce.sync(pf, over)
        added, removed = result if result else ([], [])
        answer['added'], answer['removed'] = len(added), len(removed)
        holds = over
        if len(pf.errors) > known:      # pfctl refused a change: what the table holds after it is asked
            holds, held_up = over & (pf.show() or set()), '; '.join(pf.errors[known:])
    if holds is None and over:
        note_error(state, '%s: no host is blocked' % held_up, now)

    def kept_off(q, is_over=True):
        """Why the quota's host is not blocked, '' where it is - or, under its quota, would be once over it."""
        return held_up if holds is None or (is_over and wanted[q['uuid']] - holds) else ''

    # who went over, now that it is known whether the table holds them
    for q, why in newly:
        reason = kept_off(q)
        log(over_said(q, why, wanted[q['uuid']] - (holds or set()) if reason else wanted[q['uuid']], reason))
    if holds is not None:
        # what the table gained; and on the first read after a pause - the plugin on again, this firewall
        # master again - every host in it: what it opened while nothing here blocked it, or what pfsync
        # brought from the other firewall, is open still
        to_cut = sorted(cut_here(set(added) | (over if resumed else set()), conf, alias, fw.project))
        if to_cut:
            # on the coprocessor first where os-xgs-npu is installed - at once and both ways, with "Cut in
            # hardware" on; how many it dropped, 'unknown' when its step was left at its deadline or
            # failed, is in the answer as 'dropped'
            dropped = enforce.drop_in_hardware(to_cut, fw.hwdrop, log) if fw.project else None
            # then, where os-xgs-npu gives pf the coprocessor's counts, taken out of hardware while their
            # pf states stand, which gives those states what the coprocessor counted that pf did not have
            # yet: how many, as 'taken'
            taken = None
            if fw.project and conf.get('count_to_pf') is not False:
                taken = enforce.take_out_in_hardware(to_cut, fw.hwdrop, log)
            # then pf's states read again: what the connections gained since step 2 counted, as
            # 'counted_at_cut' - and every state with an end among them killed
            text = pf.states()
            counted = 0
            if text is not None and conns is not None:
                counted = last_counts(state, conf, on, wanted, text, to_cut, now, now + time.monotonic() - started)
                answer['counted_at_cut'] = counted
            answer['cut'] = enforce.cut(pf, to_cut, text) if text is not None else 0
            if dropped is not None:
                answer['dropped'] = dropped
            if taken is not None:
                answer['taken'] = taken
            if answer['cut'] or dropped or taken or counted:
                log(cut_said(answer['cut'], len(to_cut), dropped, taken, counted))
        # what the table has lost - a cycle started again, a Reset, a quota changed or removed - handed back
        # from hardware, its sender's frames decided by pf again
        hand_back(state, answer, fw, removed, over)
        state['blocking'] = True
        if len(pf.errors) > known:
            note_error(state, '; '.join(pf.errors[known:]), now)
            answer['status'] = 'failed'
        state['over'] = sorted(over)

    # 7. the alerts, once the cut has counted what its connections gained since step 2 (last_counts()): the
    # volume an over alert gives is the page's. Until 2026-11-30 they were written in steps 3-5, and an
    # over alert gave less than the page by what the cut counted: 34,744 to 242,584 bytes in the lab
    if conns is not None:
        for q in on:
            qs = state['quotas'][q['uuid']]
            if not qs['own']:
                answer['alerts'] = answer.get('alerts', 0) + alerts(state, conf, fw, q, qs, now, kept_off(q, qs['over']))
    answer['over'] = len(over)
    return answer


def identity_addresses(held, mine):
    """The addresses an os-useridentity table holds that can be a host's - never one of the firewall's
    own - as pf prints them; held None (pf has no such table): none."""
    out = set()
    for text in held or ():
        words = text.split()
        found = settings.host(words[0]) if words else None
        if found and found[0] == 'address' and found[1] not in mine:
            out.add(found[1])
    return out


def reset(state, which, conf):
    """The counts of this cycle back to nothing for one quota, or all: [uuids] reset."""
    done = []
    for q in conf['quotas']:
        if which not in ('all', q['uuid']):
            continue
        qs = state.setdefault('quotas', {}).get(q['uuid'])
        if isinstance(qs, dict):
            if qs.get('over'):
                log('%s: reset by hand - passes again' % name(q))
            zero(qs)
            # never undone: a clock come back does not give back the counts of the cycle it had left
            qs['last_cycle'] = None
            qs['reset_at'] = int(time.time())
        done.append(q['uuid'])
    return done


class Lock:
    """One read at a time: cron's, the page's and a reset's would otherwise count the same bytes twice."""

    def __init__(self, path=LOCK, wait=None):
        self.path = path
        self.wait = WAIT if wait is None else wait
        self.handle = None
        self.gone = False

    def __enter__(self):
        os.makedirs(os.path.dirname(self.path), mode=0o750, exist_ok=True)
        self.handle = open(self.path, 'a')
        give_up = time.monotonic() + self.wait
        while True:
            try:
                fcntl.flock(self.handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= give_up:
                    return False
                time.sleep(0.5)
        # The plugin's removal takes /var/db/os-quota away, lock and all: a read that waited for the lock
        # meanwhile holds a file that is no longer there, and must not make the directory again with its
        # counts in it.
        try:
            self.gone = not os.path.samestat(os.stat(self.path), os.fstat(self.handle.fileno()))
        except OSError:
            self.gone = True
        return not self.gone

    def __exit__(self, *args):
        self.handle.close()


def main(argv, pf=None, fw=None, config=None, path=STATE, lock=LOCK):
    pf = pf or enforce.Pf()
    fw = fw or Firewall()
    one = Lock(lock)
    with one as held:
        if not held and one.gone:
            print(json.dumps({'status': 'removed', 'message': 'Quotas is being removed: nothing done'}))
            return 0
        if not held:
            print(json.dumps({'status': 'busy', 'message': 'another read was still running'}))
            return 0
        state = load(path)
        kept = json.dumps(state, sort_keys=True)
        # the settings and the alias of one reading: with a save between two, an alias that is there would
        # be taken for one that is not, and an owner's own table emptied or this plugin's killed
        conf, alias = settings.both(config)
        # after that reading, which waits for a save under way: a connection's age is taken from this moment
        # back (moved()), and one begun since the last read would seem older than it
        now = time.time()
        if argv[1:2] in (['--flush'], ['--leave']):
            leaving = argv[1] == '--leave'
            mine = list(state.get('over') or [])        # what the plugin put in the table
            pause(state)
            answer = {'status': 'ok', 'emptied': None}
            emptied = None
            if not conf['read']:
                answer['note'] = 'config.xml could not be read: the table is left as it is'
            elif not owned(alias):
                answer['note'] = 'an alias named %s that is not this plugin\'s holds the table: left as it is' % settings.ALIAS
                state['over'] = []
            else:
                emptied = enforce.flush(pf)
                answer['emptied'] = None if emptied is None else len(emptied)
                state['over'] = []
            # what the table held - at the removal, what the plugin put there where it was not emptied - and
            # what an earlier read could not hand back; at the removal once, as no read follows
            if emptied is not None or leaving:
                hand_back(state, answer, fw, emptied if emptied is not None else mine, (), leaving=leaving)
            keep(state, answer, path)
            answer['errors'] = pf.errors
            print(json.dumps(answer))
            return 0
        if argv[1:2] == ['--gone']:
            killed = False
            if conf['read'] and alias is None:
                killed = enforce.kill_table(pf)
            print(json.dumps({'status': 'ok', 'killed': killed, 'errors': pf.errors}))
            return 0
        if not conf['read']:
            note_error(state, 'config.xml could not be read: nothing counted or changed', now)
            answer = {'status': 'failed', 'message': state['error']['message']}
            keep(state, answer, path)
            print(json.dumps(answer))
            return 0
        forget_error(state, now)
        done = None
        if argv[1:2] == ['--reset']:
            which = argv[2] if len(argv) > 2 else ''
            if which != 'all' and not UUID.match(which):
                print(json.dumps({'status': 'failed', 'message': 'a quota\'s id, or all'}))
                return 0
            done = reset(state, which, conf)
        try:
            answer = tick(state, conf, alias, pf, fw, now)
        except Exception as error:      # never fail the caller: cron or the page
            note_error(state, 'the read stopped: %s' % error, now)
            answer = {'status': 'failed', 'message': str(error)}
        if done is not None:
            answer['reset'] = done
        # written only when something changed: off, a minute's run changes nothing and writes nothing
        if json.dumps(state, sort_keys=True) != kept:
            keep(state, answer, path)
        print(json.dumps(answer, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
