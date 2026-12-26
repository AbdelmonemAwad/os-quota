#!/usr/local/bin/python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-quota (https://github.com/AbdelmonemAwad/os-quota). These lines bind every copy of this
# file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
"""Quotas' self-check: what is its own. The common part - when it runs, the contract read on this firewall,
the firewall hook's dry run, the record, the warning - is selfcheck_core.py, written here by os-xgs-npu's
tools/selfcheck/generate.py from selfcheck.json (os-xgs-npu's docs/selfcheck.md).

    selfcheck.py [--after boot|update|install|recheck] [--wait] [--status]

THE PART. "block": the block of the hosts over their quota - the rules the firewall hook registers
(plugins.inc.d/quota.inc), the table quota_over the minute's read fills (account.py, enforce.py), and the cut
of their open connections. It only warns: a check that fails is an error line in the system log and a line in
OPNsense's status, and the count, the block and the cut go on as before.

ITS CHECKS, beside the common ones (opnsense-block, rules-render):
  states-read   pf's states read as the count and the cut read them (states.header(), states.BYTES,
                states.STATE_ID): each state's first line understood, its byte counts and its id found. A
                state the count cannot read is a host counted short, or one whose connections the cut
                misses; one it reads wrongly is one blocked for another's traffic.
and, of no part, a warning in the log alone:
  own-commands  the programs its cron entries (cron.d/quota, the minute's read; cron.d/quota-selfcheck), its
                configd actions (actions_quota.conf) and its boot hooks run: each there and executable, and
                the interpreter its #! line names there and executable - an update that moves python3 or php
                leaves the minute's read, and with it the count and the block, not run; each cron line one
                that cron reads as a job

Never fails its caller: prints one JSON object and exits 0 (selfcheck_core.main()).
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import selfcheck_core as core                                            # noqa: E402

settings = core.own('settings')
states = core.own('states')

# what own-commands reads the programs from: as installed
CRON = ('/usr/local/etc/cron.d/quota', '/usr/local/etc/cron.d/quota-selfcheck')
ACTIONS = os.path.join(core.ACTIONS, 'actions_quota.conf')
ALSO = (('/usr/local/etc/rc.syshook.d/start/70-quota', 'the boot\'s read'),
        ('/usr/local/etc/rc.syshook.d/start/50-quota-selfcheck', 'the self-check at boot'),
        ('/usr/local/etc/rc.syshook.d/update/50-quota-selfcheck', 'the self-check after an update'))
SEARCH = ('/sbin', '/bin', '/usr/sbin', '/usr/bin', '/usr/local/sbin', '/usr/local/bin')
CRON_SPECIAL = ('@reboot', '@yearly', '@annually', '@monthly', '@weekly', '@daily', '@midnight', '@hourly',
                '@every_minute', '@every_second')
CRON_TIME = re.compile(r'^[0-9A-Za-z*/,-]+$')
CRON_ENV = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*\s*=')


@core.check('states-read', 'block')
def states_read():
    """Every state of a sample of pfctl -vvs state read as the count reads it (where there is none, nothing
    to look at)."""
    text = core.pf_states_text()
    if text is None:
        return 'pfctl could not be run'
    blocks = core.state_blocks(text)
    if not blocks:
        return ''
    unread = [b for b in blocks if states.header(b[0]) is None]
    if unread:
        return '%d of %d states of pfctl -vvs state not understood as the count reads them (%s)' % (
            len(unread), len(blocks), unread[0][0].strip()[:120])
    counts = [b for b in blocks if not any(states.BYTES.search(line) for line in b[1:])]
    if counts:
        return '%d of %d states without their byte counts as the count reads them' % (len(counts), len(blocks))
    ids = [b for b in blocks if not any(states.STATE_ID.match(line) for line in b[1:])]
    if ids:
        return '%d of %d states without an id the cut can give pfctl -k' % (len(ids), len(blocks))
    return ''


def commands():
    """([(program, where it is named)], [cron lines cron would not read as a job]): the first word of every
    command the plugin's cron entries and configd actions run, and the programs of ALSO. A file that is not
    there gives none: own-files says so."""
    found, bad = [], []
    for path in CRON:
        try:
            with open(path, encoding='utf-8', errors='replace') as handle:
                lines = handle.read().splitlines()
        except OSError:
            continue
        for n, line in enumerate(lines, 1):
            text = line.strip()
            if not text or text.startswith('#') or CRON_ENV.match(text):
                continue
            special = text.startswith('@')
            fields = text.split(None, 2 if special else 6)
            if (len(fields) < (3 if special else 7) or (special and fields[0] not in CRON_SPECIAL) or
                    (not special and not all(CRON_TIME.match(f) for f in fields[:5]))):
                bad.append('%s line %d, not a job cron reads' % (path, n))
                continue
            found.append((fields[-1].split()[0], '%s line %d' % (path, n)))
    try:
        with open(ACTIONS, encoding='utf-8', errors='replace') as handle:
            for n, line in enumerate(handle, 1):
                words = line[len('command:'):].split() if line.startswith('command:') else []
                if words:
                    found.append((words[0], '%s line %d' % (ACTIONS, n)))
    except OSError:
        pass
    found.extend((path, why) for path, why in ALSO if os.path.exists(path))
    return found, bad


def runnable(program):
    """'' where a program runs as cron, configd and rc run it - there, executable, and the interpreter its #!
    line names there and executable - else why."""
    if not program.startswith('/'):
        program = next((os.path.join(d, program) for d in SEARCH if os.path.isfile(os.path.join(d, program))), program)
    if not os.path.isfile(program):
        return 'not there'
    if not os.access(program, os.X_OK):
        return 'not executable'
    try:
        with open(program, 'rb') as handle:
            first = handle.readline(512)
    except OSError as e:
        core.answer(e)
        return 'not readable: %s' % (e.strerror or e)
    if not first.startswith(b'#!'):
        return ''
    words = first[2:].decode('utf-8', 'replace').split()
    if not words:
        return 'its #! line names no interpreter'
    interpreter = words[0]
    if os.path.basename(interpreter) == 'env' and len(words) > 1:
        interpreter = next((os.path.join(d, words[1]) for d in SEARCH if os.path.isfile(os.path.join(d, words[1]))),
                           words[1])
    if not os.path.isfile(interpreter):
        return 'its interpreter %s is not there' % interpreter
    if not os.access(interpreter, os.X_OK):
        return 'its interpreter %s is not executable' % interpreter
    return ''


@core.check('own-commands', None)
def own_commands():
    """Every program the plugin's cron entries, configd actions and hooks run, runnable (runnable())."""
    found, problems = commands()
    said = set()
    for program, where in found:
        if program in said:
            continue
        said.add(program)
        why = runnable(program)
        if why:
            problems.append('%s %s (%s)' % (program, why, where))
    return 'not runnable as cron, configd and the hooks run them: %s' % core.named(problems) if problems else ''


def in_use():
    """The block is in use where Quotas is on, as settings.read() has it."""
    said = core.config(settings.CONFIG).findtext('OPNsense/Quota/general/enabled')
    return {'block': (said or '0').strip() == '1'}


if __name__ == '__main__':
    sys.exit(core.main(sys.argv[1:], sys.modules[__name__]))
