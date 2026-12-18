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
"""What the page shows, as one JSON object: whether the plugin is on, each quota with what its host - or
its user or group - used this cycle, the last read and the last error, the table and how many addresses
pf holds in it, and what the plugin depends on - its alias, os-xgs-npu's cut list, whether the hardware's
counts reach pf, os-useridentity for the quotas of users and groups, and os-netreport for the alerts.

    status.py        the cards and the Quotas tab

Read only; it prints JSON and exits 0 whatever it could not read.
"""

import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import account                                                           # noqa: E402
import enforce                                                           # noqa: E402
import settings                                                          # noqa: E402

IDENTITY = '/usr/local/opnsense/mvc/app/models/OPNsense/UserIdentity/UserIdentity.xml'


def row(q, qs, near=account.NEAR):
    """One quota as the Quotas tab shows it."""
    qs = qs if isinstance(qs, dict) else {}
    on = q['enabled'] and qs.get('since') is not None
    used = int(qs.get('up', 0)) + int(qs.get('down', 0))
    share = account.share(q, qs)
    over = bool(qs.get('over')) and q['enabled']
    kind = q.get('kind', 'host')
    who = q.get('who')
    if not q['enabled']:
        state = 'off'
    elif kind != 'host' and who is None:
        state = 'gone'
    elif kind == 'host' and q['host'] is None:
        state = 'unreadable'
    elif qs.get('own'):
        state = 'own'
    elif over:
        state = 'over'
    elif not on:
        state = 'waiting'
    elif share >= near:
        state = 'near'
    else:
        state = 'under'
    return {
        'uuid': q['uuid'], 'enabled': q['enabled'], 'host': q['host_text'], 'applies': kind,
        'kind': (q['host'][0] if q['host'] else None) if kind == 'host' else kind,
        'who_on': bool(who and who.get('on')) if kind != 'host' else None,
        'table': who.get('table') if kind != 'host' and who else None,
        'addresses': list(qs.get('addresses') or []),
        'description': q['description'], 'cycle': q['cycle'],
        'week_day': q.get('week_day', 1), 'month_day': q.get('month_day', 1),
        'start': qs.get('start'), 'end': qs.get('end'),
        'volume': q['volume'], 'minutes_limit': q['minutes'],
        'up': int(qs.get('up', 0)), 'down': int(qs.get('down', 0)), 'used': used,
        'minutes': int(qs.get('minutes', 0)), 'percent': round(share * 100, 1),
        'over': over, 'over_at': qs.get('over_at') if over else None, 'why': list(qs.get('why') or []) if over else [],
        'state': state, 'reset_at': qs.get('reset_at'),
    }


def report(config=None, path=account.STATE, pf=None, project=account.PROJECT, identity=IDENTITY,
           netreport=account.NETREPORT):
    conf = settings.read(config)
    alias = settings.alias(config)
    state = account.load(path)
    pf = pf or enforce.Pf()
    held = pf.show() if conf['enabled'] else None
    quotas = state.get('quotas') if isinstance(state.get('quotas'), dict) else {}
    near = conf.get('near', account.NEAR)
    rows = [row(q, quotas.get(q['uuid']), near) for q in conf['quotas']]
    listed = bool(alias and alias['uuid'] and alias['uuid'] in conf['cut_lists'])
    # whether the plugin put its alias in the cut list itself (aliases.php's record): recorded and not
    # listed, the owner took it out; neither, it has not been put there yet
    recorded = bool(alias and alias['uuid'] and alias['uuid'] in conf['cut_added'])
    return {
        'enabled': conf['enabled'], 'read': conf['read'], 'project': os.path.isdir(project), 'xgs': conf['xgs'],
        'count_to_pf': conf['count_to_pf'], 'cut_in_hardware': conf['cut_in_hardware'], 'cut_listed': listed,
        'cut_recorded': recorded,
        'alias': None if alias is None else {'ours': alias['ours'], 'enabled': alias['enabled'],
                                             'external': alias['type'] == 'external'},
        'table': None if held is None else len(held),
        'role': state.get('role'), 'last': state.get('last'), 'error': state.get('error'),
        'minute_bytes': conf['minute_bytes'], 'near_percent': int(round(near * 100)),
        'identity': os.path.isfile(identity), 'netreport': os.path.isdir(netreport),
        'alerts': conf.get('alerts', True),
        'people': sum(1 for r in rows if r['applies'] != 'host'),
        'quotas': rows,
        'counts': {
            'quotas': sum(1 for r in rows if r['enabled']),
            'over': sum(1 for r in rows if r['state'] == 'over'),
            'near': sum(1 for r in rows if r['state'] == 'near'),
            'used': sum(r['used'] for r in rows if r['enabled']),
        },
    }


def main(argv):
    try:
        print(json.dumps(report(), sort_keys=True))
    except Exception as error:          # the page says it could not be read, never a crash
        print(json.dumps({'error': {'at': int(time.time()), 'message': str(error)}}))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
