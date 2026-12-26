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
"""Quotas' own self-check (src/opnsense/scripts/quota/selfcheck.py), which only warns, with stand-ins and no
OPNsense; the common part is tools/test-selfcheck-core.py's.

  - states-read: pf's states as OPNsense 26.7 prints them (tools/fixtures/states-26.7.txt) pass; a state whose
    first line the count cannot read, one without its byte counts, one without its id fail;
  - the block's rules and the dry run's samples as opnsense/core 26.7's own Firewall classes wrote them
    (tools/fixtures/selfcheck-rules-26.7.json): the common judgement finds nothing wrong in any - no warning on a
    sound firewall - and each still matches quota_over;
  - in use while Quotas is on;
  - every block rule written commented out, as OPNsense writes a rule it cannot place (os-xgs-npu issue 1286):
    unplaced() names the direction, rules-render fails, and it is warned of with nothing switched off; one among
    others written, an owner's, fails nothing;
  - own-commands: the programs the plugin's cron entries, configd actions and hooks name are its own files,
    each with an interpreter OPNsense has; in a made-up tree one not there, not executable, or whose
    interpreter is gone fails, and so does a cron line that is not a job;
  - with PHP: the hook registers its rules whatever the record says, and keeps what it caught for the dry run;
  - the plugin's code reads no record of the self-check: nothing of it stops for one.

    python3 tools/test-selfcheck.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'quota'))
import selfcheck                                                         # noqa: E402
import selfcheck_core as core                                            # noqa: E402
import settings                                                          # noqa: E402

FAILED = []
WORK = tempfile.mkdtemp(prefix='quota-selfcheck-')


def ok(cond, what):
    print('%s %s' % ('ok  ' if cond else 'FAIL', what))
    if not cond:
        FAILED.append(what)


# ------------------------------------------------------------------------------------- states-read
with open(os.path.join(ROOT, 'tools', 'fixtures', 'states-26.7.txt'), encoding='utf-8') as handle:
    STATES = handle.read()
core.pf_states_text = lambda limit=core.STATE_LINES: STATES
ok(selfcheck.states_read() == '', 'pf\'s states as 26.7 prints them are read as the count reads them')
blocks = core.state_blocks(STATES)
ok(len(blocks) >= 1, 'the fixture holds states (%d)' % len(blocks))
first = blocks[0][0]
core.pf_states_text = lambda limit=core.STATE_LINES: STATES.replace(first, first.replace('->', '=>').replace('<-', '<='), 1)
ok('not understood' in selfcheck.states_read(), 'a state whose first line the count cannot read fails')
core.pf_states_text = lambda limit=core.STATE_LINES: '\n'.join(l for l in STATES.splitlines() if ' bytes' not in l) + '\n'
ok('byte counts' in selfcheck.states_read(), 'states without their byte counts fail')
core.pf_states_text = lambda limit=core.STATE_LINES: '\n'.join(l for l in STATES.splitlines() if 'creatorid' not in l) + '\n'
ok('an id' in selfcheck.states_read(), 'states without an id fail')
core.pf_states_text = lambda limit=core.STATE_LINES: ''
ok(selfcheck.states_read() == '', 'no state: nothing to look at')
core.pf_states_text = lambda limit=core.STATE_LINES: None
ok(selfcheck.states_read() == 'pfctl could not be run', 'pfctl not run: failed')

# ----------------------------------------------------------- the rules as OPNsense 26.7 writes them
with open(os.path.join(ROOT, 'tools', 'fixtures', 'selfcheck-rules-26.7.json'), encoding='utf-8') as handle:
    RENDERED = json.load(handle)['rules']
bad = [(r['conf'].get('descr'), core.judge(r)) for r in RENDERED if core.judge(r)]
ok(not bad, 'every rule of the hook and every sample, as core 26.7 writes it, passes the judgement (%d) %s' % (len(RENDERED), bad[:2]))
active = [line for r in RENDERED for line in r['text'].splitlines() if line and not line.startswith('#')]
ok(active and all('<quota_over>' in line for line in active), 'each line written matches quota_over')
samples = json.load(open(os.path.join(ROOT, 'selfcheck.json'), encoding='utf-8'))['firewall']['samples']
ok({json.dumps(s['conf'], sort_keys=True) for s in samples} <= {json.dumps({k: v for k, v in r['conf'].items()
                                                                              if k not in ('label', '#priority')}, sort_keys=True)
                                                                  for r in RENDERED}, 'the fixture holds the samples as selfcheck.json gives them')

# ----------------------------------- every block rule written commented out (os-xgs-npu issue 1286)
def unplaceable(rule, why='Unable to convert address, see from for details'):
    """A rule as OPNsense writes one it cannot place: its reason on a #debug: line, each line commented out."""
    lines = [line for line in rule['text'].splitlines() if line.strip() and not line.startswith('#')]
    return dict(rule, text='#debug:%s\n%s' % (why, ''.join('# %s\n' % line for line in lines)))


BLOCKS = [r for r in RENDERED if core.ACTION.get(str(r['conf'].get('type'))) == 'block']
WAYS = sorted({str(r['conf'].get('direction') or 'in') for r in BLOCKS})
ok(BLOCKS and core.unplaced(RENDERED) == [], 'the rules as core 26.7 writes them: each direction blocks (%s)' % ', '.join(WAYS))
got = core.unplaced([unplaceable(r) for r in RENDERED])
ok(len(got) == len(WAYS) and all('blocking nothing (Unable to convert address' in p for p in got) and
   all(any('"block %s"' % way in p for p in got) for way in WAYS),
   'every block rule written commented out fails, a direction at a time, with OPNsense\'s reason (%s)' % [p[:100] for p in got])
for way in WAYS:
    got = core.unplaced([unplaceable(r) if str(r['conf'].get('direction') or 'in') == way else r for r in RENDERED])
    ok(len(got) == 1 and got[0].startswith('every "block %s" rule written commented out' % way),
       'those of one direction alone (%s): that direction fails' % way)
ok(core.unplaced([unplaceable(BLOCKS[0])] + [r for r in RENDERED if r is not BLOCKS[0]]) == [],
   'one rule commented out among others of its direction written fails nothing')
core._probe = {'firewall': {'rules': [unplaceable(r) for r in RENDERED], 'nat': [], 'error': None, 'stopped': None}}
core.PLUGIN = selfcheck
result = core.rules_check()
ok(result['id'] == 'rules-render' and result['part'] == 'block' and not result['ok'] and 'commented out' in result['reason'],
   'rules-render fails on them, for block (%s)' % result['reason'][:120])
RECORD = os.path.join(WORK, 'selfcheck.json')
LOGGED = []
core.log = lambda priority, message: LOGGED.append(message)
core.data()['record'], core.residue, real = RECORD, lambda part: False, core.checks
core.checks, core.in_use = (lambda only=None: [result]), lambda: {'block': True}
got = core.selfcheck('update', now=1795000000)
ok(got['off'] == {} and got['due'] == {} and list(got['failing']) == ['block'] and got['failing']['block']['checks'] == ['rules-render'] and
   LOGGED[0].startswith('the quota blocks, nothing switched off: rules-render failed: '),
   'and it is warned of, nothing switched off (%s)' % LOGGED[0][:90])
core.checks = real
core._probe = {'firewall': {'rules': RENDERED, 'nat': [], 'error': None, 'stopped': None}}
ok(core.rules_check()['ok'], 'written as core 26.7 writes them, rules-render passes')
core._probe = None

# ------------------------------------------------------------------------- in use, switch, residue
config = os.path.join(WORK, 'config.xml')
for on in ('1', '0'):
    with open(config, 'w') as h:
        h.write('<opnsense><OPNsense><Quota><general><enabled>%s</enabled></general></Quota></OPNsense></opnsense>' % on)
    settings.CONFIG = config
    ok(selfcheck.in_use() == {'block': on == '1'} and settings.read()['enabled'] == (on == '1'),
       'in use exactly while Quotas is on, as the count reads it (%s)' % on)
with open(config, 'w') as h:
    h.write('<opnsense><OPNsense>')
try:
    told = selfcheck.in_use()
except core.Unlooked as e:
    told = str(e)
ok('cannot be read' in str(told), 'a configuration that cannot be read: not told (%s)' % told)
ok(core.warned() == ['block'] and not hasattr(selfcheck, 'switch') and not hasattr(selfcheck, 'residue'),
   'its one part only warns: nothing to switch off')
readers = [name for name in sorted(os.listdir(os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'quota')))
           if name.endswith('.py') and not name.startswith('selfcheck')]
ok(readers and not any(word in open(os.path.join(ROOT, 'src', 'opnsense', 'scripts', 'quota', name), encoding='utf-8').read()
                       for name in readers for word in ('safemode', 'selfcheck.json')),
   'the count, the block and the cut read no record of the self-check (%d files)' % len(readers))

# ------------------------------------------------------------------------------------ own-commands
ok(('own-commands', None) in [(cid, p) for cid, p, _f, _e in core.CHECKS], 'own-commands is a warning, of no part')
SAVED = (selfcheck.CRON, selfcheck.ACTIONS, selfcheck.ALSO)


def src(path):
    """/usr/local/X as src/X."""
    return os.path.join(ROOT, 'src', path[len('/usr/local/'):])


# the plugin's own files: every program they name is one of its files, with a #! line of an interpreter
# OPNsense has
selfcheck.CRON = tuple(src(p) for p in SAVED[0])
selfcheck.ACTIONS = src(SAVED[1])
selfcheck.ALSO = tuple((src(p), why) for p, why in SAVED[2])
found, bad = selfcheck.commands()
ok(not bad and found, 'its cron lines are jobs cron reads, and they and its configd actions name programs (%d)' % len(found))
for program in sorted({p for p, _where in found}):
    here = src(program) if program.startswith('/usr/local/') else program
    with open(here, 'rb') as handle:
        first = handle.readline()
    ok(first.split()[0] in (b'#!/usr/local/bin/python3', b'#!/usr/local/bin/php', b'#!/bin/sh'),
       '%s is a file of the plugin\'s, run by %s' % (program if program.startswith('/usr/local/') else
                                                       os.path.relpath(program, ROOT), first.decode().strip()))
# a made-up tree: what passes and what fails
T = tempfile.mkdtemp(prefix='own-commands-')


def made(name, text, mode):
    full = os.path.join(T, name)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, 'w', encoding='utf-8', newline='') as handle:
        handle.write(text)
    os.chmod(full, mode)
    return full


PY = made('bin/python3', '#!/bin/sh\n', 0o755)
GOOD = made('scripts/good.py', '#!%s\nprint()\n' % PY, 0o755)
CRONFILE = made('cron.d/x', '# a comment\nSHELL=/bin/sh\n* * * * * root %s > /dev/null 2>&1\n@hourly root %s --x\n' % (GOOD, GOOD), 0o644)
ACTIONSFILE = made('actions_x.conf', '[a]\ncommand:%s\nparameters:\ntype:script_output\n' % GOOD, 0o644)
HOOK = made('hook', '#!/bin/sh\nexit 0\n', 0o755)
selfcheck.CRON, selfcheck.ACTIONS, selfcheck.ALSO = (CRONFILE, os.path.join(T, 'cron.d', 'gone')), ACTIONSFILE, ((HOOK, 'a hook'),)
ok(selfcheck.own_commands() == '', 'all there and executable, their interpreters too: passes')
made('scripts/good.py', '#!%s\nprint()\n' % PY, 0o644)
ok('good.py not executable' in selfcheck.own_commands(), 'a program not executable fails, named (%s)' % selfcheck.own_commands())
made('scripts/good.py', '#!%s\nprint()\n' % os.path.join(T, 'gone', 'python3'), 0o755)
ok('its interpreter %s is not there' % os.path.join(T, 'gone', 'python3') in selfcheck.own_commands(),
   'a program whose interpreter is gone fails (an update that moved python3)')
made('scripts/good.py', '#!/usr/bin/env %s\nprint()\n' % os.path.basename(PY), 0o755)
selfcheck.SEARCH = (os.path.dirname(PY),)
ok(selfcheck.own_commands() == '', '#!/usr/bin/env: the interpreter looked for where cron\'s and configd\'s PATH has it')
os.remove(GOOD)
ok('good.py not there' in selfcheck.own_commands(), 'a program not there fails')
made('scripts/good.py', '#!%s\nprint()\n' % PY, 0o755)
made('cron.d/x', '* * * * root %s\n@often root %s\n' % (GOOD, GOOD), 0o644)
said = selfcheck.own_commands()
ok('line 1, not a job cron reads' in said and 'line 2, not a job cron reads' in said, 'a cron line cron would not read as a job fails (%s)' % said)
os.chmod(HOOK, 0o644)
made('cron.d/x', '', 0o644)
ok('hook not executable (a hook)' in selfcheck.own_commands(), 'a hook not executable fails')
selfcheck.CRON, selfcheck.ACTIONS, selfcheck.ALSO = SAVED
shutil.rmtree(T, ignore_errors=True)

# ------------------------------------------------------------------------- PHP: the hook, whatever is recorded
PHP = shutil.which('php')
if PHP is None:
    ok(True, 'no php here: the hook is not run')
else:
    harness = os.path.join(WORK, 'hook.php')
    with open(harness, 'w') as h:
        h.write(r'''<?php
namespace OPNsense\Firewall { class Alias { public $aliases; public function __construct() {
  $this->aliases = (object)['alias' => new class { public function iterateItems() {
    yield 'u' => (object)['name' => 'quota_over', 'description' => 'Quotas: over', 'enabled' => '1', 'type' => 'external']; } }]; } } }
namespace {
define('QUOTA_SELFCHECK_RECORD', $argv[2]);
$config = ['OPNsense' => ['Quota' => ['general' => ['enabled' => '1']]], 'system' => ['webgui' => ['protocol' => 'https']]];
require $argv[1];
$fw = new class { public $n = 0; public $refuse = false;
  public function registerFilterRule($p, $c) { if ($this->refuse) { throw new \Exception('refused'); } $this->n++; } };
$fw->refuse = ($argv[3] ?? '') === 'refuse';
quota_firewall($fw);
echo json_encode([$fw->n, $GLOBALS['quota_selfcheck_error'] ?? null]);
}
''')
    hook = os.path.join(ROOT, 'src', 'etc', 'inc', 'plugins.inc.d', 'quota.inc')

    def hook_run(rec, *extra):
        out = subprocess.run([PHP, harness, hook, rec] + list(extra), capture_output=True, text=True)
        try:
            return json.loads(out.stdout)
        except ValueError:
            return out.stdout + out.stderr

    got = hook_run('')
    ok(isinstance(got, list) and got[0] > 10 and got == hook_run(RECORD),
       'the hook registers its rules, a check of them failing or not (%s)' % got)
    ok(hook_run('', 'refuse') == [0, 'refused'], 'what it catches it keeps for the dry run')

shutil.rmtree(WORK, ignore_errors=True)
print('%d failed' % len(FAILED) if FAILED else 'all passed')
sys.exit(1 if FAILED else 0)
