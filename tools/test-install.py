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
"""The installer, the removal, the package's three scripts, place-menu.sh and the boot's hook, run in a
temporary root.

As os-useridentity's test: the scripts are run with sh from a copy of the repository in which their
absolute paths are moved into the temporary root - /usr/local, /var/db/os-quota, PHP's /var/lib/php/tmp,
the caches in /tmp, /conf/config.xml, /sbin/pfctl, /bin/pkill, /usr/sbin/daemon - and stand-ins answer for what only a
firewall has: service, configctl, pfctl, pkill and daemon, each writing down how it was called (pkill kills
nothing here, and writes down what of the plugin was there when it was called: the minute's cron line,
the boot's hook, the scripts, the state) - and for sleep, which writes its second down and passes it at once,
pf's tables and config.xml changing with it where a test has said so. What FreeBSD does otherwise is bridged in the
copy: BSD's `mktemp -t prefix` takes a prefix, which a stand-in gives GNU's mktemp; and install's -o
root -g wheel, which a test run by anyone cannot take, is left out by a stand-in.

What is checked is what the scripts do: which files are laid down with which modes, where the menu goes,
that nothing is copied when a file has a syntax error, the page's Apply done in its order - off by
default, so the table emptied before the alias and the table taken out of pf after the filter; on, a read
after the filter - the table emptied for the removal (configctl quota leave, its hand-back from hardware
done once) and the alias taken out before the files go, the table taken out of pf once its alias is gone
and no rule holds it - a rule that still does given 30 seconds at most to let go, by hand as by pkg, and a
config.xml that is being saved 5 to be whole, as an empty one names no alias -
nothing of the plugin left, nothing done by the old package's pre-deinstall in an
upgrade, and the boot's hook running one read, or nothing once the plugin is gone. In a removal, cron's
line and the boot's hook go before a read in progress is ended, and a read is ended again once the scripts
are gone and before the state goes, so none can write it again. And every configd action the scripts and
the page's API ask for is in the plugin's actions file.

    python3 tools/test-install.py"""
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = ['install/install.sh', 'install/uninstall.sh', 'pkg/post-install.sh', 'pkg/pre-deinstall.sh',
           'pkg/post-deinstall.sh', 'src/opnsense/scripts/quota/place-menu.sh', 'src/opnsense/scripts/quota/settings.py',
           'src/etc/rc.syshook.d/start/70-quota']
LOCAL = '/usr/local'
MENU = '/usr/local/opnsense/mvc/app/models/OPNsense/Quota/Menu/Menu.xml'
XGS = '/usr/local/opnsense/mvc/app/models/OPNsense/XGS/Menu/Menu.xml'
HOOK = '/usr/local/etc/inc/plugins.inc.d/quota.inc'
BOOT = '/usr/local/etc/rc.syshook.d/start/70-quota'
STATE = '/var/db/os-quota'
CACHES = ['/var/lib/php/tmp/opnsense_menu_cache.xml', '/var/lib/php/tmp/opnsense_acl_cache.json',
          '/tmp/opnsense_menu_cache.xml', '/tmp/opnsense_acl_cache.json']
COMMIT = '0123456789abcdef0123456789abcdef01234567'
ON = '<opnsense><OPNsense><Quota><general><enabled>1</enabled></general></Quota></OPNsense></opnsense>'
OFF = '<opnsense><system/></opnsense>'
NAMED = ON.replace('</OPNsense>', '<Firewall><Alias><aliases><alias><name>quota_over</name></alias></aliases></Alias>'
                                  '</Firewall></OPNsense>')
HELD, FREE = '-pa-r--\tquota_over\n', '-pa----\tquota_over\n'    # pfctl -v -s Tables: a rule's (r), and no rule's
KILLED = ['pfctl -t quota_over -T kill']
APPLY_OFF = ['configctl quota flush hook=yes', 'configctl quota apply hook=yes', 'configctl filter reload skip_alias hook=yes',
             'configctl cron restart hook=yes', 'configctl quota gone hook=yes']
APPLY_ON = ['configctl quota apply hook=yes', 'configctl filter reload skip_alias hook=yes', 'configctl cron restart hook=yes',
            'configctl quota account hook=yes']

failures = 0
checks = 0


def check(name, got, want):
    global failures, checks
    checks += 1
    ok = got == want
    failures += 0 if ok else 1
    print('%s %s%s' % ('ok  ' if ok else 'FAIL', name, '' if ok else ' - got %r, want %r' % (got, want)))


class Box:
    """A temporary root, a copy of the repository whose scripts work in it, and the stand-ins."""

    def __init__(self, tmp):
        self.fake = os.path.join(tmp, 'root')
        self.repo = os.path.join(tmp, 'repo')
        self.bin = os.path.join(tmp, 'bin')
        self.calls = os.path.join(tmp, 'calls')
        self.tables = os.path.join(tmp, 'pf-tables')
        os.makedirs(self.fake)
        os.makedirs(self.bin)
        shutil.copytree(ROOT, self.repo, ignore=shutil.ignore_patterns('.git', '__pycache__', '*.pyc'))
        # every file as a checkout has it, not runnable: the scripts set what must be
        for base, _, files in os.walk(self.repo):
            for name in files:
                os.chmod(os.path.join(base, name), 0o644)
        for script in SCRIPTS:
            path = os.path.join(self.repo, script)
            text = open(path, encoding='utf-8').read()
            # a path where one starts, not one inside another (/var/lib/php/tmp/ holds /tmp/ too)
            text = re.sub(r'(?<![\w/.-])(/usr/local/|/var/lib/php/tmp/|/tmp/opnsense_|/sbin/pfctl|/var/db/os-quota|'
                          r'/conf/config\.xml|/bin/pkill|/usr/sbin/daemon\b)', lambda m: self.fake + m.group(1), text)
            with open(path, 'w', encoding='utf-8', newline='\n') as handle:
                handle.write(text)
        hook = self.fake + HOOK
        log = self.calls
        self.stub('configctl', 'echo "configctl $* hook=$([ -f %s ] && echo yes || echo no)" >> %s\necho OK' % (hook, log))
        self.stub('service', 'echo "service $*" >> %s' % log)
        # the tables a test has written for after so many seconds (pf-tables.3) are pf's from that second on, and so
        # is config.xml's text (config.xml.3)
        conf = self.fake + '/conf/config.xml'
        self.stub('sleep', 'echo "sleep $*" >> %s\nn=$(grep -c "^sleep " %s)\n'
                  '[ ! -f "%s.$n" ] || mv "%s.$n" %s\n[ ! -f "%s.$n" ] || mv "%s.$n" %s'
                  % (log, log, self.tables, self.tables, self.tables, conf, conf, conf))
        self.stub('mktemp', 'if [ "$1" = -d ] && [ "$2" = -t ]; then exec /usr/bin/env mktemp -d '
                            '"${TMPDIR:-/tmp}/$3.XXXXXX"; fi\nexec /usr/bin/env mktemp "$@"', real='mktemp')
        self.stub('install', 'a=""\nwhile [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2 ;; *) a="$a \'$1\'"; shift ;; '
                             'esac; done\neval exec /usr/bin/env install $a', real='install')
        os.makedirs(self.fake + '/sbin')
        self.write(self.fake + '/sbin/pfctl', '#!/bin/sh\necho "pfctl $*" >> %s\n'
                   'case "$*" in "-v -s Tables") cat %s 2>/dev/null ;; esac\n' % (log, self.tables), 0o755)
        os.makedirs(self.fake + '/bin')
        there = ' '.join('%s=$([ -e %s ] && echo yes || echo no)' % (k, self.fake + v) for k, v in (
            ('cron', '/usr/local/etc/cron.d/quota'), ('boot', BOOT), ('scripts', '/usr/local/opnsense/scripts/quota/account.py'),
            ('state', STATE)))
        self.write(self.fake + '/bin/pkill', '#!/bin/sh\necho "pkill $* %s" >> %s\nexit 1\n' % (there, log), 0o755)
        self.write(self.fake + '/usr/sbin/daemon', '#!/bin/sh\necho "daemon $*" >> %s\n' % log, 0o755)
        os.makedirs(self.fake + '/conf')
        self.config(OFF)

    def config(self, text):
        self.write(self.fake + '/conf/config.xml', text)

    def saved(self, text, seconds):
        """config.xml being saved, as OPNsense does it: empty until so many seconds have been waited, then this text;
        without seconds, empty all along."""
        self.config('')
        if seconds:
            self.write('%s/conf/config.xml.%d' % (self.fake, seconds), text)

    def lets_go(self, seconds):
        """The table a rule's, until this many seconds have been waited."""
        self.write(self.tables, HELD)
        self.write('%s.%d' % (self.tables, seconds), FREE)

    def stub(self, name, body, real=None):
        path = os.path.join(self.bin, name)
        if real:
            # the stand-in must not find itself: the real one is looked for past this directory
            body = body.replace('/usr/bin/env %s' % real, shutil.which(real, path=os.defpath) or '/usr/bin/' + real)
        self.write(path, '#!/bin/sh\n' + body + '\n', 0o755)

    @staticmethod
    def write(path, text, mode=0o644):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8', newline='\n') as handle:
            handle.write(text)
        os.chmod(path, mode)

    def run(self, script, *args, env=None):
        return self.sh(os.path.join(self.repo, script), *args, env=env)

    def sh(self, path, *args, env=None):
        environ = dict(os.environ, PATH=self.bin + os.pathsep + os.environ.get('PATH', ''),
                       TMPDIR=os.path.dirname(self.fake))
        environ.update(env or {})
        done = subprocess.run(['sh', path] + list(args), env=environ, capture_output=True, text=True, timeout=300)
        return done.returncode, done.stdout + done.stderr

    def called(self, prefix=''):
        try:
            return [c for c in open(self.calls, encoding='utf-8').read().splitlines() if c.startswith(prefix)]
        except OSError:
            return []

    def forget(self):
        if os.path.exists(self.calls):
            os.remove(self.calls)

    def plugin_files(self):
        """Every file under the root that the plugin has a hand in."""
        out = []
        for base, _, files in os.walk(self.fake):
            for name in files:
                path = os.path.join(base, name)[len(self.fake):]
                if 'quota' in path.lower():
                    out.append(path)
        return sorted(out)

    def mode(self, path):
        return stat.S_IMODE(os.stat(self.fake + path).st_mode)

    def read(self, path):
        try:
            return open(self.fake + path, encoding='utf-8').read()
        except OSError:
            return None

    def python3(self):
        """/usr/local/bin/python3 of the root: the test's own python3."""
        self.write(self.fake + '/usr/local/bin/python3', '#!/bin/sh\nexec %s "$@"\n' % sys.executable, 0o755)


def source_files():
    out = []
    for base, _, files in os.walk(os.path.join(ROOT, 'src')):
        for name in files:
            if name.endswith('.pyc') or '__pycache__' in base:
                continue
            out.append(LOCAL + os.path.join(base, name)[len(os.path.join(ROOT, 'src')):].replace(os.sep, '/'))
    return sorted(out)


with tempfile.TemporaryDirectory() as tmp:
    box = Box(tmp)
    menu_own = open(os.path.join(ROOT, 'src/opnsense/scripts/quota/menu/own.xml'), encoding='utf-8').read()
    menu_xgs = open(os.path.join(ROOT, 'src/opnsense/scripts/quota/menu/xgs.xml'), encoding='utf-8').read()
    place = 'src/opnsense/scripts/quota/place-menu.sh'

    # place-menu.sh: XGS where os-xgs-npu's menu is, Firewall where it is not
    for cache in CACHES:
        box.write(box.fake + cache, 'cached')
    rc, out = box.run(place)
    check('place-menu.sh without os-xgs-npu: own, the Firewall menu file', (rc, out.strip(), box.read(MENU)),
          (0, 'own', menu_own))
    check('place-menu.sh: the menu caches cleared', [c for c in CACHES[::2] if os.path.exists(box.fake + c)], [])
    box.write(box.fake + XGS, '<menu/>')
    rc, out = box.run(place)
    check('place-menu.sh with os-xgs-npu: xgs, the XGS menu file, order 62', (rc, out.strip(), box.read(MENU),
                                                                             'order="62"' in menu_xgs), (0, 'xgs', menu_xgs, True))
    os.remove(box.fake + XGS)
    shutil.rmtree(box.fake + LOCAL)

    # install.sh: nothing copied when a file of the tree has a syntax error
    for broken, bad in (('src/opnsense/mvc/app/library/OPNsense/Quota/Aliases.php', lambda t: t.replace('class Aliases', 'class Aliases {', 1)),
                        ('src/opnsense/scripts/quota/account.py', lambda t: t + '\ndef broken(:\n')):
        path = os.path.join(box.repo, broken)
        kept = open(path, encoding='utf-8').read()
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(bad(kept))
        rc, out = box.run('install/install.sh')
        check('install.sh, %s with a syntax error: stopped, nothing copied, nothing asked' % os.path.basename(broken),
              (rc != 0, box.plugin_files(), box.called()), (True, [], []))
        with open(path, 'w', encoding='utf-8') as handle:
            handle.write(kept)

    # install.sh, a fresh install: off by default
    for cache in CACHES:
        box.write(box.fake + cache, 'cached')
    box.write(os.path.join(box.repo, '.source-commit'), COMMIT + ' 2026-11-20T12:00:00+00:00\n')
    box.forget()
    rc, out = box.run('install/install.sh')
    check('install.sh: done, where the page is, and that it is off', (rc, out.strip().splitlines()[-1:]),
          (0, ['Quotas installed: Firewall > Quotas (off until it is turned on in Settings)']))
    laid = [f for f in box.plugin_files() if f.startswith(LOCAL) and not f.startswith('/usr/local/share/') and f != MENU]
    check('install.sh: every file of src/ laid down, and nothing else', laid, source_files())
    check('install.sh: the menu file placed, the caches cleared', (box.read(MENU), [c for c in CACHES if os.path.exists(box.fake + c)]),
          (menu_own, []))
    check('install.sh, off: the table emptied, the alias, the filter, cron, the table taken out of pf; the self-check started',
          box.called('configctl') + box.called('service') + box.called('daemon'),
          APPLY_OFF + ['service configd restart', 'daemon -f %s/usr/local/opnsense/scripts/quota/selfcheck.py --after install --wait' % box.fake])
    check('install.sh: the modes', [box.mode(p) for p in (
        '/usr/local/opnsense/scripts/quota/account.py', '/usr/local/opnsense/scripts/quota/aliases.php',
        '/usr/local/opnsense/scripts/quota/place-menu.sh', BOOT, HOOK, '/usr/local/etc/cron.d/quota',
        '/usr/local/opnsense/service/conf/actions.d/actions_quota.conf',
        '/usr/local/opnsense/scripts/quota/i18n/ui/source.json',
        '/usr/local/opnsense/scripts/quota/release-keys/xgs-release-key-13ed7f86.pub')],
        [0o755, 0o755, 0o755, 0o755, 0o644, 0o644, 0o644, 0o644, 0o644])
    check('install.sh: the state directory, 0750', box.mode(STATE), 0o750)
    check('install.sh: the commit recorded for the self-update',
          '"commit": "%s"' % COMMIT in (box.read('/usr/local/share/os-quota/installed.json') or ''), True)

    # install.sh again: on, os-xgs-npu there
    box.config(ON)
    box.write(box.fake + XGS, '<menu/>')
    box.forget()
    rc, out = box.run('install/install.sh')
    check('install.sh, on: XGS > Quotas, counting', (rc, out.strip().splitlines()[-1:]),
          (0, ['Quotas installed: XGS > Quotas (counting)']))
    check('install.sh, on: the alias, the filter, cron, then one read', box.called('configctl'), APPLY_ON)

    # the boot's hook, as installed
    box.write(box.fake + '/usr/local/opnsense/scripts/quota/account.py',
              '#!/bin/sh\necho "account.py $*" >> %s\nexit 3\n' % box.calls, 0o755)
    box.forget()
    rc, out = box.sh(box.fake + BOOT)
    check('the boot\'s hook: one read, and 0 whatever it answered', (rc, box.called('account.py')), (0, ['account.py ']))

    # uninstall.sh: the table and the alias first, then the files
    os.remove(box.fake + XGS)
    box.write(box.fake + STATE + '/state.json', '{}')
    box.write(box.fake + STATE + '/alerts/quota-u1-1-near.json', '{}')     # an alert os-netreport has not sent yet
    os.makedirs(box.fake + '/usr/local/opnsense/scripts/quota/__pycache__', exist_ok=True)
    box.write(box.tables, '-pa----\tquota_over\n-pa----\tbogons\n')
    box.forget()
    rc, out = box.run('install/uninstall.sh')
    calls = box.called()
    check('uninstall.sh: a self-check still running stopped first, while everything is there (the self-check kit\'s block)',
          calls[:1], ['pkill -f %s/usr/local/opnsense/scripts/[q]uota/selfcheck cron=yes boot=yes scripts=yes state=yes' % box.fake])
    calls = calls[1:]
    check('uninstall.sh: cron\'s line and the boot\'s hook gone first, then a read in progress ended, the table emptied '
          'for the removal - its hand-back from hardware done once - and the alias taken out while the hook is there',
          calls[:3], ['pkill -f %s/usr/local/opnsense/scripts/[q]uota/ cron=no boot=no scripts=yes state=yes' % box.fake,
                      'configctl quota leave hook=yes', 'configctl quota remove hook=yes'])
    check('uninstall.sh: a read ended again once the scripts are gone, before the state goes - none left to write it again',
          [c for c in calls if c.startswith('pkill')][1:],
          ['pkill -f %s/usr/local/opnsense/scripts/[q]uota/ cron=no boot=no scripts=no state=yes' % box.fake])
    check('uninstall.sh: nothing of the plugin left - files, state', box.plugin_files(), [])
    check('uninstall.sh: then configd, the filter and cron, without the hook',
          [c for c in calls if c.startswith(('service', 'configctl filter', 'configctl cron'))],
          ['service configd restart', 'configctl filter reload skip_alias hook=no', 'configctl cron restart hook=no'])
    check('uninstall.sh: the table taken out of pf, its alias gone; pf\'s own left', box.called('pfctl -t'),
          ['pfctl -t quota_over -T kill'])
    check('uninstall.sh: said', (rc, out.strip().splitlines()[-1]), (0, 'Quotas removed; its settings stay in config.xml'))
    box.config(NAMED)
    box.forget()
    rc, out = box.run('install/uninstall.sh')
    check('uninstall.sh with the alias still in Firewall: Aliases (a rule names it): its table left to OPNsense',
          (rc, box.called('pfctl -t')), (0, []))
    box.write(box.tables, HELD)
    box.config(OFF)
    box.forget()
    rc, out = box.run('install/uninstall.sh')
    check('uninstall.sh, a rule still using the table after 30 seconds: left', box.called('sleep') + box.called('pfctl -t'),
          ['sleep 1'] * 30)
    box.lets_go(3)
    box.forget()
    rc, out = box.run('install/uninstall.sh')
    check('uninstall.sh, a rule that lets go of the table after 3 seconds: waited for, then taken out of pf',
          [c for c in box.called() if c.startswith(('configctl filter', 'sleep', 'pfctl -t'))],
          ['configctl filter reload skip_alias hook=no'] + ['sleep 1'] * 3 + KILLED)
    # config.xml being saved as it looks: empty, it names no alias, and that is not the alias gone
    WAITED = (('whole 2 seconds later with the alias in it: its table left to OPNsense', NAMED, 2, ['sleep 1'] * 2),
              ('whole 2 seconds later without the alias: the table taken out of pf', OFF, 2, ['sleep 1'] * 2 + KILLED),
              ('and never whole: 5 seconds waited, the table left', OFF, None, ['sleep 1'] * 5))
    for what, text, seconds, want in WAITED:
        box.write(box.tables, FREE)
        box.saved(text, seconds)
        box.forget()
        rc, out = box.run('install/uninstall.sh')
        check('uninstall.sh, config.xml empty as it looks, %s' % what,
              (rc, box.called('sleep') + box.called('pfctl -t')), (0, want))
    box.config(OFF)
    # the boot's hook left behind by something else, its script gone: nothing, 0
    shutil.copy(os.path.join(box.repo, 'src/etc/rc.syshook.d/start/70-quota'), os.path.join(tmp, '70-quota'))
    box.forget()
    rc, out = box.sh(os.path.join(tmp, '70-quota'))
    check('the boot\'s hook with account.py gone: nothing done, 0', (rc, box.called()), (0, []))

    # the package: pkg lays down the files of src/; post-install does the Apply; the old package's
    # pre-deinstall does nothing in an upgrade; a removal: the table and the alias, then post-deinstall
    shutil.copytree(os.path.join(box.repo, 'src'), box.fake + LOCAL, dirs_exist_ok=True)
    for path in source_files():
        os.chmod(box.fake + path, 0o755 if open(box.fake + path, 'rb').read(2) == b'#!' else 0o644)
    box.write(box.fake + '/usr/local/sbin/configctl', '#!/bin/sh\nexec configctl "$@"\n', 0o755)
    box.write(box.fake + '/usr/local/etc/rc.d/configd', '#!/bin/sh\nservice configd "$@"\n', 0o755)
    box.python3()
    box.config(OFF)
    box.forget()
    rc, out = box.run('pkg/post-install.sh')
    check('post-install.sh: the menu placed, said, off', (rc, box.read(MENU) == menu_own, out.strip().splitlines()[-1]),
          (0, True, 'Quotas installed: the page is at Firewall > Quotas (off until it is turned on in Settings)'))
    check('post-install.sh, off: configd, then the Apply in its order', box.called('service') + box.called('configctl'),
          ['service configd restart'] + APPLY_OFF)
    check('post-install.sh: the state directory', box.mode(STATE), 0o750)
    box.config(ON)
    box.forget()
    rc, out = box.run('pkg/post-install.sh')
    check('post-install.sh, on (an upgrade): the alias, the filter, cron and a read on the new code',
          box.called('configctl'), APPLY_ON)
    box.forget()
    rc, out = box.run('pkg/pre-deinstall.sh', env={'PKG_UPGRADE': 'true'})
    check('pre-deinstall.sh in an upgrade: nothing done', (rc, box.called()), (0, []))
    rc, out = box.run('pkg/pre-deinstall.sh', env={'PKG_UPGRADE': ''})
    check('pre-deinstall.sh in a removal: a read in progress ended, the table emptied for the removal - its hand-back '
          'from hardware done once - the alias taken out',
          box.called(), ['pkill -f %s/usr/local/opnsense/scripts/[q]uota/ cron=yes boot=yes scripts=yes state=yes' % box.fake,
                         'configctl quota leave hook=yes', 'configctl quota remove hook=yes'])
    os.makedirs(box.fake + '/usr/local/opnsense/scripts/quota/__pycache__', exist_ok=True)
    box.write(box.fake + '/usr/local/opnsense/scripts/quota/__pycache__/account.cpython-311.pyc', 'x')
    for path in source_files():
        os.remove(box.fake + path)
    box.write(box.fake + STATE + '/state.json', '{}')
    box.write(box.tables, '-pa----\tquota_over\n')
    box.config(OFF)
    box.forget()
    rc, out = box.run('pkg/post-deinstall.sh')
    check('post-deinstall.sh: nothing of the plugin left - the menu file, Python\'s caches, the state', box.plugin_files(), [])
    check('post-deinstall.sh: a read cron started before pkg took its line ended, its scripts gone, before the state goes',
          box.called('pkill'), ['pkill -f %s/usr/local/opnsense/scripts/[q]uota/ cron=no boot=no scripts=no state=yes' % box.fake])
    check('post-deinstall.sh: configd, the filter and cron, the table taken out of pf, no second waited for',
          box.called('service') + box.called('configctl') + box.called('sleep') + box.called('pfctl -t'),
          ['service configd restart', 'configctl filter reload skip_alias hook=no', 'configctl cron restart hook=no'] + KILLED)
    # the table still a rule's as it looks: the same wait as uninstall.sh's, and nothing said of it to pkg
    SAID = 'Quotas removed; its settings stay in config.xml'
    box.lets_go(3)
    box.forget()
    rc, out = box.run('pkg/post-deinstall.sh')
    check('post-deinstall.sh, a rule that lets go of the table after 3 seconds: waited for, then taken out of pf',
          (rc, out.strip(), [c for c in box.called() if c.startswith(('configctl filter', 'sleep', 'pfctl -t'))]),
          (0, SAID, ['configctl filter reload skip_alias hook=no'] + ['sleep 1'] * 3 + KILLED))
    box.write(box.tables, HELD)
    box.forget()
    rc, out = box.run('pkg/post-deinstall.sh')
    check('post-deinstall.sh, a rule still using the table after 30 seconds: left, and pkg goes on',
          (rc, out.strip(), box.called('sleep') + box.called('pfctl -t')), (0, SAID, ['sleep 1'] * 30))
    box.config(NAMED)
    box.forget()
    rc, out = box.run('pkg/post-deinstall.sh')
    check('post-deinstall.sh with the alias still in Firewall: Aliases (a rule names it): its table left to OPNsense, at once',
          (rc, out.strip(), box.called('sleep') + box.called('pfctl')), (0, SAID, []))
    for what, text, seconds, want in WAITED:
        box.write(box.tables, FREE)
        box.saved(text, seconds)
        box.forget()
        rc, out = box.run('pkg/post-deinstall.sh')
        check('post-deinstall.sh, config.xml empty as it looks, %s' % what,
              (rc, out.strip(), box.called('sleep') + box.called('pfctl -t')), (0, SAID, want))
    box.config(OFF)
    box.write(box.tables, FREE)
    os.remove(box.fake + '/usr/local/sbin/configctl')
    box.forget()
    rc, out = box.run('pkg/post-deinstall.sh')
    check('post-deinstall.sh without configctl: nothing said, the table taken out of pf all the same',
          (rc, out.strip(), box.called('configctl') + box.called('sleep') + box.called('pfctl -t')), (0, SAID, KILLED))
    os.remove(box.fake + '/sbin/pfctl')
    box.forget()
    rc, out = box.run('pkg/post-deinstall.sh')
    check('post-deinstall.sh without pfctl: nothing said, nothing waited for', (rc, out.strip(), box.called('sleep')), (0, SAID, []))

# every configd action the scripts and the page's API ask for is in the plugin's actions file: one that is not
# answers "Action not found", and a removal through it would empty nothing
with open(os.path.join(ROOT, 'src/opnsense/service/conf/actions.d/actions_quota.conf'), encoding='utf-8') as handle:
    actions = set(re.findall(r'^\[([\w.-]+)\]$', handle.read(), re.M))
asked = set()
for path in ('install/install.sh', 'install/uninstall.sh', 'pkg/post-install.sh', 'pkg/pre-deinstall.sh',
             'pkg/post-deinstall.sh'):
    with open(os.path.join(ROOT, path), encoding='utf-8') as handle:
        asked |= set(re.findall(r'configctl quota (\w+)', handle.read()))
with open(os.path.join(ROOT, 'src/opnsense/mvc/app/controllers/OPNsense/Quota/Api/ServiceController.php'),
          encoding='utf-8') as handle:
    api = handle.read()
asked |= set(re.findall(r"configdRun\('quota (\w+)'", api)) | set(re.findall(r"->json\('(\w+)'", api))
check('every configd action the scripts and the page\'s API ask for is in actions_quota.conf - leave, the removal\'s, '
      'among them', (sorted(asked - actions), sorted(asked)),
      ([], ['account', 'apply', 'flush', 'gone', 'leave', 'remove', 'reset', 'status']))

print('%d of %d checks failed' % (failures, checks) if failures else '%d checks passed' % checks)
sys.exit(1 if failures else 0)
