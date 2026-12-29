#!/bin/sh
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
# Install the Quotas plugin from a copy of this repository on the firewall:
#   sh install/install.sh
# Safe to run again after an update: settings in config.xml and the counts in /var/db/os-quota are kept.
# Off by default: once this has run, nothing is counted or blocked until it is turned on in Settings and
# applied.

set -e
HERE=$(cd "$(dirname "$0")/.." && pwd)

# Syntax first, on the tree about to be copied, so nothing with an error is ever copied - as
# os-blocklists found (2026-10-29). The Python is compiled into a directory of its own, removed after,
# not beside the tree's files.
for f in $(find "${HERE}/src" -name '*.php' -o -name '*.inc'); do
    php -l "$f" > /dev/null
done
PYC=$(mktemp -d -t os-quota-check)
trap 'rm -rf "${PYC}"' EXIT
for f in $(find "${HERE}/src" -name '*.py'); do
    PYTHONPYCACHEPREFIX="${PYC}" python3 -m py_compile "$f"
done
rm -rf "${PYC}"
trap - EXIT

# plugin files: src/ maps to /usr/local. copy-files.sh lays each of them down whole or not at all, and
# leaves the release keys this tree holds and no other.
sh "${HERE}/install/copy-files.sh" "${HERE}/src" /usr/local/ os-quota
chmod 644 /usr/local/opnsense/scripts/quota/release-keys/*.pub
chmod 755 /usr/local/opnsense/scripts/quota/*.py /usr/local/opnsense/scripts/quota/aliases.php \
    /usr/local/opnsense/scripts/quota/place-menu.sh /usr/local/etc/rc.syshook.d/start/70-quota
chmod 644 /usr/local/opnsense/scripts/quota/i18n/ui/source.json /usr/local/opnsense/scripts/quota/menu/*.xml
chmod 644 /usr/local/etc/inc/plugins.inc.d/quota.inc /usr/local/etc/cron.d/quota \
    /usr/local/opnsense/service/conf/actions.d/actions_quota.conf

# The page's place in the menu: the XGS section where os-xgs-npu is installed, Firewall where it is
# not. place-menu.sh writes the menu file and says which it chose: "xgs" or "own".
WHERE=$(/usr/local/opnsense/scripts/quota/place-menu.sh)

install -d -o root -g wheel -m 0750 /var/db/os-quota
install -d -m 0755 /usr/local/share/os-quota

# reload configd actions, menu and ACL caches
# configd is asked again where another plugin's install was starting it at that moment, which its rc
# script answers with an error
service configd restart > /dev/null || { sleep 2; service configd restart > /dev/null; }
# PHP keeps them in its own temporary directory on 26.7 (/var/lib/php/tmp); /tmp is where they were
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json \
    /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json

# What the page's Apply does: off, the table emptied and the counting paused while the alias is there;
# the alias made to say what the settings say (and XGS: Settings' cut list where os-xgs-npu is
# installed); the filter reloaded so the block rules and the table are pf's; cron, so the minute's run is
# in it; then, on, one read - the counts and the table right now - and off, the table taken out of pf
# once its alias is gone.
ON=
if python3 /usr/local/opnsense/scripts/quota/settings.py enabled 2> /dev/null | grep -q '"enabled": true'; then
    ON=yes
fi
if [ -z "${ON}" ]; then
    configctl quota flush > /dev/null 2>&1 || true
fi
configctl quota apply > /dev/null 2>&1 || true
configctl filter reload skip_alias > /dev/null 2>&1 || true
configctl cron restart > /dev/null 2>&1 || true
if [ -n "${ON}" ]; then
    configctl quota account > /dev/null 2>&1 || true
    STATE="counting"
else
    configctl quota gone > /dev/null 2>&1 || true
    STATE="off until it is turned on in Settings"
fi

# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# The self-check (selfcheck.py), as after every install or update of the plugin: its hooks made runnable, and
# the check started detached, waiting for an install or update still going on to end - nothing it says, and
# nothing it does, can stop the install. A part whose assumption broke is named in OPNsense's status; nothing
# is switched off.
chmod 755 /usr/local/opnsense/scripts/quota/selfcheck.py /usr/local/opnsense/scripts/quota/selfcheck_probe.php \
    /usr/local/etc/rc.syshook.d/start/50-quota-selfcheck \
    /usr/local/etc/rc.syshook.d/update/50-quota-selfcheck
# pkg keeps a file it finds in the place of one of its own as <name>.pkgsave, and cron and OPNsense's hooks run
# whatever lies in their folders: such a copy of a file of the plugin's is taken away.
rm -f /usr/local/etc/cron.d/quota.pkgsave \
    /usr/local/etc/cron.d/quota-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/50-quota-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/70-quota.pkgsave \
    /usr/local/etc/rc.syshook.d/update/50-quota-selfcheck.pkgsave
/usr/sbin/daemon -f /usr/local/opnsense/scripts/quota/selfcheck.py --after install --wait > /dev/null 2>&1 || true
# selfcheck: end

# What this install is, for the self-update: the commit, from a git checkout, or from the
# .source-commit stamp that an xgs-image-builder image or the self-update leaves in the tree.
# Without either it is recorded as unknown, and the self-update takes the latest release once.
REV=; RDATE=; RSRC=unknown
if [ -e "${HERE}/.git" ] && REV=$(git -C "${HERE}" rev-parse HEAD 2>/dev/null); then
    RDATE=$(git -C "${HERE}" log -1 --format=%cI 2>/dev/null); RSRC=git
elif [ -s "${HERE}/.source-commit" ]; then
    read -r REV RDATE _ < "${HERE}/.source-commit"; RSRC=stamp
else
    REV=
fi
case ${REV} in *[!0-9a-f]*) REV=; RDATE=; RSRC=unknown ;; esac
printf '{"commit": "%s", "date": "%s", "source": "%s", "installed_at": %s}\n' \
    "${REV}" "${RDATE}" "${RSRC}" "$(date +%s)" > /usr/local/share/os-quota/installed.json

if [ "${WHERE}" = xgs ]; then
    echo "Quotas installed: XGS > Quotas (${STATE})"
else
    echo "Quotas installed: Firewall > Quotas (${STATE})"
fi
