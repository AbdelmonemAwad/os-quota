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
# Remove the Quotas plugin: the table emptied and what the coprocessor dropped for it handed back to the
# host, once (configctl quota leave), the alias quota_over taken out of Firewall: Aliases -
# switched off instead where a rule or a setting still names it - and out of XGS: Settings' cut list, its
# files, its state in /var/db/os-quota (the counts with it, and any alert os-netreport has not sent yet),
# and the table taken out of pf. Kept: the settings in config.xml.

# selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json
# The self-check (selfcheck.py): a run still going stopped, and its hooks, its hourly look and its line in
# OPNsense's status removed by their own names. The bracket keeps the pattern from matching a shell that
# carries this text.
/bin/pkill -f '/usr/local/opnsense/scripts/[q]uota/selfcheck' 2> /dev/null || true
rm -f /usr/local/etc/rc.syshook.d/start/50-quota-selfcheck \
    /usr/local/etc/rc.syshook.d/update/50-quota-selfcheck \
    /usr/local/etc/cron.d/quota-selfcheck \
    /usr/local/opnsense/mvc/app/library/OPNsense/System/Status/QuotaSelfCheckStatus.php
# pkg keeps a file it finds in the place of one of its own as <name>.pkgsave, and cron and OPNsense's hooks run
# whatever lies in their folders: such a copy of a file of the plugin's is taken away.
rm -f /usr/local/etc/cron.d/quota.pkgsave \
    /usr/local/etc/cron.d/quota-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/50-quota-selfcheck.pkgsave \
    /usr/local/etc/rc.syshook.d/start/70-quota.pkgsave \
    /usr/local/etc/rc.syshook.d/update/50-quota-selfcheck.pkgsave
# selfcheck: end

# The minute's run and the boot's read first, so that neither starts a read while the plugin goes - cron
# reads its files again at the next minute - then a read in progress, then the table and the alias, while
# the files that empty and remove them are there. The brackets keep the pattern from matching a shell that
# carries this text.
rm -f /usr/local/etc/cron.d/quota
rm -f /usr/local/etc/rc.syshook.d/start/70-quota
/bin/pkill -f '/usr/local/opnsense/scripts/[q]uota/' 2> /dev/null || true
configctl quota leave > /dev/null 2>&1 || true
configctl quota remove > /dev/null 2>&1 || true

# the hook, then everything else src/ lays down
rm -f /usr/local/etc/inc/plugins.inc.d/quota.inc
rm -rf /usr/local/share/os-quota
rm -f /usr/local/opnsense/service/conf/actions.d/actions_quota.conf
rm -rf /usr/local/opnsense/scripts/quota
# the menu file place-menu.sh wrote, which is not one of src/'s files
rm -f /usr/local/opnsense/mvc/app/models/OPNsense/Quota/Menu/Menu.xml
rmdir /usr/local/opnsense/mvc/app/models/OPNsense/Quota/Menu 2>/dev/null || true
rm -rf /usr/local/opnsense/mvc/app/models/OPNsense/Quota
rm -rf /usr/local/opnsense/mvc/app/controllers/OPNsense/Quota
rm -rf /usr/local/opnsense/mvc/app/views/OPNsense/Quota
rm -rf /usr/local/opnsense/mvc/app/library/OPNsense/Quota
# the counts and the last read - after a read cron started in the minute before it let go of the line has
# been ended: its scripts are gone, so none starts after this, and none is left to write them again
/bin/pkill -f '/usr/local/opnsense/scripts/[q]uota/' 2> /dev/null || true
rm -rf /var/db/os-quota
service configd restart > /dev/null
# PHP keeps them in its own temporary directory on 26.7 (/var/lib/php/tmp); /tmp is where they were
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /var/lib/php/tmp/opnsense_acl_cache.json \
    /tmp/opnsense_menu_cache.xml /tmp/opnsense_acl_cache.json
# the filter without the hook: the block rules gone; cron without the minute's run
configctl filter reload skip_alias > /dev/null 2>&1 || true
configctl cron restart > /dev/null 2>&1 || true
# The table, taken out of pf when no rule uses it: a table outlives its alias and goes on holding the
# addresses (os-blocklists, 2026-10-29). One whose alias is still in Firewall: Aliases - switched off, as
# something names it - is OPNsense's to keep. The reload above may still be loading the rules without the
# hook when this looks - on the second XGS 3300 (2026-11-20) the table was still a rule's then, and stayed
# in pf - so pf is given 30 seconds at most to let go of it first.
# config.xml says whether the alias is still there, once it is whole: a save empties the file and writes it
# again (OPNsense's Config::save()), and an alias is not gone because the file is empty. It is given 5
# seconds to have its end; without one the table stays.
for second in 0 1 2 3 4 5; do
    [ ${second} -eq 0 ] || sleep 1
    awk '/<name>quota_over<\/name>/ { named = 1 } /<\/opnsense>/ { whole = 1 }
        END { exit whole ? named + 0 : 2 }' /conf/config.xml 2> /dev/null && named=0 || named=$?
    [ ${named} -eq 2 ] || break
done
if [ ${named} -eq 0 ]; then
    waited=0
    while [ ${waited} -lt 30 ] && /sbin/pfctl -v -s Tables 2> /dev/null |
        awk '$2 == "quota_over" && $1 ~ /r/ { used = 1 } END { exit !used }'; do
        sleep 1
        waited=$((waited + 1))
    done
    /sbin/pfctl -v -s Tables 2> /dev/null | awk '$2 == "quota_over" && $1 !~ /r/ { print $2 }' |
    while read -r table; do
        /sbin/pfctl -t "${table}" -T kill > /dev/null 2>&1 || true
    done
fi

echo "Quotas removed; its settings stay in config.xml"
