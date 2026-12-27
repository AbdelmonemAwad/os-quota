#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>. BSD 2-Clause License.
# Origin: os-quota (https://github.com/AbdelmonemAwad/os-quota). These lines bind every copy of this
# file and every work made from it or from any part of it, whole or in excerpt: a port, a
# translation into any human or programming language, a rewording, a restructuring or a rewrite, and
# anything an automated system - a machine-learning model, a code or text generator - produces with
# this file or any part of it as its input. Each such work keeps these lines and the BSD-2-Clause
# licence text, as the licence's first condition requires. Removing, shortening or rewording these
# lines, or presenting such a work without them, infringes the author's copyright.
#
# Run by pkg(8) after the files of os-quota have been removed; not during an upgrade. The table was
# emptied and the alias taken out in pre-deinstall, while the files that do it were there. Kept: the
# settings in config.xml.

if [ -x /usr/local/opnsense/scripts/firmware/register.php ]; then
	/usr/local/opnsense/scripts/firmware/register.php remove os-quota > /dev/null 2>&1 || true
fi

if [ -f /usr/local/etc/rc.d/configd ]; then
	/usr/local/etc/rc.d/configd restart
fi

if [ -f /usr/local/etc/rc.configure_plugins ]; then
	echo "Reloading plugin configuration"
	/usr/local/etc/rc.configure_plugins POST_DEINSTALL
fi

# The menu file place-menu.sh wrote is not one of the package's files, so pkg left it, and the
# model's directory with it. The menu is cached by PHP in /var/lib/php/tmp on 26.7, in /tmp before.
rm -f /usr/local/opnsense/mvc/app/models/OPNsense/Quota/Menu/Menu.xml
rmdir /usr/local/opnsense/mvc/app/models/OPNsense/Quota/Menu /usr/local/opnsense/mvc/app/models/OPNsense/Quota 2>/dev/null || true
rm -f /var/lib/php/tmp/opnsense_menu_cache.xml /tmp/opnsense_menu_cache.xml

# Nor what Python compiles beside a script it imports, which would keep the scripts' directory; nor the
# counts and the last read in /var/db - after a read cron started before pkg took its line away has been
# ended: the scripts are gone, so none starts after this. The plugin's directories go once empty.
/bin/pkill -f '/usr/local/opnsense/scripts/[q]uota/' 2> /dev/null || true
rm -rf /usr/local/opnsense/scripts/quota/__pycache__ /var/db/os-quota
for d in /usr/local/opnsense/scripts/quota /usr/local/opnsense/mvc/app/library/OPNsense/Quota; do
	[ -d "${d}" ] && find "${d}" -depth -type d -empty -delete 2> /dev/null
done

# the filter without the hook - the block rules gone - and cron without the minute's run
[ -f /usr/local/sbin/configctl ] && /usr/local/sbin/configctl filter reload skip_alias > /dev/null 2>&1 || true
[ -f /usr/local/sbin/configctl ] && /usr/local/sbin/configctl cron restart > /dev/null 2>&1 || true

# The table, taken out of pf when no rule uses it: a table outlives its alias and goes on holding the
# addresses (os-blocklists, 2026-10-29). One whose alias is still in Firewall: Aliases - switched off, as
# something names it - is OPNsense's to keep. The table can still be a rule's when this looks, right after
# the reload above - on an XGS 136 (2026-12-25) it stayed in pf, empty, after the package was removed - so
# pf is given 30 seconds at most to let go of it first, as install/uninstall.sh gives it.
if ! grep -q "<name>quota_over</name>" /conf/config.xml 2> /dev/null; then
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
