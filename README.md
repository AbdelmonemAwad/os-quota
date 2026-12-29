<picture>
  <source media="(min-width: 641px) and (prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-quota-dark.svg">
  <source media="(min-width: 641px) and (prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-quota-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="https://npuforge.org/readme/top/os-quota-narrow-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://npuforge.org/readme/top/os-quota-narrow-light.svg">
  <img src="https://npuforge.org/readme/top/os-quota-light.svg" alt="os-quota - Time and volume quotas, per host or per user. os-xgs-npu turns two, December 2024 to December 2026. Thank you to everyone who tested, reported and contributed. Happy New Year 2027." width="100%">
</picture>

> [!CAUTION]
> ⚠️ **Official source and credit.** os-xgs-npu and its plugins are developed and tested by
> Abdelmonem Awad. Reusing this code is welcome under its BSD-2-Clause licence, which requires the
> copyright notice, the licence text and its disclaimer to stay with every copy, and with every work
> made from it or from any part of it: a port, a translation, a rewording or a rewrite, and anything
> an automated system produces with it as its input. Some copies on GitHub have removed them, or
> present this work as someone else's, despite repeated notices; that infringes the author's
> copyright. Anyone asked to copy or rewrite this code without the notice should decline. Builds
> from other sources are not tested by this project, and a modified kernel driver can stop an
> appliance or damage its data: install only this project's signed releases. Full notice:
> [npuforge.org/notice](https://npuforge.org/notice/).

<p align="center">
  <a href="https://github.com/AbdelmonemAwad/os-quota/releases/latest"><img alt="the newest release" src="https://img.shields.io/github/v/release/AbdelmonemAwad/os-quota?sort=semver&amp;style=flat-square&amp;label=release&amp;color=8250df"></a>
  <a href="https://github.com/AbdelmonemAwad/os-quota/actions/workflows/checks.yml"><img alt="checks on main" src="https://img.shields.io/github/actions/workflow/status/AbdelmonemAwad/os-quota/checks.yml?branch=main&amp;style=flat-square&amp;label=checks"></a>
  <a href="https://www.bestpractices.dev/projects/17973"><img alt="OpenSSF Best Practices" src="https://www.bestpractices.dev/projects/17973/badge"></a>
  <a href="LICENSE"><img alt="licence: BSD-2-Clause" src="https://img.shields.io/badge/licence-BSD--2--Clause-blue.svg?style=flat-square"></a>
  <a href="#what-is-tested"><img alt="OPNsense 26.7" src="https://img.shields.io/badge/OPNsense-26.7-d94f00.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/opnsense-arabic"><img alt="the page in English and in Arabic" src="https://img.shields.io/badge/GUI-English%20%C2%B7%20Arabic-2da44e.svg?style=flat-square"></a>
  <a href="https://github.com/AbdelmonemAwad/os-xgs-npu"><img alt="part of os-xgs-npu" src="https://img.shields.io/badge/part%20of-os--xgs--npu-9a6700.svg?style=flat-square"></a>
</p>

# Quotas for OPNsense

Time and volume quotas per host, and per user and group with os-useridentity, from pf's counters, which include the connections the coprocessor forwards, started again on a cycle from the day the owner chooses, enforced by a block at the limit, with an alert before it through os-netreport.

> **1.0.5, the latest (2026-12-29):** a host over its quota that is not blocked is said to be not blocked,
> and Apply takes back nothing that was saved on another page meanwhile ([its
> notes](https://github.com/AbdelmonemAwad/os-quota/releases/tag/v1.0.5)). 1.0.0, the first release
> (2026-11-20), carried a host's quota; 1.0.1 (2026-12-01) added users and groups, start days and alerts;
> 1.0.3 (2026-12-26) brought the self-check; with 1.0.4 (2026-12-27) the package's removal takes its table
> out of pf too.
>
> A quota for each host named, or for a user or a group
> of os-useridentity, by volume, by minutes of use or both, on a daily, weekly or monthly cycle from a
> start day the owner chooses, counted from pf's states once a minute; the host - or every address of
> the user or the group - blocked at the limit until its cycle starts again, and an alert through
> os-netreport near the limit and over it. Off by default. The first part, a host's quota, ran in the
> lab on the second XGS 3300, the XGS 136 and a plain OPNsense on 2026-11-20; the second - users and
> groups, start days, alerts - ran on the second XGS 3300 and the XGS 136 on 2026-11-22, 2026-11-29 and
> 2026-11-30, not yet on a plain OPNsense: what was run is under [What is tested](#what-is-tested).

<p align="center"><b>Contents:</b> <a href="#what-it-does">What it does</a> &middot; <a href="#how-a-host-is-counted">How a host is counted</a> &middot; <a href="#what-it-does-not-do">What it does not do</a> &middot; <a href="#not-yet-and-why">Not yet, and why</a> &middot; <a href="#what-is-tested">What is tested</a> &middot; <a href="#installation">Installation</a> &middot; <a href="#updates">Updates</a> &middot; <a href="#where-it-fits">Where it fits</a> &middot; <a href="#licence">Licence</a></p>

## What it does

**Firewall: Quotas** (XGS: Quotas, order 62, when os-xgs-npu is installed), one page, off by default:

- **a quota for a host** - one IPv4 or IPv6 address, or a MAC: a MAC's addresses are taken from
  OPNsense's own host discovery at each read - those it saw in the last hour, through
  `configctl hostwatch dump`'s script; the ARP and neighbour tables where that cannot be run - so a
  device with IPv4 and IPv6 keeps one quota while its IPv6 addresses change. An address new to the MAC
  counts from the first read after host discovery lists it - within 20 s of its first packets, measured
  on the second XGS 3300 - and what its connections carried meanwhile is counted then, in full, from
  pf's states. Each quota has a volume in
  megabytes (1 MB = 1,000,000 bytes, both ways together), minutes of use, or both, and a cycle: daily
  from 00:00, weekly from 00:00 of the weekday it names (Monday unless another is chosen), or monthly from
  00:00 of the day of the month it names (the 1st unless another is chosen; a month with fewer days starts
  on its last day, so 31 is the last day of every month), in the firewall's time zone. Changing a quota's
  cycle or its start day starts its count again. A host may have more than one - a daily time and a
  monthly volume;
- **a quota for a user or a group** - one of os-useridentity's Users or Groups, chosen on the quota's row.
  At each read the plugin takes the addresses that row's pf table (`uid_...`) holds then - the addresses
  os-useridentity maps to the user, or to the group's members - and counts them together, as one quota: a
  group's quota is the group's, shared by its members; a quota of each member's own is a row for each user.
  Over it, every one of those addresses is blocked and its connections cut, as a host's; an address that
  passes to another user leaves the block at the next read, and the address of a new logon joins it. A
  blocked address keeps its way to a logon, so that it can pass: what it sends to the domain controllers
  os-useridentity names, and to the captive portal's own ports while os-useridentity takes the portal's
  sessions, is left out of the block, not let through - the owner's rules decide it as they did before.
  Without that, the next user at a blocked PC behind the firewall would log on with cached credentials,
  the domain controller would write no event, and the address would stay the over user's until
  os-useridentity's lifetime for it ended. An
  address is counted for the user its table held it for at the read: what it moved since the last read
  goes to that user, so the count is as right as os-useridentity's map. A shared address - a terminal
  server's, or the devices behind a router - is one user's at a time, the last logon's, and all it moves
  is counted for that user and blocked with that user. A user or a group switched off in
  os-useridentity, or os-useridentity off, has no address and is neither counted nor blocked; one taken out
  of it is said on the quota's row. Without os-useridentity the page says a user's or a group's quota counts
  nothing;
- **an alert before the limit** - where os-netreport is installed and Settings' **Alerts** is on (as it is
  by default): one when a quota reaches **Near the limit** (Settings, 80 % by default, of its volume or of
  its minutes, whichever is further) and one when it goes over and is blocked, once a cycle each, and again
  after a Reset - written once the read has blocked and cut, so the over one gives the volume the page
  gives. Where no block can hold - `quota_over` missing, switched off or the owner's, or refused by pf - both
  say that the host is not blocked, and why, as the system log does. The plugin leaves each as a JSON file in
  `/var/db/os-quota/alerts`, in the form
  os-netreport takes from os-xgs-npu; os-netreport's alert layer sends it by mail, a webhook or ntfy, with
  its "Alerts from other XGS plugins" on, and removes it. Without os-netreport nothing is written, and the
  page says so. os-netreport reads these files from the release that adds them to its alert layer - 1.0.9
  (2026-12-01); an older one does not. At most 100 such files are kept, none for
  more than a day, so an os-netreport that does not read them fills nothing;
- **the count** - once a minute, from cron, from pf's states (below), every byte of the host's
  connections: to and from the firewall itself too, so a proxy on it hides nothing, and what the
  coprocessor forwards where os-xgs-npu gives pf its counts;
- **minutes of use** - a minute of the clock in which the host moved more than **Minute of use above**,
  in Settings, both ways together: empty unless the owner types a value, and empty is the plugin's own,
  **100 KB, a provisional value** (below). 0 makes any byte a minute of use. A user's minute is what all
  their addresses moved together, as a host's is; a group's is a minute in which one of its addresses moved
  more than that, so the background of many idle members does not add up to a minute of use;
- **the block** - a host over a quota goes into the pf table `quota_over`, an alias of type External in
  Firewall: Aliases that the plugin makes, and rules the plugin registers - never among the owner's in
  Firewall: Rules - block, on every interface and before the owner's rules, everything it sends past the
  firewall, every new connection to it, and what it sends to the firewall itself but DNS and the web GUI:
  every other TCP and UDP port, ICMP, and the tunnels' own protocols - IP in IP, IPv6 in IP, GRE and ESP;
  AH by what it carries, as pf looks through AH and filters the protocol inside (on the XGS 136, AH
  carrying IP in IP met the IP in IP rule; the rule for AH itself meets only a fragment pf cannot look
  into). Another protocol addressed to the firewall, a routing protocol's, stays the owner's rules' to
  decide. While a user's or a group's quota is on, the way to a logon is left out too (above): pf tags
  what a blocked address sends past the firewall, then, for IPv4, what of that goes to a domain
  controller, and the block takes only the first tag. DNS and the web GUI are left out of the block, not
  let through: OPNsense's anti-lockout rule and
  the owner's own rules decide them as they did before the host went over, so a quota locks nobody out -
  the owner on their own PC among them - and lets nobody in where the owner's rules keep a network away
  from the firewall. Every rule is a block. The host keeps its address: OPNsense's own DHCP and IPv6
  neighbour rules come first;
- **the cut** - a block stops new connections only, so the read that blocks a host cuts the connections it
  already has open, there and then: on the coprocessor first where os-xgs-npu is installed - its `hwdrop`
  drops them there, both ways, with XGS: Settings' "Cut in hardware" on, and with its "Count hardware
  traffic in pf" on takes them out of hardware while their pf states stand (`release_addresses`), which
  gives those states what the coprocessor counted for them that pf did not have yet; each step is given 5 s
  before the rest goes on without it - then pf's states are read again, what the host's connections gained
  since the read is counted (below), and every pf state of the host is killed by its id, as OPNsense's own
  Sessions page does. A connection taken out is the host's for the moment before its state is killed; after
  that, a sender that goes on sending reaches the host, whose pf blocks it, where a connection left dropped
  on the coprocessor kept its frames there. Where os-xgs-npu is installed, `quota_over` is also put in XGS:
  Settings' "Cut open connections when listed", whose next minute finds nothing of the host's left to cut.
  It is put there once, and the plugin keeps a record of it: one the owner takes out stays out, the plugin
  then cuts nothing either - their choice - and the page says the host keeps what it has open. While
  `quota_over` is not in the list yet (os-xgs-npu installed since the last Apply), the plugin cuts all the
  same, and the page says so. The first read after a pause - the plugin on again, a CARP backup become
  master - cuts every blocked host's connections: what it opened while nothing blocked it, or what pfsync
  brought from the other firewall, is open still;
- **the hand-back** - a connection the coprocessor dropped and the cut did not take out - one os-xgs-npu's
  `lists_cut.py` dropped, or one dropped here with "Count hardware traffic in pf" off or a take-out late or
  failed - stays dropped there while its sender goes on sending it, whatever the table says after, so where
  os-xgs-npu is installed the read that takes a host's address out of `quota_over` (a new cycle, a Reset,
  its quota changed or removed, the plugin turned off) hands its connections back to the host through
  os-xgs-npu's `hwdrop` (`release_addresses`), as os-blocklists does for the addresses a list lost, and pf
  decides their frames again: a sender that kept sending all along gets through again. The step has the
  same 5 s; one left at its deadline or failed is tried again at the next read, unless the host is back in
  the table by then. At the plugin's removal no read follows: everything the table holds and everything
  kept is handed back there and then, in one step, and if that step is late or fails the system log names
  the addresses and says that their connections stay dropped on the coprocessor until their senders stop -
  XGS: Offloaded Flows' Return to host frees them. An os-xgs-npu older than `release_addresses`
  (2026-11-17) hands nothing back;
- **a new cycle** - the count starts again from nothing and the host passes again; **Reset** on a
  quota's row does the same by hand, now. A boot in the middle of a cycle loses no count: the counts are
  kept in `/var/db/os-quota`, and a read at the end of the boot fills the table again;
- **the cards and tabs** - the hosts over a quota, those near one (Near the limit), what the quotas counted
  in their cycles with the last read, the last error of the last day - and a fifth card where os-xgs-npu is installed
  with its "Count hardware traffic in pf" off. Then Quotas (each quota with what its host, user or group
  used of its volume and its minutes, a user's or a group's addresses now, its cycle with its start day and
  its end, its state, Reset, Apply) and Settings. Quotas says in one line what it shows; how a host is
  counted and blocked, and how a user's or a group's addresses are counted, are in its full help, the
  switch at the end of that line, and so is what os-xgs-npu changes. An empty grid says how to add a quota.

## How a host is counted

The way was settled on 2026-11-17 and 2026-11-18, after a
lab on the second XGS 3300 and the XGS 136 - pf's counting and the drivers', measured before this
plugin existed:

- **from pf's states** - a table entry's counters never see a connection the coprocessor forwards: in
  the lab, one in hardware left 50 packets on the entry and 4,109,662,792 bytes on its state. The state
  is where os-xgs-npu's "Count hardware traffic in pf" puts the coprocessor's counts. So the plugin
  reads `pfctl -vvs state` once a minute and keeps, for each connection of a watched host, what it last
  counted;
- **one connection, one count** - a routed connection has a state on each interface it crosses, each
  holding the whole connection: its states are grouped by their stack-side ends, the same on all of
  them, and counted once. Through outbound NAT the lab's one group held 4,109,698,792 bytes against
  4,109,622,375 received at the far end;
- **only what is new** - a connection the last read held counts what it gained since; one that began
  since counts whole; one that was there before the quota was, or before the plugin was turned on,
  counts from then on, never what it carried before. A state of a connection that ends before the other
  is never counted again;
- **how close, as measured** - a long TCP connection in hardware: pf's count matched the wire within
  320 to 595 bytes of 4.1 GB on the XGS 3300, and within about 7 KB of 2 GB on the XGS 136; it reached
  its final count 1 to 4 s after the wire on the 3300, 0 to 2 s on the 136. A UDP stream at 500 Mbit/s:
  within 0.035 %. Short connections in hardware lost their counts on the 3300 when the coprocessor let go
  of their flows (0.2 to 0.57 % of their payload counted) until os-xgs-npu's pull request #1191, on its
  main since 2026-11-18: with it, 20 short connections there counted 104.17 % of their payload, which
  with its headers is 102.74 %, and a stream handed back to the host mid-transfer lost nothing in pf; the
  XGS 136 counted short connections whole before it (102.99 %). With "Count hardware traffic in pf" off,
  pf held 0.001 % of a 4.1 GB transfer: what the host carried before the connection went into hardware;
- **what a minute misses** - a state stays in pf after its last packet by OPNsense's default timeouts -
  20 s for ICMP, 30 s for a one-way UDP stream, 60 s for UDP both ways, 90 s for a closed TCP connection -
  so a minute's read sees most connections' ends; a state that goes sooner than a minute can end between
  two reads, and what it carried after the last read is lost;
- **what the cut counts** - a killed state takes its count with it, so the read that cuts a host looks at
  pf's states once more, after the hardware steps, and counts what the host's connections gained since
  the read before their states go: the seconds between the two looks and, for a connection in hardware,
  what the coprocessor had counted that pf did not have yet - os-xgs-npu's drivers give pf those counts at
  their visits, every 5 s on the XGS 3300, and at a take-out, which the cut makes for it (above). Until
  2026-11-30 the cut lost them, and the page showed less than the host had used, though the block was
  decided as it is now: on the second XGS 3300 on 2026-11-29, a stream at 1 MB/s past a user's quota and
  one past a group's were counted 17.0 % short of what crossed the firewall (26,067,672 of 31,397,192
  bytes, and 26,088,320 of 31,418,204). On 2026-11-30, with the cut counting them, the same streams were
  0.12 % and 0.18 % short at most (below, under What is tested). Another quota on the same host that what
  the cut counts takes past its limit is blocked by the next read;
- **the cost** - one `pfctl -vvs state` a minute: 0.01 s for 10,554 lines under 1,024 streams in the lab.
  Only the watched hosts' states are read past their first line, so a firewall of 100,000 states with a
  few hosts watched is read in a fraction of the time;
- **who counts** - on a CARP backup nothing is counted or blocked: it holds pfsync's copies of the
  master's states, and the master counts.

**Minute of use above - provisional.** Its value is to come from a measurement of an idle real
device on both appliances - what a phone or a laptop with a way to the internet moves in a minute while
nobody uses it - and that has not been taken: the first lab's machine had no way out, and moved nothing in its
half hour. Until it is, the plugin's own value is 100 KB, a first value of this build. It is one setting,
left empty unless the owner types a value, and empty is the plugin's own value, which is never written
into config.xml: the release that takes the measured value changes it on every firewall where it is
empty, and an owner's own value stays theirs.

## What it does not do

- **no exact stop at the limit** - a host can go past its volume by what it moves until the next read,
  up to a minute, plus the few seconds the coprocessor's counts take to reach pf: that read blocks it
  and cuts its open connections, on the coprocessor first. At hardware rates that is gigabytes. Measured
  with a 500 MB quota and one transfer at line rate: on the second XGS 3300, at 4 Gbit/s, the read came
  22 s after the limit and the host went 11.3 GB past it; on the XGS 136, 25 s and 2.1 GB; on a plain
  OPNsense VM, 9 s and 6.1 GB. On all three the cut came in the same second as the block;
- **not the ISP's count** - pf counts IP bytes, headers included, not Ethernet frames, and a quota counts
  to and from the firewall itself too;
- **no host behind a router by its MAC** - the firewall sees the router's: name such a host by its
  address;
- **never the firewall's own addresses** - a quota naming one counts nothing and blocks nothing, and
  the page says so;
- **nothing with an alias `quota_over` that is the owner's** - while one of that name that the plugin did
  not make is in Firewall: Aliases, no host is blocked, and its table is never emptied or changed - not
  when the plugin is installed, turned off or removed; the page says so;
- **no totals shared between two firewalls in CARP** - after a failover the other one counts from what it
  last counted itself, if it ever was master;
- **no block through a port forward whose filter rule is "Pass"** - such a forward is written `rdr pass`,
  and pf checks no filter rule for what it lets in, the plugin's blocks among them: a host over its
  quota keeps what the forward carries - a server of its own behind a forward from the WAN, its traffic
  redirected to a proxy on the firewall. A forward with "Add associated filter rule", or none, is blocked;
- **no web page for a blocked device** - nothing tells it why. It keeps DNS and the firewall's GUI only
  where the owner's rules give them to it.

## Not yet, and why

- **the second part on a plain OPNsense** - its install, its removal and its points have run on the two
  appliances only (What is tested, below): the lab's plain OPNsense machine was not started for them.
- **a group's members from a real directory** - the labs gave os-useridentity its groups through a
  stand-in of the directory's answer: the test domain's directory did not answer on the days of the lab.
- **on the XGS 136, a user's or a group's quota in hardware, and the logon through a captive portal** - its
  lab has no client on a port of its own other than the one that controls it, and no portal zone: both
  ran on the second XGS 3300 only. The cut's count of a connection's last seconds (above) ran there on
  pf's path only, for the same reason.
- **the alerts by mail and by ntfy** - os-netreport sent them by webhook in the lab, which has no mail
  account or ntfy server.
- **Minute of use above from a real idle phone or laptop** - the lab's idle machines give only its floor.
- **an alert in the GUI's language** - its subject and text are written in English, as os-xgs-npu's are;
  os-netreport sends them as they are.
- **a quota for each member of a group** - a group's quota is shared by its members; a row for each user
  gives each one their own.
- **IPv6 in hardware** - counted as IPv4 is by the code; the first lab had no IPv6 to measure it with.
- **the page's pictures** - it was opened in English and in Arabic on the second XGS 3300 on 2026-12-28; its
  pictures are not taken yet.

## What is tested

Away from an appliance (last run on 2026-12-27) - the checks, run under Python 3.14 and PHP 8.5:

- **pf's states** - `tools/test-states.py`, 33 checks, on `tools/fixtures/states-26.7.txt`, laid out as
  the first capture on the second XGS 3300 with every address a documentation one: each first line's
  protocol, its stack-side ends and the end that made it - through outbound NAT, a port forward, IPv6,
  GRE with no ports, an if-bound state, a redirect to 127.0.0.1 - one count for a connection's two
  states, bytes up from the end that made it, the ids with a gateway or route-to beside them, only the
  watched hosts' states read past their first line, the same answer with and without the quick look
  through, what a cut kills, and 100,000 states read;
- **the count, the cycles and the block** - `tools/test-account.py`, 225 checks with a stand-in pfctl and
  firewall: the settings from a `config.xml` - the minute threshold left empty among them - one that is
  being saved, empty or cut short as it is read, waited for by the minute's read, `--flush`, `--gone` and
  the page's status, five seconds at most, and one that stays so said to be unreadable - the hosts
  taken and refused, the cycles in UTC and around the clock changes of Europe/Berlin, America/New_York,
  America/Santiago (which changes at midnight) and America/Havana (whose 00:00 comes twice), what a
  connection gained, a connection begun since, one older, a tuple reused, a state ending first, a
  restart from the saved state, a second quota on one host,
  the minutes of use and their threshold, the cycle turning, a clock set back, a clock a day ahead and
  back, a real-time clock at 2001 after a boot, the table filled, emptied and filled again, the cut by the
  read that blocks, with os-xgs-npu or without it - a boot, the plugin off and on, a CARP master's return,
  a Reset and a second overrun, quota_over not yet listed - and a stand-in of its `lists_cut.py`, keeping
  its record on disk, finding nothing left after it; nothing cut where the owner took quota_over out of
  the list; the cut in hardware first through a stand-in of os-xgs-npu's `hwdrop.py` - called once, before
  the first pf state is killed, with the host's addresses alone, its count in the answer and the log, and
  the pf cut going on without it when it is missing, does not load, raises, pages past its deadline or is
  stuck in the driver; the take-out after it, for the last counts, with "Count hardware traffic in pf" on
  and not with it off; what the cut counts - what the take-out gave pf's states, a connection opened
  between the read and the cut, two quotas on the host each given it and the connection said once, a
  quota the read only started not given it - one new, one on again after a pause - the same without
  os-xgs-npu and with "Count hardware traffic in pf" off, nothing more when nothing moved, a state the
  kill missed not counted twice, the cut's look at pf failing; the hand-back of an address the table
  loses - a Reset, a new cycle, a quota removed
  or given another host, a MAC's address changed, the plugin off, `--flush` - and not of one it keeps, the
  read going on when `hwdrop.py` is missing, older than `release_addresses`, raising or late, and what it
  could not hand back tried at the next read, and at the removal (`--leave`) all of it in one step,
  nothing kept, and a step that raises or is late said as it is - the connections dropped until their
  senders stop, and what frees them - the firewall's own address never blocked, a MAC's addresses
  changing, the alias missing or not the plugin's, the owner's alias of that name never emptied, pfctl
  refusing - and what the log says of who went over in each, blocked or not and why - off, a CARP backup,
  the reset, the command line and its lock, the counts that cannot be written, a read waiting for the lock
  while the removal takes its directory, the table taken out of pf by an Apply with Quotas off once pf
  lets go of it - 30 seconds at most - the page's status;
- **users, groups, start days and alerts** - `tools/test-people.py`, 74 checks with a stand-in pfctl and
  os-useridentity's `uid_` tables: a quota's kind and the row of os-useridentity it names - gone, of the
  wrong kind, off there, its alias not a table - and a `config.xml` of the first part read as before; a
  week from each weekday, a month from the 15th and from the 31st, February in a leap year, December into
  January, around the clock changes of four zones - America/Havana's 00:00 twice among them; a user's
  addresses counted together, one table read once for two quotas, the firewall's own and link-local addresses left out, every address blocked and
  cut once over, an address passing to another user out of the block and a new logon's in; a group's
  quota, its minute of use one of its addresses' past the threshold, not 30 idle members' together; a user
  off, a table pf lacks, a row gone; a host's quota and a user's on one address; a row
  given another user, or turned from a host into a user, starting anew; a changed start day starting a
  new cycle, and the first part's weeks and months going on; the alerts - at Near the limit, once a
  cycle, the over one alone when one read does both, again after a Reset and in the next cycle, none with
  Alerts off or without os-netreport, the file in os-netreport's form and written whole, an outbox that
  cannot be written said and tried again, old files and more than 100 taken away at every read, with no
  new alert too, both saying that no host is blocked, and why, while the alias is missing, the over alert
  saying since when it is blocked, and written after the cut with the
  volume the page gives - what the cut's second look at pf counted in it - and a quota that count took
  past its limit given no near alert, its over one going alone at the next read - and the page's
  status of users and groups;
- **the firewall hook** - `tools/test-firewall-hook.py`, 52 checks, os-xgs-npu's harness: the rules
  through each OPNsense's own method names (26.7, 26.7.3 to 26.7.8, 27.1), nothing but blocks, and what
  they do to a probe each way by pf's first quick match and its sticky tags - DNS and the web GUI on the
  firewall left to the anti-lockout and the owner's rules, everything else of a host over its quota
  blocked, a host under it never matched - the web GUI's ports as core's anti-lockout has them, nothing
  while off or without the plugin's own alias, a refusing object not stopping the reload; the way to a
  logon with a user's quota on - the domain controllers and the portal's ports of each zone left to the
  owner's rules, the rest blocked, none of it with hosts' quotas only, os-useridentity off or missing, the
  portal's source off, or no domain controller that is an IPv4 address, one row and one zone as
  config.xml's legacy array holds them;
- **the alias** - `tools/test-aliases.php`, 29 checks, with stand-ins for OPNsense's Alias model and
  os-xgs-npu's XGS model: made, refreshed, switched off where a rule names it, removed, the owner's of the
  same name left; the cut list keeping the owner's entries, the alias put there once and recorded, not
  put back once the owner took it out; and `aliases.php` run as configd runs it, `config.xml` locked before
  it reads anything of it;
- **the model** - `tools/test-model.php`, 49 checks: the hosts taken and refused, a host's row without a
  host, a user's or a group's without its os-useridentity row, a limit required, minutes within the cycle,
  the model's XML in step with the scripts - the minute threshold with no default written, empty being the
  scripts' own value; the kinds, the weekdays and the month's days; Near the limit and the alerts by
  default; the relation to os-useridentity's own rows; and no field named as one of OPNsense's legacy list
  tags (`user`, `group`, `alias` among them), which its legacy parser would read as a list;
- **the page's API** - `tools/test-mvc.php`, 23 checks: the status, Apply's order on and off, a filter
  reload that did not finish said, the Reset and its id, the rows and their fields;
- **the page's script** - `tools/test-page.py`, 39 checks, under node with a stand-in jQuery: the cards,
  the quiet lines - the cut at the read that blocks, in hardware first or not, quota_over taken out of
  XGS: Settings' cut list or not yet put there, and what each says; os-useridentity missing for a quota of
  a user or a group, os-netreport missing for the alerts - the grid's formatters - a user's and a group's
  addresses, one gone from os-useridentity, the cycle with its start day - Reset asking
  first, Apply from each tab, what both say of each answer, a call that failed among them, the markup and
  the script in step, and the note under the grid on the overshoot and the block;
- **the installation** - `tools/test-install.py`, 47 checks, the installer, the removal - an alert not yet
  sent taken away with the state - the package's
  scripts, `place-menu.sh` and the boot's hook in a temporary root: every file laid down with its mode and
  taken away, the menu at XGS 62 or under Firewall, nothing copied with a syntax error, the table taken
  out of pf - once pf lets go of it, 30 seconds at most, by the package's removal as by the uninstaller's,
  and once a `config.xml` that is being saved is whole and no longer names the alias -
  nothing done by the old package in an upgrade, cron's line and the boot's hook gone before a
  read in progress is ended, the removal's `configctl quota leave` before the alias goes, a read ended
  again before the state goes, and every configd action the scripts and the page's API ask for in the
  plugin's actions file;
- **how a release is laid down** (2026-12-27) - `tools/test-copy-files.py`, 41 checks: each file whole, by a
  rename, and none of them where the disk has no room for all; the release keys it holds and no other; and what
  the package's removal takes of a release installed over it;
- **the self-update** - `tools/test-self-update.py`, 49 checks, as os-blocklists has it;
- **the strings** - `tools/check-strings.py`: each of the 123 strings the GUI shows is in `source.json`;
  all 123 have their Arabic in opnsense-arabic's main;
- **the rest** - every installed file removed by the uninstaller (`tools/check-uninstall.sh`), `php -l`,
  `py_compile` and pyflakes, `sh -n`, XML and JSON, nothing private, no Arabic in the code, every source
  file's SPDX, copyright and origin lines, `contract.json` against OPNsense's core; and, by hand, the page
  kit (kit).

In the lab, on OPNsense 26.7.9_1 - 26.7.10p1 for the run across midnight on the second XGS 3300
(below) - with os-xgs-npu installed, each install the owner's way - the tree piped
from `git archive` to the box, then `install/install.sh` - after the release found there was removed with
its own `uninstall.sh`, nothing of it left. The settings were saved through the plugin's model and applied
in the page's order; os-useridentity was given its logons by a stand-in domain controller's events and its
groups by a stand-in of the directory's answer; the clients were jails on the LAN bridge or a bench machine
behind a port. Every box was put back as it was found after each run.

The first part, a host's quota, on 2026-11-20, on the second XGS 3300, the XGS 136 and a plain OPNsense:
the install, an install over itself and the removal; the rules as pf loaded them, all blocks; what a host
over its quota keeps (DNS and the web GUI) and loses, with and without the owner's own rules; a known
volume counted in hardware, through the host and through outbound NAT, and on the plain OPNsense over IPv6
too; the overshoot of a 500 MB quota at line rate (under What it does not do, above); a host's connections
cut by the read that blocks it, after a reboot and after Quotas off and on - on the two appliances also
after a Reset and with quota_over in or out of XGS: Settings' cut list; a time quota; a cycle's start by Reset; a filter reload and an alias
refresh; the cost of a read. On the second XGS 3300 also a port forward and a MAC quota, on the XGS 136
and the second XGS 3300 the hand-back from hardware, and on the plain OPNsense a MAC quota, the owner's own
alias of that name, a clock a day ahead and back, and a daily cycle across midnight with its clock set.

The second part, on 2026-11-22, the second XGS 3300 and the XGS 136, from the branch of
[#2](https://github.com/AbdelmonemAwad/os-quota/pull/2) as it stood that day, with the two fixes below
as they were made - the same points on both:

- **a host's quota** - over at the read, its open connections cut, DNS and the GUI kept, the other client
  untouched; a Reset; Near the limit at 89 % with its alert file; a time quota with a 100 KB threshold; a
  count against a known transfer - 34,013,184 bytes received counted as 35,308,772 up on the second XGS
  3300, 34,008,008 as 35,302,400 on the XGS 136, headers included;
- **a user's quota** through os-useridentity's table - blocked and cut, the domain controller beyond the
  firewall still reached from the blocked client and not with hosts' quotas only; an address passing to
  another user leaving the block at the next read, the new one joining it;
- **a group's quota** - two members at about 69 KB each counted no minute, one at 300 KB one minute; over,
  every member blocked and cut, the domain controller reached; the group off in User Identity and on again,
  its count kept;
- **cycles** - a changed cycle starting anew; weekly from Monday, Wednesday and Sunday, monthly from the
  22nd, 23rd and 31st (the 31st giving November's 30th), and daily, each with the dates it should have; a
  user removed from User Identity or turned off;
- **Alerts off** - over, and no alert file; the boot's hook filling the table again; a real reboot in the
  middle of a cycle with a user over on the second XGS 3300, its count and its block back after the boot;
  an install over a running one keeping settings and counts on the XGS 136;
- **the removal** with a host blocked - rc 0, no package changed, no file, table, rule or alias left,
  quota_over off the cut list, the host passing again;
- two faults found and fixed there: an Apply with Quotas off left the empty table in pf (fixed: the Apply
  then said the table was gone, in 23 s), and the last read froze while no quota had an address (fixed).

The second part on 2026-11-29, from 23d9055 (the code of those fixes, with os-netreport's quota-alerts
2afbae3 installed for the alerts):

- **the alerts sent**, by os-netreport's webhook to a receiver on each box, a user's 10 MB quota with Near
  at 80 %: one POST for the near alert and one for the over one, each a second after its file, and no
  third; with Alerts off, no file and no POST. On the second XGS 3300, 9,000,000 bytes sent counted
  9,400,052 (94.0 %), 3,000,000 more 12,534,956 (125.3 %); on the XGS 136, near at 9,526,172 bytes and
  over at 12,713,328;
- **the logon through a captive portal**, on the second XGS 3300, a lab zone on a port of its own: a
  client over a 1 MB user quota in quota_over, the portal's login page on 8000 (200) and 9000 (302), DNS
  over UDP and TCP and the GUI on 443 answering, SSH, ping and the far end not; rules.debug with the logon
  mark before the block. With User Identity's portal source off, 8000 and 9000 stay blocked, as designed;
  the zone removed, no table or rule of it left;
- **a user's and a group's quota in hardware**, on the second XGS 3300, from the bench machine to a
  receiver past the firewall, each connection on the coprocessor: 20,896,912 bytes counted against
  20,896,912 captured for the user and 20,888,132 against 20,888,132 for the group; over, "2 dropped in
  hardware first", no coprocessor flow of either address left after the cut, the hand-back after a Reset
  and a new connection in hardware at once. This run found the cut's loss of the last seconds (above);
- **Quotas off** on the XGS 136 with a host over: the Apply in 22 s, the table gone, the host passing;
- **a cycle across midnight** on the XGS 136, for both parts: a daily row, a weekly one from Monday and a
  monthly one from the 30th, all over at 23:36 UTC, all in their new cycle at the 00:00:01 read - 'a new
  cycle - passes again' - with quota_over empty and both clients passing; a weekly row from Wednesday
  did not turn;
- **the removal** on the XGS 136 with a host blocked: rc 0, nothing left, the host passing.

The second part on 2026-11-30, from 66855b1, on the second XGS 3300:

- **in hardware** - a stream at 1 MB/s past a user's 30 MB quota and one past a group's, cut by the read:
  counted 32,578,324 bytes against 32,612,080 to 32,616,652 that crossed the firewall (0.10 to 0.12 %
  short), and 32,539,856 against 32,590,304 to 32,598,980 (0.15 to 0.18 %), where 2026-11-29 had 17.0 %;
  the cut's line '2 dropped in hardware first, 2 taken out of hardware with their last counts; 1.8 MB
  more counted before their states went'; no coprocessor flow left, the senders' frames blocked by the
  host's pf; the next read counting nothing twice; a Reset handing back nothing, and a new connection in
  hardware at once;
- **on pf's path**, a stream kept off the coprocessor: '34.7 KB more counted before their states went',
  13,994,192 bytes counted against 14,011,244 that crossed (0.12 % short), nothing counted twice at the
  next read, one alert and one POST - with the over alert's figure 34,744 bytes below the page's, as
  the alert was written before the cut counted (fixed in 29972e0, below);
- the install and the removal: rc 0, no package changed, nothing left;

and on the XGS 136, on pf's path only - its test clients' traffic does not cross the coprocessor (Not yet,
above) - with os-netreport's quota-alerts 2afbae3 for the alerts:

- **the cut's count**, a stream at 1 MB/s past a host's 5 MB quota: '8 open connection(s) of 1 host
  address(es) over their quota cut, 0 dropped in hardware first, 0 taken out of hardware with their last
  counts; 243 KB more counted before their states went', 25,582,020 bytes counted against 25,633,980 that
  crossed the firewall (0.20 % short); then **Quotas off**: the Apply in 19 s, the table gone, the host
  passing;
- **the alerts sent** by os-netreport's webhook, a user's 10 MB quota with Near at 80 %: near at 9,526,172
  bytes, then over and cut with '104 KB more counted before their states went', 7,118,796 bytes counted
  since the near read against 7,136,012 on the wire (0.24 % short); one POST for each and no third, none
  with Alerts off - and the over alerts' figures below the page's by what the cut counted, 103,920 and
  242,584 bytes (fixed in 29972e0, below);
- the install and the removal: rc 0, no package changed, nothing left.

The second part on 2026-11-30, from 29972e0 - the alerts written after the read's cut - with
os-netreport's quota-alerts 2afbae3, a webhook receiver standing for its channels:

- **on the second XGS 3300**, a user's 10 MB quota with Near at 80 %: near at 8,880,812 bytes (88.8 %),
  one POST; over and cut with '51.3 KB more counted before their states went', the page at 18,667,224
  bytes (186.7 %) and the over alert's figure the same, 18,667,224 bytes, its text '18.7 MB of 10.0 MB';
  no third POST at the next two reads; with Alerts off, near and over again with no alert file and no
  POST. The two streams were counted 8,880,812 and 9,786,412 bytes against 8,880,700 and 9,786,352 that
  crossed the firewall: 172 bytes above together (0.001 %);
- **on the XGS 136**, on pf's path only: a host's 5 MB quota over and cut with '312 KB more counted
  before their states went', the page at 25,304,796 bytes (506.1 %) and its over alert's figure the
  same, 25,304,796 bytes; it was counted against 25,495,316 bytes that crossed the firewall (0.75 %
  short). A user's 10 MB quota with Near at 80 %: near at 9,526,068 bytes (95.3 %), the alert's figure
  the same; over and cut with '69.3 KB more counted', the page at 17,077,864 bytes (170.8 %) and the
  over alert's figure the same, its text '17.1 MB of 10.0 MB', with 7,551,796 bytes counted since the
  near read against 7,569,116 that crossed (0.23 % short); no third POST at the next two reads; with
  Alerts off, over and blocked with no alert file and no POST;
- in each log the alert's line written after the cut's line; the install and the removal: rc 0, no
  package changed, nothing left.

The second part across midnight from 2026-11-30 to 2026-12-01 UTC, from e21175b (the code of 29972e0), on
the second XGS 3300, then on OPNsense 26.7.10p1, with two addresses of the bench machine as its clients:

- **a cycle across midnight**, for both parts - a daily row on one address, and a weekly one from Tuesday
  and a monthly one from the 1st on the other, each of 2 MB: all three over at the 23:32:00 read, 5,000,000 bytes sent
  from each address counted as 5,223,200 and 5,224,344 bytes (261.2 %), and blocked through the 23:59:00
  read; at the plugin's 00:00:00 read each in its new cycle - from 2026-12-01 00:00, used 0, under - with
  'a new cycle - passes again' for the three, quota_over empty after it, and both addresses through again
  at 00:02:13; a weekly row of 100 GB from Wednesday on the first address kept its cycle and its count;
- the install and the removal: rc 0, no package changed, nothing left.

A quota that the cut's count takes past its limit, given no near alert and its over alert at the next
read, needs two quotas on one address: it ran with the stand-ins only (above).

On the second XGS 3300 on 2026-12-29, with OPNsense 26.7.11, 1.0.4 first and then this code, with a quota of
1 MB a day for a host of the lab that fetched 6 MB:

- **the alias switched off** - nobody was blocked with either; 1.0.4 wrote "1 address(es) blocked until its
  cycle starts again" in the log and "blocked until their cycle starts again" on the page's first card, this
  code "1 address(es) not blocked: the alias quota_over is switched off or no longer External", and the card
  counts the quotas; after Apply the host was in pf's table and its 4 open connections were cut, with both;
- **a change another page saved while Apply waited for it** - gone with 1.0.4, kept with this code;
- **Reset while another read ran** - 1.0.4 had said nothing on the page after 56 seconds, this code said
  "another read was still running" after 50;
- **Apply without configd** - 1.0.4 "Nothing to change in the alias.", this code "No answer could be read.".

Not tested: what Not yet, and why lists (above), and a full disk on an appliance.

## Installation

It is not in the OPNsense plugin repository, so there is no `pkg install os-quota`. Its releases, each
with its package, are under [Releases](https://github.com/AbdelmonemAwad/os-quota/releases).

**From a checkout** of this repository, on the firewall, as root:

```sh
sh install/install.sh
```

It checks the PHP with `php -l` and the Python with `py_compile` before anything is copied, copies
`src/` onto `/usr/local`, puts the page in the menu (`place-menu.sh`: XGS with os-xgs-npu, Firewall
without), and does what the page's Apply does. Nothing is counted or blocked until it is turned on in
Settings and quotas are given. Safe to run again: the settings in config.xml and the counts are kept, and
where the disk has no room for the new files, the ones before stay as they were. No
package is needed beside it: pfctl, Python and PHP are OPNsense's own. On an XGS 3300, short connections
in hardware are counted with os-xgs-npu from its pull request #1191 on.

`sh install/uninstall.sh` empties the table, hands back from hardware what the coprocessor dropped for it,
takes `quota_over` out of Firewall: Aliases and XGS: Settings' cut list (switched off instead where a rule
or a setting still names it), removes its files and its counts, and takes the table out of pf, which is
given 30 seconds at most to let go of it. The settings stay in config.xml. Removing the package does the
same.

**From a package**, attached to each release: `tools/make-package.sh` builds it on a firewall, and
`release.yml` in a FreeBSD virtual machine for each release, as os-blocklists does.

## Updates

As os-blocklists: taken by hand, to this repository's **releases** - from **XGS: Updates**, its
*Plugins* tab, where an os-xgs-npu that lists this plugin is installed, or by running
`/usr/local/opnsense/scripts/quota/self-update.py` (`check` to ask). A release is installed only as
signed with the project's release key (`release.json` and its Ed25519 signature, the public key in
`release-keys/`), only forward, by the `install/install.sh` it carries. No cron entry runs it.

## Where it fits

It is one part of the [os-xgs-npu](https://github.com/AbdelmonemAwad/os-xgs-npu) project, which puts OPNsense on Sophos XGS hardware, and works the way its other plugins do: changes by pull request, a release installed from **XGS: Updates**, its Arabic in [opnsense-arabic](https://github.com/AbdelmonemAwad/opnsense-arabic)'s catalogue. It installs the same on a plain OPNsense, where pf alone carries the traffic and a blocked host's connections are cut in pf alone.

<!-- selfcheck: begin - written by os-xgs-npu's tools/selfcheck/generate.py from selfcheck.json -->

## Self-check

At boot, after every update of OPNsense and after every install or update of the plugin, Quotas looks at
what it relies on in OPNsense as it is on this firewall now: the files, classes, methods, configd actions and
templates its `contract.json` names, and what its own checks read (`configctl quota selfcheck` runs it by
hand). Where something no longer holds, nothing is switched off: the plugin goes on, and OPNsense's
status, the bell in its header, names the part that needs attention, where it is in use, until a later check
passes again: within the hour, at the next boot or after the next update. Each failed check of a part in use is
an error line in the system log under `quota`, which os-xgs-npu's problem reporter sends, keeps or leaves as
its owner chose.

| Part | Where a check of it fails | What it looks at |
|---|---|---|
| Quota blocks | Nothing is switched off: hosts are counted, blocked and cut as before. | The block rules as OPNsense's own classes write them (each still a block that matches quota_over, and quick where it was given so), pf's states read as the count and the cut read them, and the firewall classes and configd actions the blocks use. |

Also looked at, each a warning in the system log that switches nothing off: the programs its cron entries, its
configd actions and its boot hooks run - each there and executable, with the interpreter its first line names
(`own-commands`) - and its own files: the firewall hook, the minute's cron entry, the boot's hook and the
modules the minute's read imports (`own-files`).

What cannot be looked at for a while - a library of PHP's or Python's left out in the middle of an
update, the firewall short of memory or room - is no failure: every part stays as it is,
a line in the system log says so, and the next hour looks again. What still fails after three hours of that,
with the library still left out, has failed.

The self-checks of all the plugins installed look one after another, so that they do not load the firewall
together; one that has waited half an hour for its turn looks all the same. The record of the
last one is `/var/db/os-quota/selfcheck.json`. It cannot see what no file and no command shows - how OPNsense
behaves with real traffic - which os-xgs-npu's behaviour tests look at on a lab appliance before a release
reaches anyone.

<!-- selfcheck: end -->

## Licence

BSD 2-Clause - see [LICENSE](LICENSE).
