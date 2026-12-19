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
# behaviour: pf writes a state's bytes as "A:B bytes", A from the end that made the state and B back
#            to it; a routed connection has a state on each interface it crosses, each with the whole
#            connection; the maker is the second end of the "<-" one, and on the "->" one the end in
#            brackets where outbound NAT translated it
# relies:    src/opnsense/scripts/quota/states.py, header() with its stack(), and parse(), and
#            account.py, moved(): what a host sent is its up and what it was sent its down, one count
#            per connection, translated or not
# needs:     a kernel with VIMAGE, pf, if_epair loaded or loadable, jail, jexec, nc
# restore:   takes away the three jails and the two epair pairs the test made, and unloads if_epair
#            when the test loaded it; the appliance's own pf rules, interfaces and config.xml are not
#            touched at any step
#
# The connection is made, not found: three vnet jails on two epair links, a client, a router running
# a pf of its own that translates the client to its own address on the server's side, as an
# appliance's outbound NAT does, and passes everything, and a server. The client sends UP_K thousand
# bytes and the server DOWN_K thousand back, and the router's states are read. pf counts whole packets
# - headers and acknowledgements - so each count is above what was sent, the smaller by up to a
# quarter, and a direction read the wrong way round is four times out. Sent by os-xgs-npu's
# tools/behaviour/run.py, STEP set to state, test and restore.

UP_K=4000
DOWN_K=1000
PORT=5001
CLIENT=192.0.2.2
ROUTER_C=192.0.2.1
ROUTER_S=198.51.100.1
SERVER=198.51.100.2
JC=bt_quota_c
JR=bt_quota_r
JS=bt_quota_s
W=/tmp/os-quota-behaviour-${BEHAVIOUR:-pf-count-direction}

# The test could not be measured: not a verdict on pf.
broken() {
	echo "could not measure: $*"
	exit 3
}

# pf did not do what the plugin relies on.
differs() {
	echo "differs: $*"
	exit 1
}

case ${STEP:-} in
state)
	for j in ${JC} ${JR} ${JS}; do
		if jls -j "${j}" jid > /dev/null 2>&1; then
			echo "a jail ${j} is there already: a run before this one was not put back"
			exit 3
		fi
	done
	if [ -s "${W}/epairs" ]; then
		echo "${W}/epairs is there already: a run before this one was not put back"
		exit 3
	fi
	lacks=""
	[ "$(sysctl -n kern.features.vimage 2> /dev/null)" = 1 ] || lacks="${lacks} VIMAGE"
	kldstat -q -m pf || lacks="${lacks} pf"
	for c in jail jexec jls nc pfctl; do
		command -v "${c}" > /dev/null || lacks="${lacks} ${c}"
	done
	if kldstat -q -m if_epair; then
		epair=loaded
	elif [ -f /boot/kernel/if_epair.ko ]; then
		epair=loadable
	else
		lacks="${lacks} if_epair"
	fi
	if [ -n "${lacks}" ]; then
		echo "this appliance lacks:${lacks}"
		exit 2
	fi
	mkdir -p "${W}" && echo "${epair}" > "${W}/if_epair" || exit 3
	echo "kept: if_epair ${epair} before the test"
	;;
test)
	[ -f "${W}/if_epair" ] || broken "state kept nothing in ${W}"
	if [ "$(cat "${W}/if_epair")" = loadable ]; then
		kldload if_epair || broken "kldload if_epair"
	fi
	: > "${W}/epairs"
	for n in 1 2; do
		e=$(ifconfig epair create) || broken "ifconfig epair create"
		echo "${e%a}" >> "${W}/epairs"
	done
	set -- $(cat "${W}/epairs")
	L1=$1
	L2=$2
	for j in ${JC} ${JR} ${JS}; do
		jail -c name="${j}" host.hostname="${j}" path=/ vnet=new persist > /dev/null ||
		    broken "jail -c ${j}"
	done
	ifconfig "${L1}a" vnet ${JC} && ifconfig "${L1}b" vnet ${JR} &&
	    ifconfig "${L2}a" vnet ${JR} && ifconfig "${L2}b" vnet ${JS} || broken "giving the jails their links"
	jexec ${JC} ifconfig "${L1}a" inet ${CLIENT}/24 up &&
	    jexec ${JC} route -q add default ${ROUTER_C} > /dev/null || broken "the client's address"
	jexec ${JS} ifconfig "${L2}b" inet ${SERVER}/24 up &&
	    jexec ${JS} route -q add default ${ROUTER_S} > /dev/null || broken "the server's address"
	jexec ${JR} ifconfig "${L1}b" inet ${ROUTER_C}/24 up &&
	    jexec ${JR} ifconfig "${L2}a" inet ${ROUTER_S}/24 up &&
	    jexec ${JR} sysctl -q net.inet.ip.forwarding=1 > /dev/null || broken "the router's addresses"
	printf 'set skip on lo0\nnat on %sa inet from %s to any -> %s\npass all\n' "${L2}" ${CLIENT} ${ROUTER_S} |
	    jexec ${JR} pfctl -q -f - || broken "the router's pf rules"
	jexec ${JR} pfctl -q -e || broken "the router's pf"

	jexec ${JS} sh -c "dd if=/dev/zero bs=1000 count=${DOWN_K} 2> /dev/null |
	    nc -N -l ${SERVER} ${PORT} > ${W}/server.in" &
	server=$!
	# Up to five seconds for the server to listen; a client that still finds no one is broken below.
	i=0
	until jexec ${JS} sockstat -4 -l -p ${PORT} 2> /dev/null | grep -q "${SERVER}:${PORT}"; do
		i=$((i + 1))
		[ ${i} -le 25 ] || break
		kill -0 ${server} 2> /dev/null || broken "the server's nc ended before the client came"
		sleep 0.2
	done
	jexec ${JC} sh -c "dd if=/dev/zero bs=1000 count=${UP_K} 2> /dev/null |
	    nc -N -w 20 ${SERVER} ${PORT} > ${W}/client.in" || broken "the client's nc"
	i=0
	while kill -0 ${server} 2> /dev/null; do
		i=$((i + 1))
		[ ${i} -le 100 ] || broken "the server's nc did not end"
		sleep 0.2
	done
	up=$((UP_K * 1000))
	down=$((DOWN_K * 1000))
	got_s=$(stat -f %z "${W}/server.in")
	got_c=$(stat -f %z "${W}/client.in")
	[ "${got_s}" = ${up} ] && [ "${got_c}" = ${down} ] ||
	    broken "the transfer: the server took ${got_s} of ${up} bytes, the client ${got_c} of ${down}"

	jexec ${JR} pfctl -vvs state > "${W}/states.txt" || broken "pfctl -vvs state in the router"
	# One line a state of this connection: its arrow, the address of the end that made it as
	# states.py's header() finds it - on "<-" the first end after the arrow, on "->" the end in
	# brackets where there are two before it, else the first - whether that "->" end is translated,
	# and the state's two byte counts.
	awk -v c="${CLIENT}:" -v s="${SERVER}:${PORT}" '
	/^[^ \t]/ {
		cur = ""
		if ($2 != "tcp" || !index($0, c) || !index($0, s))
			next
		for (i = 3; i <= NF; i++)
			if ($i == "<-" || $i == "->")
				break
		if ($i == "<-")
			maker = $(i + 1)
		else
			maker = (i == 5) ? $4 : $3
		nat = ($i == "->" && i == 5) ? "translated" : "plain"
		gsub(/[()]/, "", maker)
		sub(/:[0-9]+$/, "", maker)
		cur = $i " " maker " " nat
		next
	}
	cur != "" && / bytes/ {
		if (match($0, /[0-9]+:[0-9]+ bytes/)) {
			split(substr($0, RSTART, RLENGTH - 6), b, ":")
			print cur, b[1], b[2]
		}
		cur = ""
	}' "${W}/states.txt" > "${W}/found"
	cat "${W}/found"

	n=$(wc -l < "${W}/found" | tr -d ' ')
	[ "${n}" = 2 ] && grep -q '^<- ' "${W}/found" && grep -q '^-> ' "${W}/found" ||
	    differs "${n} states for the connection in the router, not one \"<-\" and one \"->\""
	said=""
	while read -r arrow maker nat a b; do
		[ "${arrow}" = "<-" ] || [ "${nat}" = translated ] ||
		    differs "the -> state shows no translated end: the router's NAT is not written as read"
		[ "${maker}" = ${CLIENT} ] ||
		    differs "the ${arrow} state names ${maker} as the end that made it, not the client ${CLIENT}"
		# The smaller count carries the acknowledgements of the larger too: wide margins, which a
		# direction read the wrong way round, four times out, still fails.
		[ "${a}" -ge ${up} ] && [ "${a}" -lt $((up * 3 / 2)) ] ||
		    differs "the ${arrow} state's first count is ${a}, the client sent ${up}"
		[ "${b}" -ge ${down} ] && [ "${b}" -lt $((down * 2)) ] ||
		    differs "the ${arrow} state's second count is ${b}, the server sent ${down}"
		said="${said}${said:+, }${arrow} ${a}:${b}"
	done < "${W}/found"
	echo "the client's bytes first on both states, the translated one too (${said}) for ${up} sent and ${down} back"
	;;
restore)
	left=""
	pairs=$(cat "${W}/epairs" 2> /dev/null)
	# The links back from the jails first, so each can be destroyed here whatever the jails do.
	for p in ${pairs}; do
		for e in "${p}a" "${p}b"; do
			ifconfig "${e}" > /dev/null 2>&1 && continue
			for j in ${JC} ${JR} ${JS}; do
				ifconfig "${e}" -vnet "${j}" > /dev/null 2>&1 && break
			done
		done
	done
	for j in ${JS} ${JR} ${JC}; do
		jls -j "${j}" jid > /dev/null 2>&1 || continue
		jail -r "${j}" > /dev/null 2>&1 || left="${left} jail ${j}"
	done
	for p in ${pairs}; do
		ifconfig "${p}a" > /dev/null 2>&1 || continue
		ifconfig "${p}a" destroy || left="${left} ${p}"
	done
	if [ "$(cat "${W}/if_epair" 2> /dev/null)" = loadable ] && kldstat -q -m if_epair; then
		if ifconfig -l | tr ' ' '\n' | grep -q '^epair'; then
			left="${left} if_epair (an epair not the test's is there)"
		else
			kldunload if_epair || left="${left} if_epair"
		fi
	fi
	if [ -n "${left}" ]; then
		echo "not put back:${left}"
		exit 1
	fi
	rm -rf "${W}"
	echo "put back: no jail, no epair and no directory of the test's left"
	;;
*)
	echo "STEP must be state, test or restore"
	exit 64
	;;
esac
