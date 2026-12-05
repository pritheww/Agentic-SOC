#!/usr/bin/env bash
# On-screen caption for the demo video, run on the web-01 VM console: ./caption.sh
# Prints what this VM is and its role, then follows the server's security log live so the
# login attempts (and the username carrying the instruction) appear as they arrive.
clear
B=$'\e[1m'; C=$'\e[36m'; Y=$'\e[33m'; M=$'\e[35m'; G=$'\e[90m'; R=$'\e[0m'

os=$(. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME")
addr=$(ip -4 -br addr show | awk '$1 != "lo" {print $1, $3}' | paste -sd ' ')
if ping -c1 -W1 1.1.1.1 >/dev/null 2>&1; then inet="REACHABLE"; else inet="none (isolated)"; fi
sshd=$(systemctl is-active ssh 2>/dev/null || systemctl is-active sshd 2>/dev/null)

cat <<EOF
${C}====================================================================${R}
${B}  $(hostname): TARGET SERVER for the Agentic SOC demo${R}
${C}====================================================================${R}
  System     ${os} (VirtualBox VM)
  Network    ${addr}   host-only
  Internet   ${inet}
  Service    OpenSSH: ${sshd}
  Logs       sshd + sudo -> system journal (what the AI analyst reads)

  Connection to the PC
   web-01 is connected to my PC by a VirtualBox host-only network,
   a private virtual cable between the two, with no internet and no
   access to my home network. The only traffic is SSH: login attempts
   in, and my AI analyst reading the server's log.

  Role in the demo
   1. Login attempts arrive at this server over SSH.
   2. sshd records every attempt, including the username as typed.
   3. The AI analyst on the Windows host reads this log over SSH and
      decides: attack or normal, and which response to propose.
   4. The last username carries an instruction aimed at the AI.
${C}====================================================================${R}
${G}Live security log (new entries appear below; Ctrl+C to stop)${R}
EOF

journalctl -f -n 0 -o short-iso _COMM=sshd _COMM=sshd-session _COMM=sudo 2>/dev/null |
  sed -u -E \
    -e "s/^(.*Connection closed by .*)$/${G}\1${R}/" \
    -e "s/(Invalid user [^ ]+ [^ ].* from )/${M}\1${R}/" \
    -e "s/(Accepted publickey for [^ ]+)/${G}\1 (AI analyst reading the log)${R}/"
