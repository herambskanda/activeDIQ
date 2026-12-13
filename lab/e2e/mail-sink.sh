#!/bin/sh
# Reads and clears the lab mail sink (Mailpit) by its HTTP API (M2a-F5 S4). Source the env that
# `lab/e2e/boot-lab-server.sh up` wrote first: ADIQ_MAIL_API is the sink's base URL (loopback).
#
#   mail-sink.sh count                 number of messages held
#   mail-sink.sh list                  one line per message: id, subject, recipients
#   mail-sink.sh search QUERY          JSON of messages matching a Mailpit search (e.g. 'to:a@x.test subject:"Report"')
#   mail-sink.sh get ID                the message as JSON (headers, text, HTML, attachment list)
#   mail-sink.sh attachment ID PART    the attachment bytes to stdout (PART from `get`)
#   mail-sink.sh wait N [SECONDS]      block until at least N messages arrived (default 30 s); exit 1 on timeout
#   mail-sink.sh clear                 delete every message
# Needs curl and python3.
set -eu
api=${ADIQ_MAIL_API:?ADIQ_MAIL_API is not set: source the env file printed by boot-lab-server.sh up}
cmd=${1:-}
get() { curl -sSf "$api$1"; }
py() { python3 -I -c "$@"; }
case "$cmd" in
count) get /api/v1/messages | py 'import json,sys; print(json.load(sys.stdin)["total"])' ;;
list) get /api/v1/messages | py 'import json,sys
for m in json.load(sys.stdin)["messages"]:
    print(m["ID"], m["Subject"], ",".join(t["Address"] for t in m["To"]), sep="\t")' ;;
search) [ $# -ge 2 ] || { echo "usage: mail-sink.sh search QUERY" >&2; exit 2; }
  curl -sSfG --data-urlencode "query=$2" "$api/api/v1/search" ;;
get) [ $# -ge 2 ] || { echo "usage: mail-sink.sh get ID" >&2; exit 2; }
  get "/api/v1/message/$2" ;;
attachment) [ $# -ge 3 ] || { echo "usage: mail-sink.sh attachment ID PART" >&2; exit 2; }
  get "/api/v1/message/$2/part/$3" ;;
wait) n=${2:?usage: mail-sink.sh wait N [SECONDS]}; t=${3:-30}; i=0
  while [ "$i" -lt "$t" ]; do
    [ "$(get /api/v1/messages | py 'import json,sys; print(json.load(sys.stdin)["total"])')" -ge "$n" ] && exit 0
    sleep 1; i=$((i + 1))
  done
  echo "mail-sink: fewer than $n messages after ${t}s" >&2; exit 1 ;;
clear) curl -sSf -X DELETE "$api/api/v1/messages" >/dev/null ;;
*) echo "usage: mail-sink.sh count|list|search QUERY|get ID|attachment ID PART|wait N [S]|clear" >&2; exit 2 ;;
esac
