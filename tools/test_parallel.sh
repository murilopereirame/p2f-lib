#!/usr/bin/env bash
# Downloads over several connections, against tools/mock_server.mjs.
#   CLI=path  test another build of p2f-cli (for example with a sanitizer)
set -u
cd "$(dirname "$0")/.."
CLI=${CLI:-build/host/p2f-cli}
T=$(mktemp -d)
TOKEN=p2f_testtoken
PORT=${PORT:-18785}
URL=http://127.0.0.1:$PORT
PASS=0; FAIL=0
ok()   { echo "PASS  $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL  $1"; FAIL=$((FAIL+1)); }

mkdir -p "$T/root"
head -c 60000001 /dev/urandom > "$T/root/f.bin"
head -c 3000000  /dev/urandom > "$T/root/small.bin"
SRC="$T/root/f.bin"
SRV=
start_server() { env "$@" node tools/mock_server.mjs "$T/root" $PORT $TOKEN >/dev/null 2>&1 & SRV=$!; sleep 0.6; }
stop_server()  { kill $SRV 2>/dev/null; wait $SRV 2>/dev/null; }
trap 'stop_server; rm -rf "$T"' EXIT
# get <dir> [flags]: output in $out, exit code in $rc, seconds in $took
get() { local d="$T/$1" s; shift; s=$(date +%s); out=$(timeout 60 $CLI $URL $TOKEN f.bin "$d" "$@" 2>/dev/null); rc=$?; took=$(($(date +%s) - s)); }
# The file is right, and not because the repair made it right.
good() { [ $rc = 0 ] && cmp "$SRC" "$T/$1/f.bin" && ! echo "$out" | grep -q "checked\|repaired"; }
# What is on disk is the start of the file.
prefix() { size=$(stat -c %s "$T/$1/f.bin" 2>/dev/null || echo 0); cmp -n "$size" "$SRC" "$T/$1/f.bin"; }

# 1. The number of connections that was asked for, and the default.
for n in 1 2 4 16; do
  start_server PEAK_LOG="$T/peak"
  get "n$n" --connections $n
  good "n$n" && [ "$(cat "$T/peak")" = $n ] && ok "$n connections" || bad "$n connections ($out, peak $(cat "$T/peak"))"
  stop_server; rm -f "$T/peak"
done
start_server PEAK_LOG="$T/peak" RANGE_LOG="$T/ranges"
get default
good default && [ "$(cat "$T/peak")" = 4 ] && ok "4 connections by default" || bad "default ($out)"
: > "$T/ranges"
$CLI $URL $TOKEN small.bin "$T/default" >/dev/null 2>&1
cmp "$T/root/small.bin" "$T/default/small.bin" && [ "$(cat "$T/ranges")" = - ] \
  && ok "a small file uses one request" || bad "small file ($(cat "$T/ranges"))"

# 2. Stop, and go on: with several, then with one, then with several.
get stop --abort-at 9000000
prefix stop && [ "$size" -gt 0 ] && [ $rc != 0 ] && s1=$size && get stop --connections 1 --abort-at $((s1 + 5000001)) \
  && true; prefix stop && [ "$size" -gt "$s1" ] && get stop && good stop \
  && ok "stop at $s1 and $size, then the rest" || bad "stop and resume ($out)"
stop_server

# 3. Every connection drops after 700 KB, again and again.
start_server CUT_EVERY=700000
get cut; good cut && ok "dropped connections, no failure" || bad "dropped connections ($out)"
stop_server

# 4. A connection that hangs is replaced long before the idle time, and does not hold the rest up.
start_server HANG_RAW=2
get hang --idle 60000; good hang && [ $took -lt 20 ] && ok "a stuck connection ($took s)" || bad "a stuck connection ($took s, $out)"
stop_server

# 5. All hang: a stop is seen at once, and else it fails after the idle time.
start_server HANG_RAW=all
get hall --abort-at 100
[ $rc != 0 ] && [ $took -lt 3 ] && echo "$out" | grep -q "error -7" && prefix hall \
  && ok "stop while the server is silent" || bad "stop while silent ($took s, $out)"
get hall
[ $rc != 0 ] && [ $took -lt 25 ] && echo "$out" | grep -q "error -[28]: " && prefix hall \
  && ok "a silent server ($took s)" || bad "a silent server ($took s, $out)"
stop_server

# 6. A server or proxy that allows fewer connections.
for n in 1 2; do
  start_server MAX_RAW=$n
  get "max$n"; good "max$n" && ok "only $n allowed" || bad "only $n allowed ($out)"
  stop_server
done

# 7. A server that ignores ranges: new, and with a part on disk.
start_server IGNORE_RANGE=1
get nr; good nr && ok "no ranges" || bad "no ranges ($out)"
mkdir "$T/nr2"; head -c 7000001 "$SRC" > "$T/nr2/f.bin"
get nr2; good nr2 && ok "no ranges, with a part on disk" || bad "no ranges, part ($out)"
stop_server

# 8. A few errors on the way, and an answer that is final.
start_server RAW_FAIL=2:503,404html,503
get err; good err && ok "errors on the way" || bad "errors on the way ($out)"
stop_server
start_server RAW_FAIL=0:404json,404json,404json,404json
get gone; [ $rc != 0 ] && [ ! -e "$T/gone/f.bin" ] && echo "$out" | grep -q "error -3: .*no such file" \
  && ok "the server's own 404" || bad "the server's own 404 ($out)"
stop_server

# 9. Damaged bytes on the wire: only those pieces are fetched again.
start_server CORRUPT_RANGES=3
get wire; [ $rc = 0 ] && cmp "$SRC" "$T/wire/f.bin" && echo "$out" | grep -q "repaired 3 pieces" \
  && ok "damaged bytes repaired" || bad "damaged bytes ($out)"
stop_server

# 10. The server goes away; what is on disk is good for a resume.
start_server CUT_EVERY=100000
timeout 60 $CLI $URL $TOKEN f.bin "$T/away" > "$T/away.log" 2>/dev/null & DL=$!
sleep 0.5; stop_server; wait $DL; rc=$?
prefix away && [ "$size" -gt 0 ] && [ "$size" -lt 60000001 ] && [ $rc != 0 ] && grep -q "error -8" "$T/away.log" \
  && ok "server gone at $size" || bad "server gone at $size ($(cat "$T/away.log"))"
start_server
get away; good away && ok "server back" || bad "server back ($out)"

# 11. The disk is full (a limit on the size of a file).
out=$(trap '' XFSZ; ulimit -f 20000; $CLI $URL $TOKEN f.bin "$T/full" 2>/dev/null)
echo "$out" | grep -q "error -6: write failed" && prefix full && ok "disk full" || bad "disk full ($out)"
stop_server

# 12. HTTPS, also with drops.
python3 -I tools/make_test_certs.py "$T/certs"
for e in X=1 CUT_EVERY=2000000; do
  start_server TLS_CERT="$T/certs/rsa.pem" TLS_KEY="$T/certs/rsa.key" $e
  URL=https://localhost:$PORT; get "tls$e" --ca "$T/certs/ca.pem"
  good "tls$e" && ok "https ($e)" || bad "https ($e: $out)"
  stop_server
done

echo "$PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
