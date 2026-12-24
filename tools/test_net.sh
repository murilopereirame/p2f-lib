#!/usr/bin/env bash
# End-to-end tests of host names, DNS and IPv6, against tools/mock_server.mjs
# and tools/mock_dns.mjs. Without IPv6 on this machine the IPv6 part is
# skipped; REQUIRE_IPV6=1 (set in CI) makes that a failure.
set -u
cd "$(dirname "$0")/.."
CLI=build/host/p2f-cli
T=$(mktemp -d)
TOKEN=p2f_testtoken
PORT=18775
DNSPORT=18853
DNS="127.0.0.1:$DNSPORT"
PASS=0; FAIL=0
ok()   { echo "PASS  $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL  $1"; FAIL=$((FAIL+1)); }

mkdir -p "$T/root"
head -c 700001 /dev/urandom > "$T/root/f.bin"
start_server() { env "$@" node tools/mock_server.mjs "$T/root" $PORT $TOKEN >/dev/null 2>&1 & SRV=$!; sleep 0.6; }
stop_server()  { kill $SRV 2>/dev/null; wait $SRV 2>/dev/null; }
start_dns()    { node tools/mock_dns.mjs $DNSPORT "$1" >/dev/null 2>&1 & DNSPID=$!; sleep 0.4; }
stop_dns()     { kill $DNSPID 2>/dev/null; wait $DNSPID 2>/dev/null; }
N=0
# get <url> [cli options]: download f.bin; the output and the time are kept.
get() {
  local url=$1 s; shift; N=$((N+1)); s=$(date +%s%N)
  out=$(timeout 30 $CLI "$url" $TOKEN f.bin "$T/out$N" "$@" 2>/dev/null)
  ms=$((($(date +%s%N) - s) / 1000000))
  cmp -s "$T/root/f.bin" "$T/out$N/f.bin"
}

# ---- Names and the built-in DNS client, over IPv4 --------------------------
start_dns 127.0.0.1
start_server
get http://myserver.test:$PORT --dns $DNS && ok "dns: A record" || bad "dns: A record ($out)"
get http://alias.test:$PORT --dns $DNS && ok "dns: CNAME chain" || bad "dns: CNAME chain ($out)"
get http://nope.test:$PORT --dns $DNS
echo "$out" | grep -q "NXDOMAIN" && ok "dns: NXDOMAIN reported" || bad "dns: NXDOMAIN ($out)"
get http://empty.test:$PORT --dns $DNS
echo "$out" | grep -q "no IP address" && ok "dns: no address reported" || bad "dns: no address ($out)"
get http://myserver.test:$PORT --dns 127.0.0.1:18999
echo "$out" | grep -q "no answer" && [ $ms -lt 15000 ] \
  && ok "dns: no answer after $ms ms" || bad "dns: timeout ($out)"
get http://localhost:$PORT && ok "system resolver (localhost)" || bad "system resolver ($out)"
get http://noaaaa.test:$PORT --dns $DNS && [ $ms -lt 2500 ] \
  && ok "dns: server ignores AAAA, $ms ms" || bad "dns: server ignores AAAA ($ms ms, $out)"
get http://nxaaaa.test:$PORT --dns $DNS && ok "dns: NXDOMAIN for AAAA only" || bad "dns: NXDOMAIN for AAAA only ($out)"
get http://dual.test:$PORT --dns $DNS && ok "IPv4 and IPv6 host, server on IPv4 only" || bad "dual host, IPv4 server ($out)"

# ---- Several addresses -----------------------------------------------------
get http://refused.test:$PORT --dns $DNS && [ $ms -lt 2000 ] \
  && ok "first address refuses: the next is used, $ms ms" || bad "refused ($ms ms, $out)"
# 127.0.0.3 has a full accept queue, so it drops new connections silently.
python3 -I - $PORT <<'PY' &
import socket, sys, time
a = ("127.0.0.3", int(sys.argv[1]))
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(a); s.listen(0)
held = []
for _ in range(4):
    c = socket.socket(); c.setblocking(False); c.connect_ex(a); held.append(c)
time.sleep(60)
PY
HOLE=$!; sleep 0.5
get http://127.0.0.3:$PORT
echo "$out" | grep -q "cannot connect" && [ $ms -ge 4000 ] && ok "a silent address times out ($ms ms)" \
  || bad "silent address: the test setup does not work ($ms ms, $out)"
get http://slow.test:$PORT --dns $DNS && [ $ms -lt 2500 ] \
  && ok "first address is silent: the next is used, $ms ms" || bad "silent ($ms ms, $out)"
kill $HOLE 2>/dev/null; wait $HOLE 2>/dev/null

# ---- URL forms ---------------------------------------------------------------
for u in "http://::1:$PORT" "http://2001:db8::1" "http://[::1" "http://[::1]x" "http://[::1]:0" "http://[nope]" "http://[127.0.0.1]" "http://[]" "http://[fe80::1%]"; do
  err=$($CLI "$u" $TOKEN f.bin "$T/bad" 2>&1)
  echo "$err" | grep -q "bad base url" && ok "rejected: $u" || bad "not rejected: $u ($err)"
done
stop_server; stop_dns

# ---- IPv6 --------------------------------------------------------------------
if ! python3 -I -c 'import socket; socket.socket(socket.AF_INET6).bind(("::1", 0))' 2>/dev/null; then
  if [ "${REQUIRE_IPV6:-0}" = 1 ]; then bad "this machine has no IPv6 (REQUIRE_IPV6=1)"
  else echo "SKIP  IPv6 tests: this machine has no IPv6"; fi
else
  start_dns 127.0.0.1
  start_server LISTEN=::1 HOST_LOG="$T/host.log"
  get "http://[::1]:$PORT" && ok "IPv6 address in the URL" || bad "IPv6 address in the URL ($out)"
  [ "$(sort -u "$T/host.log")" = "[::1]:$PORT" ] && ok "Host header has brackets" || bad "Host header ($(sort -u "$T/host.log"))"
  get http://v6.test:$PORT --dns $DNS && ok "dns: AAAA record" || bad "dns: AAAA record ($out)"
  get http://dual.test:$PORT --dns $DNS && [ $ms -lt 2000 ] \
    && ok "IPv4 and IPv6 host, server on IPv6 only, $ms ms" || bad "dual host, IPv6 server ($ms ms, $out)"
  : > "$T/host.log"
  get "http://[::1%251]:$PORT" && [ "$(sort -u "$T/host.log")" = "[::1]:$PORT" ] \
    && ok "zone number in the URL, not sent to the server" || bad "zone number ($out, $(sort -u "$T/host.log"))"
  stop_server; stop_dns
  start_dns ::1
  start_server
  get http://myserver.test:$PORT --dns "[::1]:$DNSPORT" && ok "dns: server with an IPv6 address" || bad "dns over IPv6 ($out)"
  stop_server; stop_dns
  # A link-local address of this machine, with its interface name.
  ll=$(python3 -I -c '
import ipaddress
for l in open("/proc/net/if_inet6"):
    ip, _, _, scope, flags, dev = l.split()
    if scope == "20" and flags == "80":
        print(ipaddress.ip_address(bytes.fromhex(ip)), dev); break')
  if [ -n "$ll" ]; then
    read -r lladdr lldev <<< "$ll"
    : > "$T/host.log"
    start_server LISTEN="$lladdr%$lldev" HOST_LOG="$T/host.log"
    get "http://[$lladdr%25$lldev]:$PORT" && [ "$(sort -u "$T/host.log")" = "[$lladdr]:$PORT" ] \
      && ok "link-local address with an interface name" || bad "link-local ($out, $(sort -u "$T/host.log"))"
    stop_server
  else
    echo "SKIP  link-local test: this machine has no such address"
  fi
  C="$T/certs"; python3 -I tools/make_test_certs.py "$C"
  start_server LISTEN=::1 TLS_CERT="$C/rsa.pem" TLS_KEY="$C/rsa.key"
  get "https://[::1]:$PORT" --ca "$C/ca.pem" && ok "https with an IPv6 address" || bad "https with an IPv6 address ($out)"
  stop_server
  start_server LISTEN=::1 TLS_CERT="$C/other.pem" TLS_KEY="$C/other.key"
  get "https://[::1]:$PORT" --ca "$C/ca.pem"
  echo "$out" | grep -q "not trusted" && ok "https: certificate for another host rejected" || bad "https wrong host ($out)"
  stop_server
fi

rm -rf "$T"
echo "$PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
