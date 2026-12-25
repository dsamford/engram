#!/usr/bin/env bash
# starts-on-an-old-processor.sh SERVER [CPU]
#
# Whether a built engram-server runs on an old x86-64 processor: started on an
# emulated one, by default Intel's Core 2 of 2006, which has neither AVX nor
# BMI; `Opteron_G1` has not even SSSE3, and is where x86-64 began. The
# processor must be asked, and not the build's settings: 0.3.0's C code was
# compiled for a newer one by a compiler's own default, which no setting of
# this repository names.
#
# It has to START, with a store it seals, and to answer a TLS HANDSHAKE: the
# start asks the processor what it can do, and the handshake runs the elliptic
# curves, whose C code is the most of what was compiled wrongly.
#
# It also refuses a binary that needs a newer glibc than 2.34.
set -euo pipefail
server=$1
cpu=${2:-Conroe}
address=127.0.0.1:17687
dir=$(mktemp -d)
pid=
# A stopped server closes its store before it ends. The next run wants its
# address, so this one is not over until the server is.
end() {
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 60); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 1
    done
    kill -9 "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf "$dir"
}
trap end EXIT
fail() {
  echo "FAILED: $1"
  [ ! -s "$dir/log" ] || tail -n 25 "$dir/log"
  exit 1
}

needs=$(objdump -T "$server" | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tail -n 1)
[ "$(printf '%s\n' "$needs" GLIBC_2.34 | sort -V | tail -n 1)" = GLIBC_2.34 ] || fail "it needs $needs, and 2.34 is the most"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=localhost \
  -addext subjectAltName=IP:127.0.0.1 -keyout "$dir/key.pem" -out "$dir/cert.pem" 2>/dev/null
chmod 600 "$dir/key.pem"
cat > "$dir/engram.toml" <<TOML
[tls]
certificate = "$dir/cert.pem"
private_key = "file:$dir/key.pem"
[auth]
mode = "off"
TOML

qemu-x86_64 -cpu "$cpu" "$server" "$address" --data-dir "$dir/data" --config "$dir/engram.toml" > "$dir/log" 2>&1 &
pid=$!
for _ in $(seq 1 180); do
  grep -q 'listening on' "$dir/log" && break
  if ! kill -0 "$pid" 2>/dev/null; then
    code=0
    wait "$pid" || code=$?
    pid=
    fail "the server ended with $code at its start on $cpu"
  fi
  sleep 1
done
grep -q 'listening on' "$dir/log" || fail "the server did not listen within three minutes on $cpu"

said=$(timeout 60 openssl s_client -connect "$address" -CAfile "$dir/cert.pem" -verify_return_error < /dev/null 2>&1) \
  || fail "no TLS handshake on $cpu: $said"
grep -q 'Verify return code: 0' <<< "$said" || fail "a TLS handshake that did not verify on $cpu: $said"
kill -0 "$pid" 2>/dev/null || fail "the server ended after the handshake on $cpu"
echo "it starts, seals its store and answers a TLS handshake on $cpu; it needs $needs"
