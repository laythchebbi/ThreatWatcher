#!/usr/bin/env bash
# Builds RFC 3161 test fixtures with a throwaway OpenSSL TSA (RSA and EC signers).
# Private keys live in a temp dir and are deleted; only public material is kept.
# Usage: app/scripts/make-tsa-fixture.sh   (writes app/tests/fixtures/tsa/)
set -euo pipefail

OUT="$(cd "$(dirname "$0")/.." && pwd)/tests/fixtures/tsa"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT"
cd "$WORK"

cat > ca.ext <<'EOF'
basicConstraints = critical, CA:true
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
EOF
cat > tsa.ext <<'EOF'
basicConstraints = critical, CA:false
keyUsage = critical, digitalSignature, nonRepudiation
extendedKeyUsage = critical, timeStamping
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
EOF
cat > tsa.cnf <<'EOF'
[ tsa ]
default_tsa = tsa_config
[ tsa_config ]
serial = ./serial
crypto_device = builtin
signer_digest = sha256
default_policy = 1.3.6.1.4.1.99999.1
digests = sha256, sha384, sha512
accuracy = secs:1
ordering = no
tsa_name = yes
ess_cert_id_alg = sha256
EOF
echo 01 > serial

openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 7300 \
  -subj "/O=Threat Watcher Test/CN=Test TSA Root" -extensions v3 \
  -config <(printf '[req]\ndistinguished_name=dn\n[dn]\n[v3]\n'; cat ca.ext) 2>/dev/null

make_signer() { # $1 = name, $2.. = genpkey args
  local name="$1"; shift
  openssl genpkey "$@" -out "$name.key" 2>/dev/null
  openssl req -new -key "$name.key" -out "$name.csr" -subj "/O=Threat Watcher Test/CN=Test TSA $name"
  openssl x509 -req -in "$name.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 7300 \
    -extfile tsa.ext -out "$name.pem" 2>/dev/null
}
make_signer rsa -algorithm RSA -pkeyopt rsa_keygen_bits:2048
make_signer ec -algorithm EC -pkeyopt ec_paramgen_curve:P-256

# The message is fixed so tests can recompute its hash.
printf 'manifest fixture\n' > data.txt
openssl ts -query -data data.txt -sha256 -cert -out request.tsq

for name in rsa ec; do
  openssl ts -reply -config tsa.cnf -queryfile request.tsq -inkey "$name.key" \
    -signer "$name.pem" -chain ca.pem -out "response-$name.tsr" 2>/dev/null
  openssl ts -verify -data data.txt -in "response-$name.tsr" -CAfile ca.pem >/dev/null
done

nonce=$(openssl ts -query -in request.tsq -text | awk '/Nonce:/ {print $2}')
cp data.txt request.tsq response-rsa.tsr response-ec.tsr ca.pem "$OUT/"
printf '{ "nonce": "%s" }\n' "$nonce" > "$OUT/meta.json"
echo "fixtures written to $OUT (nonce $nonce)"
