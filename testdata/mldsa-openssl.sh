#!/bin/sh
# Generates the ML-DSA PKCS#12 test fixtures with OpenSSL 3.5 or later.
#
# Usage: sh mldsa-openssl.sh OUTDIR
#
# All keystores use the password "password" unless noted otherwise.
#
#   mldsa{44,65,87}.p12      default OpenSSL settings (PBES2 AES-256-CBC,
#                            PBKDF2-HMAC-SHA256, SHA-256 MAC); the private
#                            key is in OpenSSL's default seed+expanded format
#   mldsa44-emptypass.p12    as above, with an empty password
#   mldsa44-chain.p12        leaf signed by an ML-DSA-44 CA, CA included
#   mldsa44-unencrypted.p12  no encryption and no MAC (-keypbe NONE
#                            -certpbe NONE -nomac), empty password
#   mldsa44-pbmac1.p12       PBMAC1 MAC (-pbmac1_pbkdf2)
#   mldsa44-seedonly.p12     private key in the seed-only format
#   mldsa44-privonly.p12     private key in the expanded-only format, which
#                            has no seed and cannot be loaded by Go
#   mldsa44.key.der          the mldsa44 private key, unencrypted PKCS#8 DER
set -eu

out=$1
mkdir -p "$out"
cd "$out"

openssl version
if ! openssl genpkey -algorithm ML-DSA-44 >/dev/null 2>&1; then
	echo "this OpenSSL does not support ML-DSA; OpenSSL 3.5 or later is required" >&2
	exit 1
fi

# Writes an OpenSSL config that selects the ML-DSA private key output format.
format_conf() {
	cat > "$1.cnf" <<EOF
openssl_conf = init
[init]
providers = providers
[providers]
default = default_provider
[default_provider]
activate = 1
ml-dsa.output_formats = $1
EOF
}
format_conf seed-only
format_conf priv-only

for n in 44 65 87; do
	openssl genpkey -algorithm ML-DSA-$n -out mldsa$n.key.pem
	openssl req -x509 -key mldsa$n.key.pem -out mldsa$n.crt.pem -days 36500 \
		-subj "/CN=mldsa$n test" -addext "subjectAltName=DNS:localhost"
	openssl pkcs12 -export -inkey mldsa$n.key.pem -in mldsa$n.crt.pem \
		-out mldsa$n.p12 -passout pass:password
done

openssl pkcs8 -topk8 -nocrypt -in mldsa44.key.pem -outform DER -out mldsa44.key.der

openssl pkcs12 -export -inkey mldsa44.key.pem -in mldsa44.crt.pem \
	-out mldsa44-emptypass.p12 -passout pass:

openssl genpkey -algorithm ML-DSA-44 -out ca.key.pem
openssl req -x509 -key ca.key.pem -out ca.crt.pem -days 36500 \
	-subj "/CN=mldsa44 test CA" -addext "basicConstraints=critical,CA:TRUE"
openssl genpkey -algorithm ML-DSA-44 -out leaf.key.pem
openssl req -x509 -key leaf.key.pem -CA ca.crt.pem -CAkey ca.key.pem \
	-out leaf.crt.pem -days 36500 -subj "/CN=mldsa44 test leaf" \
	-addext "subjectAltName=DNS:localhost"
openssl pkcs12 -export -inkey leaf.key.pem -in leaf.crt.pem -certfile ca.crt.pem \
	-out mldsa44-chain.p12 -passout pass:password

openssl pkcs12 -export -inkey mldsa44.key.pem -in mldsa44.crt.pem \
	-out mldsa44-unencrypted.p12 -keypbe NONE -certpbe NONE -nomac -passout pass:

openssl pkcs12 -export -inkey mldsa44.key.pem -in mldsa44.crt.pem \
	-out mldsa44-pbmac1.p12 -pbmac1_pbkdf2 -passout pass:password

OPENSSL_CONF=seed-only.cnf openssl pkcs12 -export -inkey mldsa44.key.pem \
	-in mldsa44.crt.pem -out mldsa44-seedonly.p12 -passout pass:password

OPENSSL_CONF=priv-only.cnf openssl pkcs12 -export -inkey mldsa44.key.pem \
	-in mldsa44.crt.pem -out mldsa44-privonly.p12 -passout pass:password

rm -f ./*.cnf ./*.pem
