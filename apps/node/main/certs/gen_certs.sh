#!/bin/sh
# Generates a tiny test PKI: one CA, one server cert, one client cert (ECDSA P-256).
# Run once from apps/node/main/certs/:  sh gen_certs.sh
set -e
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 3650 -subj "/CN=LWHS Test CA" -out ca.crt

for who in server client; do
  openssl ecparam -name prime256v1 -genkey -noout -out $who.key.tmp
  openssl pkcs8 -topk8 -nocrypt -in $who.key.tmp -out $who.key   # PKCS#8 PEM, mbedTLS reads it
  rm $who.key.tmp
  openssl req -new -key $who.key -sha256 -subj "/CN=lwhs-$who" -out $who.csr
  printf "subjectAltName=DNS:lwhs-$who\nbasicConstraints=CA:FALSE\n" > $who.ext
  openssl x509 -req -in $who.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
          -sha256 -days 3650 -extfile $who.ext -out $who.crt
  rm $who.csr $who.ext
done
rm -f ca.srl
ls -l *.crt *.key
