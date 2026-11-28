#!/bin/sh
# Creates a private CA and a CA-signed TLS certificate for the Trino coordinator, once.
# Clients trust the CA (secrets/trino/trino.pem); the server presents the CA-signed leaf.
# Runs inside the trino image, which ships keytool. Replace with your organisation's PKI.
set -e
KT=$(command -v keytool || echo "${JAVA_HOME:-}/bin/keytool")
[ -x "$KT" ] || { echo "keytool not found" >&2; exit 1; }
P="$TRINO_KEYSTORE_PASSWORD"
if [ ! -f /out/keystore.p12 ]; then
  cd /tmp
  # 1. private CA
  "$KT" -genkeypair -alias ca -keyalg RSA -keysize 3072 -validity 730 -storetype PKCS12 \
    -keystore ca.p12 -storepass "$P" -dname "CN=aiqf-local-ca" -ext bc:c=ca:true -ext ku:c=keyCertSign,cRLSign
  "$KT" -exportcert -rfc -alias ca -keystore ca.p12 -storepass "$P" -file ca.pem
  # 2. server key + CSR, signed by the CA with SAN and serverAuth
  "$KT" -genkeypair -alias trino -keyalg RSA -keysize 3072 -validity 365 -storetype PKCS12 \
    -keystore server.p12 -storepass "$P" -dname "CN=trino"
  "$KT" -certreq -alias trino -keystore server.p12 -storepass "$P" -file trino.csr
  "$KT" -gencert -alias ca -keystore ca.p12 -storepass "$P" -infile trino.csr -outfile trino.crt -rfc -validity 365 \
    -ext "SAN=dns:trino,dns:localhost,ip:127.0.0.1" -ext ku:c=digitalSignature,keyEncipherment -ext eku=serverAuth
  # 3. install the chain in the server keystore
  "$KT" -importcert -noprompt -alias ca -file ca.pem -keystore server.p12 -storepass "$P"
  "$KT" -importcert -noprompt -alias trino -file trino.crt -keystore server.p12 -storepass "$P"
  cp server.p12 /out/keystore.p12
  cp ca.pem /out/trino.pem
  rm -f ca.p12 server.p12 trino.csr trino.crt ca.pem   # the CA key is not kept: re-run to rotate
fi
chmod 644 /out/trino.pem                       # public CA certificate
chown "0:${AIQF_GID:?AIQF_GID not set}" /out/keystore.p12 && chmod 640 /out/keystore.p12   # private key: operator group only
