#!/usr/bin/env bash
# A throwaway OpenLDAP for the directory tests (ADR-0152): TLS on 636 (ldaps) and StartTLS on
# 389, a service account, users alice and bob, groups Finance and Staff (groupOfNames) and wifi
# (posixGroup). Run inside debian:trixie with /out mounted; the CA lands in /out/ca.pem.
#   docker run -d --name gc-ldap -p 16360:636 -p 13890:389 -v "$PWD/out:/out" -v "$PWD/tools/ldap-dev:/s:ro" debian:trixie bash /s/slapd.sh
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
cat <<'D' | debconf-set-selections
slapd slapd/domain string corp.example
slapd shared/organization string Corp
slapd slapd/password1 password adminpw
slapd slapd/password2 password adminpw
D
apt-get update -qq >/dev/null
apt-get install -y -qq slapd ldap-utils openssl >/dev/null 2>&1
cd /etc/ldap
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -subj /CN=gencore-test-ca -days 2 2>/dev/null
openssl req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj /CN=localhost 2>/dev/null
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' > san.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.pem -days 2 -extfile san.ext 2>/dev/null
chown openldap:openldap server.key server.pem ca.pem
cp ca.pem /out/ca.pem
install -d -o openldap -g openldap /run/slapd # the ldapi socket's directory (no init system here)
slapd -h "ldap:/// ldapi:///" -u openldap -g openldap
sleep 1
ldapmodify -Q -Y EXTERNAL -H ldapi:/// <<'L'
dn: cn=config
changetype: modify
replace: olcTLSCACertificateFile
olcTLSCACertificateFile: /etc/ldap/ca.pem
-
replace: olcTLSCertificateFile
olcTLSCertificateFile: /etc/ldap/server.pem
-
replace: olcTLSCertificateKeyFile
olcTLSCertificateKeyFile: /etc/ldap/server.key
L
kill "$(cat /run/slapd/slapd.pid)"; sleep 1
slapd -h "ldap:/// ldaps:/// ldapi:///" -u openldap -g openldap
sleep 1
ldapadd -x -H ldapi:/// -D cn=admin,dc=corp,dc=example -w adminpw >/dev/null <<'L'
dn: ou=people,dc=corp,dc=example
objectClass: organizationalUnit
ou: people

dn: ou=groups,dc=corp,dc=example
objectClass: organizationalUnit
ou: groups

dn: cn=svc-fw,dc=corp,dc=example
objectClass: inetOrgPerson
cn: svc-fw
sn: service
uid: svc-fw
userPassword: svcpass

dn: uid=alice,ou=people,dc=corp,dc=example
objectClass: inetOrgPerson
cn: Alice
sn: A
uid: alice
mail: alice@corp.example
userPassword: alicepw

dn: uid=bob,ou=people,dc=corp,dc=example
objectClass: inetOrgPerson
cn: Bob
sn: B
uid: bob
userPassword: bobpw

dn: cn=Finance,ou=groups,dc=corp,dc=example
objectClass: groupOfNames
cn: Finance
member: uid=alice,ou=people,dc=corp,dc=example

dn: cn=Staff,ou=groups,dc=corp,dc=example
objectClass: groupOfNames
cn: Staff
member: uid=alice,ou=people,dc=corp,dc=example
member: uid=bob,ou=people,dc=corp,dc=example

dn: cn=wifi,ou=groups,dc=corp,dc=example
objectClass: posixGroup
cn: wifi
gidNumber: 5000
memberUid: bob
L
echo ready > /out/ready
sleep infinity
