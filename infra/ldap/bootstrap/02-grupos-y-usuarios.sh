#!/usr/bin/env bash
# Crea los grupos y usuarios de prueba en OpenLDAP leyendo la contraseña de LDAP_DEFAULT_PASS
# (nunca guardes contraseñas reales en el repositorio).
set -euo pipefail

LDAP_URI="${LDAP_URI:-ldaps://ldap.lab.local}"
BASE_DN="${BASE_DN:-dc=dee-aed,dc=lab}"
BIND_DN="${BIND_DN:-cn=admin,${BASE_DN}}"
BIND_PASS="${LDAP_ADMIN_PASS:?Define LDAP_ADMIN_PASS en el entorno}"
USER_PASS="${LDAP_USER_PASS:?Define LDAP_USER_PASS para los usuarios de laboratorio}"

HASH=$(slappasswd -s "$USER_PASS")

ldapadd -x -H "$LDAP_URI" -D "$BIND_DN" -w "$BIND_PASS" <<EOF
dn: uid=fulano.consultas,ou=people,${BASE_DN}
objectClass: inetOrgPerson
cn: Fulano Consultas
sn: Consultas
uid: fulano.consultas
mail: fulano.consultas@dee-aed.lab
userPassword: ${HASH}

dn: uid=fulano.tarjetas,ou=people,${BASE_DN}
objectClass: inetOrgPerson
cn: Fulano Tarjetas
sn: Tarjetas
uid: fulano.tarjetas
mail: fulano.tarjetas@dee-aed.lab
userPassword: ${HASH}

dn: uid=fulano.calidad,ou=people,${BASE_DN}
objectClass: inetOrgPerson
cn: Fulano Calidad
sn: Calidad
uid: fulano.calidad
mail: fulano.calidad@dee-aed.lab
userPassword: ${HASH}

dn: uid=fulano.responsable,ou=people,${BASE_DN}
objectClass: inetOrgPerson
cn: Fulano Responsable
sn: Responsable
uid: fulano.responsable
mail: fulano.responsable@dee-aed.lab
userPassword: ${HASH}

dn: uid=mengano.responsable,ou=people,${BASE_DN}
objectClass: inetOrgPerson
cn: Mengano Responsable
sn: Responsable
uid: mengano.responsable
mail: mengano.responsable@dee-aed.lab
userPassword: ${HASH}

dn: uid=fulano.jefecalidad,ou=people,${BASE_DN}
objectClass: inetOrgPerson
cn: Fulano Jefe Calidad
sn: JefeCalidad
uid: fulano.jefecalidad
mail: fulano.jefecalidad@dee-aed.lab
userPassword: ${HASH}

dn: uid=fulano.admin,ou=people,${BASE_DN}
objectClass: inetOrgPerson
cn: Fulano Admin
sn: Admin
uid: fulano.admin
mail: fulano.admin@dee-aed.lab
userPassword: ${HASH}

dn: uid=don.nadie,ou=people,${BASE_DN}
objectClass: inetOrgPerson
cn: Don Nadie
sn: Nadie
uid: don.nadie
mail: don.nadie@dee-aed.lab
userPassword: ${HASH}

dn: cn=finanzas-consulta,ou=groups,${BASE_DN}
objectClass: groupOfNames
cn: finanzas-consulta
member: uid=fulano.consultas,ou=people,${BASE_DN}

dn: cn=finanzas-tarjetas,ou=groups,${BASE_DN}
objectClass: groupOfNames
cn: finanzas-tarjetas
member: uid=fulano.tarjetas,ou=people,${BASE_DN}

dn: cn=calidad-usuario,ou=groups,${BASE_DN}
objectClass: groupOfNames
cn: calidad-usuario
member: uid=fulano.calidad,ou=people,${BASE_DN}

dn: cn=calidad-responsable,ou=groups,${BASE_DN}
objectClass: groupOfNames
cn: calidad-responsable
member: uid=fulano.responsable,ou=people,${BASE_DN}
member: uid=mengano.responsable,ou=people,${BASE_DN}

dn: cn=calidad-ambito-produccion,ou=groups,${BASE_DN}
objectClass: groupOfNames
cn: calidad-ambito-produccion
member: uid=fulano.responsable,ou=people,${BASE_DN}

dn: cn=calidad-ambito-logistica,ou=groups,${BASE_DN}
objectClass: groupOfNames
cn: calidad-ambito-logistica
member: uid=mengano.responsable,ou=people,${BASE_DN}

dn: cn=calidad-resp-calidad,ou=groups,${BASE_DN}
objectClass: groupOfNames
cn: calidad-resp-calidad
member: uid=fulano.jefecalidad,ou=people,${BASE_DN}

dn: cn=calidad-admin-tecnico,ou=groups,${BASE_DN}
objectClass: groupOfNames
cn: calidad-admin-tecnico
member: uid=fulano.admin,ou=people,${BASE_DN}
EOF
