#!/usr/bin/env bash
# Crea las cuentas y grupos de ejemplo en OpenLDAP.
# Las contraseñas se reciben en LDAP_ADMIN_PASS y LDAP_USER_PASS, nunca desde este archivo.
# Los grupos se guardan en LDAP; Keycloak mapea los de finanzas a roles de banca y WordPress asigna perfiles de calidad.
set -euo pipefail

# Estos valores pueden cambiarse al ejecutar el script sin editarlo.
LDAP_URI="${LDAP_URI:-ldaps://ldap.lab.local}"
BASE_DN="${BASE_DN:-dc=dee-aed,dc=lab}"
BIND_DN="${BIND_DN:-cn=admin,${BASE_DN}}"
BIND_PASS="${LDAP_ADMIN_PASS:?Define LDAP_ADMIN_PASS en el entorno}"
USER_PASS="${LDAP_USER_PASS:?Define LDAP_USER_PASS para los usuarios de laboratorio}"

# OpenLDAP guarda una versión cifrada de la contraseña, no el texto original.
HASH=$(slappasswd -s "$USER_PASS")

# ldapadd crea todas las entradas siguientes usando la conexión cifrada a LDAP.
# Cada entrada dn identifica un usuario o grupo; member relaciona usuarios con grupos.
ldapadd -x -H "$LDAP_URI" -D "$BIND_DN" -w "$BIND_PASS" <<EOF
# Cuentas de prueba: la contraseña cifrada se asigna igual para el laboratorio.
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

# Grupos financieros; Keycloak los traducirá a roles propios del cliente banca.
dn: cn=finanzas-consulta,ou=groups,${BASE_DN}
objectClass: groupOfNames
cn: finanzas-consulta
member: uid=fulano.consultas,ou=people,${BASE_DN}

dn: cn=finanzas-tarjetas,ou=groups,${BASE_DN}
objectClass: groupOfNames
cn: finanzas-tarjetas
member: uid=fulano.tarjetas,ou=people,${BASE_DN}

# Grupos de calidad; el grupo de ámbito se usa como referencia al configurar WordPress.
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
