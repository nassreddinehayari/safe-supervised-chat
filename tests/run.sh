#!/bin/sh
# Tests automatiques du chat supervise. Lancer avec : make test
cd "$(dirname "$0")/.." || exit 1
ROOT=$(pwd)
W=tests/work
PORT=45123
rm -rf $W
mkdir -p $W
cd $W || exit 1
S=$ROOT/server; C=$ROOT/client; K=$ROOT/keygen
FAIL=0

ok()   { echo "  ok   : $1"; }
fail() { echo "  ECHEC: $1"; FAIL=1; }
check() { # description, commande de test
    if eval "$2"; then ok "$1"; else fail "$1"; fi
}

echo "== preparation =="
for u in server admin alice bob; do $K $u >/dev/null || exit 1; done
SSC_PASSWORD=mdpadmin1 $S adduser admin admin >/dev/null
SSC_PASSWORD=mdpalice1 $S adduser alice >/dev/null
SSC_PASSWORD=mdpbob111 $S adduser bob >/dev/null
$S $PORT 2>server.log &
SERVER_PID=$!
trap 'kill $SERVER_PID 2>/dev/null' EXIT
sleep 1

# client <utilisateur> <mot de passe> <duree d'attente apres les commandes> : commandes sur l'entree standard
client() { (cat; sleep "$3") | SSC_PASSWORD=$2 $C "$1" 127.0.0.1 $PORT; }

echo "== messages =="
client bob mdpbob111 5 </dev/null >bob.out 2>&1 &
sleep 1
echo '/msg bob bonjour bob phrase-secrete-42' | client alice mdpalice1 1 >alice.out 2>&1
sleep 1
check "alice est authentifiee et connectee" "grep -q 'Connecte en tant que alice' alice.out"
check "le serveur est authentifie par signature RSA" "grep -q 'Serveur authentifie' alice.out"
check "bob recoit le message de alice" "grep -q '\[alice\] bonjour bob phrase-secrete-42' bob.out"

echo "== supervision =="
echo '/log' | client admin mdpadmin1 1 >admin.out 2>&1
check "l'admin relit le message avec sa cle privee" "grep -q 'alice -> bob : bonjour bob phrase-secrete-42' admin.out"
check "le message n'est jamais en clair dans data/" "! grep -rq 'phrase-secrete-42' data"
check "le mot de passe n'est jamais en clair dans data/" "! grep -rq 'mdpalice1' data"
check "un utilisateur normal n'a pas acces au journal" "echo '/log' | client alice mdpalice1 1 2>&1 | grep -q 'inconnue'"

echo "== authentification =="
echo '/who' | client alice mauvaismdp 1 >bad.out 2>&1
check "un mauvais mot de passe est refuse" "grep -q 'refusee' bad.out && ! grep -q 'Connecte' bad.out"

echo "== homme au milieu =="
mkdir -p mitm/keys
cp keys/alice.key mitm/keys/
( cd mitm && $K server >/dev/null )          # faux serveur : mauvaise cle publique
echo '/who' | ( cd mitm && SSC_PASSWORD=mdpalice1 $C alice 127.0.0.1 $PORT ) >mitm.out 2>&1
check "un serveur avec une autre cle est refuse" "grep -q 'ALERTE' mitm.out && ! grep -q 'Connecte' mitm.out"

echo "== fichiers =="
printf 'contenu-confidentiel-777\n' >fichier.txt
printf 'autre-fichier-refuse\n' >refus.txt
rm -rf recus
client bob mdpbob111 8 </dev/null >bob2.out 2>&1 &
sleep 1
printf '/send bob fichier.txt\n/send bob refus.txt\n' | client alice mdpalice1 1 >alice2.out 2>&1
check "le fichier est mis en attente" "grep -q 'en attente de validation' alice2.out"
check "le fichier en attente n'est pas en clair" "! grep -rq 'contenu-confidentiel-777' data"
check "bob ne recoit rien avant validation" "[ ! -e recus/alice_fichier.txt ]"
echo '/files' | client admin mdpadmin1 1 >files.out 2>&1
ID1=$(grep 'fichier.txt' files.out | sed 's/^#\([0-9]*\) .*/\1/')
ID2=$(grep 'refus.txt' files.out | sed 's/^#\([0-9]*\) .*/\1/')
check "l'admin voit les 2 fichiers en attente" "[ -n '$ID1' ] && [ -n '$ID2' ]"
printf '/view %s\n/ok %s\n/no %s\n' "$ID1" "$ID1" "$ID2" | client admin mdpadmin1 1 >valid.out 2>&1
check "l'admin lit le fichier en attente" "grep -q 'contenu-confidentiel-777' valid.out"
sleep 1
check "bob recoit le fichier valide" "cmp -s fichier.txt recus/alice_fichier.txt"
check "le fichier refuse n'arrive pas" "[ ! -e recus/alice_refus.txt ]"
check "rien ne reste en attente" "[ -z \"\$(ls data/pending)\" ]"

echo "== arret du serveur =="
kill $SERVER_PID; wait $SERVER_PID 2>/dev/null
check "le serveur s'arrete proprement" "grep -q 'arrete' server.log"
trap - EXIT

echo
if [ $FAIL -eq 0 ]; then echo "Tests OK"; else echo "Tests EN ECHEC"; fi
exit $FAIL
