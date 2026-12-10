# Safe Supervised Chat

Messagerie supervisée en C (projet de langage C, ESGI). Tout passe par un serveur ;
un administrateur peut relire tous les messages et doit valider chaque fichier avant
qu'il arrive à son destinataire.

> **Avertissement important : cryptographie pédagogique.**
> Pour rester simple et lisible, le Diffie-Hellman, le RSA, le hachage et le chiffrement
> du canal sont programmés « à la main » sur des entiers de 64 bits, sans bibliothèque.
> Les **mécanismes** (échange de clés, signature contre l'homme au milieu, chiffrement
> pour l'administrateur, hachage du mot de passe) sont ceux du sujet, mais les clés de
> 64 bits se cassent en quelques secondes : **ce n'est pas sûr en vrai**. Un vrai produit
> utiliserait OpenSSL/libsodium avec des clés de 2048 bits ou plus. C'est une preuve de concept.

## Compiler et tester

```
make          # produit ./server ./client ./keygen
make test     # test automatique complet (affiche "Tests OK")
make clean
```

Prérequis : gcc, make, Linux (testé sous Ubuntu). Aucune bibliothèque externe.

## Utilisation

```
./keygen server                       # clé RSA du serveur
./keygen admin ; ./keygen alice ; ./keygen bob
./server adduser admin admin          # demande un mot de passe (6 caractères minimum)
./server adduser alice
./server adduser bob
./server                              # lance le serveur (port 4433 par défaut)
```

Dans un autre terminal pour chaque utilisateur :

```
./client alice                        # demande le mot de passe, se connecte à 127.0.0.1
```

Les clients lisent `keys/<nom>.key` (leur clé privée) et `keys/server.pub` (clé publique du
serveur, à distribuer à l'avance : c'est elle qui permet de reconnaître le vrai serveur).
La clé privée du serveur (`keys/server.key`) ne doit jamais quitter le serveur.

Commandes du client : `/msg <user> <texte>`, `/send <user> <fichier>` (1000 octets max),
`/who`, `/help`, `/quit`.
Commandes de l'administrateur : `/log` (relire les messages), `/files` (fichiers en attente),
`/view <id>`, `/ok <id>` (valider), `/no <id>` (refuser).

## Comment ça répond au sujet

| Exigence du sujet | Réalisation |
|---|---|
| Tout transite par le serveur | Les clients ne se connectent qu'au serveur (`server.c`) |
| Canal sécurisé (Diffie-Hellman) | Chaque connexion fait un échange DH puis chiffre chaque ligne avec un flux dérivé du secret commun (`crypto.c`, `net.c`) |
| Résiste à l'homme au milieu | Le serveur **signe en RSA** les deux valeurs DH ; le client vérifie la signature avec `keys/server.pub` et coupe sinon |
| Mot de passe jamais en clair | Le client envoie un hachage salé (nom d'utilisateur, 2000 itérations) dans le canal chiffré ; le serveur ne stocke que ce hachage (`data/users.txt`) |
| Le serveur connaît les clés publiques | `data/users.txt` ; commande `KEY <user>` renvoyée dans le canal chiffré |
| Messages lisibles par l'admin, jamais en clair sur le serveur | Chaque message est chiffré RSA avec la clé publique de l'admin avant d'être écrit dans `data/log.txt` ; l'admin le déchiffre avec sa clé privée (`/log`) |
| Fichiers validés par l'admin | Stockés chiffrés pour l'admin dans `data/files.txt` ; l'admin lit (`/view`), puis `/ok` : son client déchiffre, rechiffre avec la clé publique du destinataire, le serveur transmet |
| Le destinataire lit avec sa clé privée | Le client de B déchiffre avec `keys/<nom>.key` et enregistre dans `recus/` |

## Organisation du code

```
include/crypto.h  src/crypto.c   DH, RSA, hachage, chiffrement de flux, hexadécimal
include/net.h     src/net.c      sockets, lecture d'une ligne, canal chiffré, petits outils
src/server.c                     serveur : une boucle poll() qui surveille tous les clients
src/client.c                     client interactif (poll sur le clavier et le réseau)
src/keygen.c                     génération des clés RSA
tests/run.sh                     scénario complet automatique
```

Le serveur est un seul programme sans thread : une boucle surveille le port et tous les
clients avec `poll()`. Chaque client est dans un état (0 : échange de clés, 1 : mot de passe,
2 : connecté) et chaque ligne reçue est traitée selon cet état.

Protocole : texte, une ligne par commande. Après l'échange de clés, chaque ligne est
chiffrée puis envoyée en hexadécimal. Le client envoie `MSG`, `FILE`, `KEY`, `WHO`, `LOG`,
`FILES`, `GET`, `VALID`, `REJECT`, `QUIT` ; le serveur répond `OK ...` / `ERR ...` et pousse
`MSG`, `FILEDELIV`, `INFO`.

## Limites connues (honnêtes)

- Clés de 64 bits, hachage FNV et chiffrement XOR : démonstration, pas de la vraie sécurité.
- Le canal n'a pas de code d'authentification de message (un attaquant actif pourrait modifier des bits).
- Le destinataire d'un message doit être en ligne ; un fichier ne peut être validé que si le
  destinataire est en ligne (sinon `/ok` échoue et le fichier reste en attente).
- Pas d'historique pour les utilisateurs ; seul l'admin garde la trace des messages.
- Le serveur accepte 20 clients au plus et ne ralentit pas les essais de mot de passe (3 essais par connexion).
- Variable `SSC_PASSWORD` : réservée aux tests automatiques (permet de ne pas taper le mot de passe).

## Équipe

- **Yacine (partie A)** : cryptographie, `crypto.c`, `crypto.h`, `keygen.c`
  (Diffie-Hellman, RSA, signature, hachage du mot de passe, génération des clés).
- **Nassreddine (partie B)** : serveur, `server.c`
  (boucle poll, connexion et mot de passe, journal chiffré pour l'admin, fichiers en attente, validation).
- **Yanis (partie C)** : client, réseau et projet, `client.c`, `net.c`, `Makefile`, `tests/run.sh`, git
  (interface, canal chiffré, vérification de la signature du serveur, tests automatiques).

Planification : voir la feuille de route rendue au professeur.

## Transparence

Ce projet a été réalisé avec l'aide d'un assistant IA (Claude, Anthropic). Chaque membre du
groupe doit savoir expliquer le code qu'il présente.
