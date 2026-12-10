/* keygen.c - Cree une paire de cles RSA : keys/<nom>.key (privee) et keys/<nom>.pub (publique).
 * Usage : ./keygen <nom>      (utiliser "server" pour la cle du serveur) */
#include <stdio.h>
#include <sys/stat.h>
#include "net.h"

int main(int argc, char **argv) {
    if (argc != 2 || !name_valid(argv[1])) {
        fprintf(stderr, "usage : %s <nom>   (lettres minuscules, chiffres, _ ; 16 max)\n", argv[0]);
        return 1;
    }
    mkdir("keys", 0700);
    char priv[64], pub[64];
    snprintf(priv, sizeof priv, "keys/%s.key", argv[1]);
    snprintf(pub, sizeof pub, "keys/%s.pub", argv[1]);

    RsaKey k;
    rsa_generate(&k);
    if (key_save(priv, &k, 1) != 0 || key_save(pub, &k, 0) != 0) {
        fprintf(stderr, "erreur : %s ou %s existe deja (ou ecriture impossible)\n", priv, pub);
        return 1;
    }
    printf("cles creees : %s (privee, a garder secrete) et %s (publique)\n", priv, pub);
    return 0;
}
