/* net.h - Sockets, lecture de lignes, canal chiffre et petits outils. */
#ifndef NET_H
#define NET_H

#include <stddef.h>
#include "crypto.h"

#define USER_LEN 16            /* longueur maximale d'un nom d'utilisateur */
#define NAME_LEN 64            /* longueur maximale d'un nom de fichier */
#define MSG_MAX 200            /* taille maximale d'un message */
#define FILE_MAX 1000          /* taille maximale d'un fichier envoye (octets) */
#define LINE_CAP 70000         /* taille maximale d'une ligne de protocole */
#define PORT_DEFAULT 4433

/* Lecteur de lignes : une connexion lit des lignes finies par '\n'. */
typedef struct {
    int fd;
    char buf[2 * LINE_CAP + 16];
    size_t len;
} LineReader;

/* Canal chiffre : deux flux pseudo-aleatoires (un par sens) issus du secret Diffie-Hellman. */
typedef struct {
    int fd;
    Stream out;                /* chiffre ce qu'on envoie */
    Stream in;                 /* dechiffre ce qu'on recoit */
    LineReader reader;
} Chan;

int net_listen(int port);
int net_connect(const char *host, int port);
int send_all(int fd, const char *data, size_t n);

int lr_has_line(const LineReader *r);
int lr_read(LineReader *r, char *out, size_t cap);   /* 0 = ligne lue, -1 = fin ou erreur */

int plain_send(int fd, const char *line);                       /* avant le chiffrement */
int plain_recv(Chan *c, char *out, size_t cap);

void chan_start(Chan *c, int fd, u64 secret, int is_client);    /* demarre le chiffrement */
int chan_send(Chan *c, const char *plain);
int chan_recv(Chan *c, char *out, size_t cap);

/* Outils */
int name_valid(const char *s);                                  /* a-z 0-9 _ , 1 a 16 caracteres */
int filename_clean(const char *in, char *out, size_t cap);      /* nom de fichier sur */
void print_clean(const char *s);                                /* affiche sans caracteres speciaux */
int read_password(const char *prompt, char *buf, size_t cap);
u64 handshake_hash(u64 client_pub, u64 server_pub);             /* ce que le serveur signe */
int key_load(const char *path, RsaKey *k);                      /* fichier "n e [d]" ; 0 = ok */
int key_save(const char *path, const RsaKey *k, int with_private);


#endif
