/* net.h - Reseau : sockets, lecture d'une ligne, canal chiffre, petits outils. */
#ifndef NET_H
#define NET_H

#include "crypto.h"

#define USER_LEN 16            /* taille max d'un nom d'utilisateur */
#define NAME_LEN 64            /* taille max d'un nom de fichier */
#define MSG_MAX 200            /* taille max d'un message */
#define FILE_MAX 1000          /* taille max d'un fichier envoye (octets) */
#define LINE_MAX_LEN 20000     /* taille max d'une ligne du protocole */
#define PORT_DEFAULT 4433

/* Une connexion : le numero de socket, les cles du chiffrement et un tampon
 * dans lequel on range ce qui a ete recu mais pas encore lu. */
typedef struct {
    int fd;
    int secure;                         /* 0 = pas encore chiffre, 1 = chiffre */
    Stream out;                         /* flux qui chiffre ce qu'on envoie */
    Stream in;                          /* flux qui dechiffre ce qu'on recoit */
    char buf[2 * LINE_MAX_LEN + 16];    /* octets recus, pas encore traites */
    int len;                            /* nombre d'octets dans buf */
} Conn;

int net_listen(int port);               /* serveur : ouvre le port, -1 si erreur */
int net_connect(const char *host, int port);   /* client : se connecte, -1 si erreur */

void conn_init(Conn *c, int fd);
void conn_secure(Conn *c, u64 secret, int is_client);   /* active le chiffrement */
int conn_send(Conn *c, const char *line);               /* envoie une ligne : 0 = ok */
int conn_fill(Conn *c);                                 /* lit ce qui arrive : -1 = fini/erreur */
int conn_get(Conn *c, char *out, int cap);              /* 1 = ligne lue, 0 = pas encore, -1 = erreur */
int conn_wait(Conn *c, char *out, int cap);             /* attend une ligne : 0 = ok, -1 = erreur */

/* Petits outils */
char *take_word(char **s);                              /* prend le prochain mot d'une phrase */
int name_valid(const char *s);                          /* a-z 0-9 _ , 1 a 16 caracteres */
int filename_clean(const char *in, char *out, int cap); /* rend un nom de fichier sans danger */
void print_clean(const char *s);                        /* affiche sans caracteres de controle */
int read_password(const char *prompt, char *buf, int cap);
u64 handshake_hash(u64 client_pub, u64 server_pub);     /* ce que le serveur signe */
int key_load(const char *path, RsaKey *k);              /* lit "n e [d]" ; 0 = ok */
int key_save(const char *path, const RsaKey *k, int with_private);

#endif
