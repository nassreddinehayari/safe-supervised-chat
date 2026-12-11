#ifndef NET_H
#define NET_H

#include "crypto.h"

#define USER_LEN 16
#define NAME_LEN 64
#define MSG_MAX 200
#define FILE_MAX 1000
#define LINE_MAX_LEN 20000
#define PORT_DEFAULT 4433

typedef struct {
    int fd;
    int secure;
    Stream out;
    Stream in;
    char buf[2 * LINE_MAX_LEN + 16];
    int len;
} Conn;

int net_listen(int port);
int net_connect(const char *host, int port);

void conn_init(Conn *c, int fd);
void conn_secure(Conn *c, u64 secret, int is_client);
int conn_send(Conn *c, const char *line);
int conn_fill(Conn *c);
int conn_get(Conn *c, char *out, int cap);
int conn_wait(Conn *c, char *out, int cap);

char *take_word(char **s);
int name_valid(const char *s);
int filename_clean(const char *in, char *out, int cap);
void print_clean(const char *s);
int read_password(const char *prompt, char *buf, int cap);
u64 handshake_hash(u64 client_pub, u64 server_pub);
int key_load(const char *path, RsaKey *k);
int key_save(const char *path, const RsaKey *k, int with_private);

#endif
