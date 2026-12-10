/* net.c - Reseau et petits outils (voir net.h). */
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <termios.h>
#include <unistd.h>
#include "net.h"

/* ---------- sockets ---------- */

int net_listen(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((unsigned short)port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0 || listen(fd, 8) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int net_connect(const char *host, int port) {
    struct addrinfo hints, *res;
    char portstr[16];
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(portstr, sizeof portstr, "%d", port);
    if (getaddrinfo(host, portstr, &hints, &res) != 0) return -1;
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd >= 0 && connect(fd, res->ai_addr, res->ai_addrlen) < 0) {
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

/* ---------- connexion et canal chiffre ---------- */

void conn_init(Conn *c, int fd) {
    memset(c, 0, sizeof *c);
    c->fd = fd;
}

/* Le client et le serveur utilisent deux flux differents (un par sens) :
 * un pirate ne peut pas rejouer un message du client comme s'il venait du serveur. */
void conn_secure(Conn *c, u64 secret, int is_client) {
    u64 client_to_server = secret ^ 0xC2C2C2C2C2C2C2C2ULL;
    u64 server_to_client = secret ^ 0x5252525252525252ULL;
    if (is_client) {
        stream_init(&c->out, client_to_server);
        stream_init(&c->in, server_to_client);
    } else {
        stream_init(&c->out, server_to_client);
        stream_init(&c->in, client_to_server);
    }
    c->secure = 1;
}

/* Envoie une ligne. Si le canal est chiffre : chaque octet est melange (XOR)
 * avec le flux, puis ecrit en hexadecimal. */
int conn_send(Conn *c, const char *line) {
    static char text[2 * LINE_MAX_LEN + 16];
    size_t n = strlen(line);
    if (n > LINE_MAX_LEN) return -1;
    if (!c->secure) {
        memcpy(text, line, n);
    } else {
        unsigned char coded[LINE_MAX_LEN];
        for (size_t i = 0; i < n; i++)
            coded[i] = (unsigned char)line[i] ^ stream_byte(&c->out);
        bytes_to_hex(coded, n, text);
        n *= 2;
    }
    text[n++] = '\n';
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = send(c->fd, text + sent, n - sent, MSG_NOSIGNAL);
        if (w <= 0) return -1;
        sent += (size_t)w;
    }
    return 0;
}

/* Lit ce qui est arrive sur le reseau et le range dans buf. */
int conn_fill(Conn *c) {
    if (c->len >= (int)sizeof c->buf) return -1;          /* ligne trop longue */
    ssize_t got = recv(c->fd, c->buf + c->len, sizeof c->buf - (size_t)c->len, 0);
    if (got <= 0) return -1;                              /* l'autre a ferme */
    c->len += (int)got;
    return 0;
}

/* Si buf contient une ligne complete, la retire de buf, la dechiffre et la copie dans out. */
int conn_get(Conn *c, char *out, int cap) {
    char *end = memchr(c->buf, '\n', (size_t)c->len);
    if (!end) return 0;
    int n = (int)(end - c->buf);
    int ok = 0;
    *end = '\0';
    if (!c->secure) {
        if (n < cap) { memcpy(out, c->buf, (size_t)n + 1); ok = 1; }
    } else {
        long m = hex_to_bytes(c->buf, (unsigned char *)out, (size_t)cap - 1);
        if (m >= 0) {
            for (long i = 0; i < m; i++)
                out[i] = (char)((unsigned char)out[i] ^ stream_byte(&c->in));
            out[m] = '\0';
            ok = 1;
        }
    }
    memmove(c->buf, end + 1, (size_t)(c->len - n - 1));    /* on enleve la ligne du tampon */
    c->len -= n + 1;
    return ok ? 1 : -1;
}

/* Attend (en bloquant) qu'une ligne arrive. */
int conn_wait(Conn *c, char *out, int cap) {
    for (;;) {
        int r = conn_get(c, out, cap);
        if (r == 1) return 0;
        if (r < 0) return -1;
        if (conn_fill(c) < 0) return -1;
    }
}

/* ---------- petits outils ---------- */

/* Prend le premier mot de *s (le termine par '\0') et avance *s apres lui.
 * Ce qui reste dans *s est le reste de la phrase. NULL s'il n'y a plus de mot. */
char *take_word(char **s) {
    char *start = *s;
    while (*start == ' ') start++;
    if (*start == '\0') { *s = start; return NULL; }
    char *end = start;
    while (*end != '\0' && *end != ' ') end++;
    if (*end != '\0') { *end = '\0'; end++; }
    *s = end;
    return start;
}

int name_valid(const char *s) {
    int n = (int)strlen(s);
    if (n == 0 || n > USER_LEN) return 0;
    for (int i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return 0;
    }
    return 1;
}

/* Garde le nom de fichier sans dossier, remplace les caracteres bizarres par '_'. */
int filename_clean(const char *in, char *out, int cap) {
    const char *base = in;
    for (const char *p = in; *p; p++)
        if (*p == '/' || *p == '\\') base = p + 1;
    int n = 0;
    for (; *base && n < NAME_LEN && n + 1 < cap; base++) {
        char c = *base;
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                 || c == '.' || c == '-' || c == '_';
        out[n++] = ok ? c : '_';
    }
    int start = 0;
    while (start < n && out[start] == '.') start++;        /* pas de ".." ni de fichier cache */
    if (start > 0) memmove(out, out + start, (size_t)(n - start));
    n -= start;
    if (n == 0) return -1;
    out[n] = '\0';
    return 0;
}

void print_clean(const char *s) {
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        putchar((c >= 0x20 && c != 0x7f) || c == '\t' ? c : '?');
    }
}

/* Lit un mot de passe sans l'afficher. La variable SSC_PASSWORD sert aux tests automatiques. */
int read_password(const char *prompt, char *buf, int cap) {
    const char *env = getenv("SSC_PASSWORD");
    if (env) {
        if ((int)strlen(env) >= cap) return -1;
        strcpy(buf, env);
        return 0;
    }
    FILE *tty = fopen("/dev/tty", "r+");
    FILE *in = tty ? tty : stdin;
    struct termios old, quiet;
    int muted = 0;
    if (tty) {
        fputs(prompt, tty);
        fflush(tty);
        if (tcgetattr(fileno(tty), &old) == 0) {
            quiet = old;
            quiet.c_lflag &= (tcflag_t)~ECHO;               /* rien ne s'affiche */
            tcsetattr(fileno(tty), TCSAFLUSH, &quiet);
            muted = 1;
        }
    }
    char *r = fgets(buf, cap, in);
    if (muted) {
        tcsetattr(fileno(tty), TCSAFLUSH, &old);
        fputc('\n', tty);
    }
    if (tty) fclose(tty);
    if (!r) return -1;
    buf[strcspn(buf, "\r\n")] = '\0';
    return buf[0] ? 0 : -1;
}

u64 handshake_hash(u64 client_pub, u64 server_pub) {
    char buf[64];
    snprintf(buf, sizeof buf, "%llu:%llu", client_pub, server_pub);
    return hash64(buf);
}

int key_load(const char *path, RsaKey *k) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    k->d = 0;
    int got = fscanf(f, "%llu %llu %llu", &k->n, &k->e, &k->d);
    fclose(f);
    return got >= 2 ? 0 : -1;
}

int key_save(const char *path, const RsaKey *k, int with_private) {
    /* la cle privee est creee en mode 0600 : lisible par son proprietaire seulement */
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, with_private ? 0600 : 0644);
    if (fd < 0) return -1;
    FILE *f = fdopen(fd, "w");
    if (!f) { close(fd); return -1; }
    if (with_private) fprintf(f, "%llu %llu %llu\n", k->n, k->e, k->d);
    else fprintf(f, "%llu %llu\n", k->n, k->e);
    return fclose(f) == 0 ? 0 : -1;
}
