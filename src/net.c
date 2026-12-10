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

int send_all(int fd, const char *data, size_t n) {
    while (n > 0) {
        ssize_t w = send(fd, data, n, MSG_NOSIGNAL);
        if (w <= 0) return -1;
        data += w;
        n -= (size_t)w;
    }
    return 0;
}

int lr_has_line(const LineReader *r) {
    return memchr(r->buf, '\n', r->len) != NULL;
}

int lr_read(LineReader *r, char *out, size_t cap) {
    for (;;) {
        char *nl = memchr(r->buf, '\n', r->len);
        if (nl) {
            size_t n = (size_t)(nl - r->buf);
            if (n >= cap) return -1;               /* ligne trop longue */
            memcpy(out, r->buf, n);
            out[n] = '\0';
            memmove(r->buf, nl + 1, r->len - n - 1);
            r->len -= n + 1;
            return 0;
        }
        if (r->len >= sizeof r->buf) return -1;
        ssize_t got = recv(r->fd, r->buf + r->len, sizeof r->buf - r->len, 0);
        if (got <= 0) return -1;
        r->len += (size_t)got;
    }
}

int plain_send(int fd, const char *line) {
    char *tmp = malloc(strlen(line) + 2);
    if (!tmp) return -1;
    sprintf(tmp, "%s\n", line);
    int rc = send_all(fd, tmp, strlen(tmp));
    free(tmp);
    return rc;
}

int plain_recv(Chan *c, char *out, size_t cap) {
    return lr_read(&c->reader, out, cap);
}

/* Le client et le serveur utilisent deux flux differents : sinon un pirate
 * pourrait rejouer un message du client comme s'il venait du serveur. */
void chan_start(Chan *c, int fd, u64 secret, int is_client) {
    u64 c2s = secret ^ 0xC2C2C2C2C2C2C2C2ULL;
    u64 s2c = secret ^ 0x5252525252525252ULL;
    c->fd = fd;
    stream_init(is_client ? &c->out : &c->in, c2s);
    stream_init(is_client ? &c->in : &c->out, s2c);
}

int chan_send(Chan *c, const char *plain) {
    size_t n = strlen(plain);
    unsigned char *tmp = malloc(n + 1);
    char *hex = malloc(2 * n + 2);
    if (!tmp || !hex) { free(tmp); free(hex); return -1; }
    for (size_t i = 0; i < n; i++)
        tmp[i] = (unsigned char)plain[i] ^ stream_byte(&c->out);
    bytes_to_hex(tmp, n, hex);
    hex[2 * n] = '\n';
    int rc = send_all(c->fd, hex, 2 * n + 1);
    free(tmp);
    free(hex);
    return rc;
}

int chan_recv(Chan *c, char *out, size_t cap) {
    char *hex = malloc(2 * cap + 2);
    if (!hex) return -1;
    int rc = -1;
    if (lr_read(&c->reader, hex, 2 * cap + 1) == 0) {
        long n = hex_to_bytes(hex, (unsigned char *)out, cap - 1);
        if (n >= 0) {
            for (long i = 0; i < n; i++)
                out[i] = (char)((unsigned char)out[i] ^ stream_byte(&c->in));
            out[n] = '\0';
            rc = 0;
        }
    }
    free(hex);
    return rc;
}

int name_valid(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n > USER_LEN) return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return 0;
    }
    return 1;
}

int filename_clean(const char *in, char *out, size_t cap) {
    const char *base = in;
    for (const char *p = in; *p; p++)
        if (*p == '/' || *p == '\\') base = p + 1;
    size_t n = 0;
    for (; *base && n < NAME_LEN && n + 1 < cap; base++) {
        char c = *base;
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                 || c == '.' || c == '-' || c == '_';
        out[n++] = ok ? c : '_';
    }
    size_t start = 0;
    while (start < n && out[start] == '.') start++;       /* pas de ".." ni de fichier cache */
    if (start > 0) memmove(out, out + start, n - start);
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

int read_password(const char *prompt, char *buf, size_t cap) {
    const char *env = getenv("SSC_PASSWORD");             /* reserve aux tests automatiques */
    if (env) {
        if (strlen(env) >= cap) return -1;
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
            quiet.c_lflag &= (tcflag_t)~ECHO;             /* rien ne s'affiche pendant la saisie */
            tcsetattr(fileno(tty), TCSAFLUSH, &quiet);
            muted = 1;
        }
    }
    char *r = fgets(buf, (int)cap, in);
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
