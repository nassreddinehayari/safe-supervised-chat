/* client.c - Client du chat supervise.
 * Usage : ./client <nom> [hote] [port]
 *
 * Au demarrage : echange Diffie-Hellman, verification de la signature RSA du serveur
 * (sinon on s'arrete : quelqu'un s'est peut-etre place au milieu), puis connexion
 * avec le HACHAGE du mot de passe (jamais le mot de passe lui-meme). */
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "net.h"

static Chan g_ch;
static RsaKey g_me;             /* ma cle RSA (avec la partie privee) */
static char g_name[USER_LEN + 1];

/* ---------- lignes envoyees par le serveur sans qu'on les ait demandees ---------- */

static int is_async(const char *line) {
    return strncmp(line, "MSG ", 4) == 0 || strncmp(line, "FILEDELIV ", 10) == 0
           || strncmp(line, "INFO ", 5) == 0;
}

static void receive_file(const char *from, const char *name, const char *hex) {
    unsigned char data[FILE_MAX + 1];
    char clean[NAME_LEN + 1], path[256];
    long n = rsa_decrypt_text(hex, g_me.n, g_me.d, data, sizeof data);
    if (n < 0 || filename_clean(name, clean, sizeof clean) != 0 || !name_valid(from)) {
        printf("[fichier] reception impossible (fichier illisible)\n");
        return;
    }
    mkdir("recus", 0755);
    snprintf(path, sizeof path, "recus/%s_%s", from, clean);
    FILE *f = fopen(path, "wb");
    if (f && fwrite(data, 1, (size_t)n, f) == (size_t)n) {
        printf("[fichier] %s vous a envoye un fichier valide par l'admin : %s (%ld octets)\n", from, path, n);
    } else {
        printf("[fichier] ecriture de %s impossible\n", path);
    }
    if (f) fclose(f);
}

static void handle_async(char *line) {
    char *save = NULL;
    char *kind = strtok_r(line, " ", &save);
    if (strcmp(kind, "MSG") == 0) {
        char *from = strtok_r(NULL, " ", &save);
        if (!from) return;
        printf("[%s] ", from);
        print_clean(save);
        putchar('\n');
    } else if (strcmp(kind, "FILEDELIV") == 0) {
        char *from = strtok_r(NULL, " ", &save);
        char *name = strtok_r(NULL, " ", &save);
        char *hex = strtok_r(NULL, " ", &save);
        if (from && name && hex) receive_file(from, name, hex);
    } else {
        printf("[info] ");
        print_clean(save);
        putchar('\n');
    }
    fflush(stdout);
}

/* Lit la prochaine reponse (en traitant au passage les lignes asynchrones). */
static int next_reply(char *line, size_t cap) {
    for (;;) {
        if (chan_recv(&g_ch, line, cap) != 0) return -1;
        if (!is_async(line)) return 0;
        handle_async(line);
    }
}

static int request(const char *cmd, char *reply, size_t cap) {
    if (chan_send(&g_ch, cmd) != 0) return -1;
    return next_reply(reply, cap);
}

static void show_reply(const char *reply) {
    print_clean(reply);
    putchar('\n');
}

/* ---------- commandes ---------- */

static void do_msg(char *args) {
    char reply[256];
    char *text = args ? strchr(args, ' ') : NULL;
    if (!text) { puts("usage : /msg <utilisateur> <texte>"); return; }
    *text++ = '\0';
    char *cmd = malloc(strlen(args) + strlen(text) + 8);
    if (!cmd) return;
    sprintf(cmd, "MSG %s %s", args, text);
    if (request(cmd, reply, sizeof reply) == 0) show_reply(reply);
    free(cmd);
}

static void do_send(char *args) {
    char reply[256];
    unsigned char data[FILE_MAX + 1];
    char *path = args ? strchr(args, ' ') : NULL;
    if (!path) { puts("usage : /send <utilisateur> <fichier>"); return; }
    *path++ = '\0';
    FILE *f = fopen(path, "rb");
    if (!f) { printf("fichier %s introuvable\n", path); return; }
    size_t n = fread(data, 1, sizeof data, f);
    fclose(f);
    if (n == 0 || n > FILE_MAX) { printf("le fichier doit faire entre 1 et %d octets\n", FILE_MAX); return; }
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    char *cmd = malloc(2 * n + 2 * NAME_LEN + 64);
    if (!cmd) return;
    int len = sprintf(cmd, "FILE %s %.*s ", args, NAME_LEN, base);
    bytes_to_hex(data, n, cmd + len);
    if (request(cmd, reply, sizeof reply) == 0) show_reply(reply);
    free(cmd);
}

/* Lecture de plusieurs lignes jusqu'a "END". Appelle show(ligne) pour chacune. */
static int read_list(const char *cmd, const char *prefix, void (*show)(const char *)) {
    static char line[LINE_CAP];
    if (chan_send(&g_ch, cmd) != 0) return -1;
    for (;;) {
        if (next_reply(line, sizeof line) != 0) return -1;
        if (strcmp(line, "END") == 0) return 0;
        if (strncmp(line, prefix, strlen(prefix)) == 0) show(line + strlen(prefix));
        else show_reply(line);                       /* par exemple une erreur */
        if (strncmp(line, "ERR", 3) == 0) return 0;
    }
}

static void show_log_line(const char *rest) {        /* id de a heure message_chiffre */
    unsigned long id;
    long when;
    char from[64], to[64];
    int used = 0;
    if (sscanf(rest, "%lu %63s %63s %ld %n", &id, from, to, &when, &used) < 4 || used == 0) return;
    unsigned char text[MSG_MAX + 1];
    long n = rsa_decrypt_text(rest + used, g_me.n, g_me.d, text, sizeof text - 1);
    printf("#%lu %s -> %s : ", id, from, to);
    if (n < 0) { puts("(illisible)"); return; }
    text[n] = '\0';
    print_clean((char *)text);
    putchar('\n');
}

static void show_file_line(const char *rest) {
    unsigned long id;
    char from[64], to[64], name[128];
    if (sscanf(rest, "%lu %63s %63s %127s", &id, from, to, name) == 4)
        printf("#%lu : %s -> %s : %s\n", id, from, to, name);
}

/* Telecharge le fichier en attente (chiffre pour l'admin) et le dechiffre.
 * Retourne la taille, ou -1. Remplit expediteur, destinataire et nom. */
static long fetch_pending(const char *id, unsigned char *data, size_t cap,
                          char *from, char *to, char *name) {
    static char line[LINE_CAP];
    char cmd[64];
    int used = 0;
    snprintf(cmd, sizeof cmd, "GET %s", id);
    if (request(cmd, line, sizeof line) != 0) return -1;
    if (sscanf(line, "DATA %63s %63s %127s %n", from, to, name, &used) < 3 || used == 0) {
        show_reply(line);
        return -1;
    }
    long n = rsa_decrypt_text(line + used, g_me.n, g_me.d, data, cap);
    if (n < 0) puts("fichier illisible (mauvaise cle ?)");
    return n;
}

static void do_view(const char *id) {
    unsigned char data[FILE_MAX + 1];
    char from[64], to[64], name[128];
    if (!id) { puts("usage : /view <id>"); return; }
    long n = fetch_pending(id, data, sizeof data - 1, from, to, name);
    if (n < 0) return;
    data[n] = '\0';
    printf("--- %s -> %s : %s (%ld octets) ---\n", from, to, name, n);
    print_clean((char *)data);
    printf("\n--- fin ---\n");
}

/* Valider = lire le fichier, puis le rechiffrer avec la cle publique du destinataire. */
static void do_ok(const char *id) {
    static char line[LINE_CAP];
    unsigned char data[FILE_MAX + 1];
    char from[64], to[64], name[128], cmd[160];
    unsigned long long n, e;
    if (!id) { puts("usage : /ok <id>"); return; }
    long len = fetch_pending(id, data, sizeof data - 1, from, to, name);
    if (len < 0) return;
    snprintf(cmd, sizeof cmd, "KEY %s", to);
    if (request(cmd, line, sizeof line) != 0) return;
    if (sscanf(line, "KEY %llu %llu", &n, &e) != 2) { show_reply(line); return; }
    char *out = malloc(16 * (size_t)len + 64);
    if (!out) return;
    int used = sprintf(out, "VALID %s ", id);
    rsa_encrypt_text(data, (size_t)len, n, e, out + used);
    if (request(out, line, sizeof line) == 0) show_reply(line);
    free(out);
}

static void do_no(const char *id) {
    char reply[256], cmd[64];
    if (!id) { puts("usage : /no <id>"); return; }
    snprintf(cmd, sizeof cmd, "REJECT %s", id);
    if (request(cmd, reply, sizeof reply) == 0) show_reply(reply);
}

static void simple(const char *cmd) {
    char reply[1024];
    if (request(cmd, reply, sizeof reply) == 0) show_reply(reply);
}

static void help(int admin) {
    puts("/msg <user> <texte>   envoyer un message");
    puts("/send <user> <fichier> envoyer un fichier (1000 octets max, valide par l'admin)");
    puts("/who                  qui est en ligne");
    puts("/quit                 quitter");
    if (admin) {
        puts("--- administrateur ---");
        puts("/log                  lire tous les messages (dechiffres avec ma cle privee)");
        puts("/files                fichiers en attente");
        puts("/view <id>            lire un fichier en attente");
        puts("/ok <id>              valider et envoyer au destinataire");
        puts("/no <id>              refuser");
    }
}

/* Retourne 1 pour quitter. */
static int run_command(char *line, int admin) {
    char *args = strchr(line, ' ');
    if (args) { *args++ = '\0'; while (*args == ' ') args++; if (!*args) args = NULL; }
    if (strcmp(line, "/quit") == 0) return 1;
    if (strcmp(line, "/msg") == 0) do_msg(args);
    else if (strcmp(line, "/send") == 0) do_send(args);
    else if (strcmp(line, "/who") == 0) simple("WHO");
    else if (strcmp(line, "/help") == 0) help(admin);
    else if (admin && strcmp(line, "/log") == 0) read_list("LOG", "LOGLINE ", show_log_line);
    else if (admin && strcmp(line, "/files") == 0) read_list("FILES", "LIST ", show_file_line);
    else if (admin && strcmp(line, "/view") == 0) do_view(args);
    else if (admin && strcmp(line, "/ok") == 0) do_ok(args);
    else if (admin && strcmp(line, "/no") == 0) do_no(args);
    else puts("commande inconnue (tapez /help)");
    fflush(stdout);
    return 0;
}

/* ---------- connexion ---------- */

static int connect_secure(const char *host, int port, const RsaKey *server) {
    char line[256];
    unsigned long long server_pub, sig;
    int fd = net_connect(host, port);
    if (fd < 0) { perror("connexion"); return -1; }
    g_ch.reader.fd = fd;
    g_ch.fd = fd;

    u64 secret = dh_random_secret();
    u64 client_pub = dh_public(secret);
    snprintf(line, sizeof line, "HELLO %llu", client_pub);
    if (plain_send(fd, line) != 0 || plain_recv(&g_ch, line, sizeof line) != 0
        || sscanf(line, "HELLO %llu %llu", &server_pub, &sig) != 2 || !dh_public_ok(server_pub)) {
        fprintf(stderr, "erreur : reponse du serveur invalide\n");
        close(fd);
        return -1;
    }
    /* Le serveur doit avoir signe (client_pub, server_pub) : sinon on parle a un pirate. */
    if (!rsa_verify(handshake_hash(client_pub, server_pub) % server->n, sig, server->n, server->e)) {
        fprintf(stderr, "ALERTE : signature du serveur invalide, connexion refusee (attaque possible)\n");
        close(fd);
        return -1;
    }
    puts("Serveur authentifie (signature RSA valide), canal chiffre etabli.");
    chan_start(&g_ch, fd, dh_shared(server_pub, secret), 1);
    return fd;
}

static int do_login(void) {
    char pw[128], line[256], cmd[160];
    if (read_password("Mot de passe : ", pw, sizeof pw) != 0) return -1;
    /* Seul le hachage quitte cet ordinateur, et il voyage dans le canal chiffre. */
    snprintf(cmd, sizeof cmd, "LOGIN %s %llx", g_name, password_hash(g_name, pw));
    memset(pw, 0, sizeof pw);
    if (chan_send(&g_ch, cmd) != 0 || chan_recv(&g_ch, line, sizeof line) != 0) return -1;
    if (strcmp(line, "OK admin") == 0) return 2;
    if (strcmp(line, "OK user") == 0) return 1;
    fprintf(stderr, "connexion refusee : %s\n", line);
    return -1;
}

int main(int argc, char **argv) {
    if (argc < 2 || argc > 4 || !name_valid(argv[1])) {
        fprintf(stderr, "usage : %s <nom> [hote] [port]\n", argv[0]);
        return 1;
    }
    snprintf(g_name, sizeof g_name, "%s", argv[1]);
    const char *host = argc >= 3 ? argv[2] : "127.0.0.1";
    int port = argc == 4 ? atoi(argv[3]) : PORT_DEFAULT;
    char path[64];
    RsaKey server;
    snprintf(path, sizeof path, "keys/%s.key", g_name);
    if (key_load(path, &g_me) != 0 || g_me.d == 0) {
        fprintf(stderr, "erreur : %s introuvable (lancez ./keygen %s)\n", path, g_name);
        return 1;
    }
    if (key_load("keys/server.pub", &server) != 0) {
        fprintf(stderr, "erreur : keys/server.pub introuvable (copiez la cle publique du serveur)\n");
        return 1;
    }
    if (port < 1 || port > 65535) { fprintf(stderr, "port invalide\n"); return 1; }

    int fd = connect_secure(host, port, &server);
    if (fd < 0) return 1;
    int role = do_login();
    if (role < 0) { close(fd); return 1; }
    int admin = role == 2;
    printf("Connecte en tant que %s%s. Tapez /help.\n", g_name, admin ? " (administrateur)" : "");
    fflush(stdout);

    setvbuf(stdin, NULL, _IONBF, 0);       /* pour que poll() voie bien ce qui reste a lire */
    char line[LINE_CAP], input[1024];
    int quit = 0;
    while (!quit) {
        if (lr_has_line(&g_ch.reader)) {
            if (chan_recv(&g_ch, line, sizeof line) != 0) break;
            if (is_async(line)) handle_async(line);
            continue;
        }
        struct pollfd pf[2] = { { 0, POLLIN, 0 }, { fd, POLLIN, 0 } };
        if (poll(pf, 2, -1) < 0) { if (errno == EINTR) continue; break; }
        if (pf[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            if (chan_recv(&g_ch, line, sizeof line) != 0) { puts("connexion perdue"); break; }
            if (is_async(line)) handle_async(line);
        }
        if (pf[0].revents & (POLLIN | POLLHUP)) {
            if (!fgets(input, sizeof input, stdin)) break;          /* fin de l'entree */
            input[strcspn(input, "\r\n")] = '\0';
            if (input[0] == '\0') continue;
            if (input[0] == '/') quit = run_command(input, admin);
            else puts("commande inconnue (tapez /help)");
        }
    }
    chan_send(&g_ch, "QUIT");
    close(fd);
    return 0;
}
