/* server.c - Serveur du chat supervise.
 *
 *  - Chaque client est gere par un thread.
 *  - Connexion : Diffie-Hellman (cle de session) + signature RSA du serveur
 *    (le client verifie qu'il parle bien au vrai serveur : pas d'homme au milieu),
 *    puis mot de passe envoye sous forme de hachage, dans le canal chiffre.
 *  - Chaque message est chiffre avec la cle publique RSA de l'administrateur avant
 *    d'etre enregistre : le serveur ne garde jamais de texte en clair.
 *  - Un fichier reste "en attente" (chiffre pour l'admin) jusqu'a validation.
 *
 * Usage : ./server [port]            lance le serveur
 *         ./server adduser <nom> [admin]   ajoute un utilisateur */
#include <dirent.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include "net.h"

#define MAX_CLIENTS 20
#define USERS_FILE "data/users.txt"
#define LOG_FILE "data/log.txt"

typedef struct {
    int used;                   /* la case est occupee */
    int fd;
    int admin;
    char name[USER_LEN + 1];    /* vide tant que l'utilisateur n'est pas connecte */
    Chan ch;
} Client;

typedef struct {
    char name[USER_LEN + 1];
    int admin;
    u64 hash, n, e;             /* hachage du mot de passe, cle publique RSA */
} User;

static Client g_clients[MAX_CLIENTS];
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;   /* protege tout ce qui est partage */
static RsaKey g_key;                                          /* cle RSA du serveur */
static u64 g_admin_n, g_admin_e;                              /* cle publique de l'administrateur */
static volatile sig_atomic_t g_stop = 0;

/* ---------- utilisateurs ---------- */

static int user_find(const char *name, User *u) {
    FILE *f = fopen(USERS_FILE, "r");
    char line[256];
    int found = -1;
    if (!f) return -1;
    while (found != 0 && fgets(line, sizeof line, f)) {
        char nm[64], role[16];
        unsigned long long h, n, e;
        if (sscanf(line, "%63s %15s %llx %llu %llu", nm, role, &h, &n, &e) == 5
            && strcmp(nm, name) == 0) {
            snprintf(u->name, sizeof u->name, "%.16s", nm);
            u->admin = strcmp(role, "admin") == 0;
            u->hash = h; u->n = n; u->e = e;
            found = 0;
        }
    }
    fclose(f);
    return found;
}

static int find_admin(User *u) {            /* premier utilisateur admin du fichier */
    FILE *f = fopen(USERS_FILE, "r");
    char line[256];
    int found = -1;
    if (!f) return -1;
    while (found != 0 && fgets(line, sizeof line, f)) {
        char nm[64], role[16];
        if (sscanf(line, "%63s %15s", nm, role) == 2 && strcmp(role, "admin") == 0)
            found = user_find(nm, u);
    }
    fclose(f);
    return found;
}

static int adduser(int argc, char **argv) {
    if (argc < 3 || argc > 4 || (argc == 4 && strcmp(argv[3], "admin") != 0)
        || !name_valid(argv[2])) {
        fprintf(stderr, "usage : %s adduser <nom> [admin]\n", argv[0]);
        return 1;
    }
    const char *name = argv[2];
    char path[64], pw[128];
    RsaKey pub;
    User existing;
    snprintf(path, sizeof path, "keys/%s.pub", name);
    if (key_load(path, &pub) != 0) {
        fprintf(stderr, "erreur : cle publique %s introuvable (lancez d'abord ./keygen %s)\n", path, name);
        return 1;
    }
    mkdir("data", 0700);
    if (user_find(name, &existing) == 0) {
        fprintf(stderr, "erreur : l'utilisateur %s existe deja\n", name);
        return 1;
    }
    if (read_password("Mot de passe : ", pw, sizeof pw) != 0 || strlen(pw) < 6) {
        fprintf(stderr, "erreur : mot de passe de 6 caracteres minimum\n");
        return 1;
    }
    FILE *f = fopen(USERS_FILE, "a");
    if (!f) { perror(USERS_FILE); return 1; }
    /* on ne garde que le hachage du mot de passe, jamais le mot de passe */
    fprintf(f, "%s %s %llx %llu %llu\n", name, argc == 4 ? "admin" : "user",
            password_hash(name, pw), pub.n, pub.e);
    fclose(f);
    printf("utilisateur %s ajoute (%s)\n", name, argc == 4 ? "admin" : "user");
    return 0;
}

/* ---------- envoi aux clients ---------- */

static void send_locked(Client *c, const char *line) {   /* g_lock doit etre pris */
    chan_send(&c->ch, line);
}

static void send_to(Client *c, const char *line) {
    pthread_mutex_lock(&g_lock);
    send_locked(c, line);
    pthread_mutex_unlock(&g_lock);
}

static Client *find_online(const char *name) {           /* g_lock doit etre pris */
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (g_clients[i].used && g_clients[i].name[0] && strcmp(g_clients[i].name, name) == 0)
            return &g_clients[i];
    return NULL;
}

/* ---------- fichiers du serveur ---------- */

static unsigned long next_id(void) {                     /* g_lock doit etre pris */
    unsigned long id = 0;
    FILE *f = fopen("data/counter", "r");
    if (f) {
        if (fscanf(f, "%lu", &id) != 1) id = 0;
        fclose(f);
    }
    id++;
    f = fopen("data/counter", "w");
    if (f) {
        fprintf(f, "%lu\n", id);
        fclose(f);
    }
    return id;
}

static char *read_whole(const char *path) {              /* contenu d'un fichier texte, a liberer */
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    size_t cap = 4096, len = 0;
    char *buf = malloc(cap);
    while (buf) {
        size_t got = fread(buf + len, 1, cap - len - 1, f);
        len += got;
        if (len + 1 < cap) break;
        char *bigger = realloc(buf, cap * 2);
        if (!bigger) { free(buf); buf = NULL; break; }
        buf = bigger;
        cap *= 2;
    }
    fclose(f);
    if (buf) buf[len] = '\0';
    return buf;
}

static int parse_id(const char *s, unsigned long *id) {
    char *end;
    if (!s || !*s) return -1;
    *id = strtoul(s, &end, 10);
    return (*end == '\0' && *id > 0) ? 0 : -1;
}

static void pending_path(unsigned long id, char *out, size_t cap) {
    snprintf(out, cap, "data/pending/%lu.txt", id);
}

static int is_rsa_hex(const char *s, size_t max_chars) {  /* hexadecimal, multiple de 16 caracteres */
    size_t n = strlen(s);
    if (n == 0 || n % 16 != 0 || n > max_chars) return 0;
    for (size_t i = 0; i < n; i++)
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) return 0;
    return 1;
}

/* ---------- commandes des utilisateurs ---------- */

static void cmd_msg(Client *c, const char *to, const char *text) {
    User u;
    if (!to || !text || !*text) { send_to(c, "ERR usage : MSG <destinataire> <texte>"); return; }
    if (!name_valid(to) || user_find(to, &u) != 0) { send_to(c, "ERR destinataire inconnu"); return; }
    size_t len = strlen(text);
    if (len > MSG_MAX) { send_to(c, "ERR message trop long"); return; }

    /* copie pour l'administrateur : chiffree avec sa cle publique RSA */
    char *enc = malloc(16 * len + 1);
    char *out = malloc(len + 64);
    if (!enc || !out) { free(enc); free(out); send_to(c, "ERR memoire"); return; }
    rsa_encrypt_text((const unsigned char *)text, len, g_admin_n, g_admin_e, enc);

    pthread_mutex_lock(&g_lock);
    unsigned long id = next_id();
    FILE *f = fopen(LOG_FILE, "a");
    if (f) {
        fprintf(f, "%lu %s %s %ld %s\n", id, c->name, to, (long)time(NULL), enc);
        fclose(f);
    }
    Client *target = find_online(to);
    if (target) {
        snprintf(out, len + 64, "MSG %s %s", c->name, text);
        send_locked(target, out);
    }
    pthread_mutex_unlock(&g_lock);

    send_to(c, target ? "OK message remis"
                      : "OK destinataire hors ligne : message non remis (l'admin l'a enregistre)");
    free(enc);
    free(out);
}

static void cmd_file(Client *c, const char *to, const char *name, const char *hex) {
    User u;
    unsigned char data[FILE_MAX];
    char clean[NAME_LEN + 1];
    if (!to || !name || !hex) { send_to(c, "ERR usage : FILE <destinataire> <nom> <contenu>"); return; }
    if (!name_valid(to) || user_find(to, &u) != 0) { send_to(c, "ERR destinataire inconnu"); return; }
    if (filename_clean(name, clean, sizeof clean) != 0) { send_to(c, "ERR nom de fichier invalide"); return; }
    long n = hex_to_bytes(hex, data, sizeof data);
    if (n <= 0) { send_to(c, "ERR fichier vide, invalide ou trop gros (1000 octets maximum)"); return; }

    char *enc = malloc(16 * (size_t)n + 1);
    if (!enc) { send_to(c, "ERR memoire"); return; }
    rsa_encrypt_text(data, (size_t)n, g_admin_n, g_admin_e, enc);   /* chiffre pour l'admin */

    pthread_mutex_lock(&g_lock);
    unsigned long id = next_id();
    char path[96];
    pending_path(id, path, sizeof path);
    FILE *f = fopen(path, "w");
    int ok = f != NULL;
    if (f) {
        fprintf(f, "%s %s %s %s\n", c->name, to, clean, enc);
        fclose(f);
        char info[160];
        snprintf(info, sizeof info, "INFO nouveau fichier en attente de validation (id %lu)", id);
        for (int i = 0; i < MAX_CLIENTS; i++)
            if (g_clients[i].used && g_clients[i].admin) send_locked(&g_clients[i], info);
    }
    pthread_mutex_unlock(&g_lock);
    free(enc);

    char reply[128];
    snprintf(reply, sizeof reply, ok ? "OK fichier en attente de validation par l'admin (id %lu)"
                                     : "ERR enregistrement impossible", id);
    send_to(c, reply);
}

static void cmd_key(Client *c, const char *name) {
    User u;
    char out[96];
    if (!name || !name_valid(name) || user_find(name, &u) != 0) { send_to(c, "ERR utilisateur inconnu"); return; }
    snprintf(out, sizeof out, "KEY %llu %llu", u.n, u.e);
    send_to(c, out);
}

static void cmd_who(Client *c) {
    char out[USER_LEN * MAX_CLIENTS + MAX_CLIENTS + 16] = "OK en ligne :";
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (g_clients[i].used && g_clients[i].name[0]) {
            strcat(out, " ");
            strcat(out, g_clients[i].name);
        }
    pthread_mutex_unlock(&g_lock);
    send_to(c, out);
}

/* ---------- commandes de l'administrateur ---------- */

static void cmd_log(Client *c) {
    pthread_mutex_lock(&g_lock);
    char *all = read_whole(LOG_FILE);
    pthread_mutex_unlock(&g_lock);
    if (all) {
        char *save = NULL;
        for (char *line = strtok_r(all, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
            char *out = malloc(strlen(line) + 16);
            if (!out) break;
            sprintf(out, "LOGLINE %s", line);
            send_to(c, out);
            free(out);
        }
        free(all);
    }
    send_to(c, "END");
}

static void cmd_files(Client *c) {
    char *list[256];
    int count = 0;
    DIR *d = opendir("data/pending");
    pthread_mutex_lock(&g_lock);
    for (struct dirent *e; d && (e = readdir(d)) != NULL && count < 256;) {
        unsigned long id;
        char *end;
        id = strtoul(e->d_name, &end, 10);
        if (id == 0 || strcmp(end, ".txt") != 0) continue;
        char path[96];
        pending_path(id, path, sizeof path);
        char *content = read_whole(path);
        char from[64], to[64], name[128];
        if (content && sscanf(content, "%63s %63s %127s", from, to, name) == 3) {
            list[count] = malloc(320);
            if (list[count]) snprintf(list[count++], 320, "LIST %lu %s %s %s", id, from, to, name);
        }
        free(content);
    }
    pthread_mutex_unlock(&g_lock);
    if (d) closedir(d);
    for (int i = 0; i < count; i++) {
        send_to(c, list[i]);
        free(list[i]);
    }
    send_to(c, "END");
}

static void cmd_get(Client *c, const char *idstr) {
    unsigned long id;
    char path[96];
    if (parse_id(idstr, &id) != 0) { send_to(c, "ERR id invalide"); return; }
    pending_path(id, path, sizeof path);
    pthread_mutex_lock(&g_lock);
    char *content = read_whole(path);
    pthread_mutex_unlock(&g_lock);
    if (!content) { send_to(c, "ERR fichier introuvable"); return; }
    content[strcspn(content, "\n")] = '\0';
    char *out = malloc(strlen(content) + 8);
    if (out) {
        sprintf(out, "DATA %s", content);
        send_to(c, out);
        free(out);
    }
    free(content);
}

/* L'admin a dechiffre le fichier, l'a juge acceptable et l'a rechiffre avec la cle publique de B. */
static void cmd_valid(Client *c, const char *idstr, const char *enc) {
    unsigned long id;
    char path[96];
    if (parse_id(idstr, &id) != 0 || !enc || !is_rsa_hex(enc, 16 * FILE_MAX)) {
        send_to(c, "ERR usage : VALID <id> <contenu chiffre>");
        return;
    }
    pending_path(id, path, sizeof path);
    const char *reply;
    pthread_mutex_lock(&g_lock);
    char *content = read_whole(path);
    char from[64], to[64], name[128];
    if (!content || sscanf(content, "%63s %63s %127s", from, to, name) != 3) {
        reply = "ERR fichier introuvable";
    } else {
        Client *target = find_online(to);
        if (!target) {
            reply = "ERR le destinataire est hors ligne : reessayez plus tard";
        } else {
            char *out = malloc(strlen(enc) + 160);
            if (out) {
                sprintf(out, "FILEDELIV %s %s %s", from, name, enc);
                send_locked(target, out);
                free(out);
                remove(path);
                reply = "OK fichier valide et envoye";
            } else {
                reply = "ERR memoire";
            }
        }
    }
    pthread_mutex_unlock(&g_lock);
    free(content);
    send_to(c, reply);
}

static void cmd_reject(Client *c, const char *idstr) {
    unsigned long id;
    char path[96];
    if (parse_id(idstr, &id) != 0) { send_to(c, "ERR id invalide"); return; }
    pending_path(id, path, sizeof path);
    pthread_mutex_lock(&g_lock);
    char *content = read_whole(path);
    char from[64], to[64], name[128];
    int ok = content && sscanf(content, "%63s %63s %127s", from, to, name) == 3;
    if (ok) {
        remove(path);
        Client *sender = find_online(from);
        if (sender) {
            char info[256];
            snprintf(info, sizeof info, "INFO l'administrateur a refuse votre fichier %s", name);
            send_locked(sender, info);
        }
    }
    pthread_mutex_unlock(&g_lock);
    free(content);
    send_to(c, ok ? "OK fichier refuse" : "ERR fichier introuvable");
}

/* ---------- vie d'un client ---------- */

static int handshake(Client *c) {
    char line[256];
    u64 client_pub;
    if (plain_recv(&c->ch, line, sizeof line) != 0 || sscanf(line, "HELLO %llu", &client_pub) != 1
        || !dh_public_ok(client_pub))
        return -1;
    u64 secret = dh_random_secret();
    u64 server_pub = dh_public(secret);
    /* Le serveur signe les deux valeurs Diffie-Hellman avec sa cle privee RSA.
     * Un pirate au milieu ne peut pas fabriquer cette signature. */
    u64 sig = rsa_sign(handshake_hash(client_pub, server_pub) % g_key.n, &g_key);
    snprintf(line, sizeof line, "HELLO %llu %llu", server_pub, sig);
    if (plain_send(c->fd, line) != 0) return -1;
    chan_start(&c->ch, c->fd, dh_shared(client_pub, secret), 0);
    return 0;
}

static int login(Client *c) {
    char line[256];
    for (int tries = 0; tries < 3; tries++) {
        char name[64], hash[64];
        User u;
        if (chan_recv(&c->ch, line, sizeof line) != 0) return -1;
        if (sscanf(line, "LOGIN %63s %63s", name, hash) == 2 && name_valid(name)
            && user_find(name, &u) == 0 && strtoull(hash, NULL, 16) == u.hash) {
            int busy;
            pthread_mutex_lock(&g_lock);
            busy = find_online(name) != NULL;
            if (!busy) {
                snprintf(c->name, sizeof c->name, "%.16s", name);
                c->admin = u.admin;
            }
            pthread_mutex_unlock(&g_lock);
            if (busy) { send_to(c, "ERR deja connecte"); return -1; }
            send_to(c, u.admin ? "OK admin" : "OK user");
            return 0;
        }
        send_to(c, "ERR identifiants invalides");
        struct timespec pause = { 0, 300000000L };   /* ralentit les essais */
        nanosleep(&pause, NULL);
    }
    return -1;
}

static void session(Client *c) {
    char line[LINE_CAP];
    while (chan_recv(&c->ch, line, sizeof line) == 0) {
        char *save = NULL;
        char *cmd = strtok_r(line, " ", &save);
        if (!cmd) continue;
        if (strcmp(cmd, "QUIT") == 0) break;
        if (strcmp(cmd, "MSG") == 0) {
            char *to = strtok_r(NULL, " ", &save);
            cmd_msg(c, to, save);                    /* save = le reste de la ligne */
        } else if (strcmp(cmd, "FILE") == 0) {
            char *to = strtok_r(NULL, " ", &save);
            char *name = strtok_r(NULL, " ", &save);
            char *hex = strtok_r(NULL, " ", &save);
            cmd_file(c, to, name, hex);
        } else if (strcmp(cmd, "KEY") == 0) {
            cmd_key(c, strtok_r(NULL, " ", &save));
        } else if (strcmp(cmd, "WHO") == 0) {
            cmd_who(c);
        } else if (strcmp(cmd, "LOG") == 0 || strcmp(cmd, "FILES") == 0 || strcmp(cmd, "GET") == 0
                   || strcmp(cmd, "VALID") == 0 || strcmp(cmd, "REJECT") == 0) {
            if (!c->admin) { send_to(c, "ERR reserve a l'administrateur"); continue; }
            if (strcmp(cmd, "LOG") == 0) cmd_log(c);
            else if (strcmp(cmd, "FILES") == 0) cmd_files(c);
            else if (strcmp(cmd, "GET") == 0) cmd_get(c, strtok_r(NULL, " ", &save));
            else if (strcmp(cmd, "REJECT") == 0) cmd_reject(c, strtok_r(NULL, " ", &save));
            else {
                char *id = strtok_r(NULL, " ", &save);
                cmd_valid(c, id, strtok_r(NULL, " ", &save));
            }
        } else {
            send_to(c, "ERR commande inconnue");
        }
    }
}

static void *client_thread(void *arg) {
    Client *c = arg;
    int fd = c->fd;
    struct timeval timeout = { 10, 0 };              /* un client qui ne repond pas est coupe */
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
    if (handshake(c) == 0 && login(c) == 0) {
        struct timeval none = { 0, 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &none, sizeof none);
        fprintf(stderr, "[serveur] %s connecte\n", c->name);
        session(c);
        fprintf(stderr, "[serveur] %s deconnecte\n", c->name);
    }
    pthread_mutex_lock(&g_lock);
    c->used = 0;
    c->name[0] = '\0';
    pthread_mutex_unlock(&g_lock);
    close(fd);
    return NULL;
}

static void on_signal(int sig) { (void)sig; g_stop = 1; }

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "adduser") == 0) return adduser(argc, argv);

    int port = PORT_DEFAULT;
    if (argc >= 2) port = atoi(argv[1]);
    if (argc > 2 || port < 1 || port > 65535) {
        fprintf(stderr, "usage : %s [port]   ou   %s adduser <nom> [admin]\n", argv[0], argv[0]);
        return 1;
    }
    User admin;
    if (key_load("keys/server.key", &g_key) != 0 || g_key.d == 0) {
        fprintf(stderr, "erreur : keys/server.key introuvable (lancez ./keygen server)\n");
        return 1;
    }
    if (find_admin(&admin) != 0) {
        fprintf(stderr, "erreur : aucun administrateur (lancez ./server adduser <nom> admin)\n");
        return 1;
    }
    g_admin_n = admin.n;
    g_admin_e = admin.e;
    mkdir("data", 0700);
    mkdir("data/pending", 0700);

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    int listener = net_listen(port);
    if (listener < 0) { perror("ecoute"); return 1; }
    fprintf(stderr, "[serveur] en ecoute sur le port %d (admin : %s)\n", port, admin.name);

    while (!g_stop) {
        struct pollfd pfd = { listener, POLLIN, 0 };
        if (poll(&pfd, 1, 500) <= 0) continue;
        int fd = accept(listener, NULL, NULL);
        if (fd < 0) continue;

        Client *slot = NULL;
        pthread_mutex_lock(&g_lock);
        for (int i = 0; i < MAX_CLIENTS && !slot; i++)
            if (!g_clients[i].used) slot = &g_clients[i];
        if (slot) {
            memset(slot, 0, sizeof *slot);
            slot->used = 1;
            slot->fd = fd;
            slot->ch.reader.fd = fd;
        }
        pthread_mutex_unlock(&g_lock);

        pthread_t th;
        if (!slot || pthread_create(&th, NULL, client_thread, slot) != 0) {
            if (slot) { pthread_mutex_lock(&g_lock); slot->used = 0; pthread_mutex_unlock(&g_lock); }
            close(fd);
        } else {
            pthread_detach(th);
        }
    }

    /* arret propre : on coupe les connexions et on attend la fin des threads */
    pthread_mutex_lock(&g_lock);
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (g_clients[i].used) shutdown(g_clients[i].fd, SHUT_RDWR);
    pthread_mutex_unlock(&g_lock);
    for (int wait = 0; wait < 40; wait++) {
        int busy = 0;
        pthread_mutex_lock(&g_lock);
        for (int i = 0; i < MAX_CLIENTS; i++) busy += g_clients[i].used;
        pthread_mutex_unlock(&g_lock);
        if (!busy) break;
        struct timespec pause = { 0, 50000000L };
        nanosleep(&pause, NULL);
    }
    close(listener);
    fprintf(stderr, "[serveur] arrete\n");
    return 0;
}
