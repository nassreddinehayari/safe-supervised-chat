/* server.c - Serveur du chat supervise.
 *
 * Le serveur est UN SEUL programme qui surveille tous les clients avec poll() :
 * quand quelqu'un envoie quelque chose, il le traite, puis retourne surveiller.
 * (Pas de threads, donc pas de verrou a gerer.)
 *
 * Chaque client passe par 3 etats :
 *   0 = vient de se connecter : on attend son "HELLO" (echange Diffie-Hellman)
 *   1 = canal chiffre : on attend son "LOGIN" (nom + hachage du mot de passe)
 *   2 = connecte : on traite ses commandes
 *
 * Usage : ./server [port]                       lance le serveur
 *         ./server adduser <nom> [admin]        ajoute un utilisateur */
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "net.h"

#define MAX_CLIENTS 20
#define USERS_FILE "data/users.txt"
#define LOG_FILE "data/log.txt"
#define FILES_FILE "data/files.txt"      /* fichiers en attente de validation */

typedef struct {
    int fd;                      /* -1 = case libre */
    int state;                   /* 0, 1 ou 2 (voir plus haut) */
    int tries;                   /* essais de mot de passe rates */
    int admin;                   /* 1 si c'est l'administrateur */
    time_t since;                /* heure de connexion */
    char name[USER_LEN + 1];
    Conn conn;
} Client;

typedef struct {
    char name[USER_LEN + 1];
    int admin;
    u64 hash;                    /* hachage du mot de passe */
    u64 n, e;                    /* cle publique RSA */
} User;

static Client clients[MAX_CLIENTS];
static RsaKey server_key;        /* cle RSA du serveur (pour signer) */
static u64 admin_n, admin_e;     /* cle publique de l'administrateur */
static volatile sig_atomic_t stop = 0;

/* ---------- utilisateurs : fichier data/users.txt ---------- */
/* une ligne par utilisateur :  nom  role  hachage  n  e  */

static int user_find(const char *name, User *u) {
    FILE *f = fopen(USERS_FILE, "r");
    char line[256];
    int found = 0;
    if (!f) return 0;
    while (!found && fgets(line, sizeof line, f)) {
        char nm[64], role[16];
        unsigned long long hash, n, e;
        if (sscanf(line, "%63s %15s %llx %llu %llu", nm, role, &hash, &n, &e) == 5
            && strcmp(nm, name) == 0) {
            snprintf(u->name, sizeof u->name, "%.16s", nm);
            u->admin = strcmp(role, "admin") == 0;
            u->hash = hash;
            u->n = n;
            u->e = e;
            found = 1;
        }
    }
    fclose(f);
    return found;
}

static int find_admin(User *u) {
    FILE *f = fopen(USERS_FILE, "r");
    char line[256];
    int found = 0;
    if (!f) return 0;
    while (!found && fgets(line, sizeof line, f)) {
        char nm[64], role[16];
        if (sscanf(line, "%63s %15s", nm, role) == 2 && strcmp(role, "admin") == 0)
            found = user_find(nm, u);
    }
    fclose(f);
    return found;
}

static int adduser(int argc, char **argv) {
    char path[64], password[128];
    RsaKey pub;
    User old;
    if (argc < 3 || argc > 4 || (argc == 4 && strcmp(argv[3], "admin") != 0)
        || !name_valid(argv[2])) {
        fprintf(stderr, "usage : %s adduser <nom> [admin]\n", argv[0]);
        return 1;
    }
    const char *name = argv[2];
    snprintf(path, sizeof path, "keys/%s.pub", name);
    if (key_load(path, &pub) != 0) {
        fprintf(stderr, "erreur : %s introuvable (lancez d'abord ./keygen %s)\n", path, name);
        return 1;
    }
    mkdir("data", 0700);
    if (user_find(name, &old)) {
        fprintf(stderr, "erreur : %s existe deja\n", name);
        return 1;
    }
    if (read_password("Mot de passe : ", password, sizeof password) != 0 || strlen(password) < 6) {
        fprintf(stderr, "erreur : mot de passe de 6 caracteres minimum\n");
        return 1;
    }
    FILE *f = fopen(USERS_FILE, "a");
    if (!f) { perror(USERS_FILE); return 1; }
    /* on ne garde que le HACHAGE du mot de passe, jamais le mot de passe */
    fprintf(f, "%s %s %llx %llu %llu\n", name, argc == 4 ? "admin" : "user",
            password_hash(name, password), pub.n, pub.e);
    fclose(f);
    printf("utilisateur %s ajoute (%s)\n", name, argc == 4 ? "admin" : "user");
    return 0;
}

/* ---------- petites fonctions utiles ---------- */

static void send_to(Client *c, const char *line) {
    conn_send(&c->conn, line);
}

static void drop(Client *c) {            /* deconnecte un client */
    if (c->state == 2) fprintf(stderr, "[serveur] %s deconnecte\n", c->name);
    close(c->conn.fd);
    c->fd = -1;
}

static Client *find_online(const char *name) {
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (clients[i].fd >= 0 && clients[i].state == 2 && strcmp(clients[i].name, name) == 0)
            return &clients[i];
    return NULL;
}

/* Numero unique pour chaque message ou fichier, garde dans data/counter. */
static unsigned long next_id(void) {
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

/* ---------- fichiers en attente : data/files.txt ---------- */
/* une ligne par fichier :  id  expediteur  destinataire  nom  contenu_chiffre_pour_l_admin  */

/* Cherche la ligne du fichier n° id. La copie dans line. 1 = trouve. */
static int pending_find(unsigned long id, char *line, int cap) {
    FILE *f = fopen(FILES_FILE, "r");
    int found = 0;
    if (!f) return 0;
    while (!found && fgets(line, cap, f)) {
        if (strtoul(line, NULL, 10) == id) found = 1;
    }
    fclose(f);
    if (found) line[strcspn(line, "\n")] = '\0';
    return found;
}

/* Retire la ligne du fichier n° id (on recopie toutes les autres dans un nouveau fichier). */
static void pending_remove(unsigned long id) {
    FILE *in = fopen(FILES_FILE, "r");
    FILE *out = fopen("data/files.tmp", "w");
    char line[LINE_MAX_LEN];
    if (in && out) {
        while (fgets(line, sizeof line, in))
            if (strtoul(line, NULL, 10) != id) fputs(line, out);
    }
    if (in) fclose(in);
    if (out) fclose(out);
    rename("data/files.tmp", FILES_FILE);
}

/* ---------- commandes des utilisateurs ---------- */

/* MSG <destinataire> <texte> */
static void cmd_msg(Client *c, char *rest) {
    User u;
    char *to = take_word(&rest);
    char encrypted[16 * MSG_MAX + 1];
    char out[MSG_MAX + 64];

    if (!to || *rest == '\0') { send_to(c, "ERR usage : MSG <destinataire> <texte>"); return; }
    if (!name_valid(to) || !user_find(to, &u)) { send_to(c, "ERR destinataire inconnu"); return; }
    int len = (int)strlen(rest);
    if (len > MSG_MAX) { send_to(c, "ERR message trop long"); return; }

    /* Copie pour l'administrateur : chiffree avec SA cle publique RSA.
     * Le texte en clair n'est jamais ecrit sur le disque. */
    rsa_encrypt_text((unsigned char *)rest, (size_t)len, admin_n, admin_e, encrypted);
    FILE *f = fopen(LOG_FILE, "a");
    if (f) {
        fprintf(f, "%lu %s %s %ld %s\n", next_id(), c->name, to, (long)time(NULL), encrypted);
        fclose(f);
    }

    Client *target = find_online(to);
    if (target) {
        snprintf(out, sizeof out, "MSG %s %s", c->name, rest);
        send_to(target, out);
        send_to(c, "OK message remis");
    } else {
        send_to(c, "OK destinataire hors ligne : message non remis (l'admin l'a enregistre)");
    }
}

/* FILE <destinataire> <nom> <contenu en hexadecimal> */
static void cmd_file(Client *c, char *rest) {
    User u;
    unsigned char data[FILE_MAX];
    char encrypted[16 * FILE_MAX + 1];
    char clean[NAME_LEN + 1], reply[160];
    char *to = take_word(&rest);
    char *name = take_word(&rest);
    char *hex = take_word(&rest);

    if (!to || !name || !hex) { send_to(c, "ERR usage : FILE <destinataire> <nom> <contenu>"); return; }
    if (!name_valid(to) || !user_find(to, &u)) { send_to(c, "ERR destinataire inconnu"); return; }
    if (filename_clean(name, clean, sizeof clean) != 0) { send_to(c, "ERR nom de fichier invalide"); return; }
    long size = hex_to_bytes(hex, data, sizeof data);
    if (size <= 0) { send_to(c, "ERR fichier vide, invalide ou trop gros (1000 octets maximum)"); return; }

    /* Le fichier est chiffre pour l'admin et mis en attente : personne d'autre ne peut le lire. */
    rsa_encrypt_text(data, (size_t)size, admin_n, admin_e, encrypted);
    unsigned long id = next_id();
    FILE *f = fopen(FILES_FILE, "a");
    if (!f) { send_to(c, "ERR enregistrement impossible"); return; }
    fprintf(f, "%lu %s %s %s %s\n", id, c->name, to, clean, encrypted);
    fclose(f);

    snprintf(reply, sizeof reply, "INFO nouveau fichier en attente de validation (id %lu)", id);
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (clients[i].fd >= 0 && clients[i].state == 2 && clients[i].admin) send_to(&clients[i], reply);
    snprintf(reply, sizeof reply, "OK fichier en attente de validation par l'admin (id %lu)", id);
    send_to(c, reply);
}

/* KEY <utilisateur> : donne sa cle publique RSA */
static void cmd_key(Client *c, char *rest) {
    User u;
    char out[96];
    char *name = take_word(&rest);
    if (!name || !name_valid(name) || !user_find(name, &u)) { send_to(c, "ERR utilisateur inconnu"); return; }
    snprintf(out, sizeof out, "KEY %llu %llu", u.n, u.e);
    send_to(c, out);
}

static void cmd_who(Client *c) {
    char out[USER_LEN * MAX_CLIENTS + 64] = "OK en ligne :";
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (clients[i].fd >= 0 && clients[i].state == 2) {
            strcat(out, " ");
            strcat(out, clients[i].name);
        }
    send_to(c, out);
}

/* ---------- commandes de l'administrateur ---------- */

/* LOG : envoie tous les messages (toujours chiffres pour l'admin) */
static void cmd_log(Client *c) {
    char line[LINE_MAX_LEN], out[LINE_MAX_LEN + 16];
    FILE *f = fopen(LOG_FILE, "r");
    while (f && fgets(line, sizeof line, f)) {
        line[strcspn(line, "\n")] = '\0';
        snprintf(out, sizeof out, "LOGLINE %s", line);
        send_to(c, out);
    }
    if (f) fclose(f);
    send_to(c, "END");
}

/* FILES : liste des fichiers en attente */
static void cmd_files(Client *c) {
    char line[LINE_MAX_LEN], out[300];
    FILE *f = fopen(FILES_FILE, "r");
    while (f && fgets(line, sizeof line, f)) {
        unsigned long id;
        char from[64], to[64], name[128];
        if (sscanf(line, "%lu %63s %63s %127s", &id, from, to, name) == 4) {
            snprintf(out, sizeof out, "LIST %lu %s %s %s", id, from, to, name);
            send_to(c, out);
        }
    }
    if (f) fclose(f);
    send_to(c, "END");
}

/* GET <id> : envoie le fichier en attente (chiffre pour l'admin) */
static void cmd_get(Client *c, char *rest) {
    char line[LINE_MAX_LEN], out[LINE_MAX_LEN + 16];
    char *idstr = take_word(&rest);
    unsigned long id = idstr ? strtoul(idstr, NULL, 10) : 0;
    if (id == 0 || !pending_find(id, line, sizeof line)) { send_to(c, "ERR fichier introuvable"); return; }
    char *after_id = strchr(line, ' ');          /* on enleve le numero au debut */
    snprintf(out, sizeof out, "DATA %s", after_id ? after_id + 1 : "");
    send_to(c, out);
}

/* VALID <id> <contenu> : l'admin a lu le fichier et le renvoie rechiffre avec la cle publique du destinataire */
static void cmd_valid(Client *c, char *rest) {
    char line[LINE_MAX_LEN], out[LINE_MAX_LEN + 200];
    char from[64], to[64], name[128];
    char *idstr = take_word(&rest);
    char *content = take_word(&rest);
    unsigned long id = idstr ? strtoul(idstr, NULL, 10) : 0;

    if (id == 0 || !content) { send_to(c, "ERR usage : VALID <id> <contenu chiffre>"); return; }
    if (!pending_find(id, line, sizeof line)
        || sscanf(line, "%*u %63s %63s %127s", from, to, name) != 3) {
        send_to(c, "ERR fichier introuvable");
        return;
    }
    Client *target = find_online(to);
    if (!target) { send_to(c, "ERR le destinataire est hors ligne : reessayez plus tard"); return; }

    snprintf(out, sizeof out, "FILEDELIV %s %s %s", from, name, content);
    send_to(target, out);
    pending_remove(id);
    send_to(c, "OK fichier valide et envoye");
}

/* REJECT <id> : refuse le fichier */
static void cmd_reject(Client *c, char *rest) {
    char line[LINE_MAX_LEN], info[256];
    char from[64], to[64], name[128];
    char *idstr = take_word(&rest);
    unsigned long id = idstr ? strtoul(idstr, NULL, 10) : 0;

    if (id == 0 || !pending_find(id, line, sizeof line)
        || sscanf(line, "%*u %63s %63s %127s", from, to, name) != 3) {
        send_to(c, "ERR fichier introuvable");
        return;
    }
    pending_remove(id);
    Client *sender = find_online(from);
    if (sender) {
        snprintf(info, sizeof info, "INFO l'administrateur a refuse votre fichier %s", name);
        send_to(sender, info);
    }
    send_to(c, "OK fichier refuse");
}

/* ---------- traitement d'une ligne recue, selon l'etat du client ---------- */

/* Etat 0 : "HELLO <A>" -> Diffie-Hellman signe */
static void step_hello(Client *c, char *line) {
    unsigned long long client_pub;
    char reply[100];
    if (sscanf(line, "HELLO %llu", &client_pub) != 1 || !dh_public_ok(client_pub)) { drop(c); return; }

    u64 secret = dh_random_secret();            /* mon secret, que je ne dis a personne */
    u64 server_pub = dh_public(secret);         /* ma valeur publique */
    /* Je signe les deux valeurs avec ma cle privee RSA. Un pirate au milieu ne peut pas
     * fabriquer cette signature, et le client la verifie avec ma cle publique. */
    u64 signature = rsa_sign(handshake_hash(client_pub, server_pub) % server_key.n, &server_key);
    snprintf(reply, sizeof reply, "HELLO %llu %llu", server_pub, signature);
    send_to(c, reply);                          /* cette reponse part encore en clair... */
    conn_secure(&c->conn, dh_shared(client_pub, secret), 0);   /* ...puis tout est chiffre */
    c->state = 1;
}

/* Etat 1 : "LOGIN <nom> <hachage>" */
static void step_login(Client *c, char *line) {
    char name[64], hash[64];
    User u;
    if (sscanf(line, "LOGIN %63s %63s", name, hash) == 2 && name_valid(name)
        && user_find(name, &u) && strtoull(hash, NULL, 16) == u.hash) {
        if (find_online(name)) { send_to(c, "ERR deja connecte"); drop(c); return; }
        snprintf(c->name, sizeof c->name, "%.16s", name);
        c->admin = u.admin;
        c->state = 2;
        send_to(c, u.admin ? "OK admin" : "OK user");
        fprintf(stderr, "[serveur] %s connecte\n", c->name);
        return;
    }
    send_to(c, "ERR identifiants invalides");
    if (++c->tries >= 3) drop(c);               /* 3 essais maximum */
}

/* Etat 2 : une commande */
static void step_command(Client *c, char *line) {
    char *rest = line;
    char *cmd = take_word(&rest);
    if (!cmd) return;

    if (strcmp(cmd, "QUIT") == 0) drop(c);
    else if (strcmp(cmd, "MSG") == 0) cmd_msg(c, rest);
    else if (strcmp(cmd, "FILE") == 0) cmd_file(c, rest);
    else if (strcmp(cmd, "KEY") == 0) cmd_key(c, rest);
    else if (strcmp(cmd, "WHO") == 0) cmd_who(c);
    else if (strcmp(cmd, "LOG") == 0 || strcmp(cmd, "FILES") == 0 || strcmp(cmd, "GET") == 0
             || strcmp(cmd, "VALID") == 0 || strcmp(cmd, "REJECT") == 0) {
        if (!c->admin) send_to(c, "ERR reserve a l'administrateur");
        else if (strcmp(cmd, "LOG") == 0) cmd_log(c);
        else if (strcmp(cmd, "FILES") == 0) cmd_files(c);
        else if (strcmp(cmd, "GET") == 0) cmd_get(c, rest);
        else if (strcmp(cmd, "VALID") == 0) cmd_valid(c, rest);
        else cmd_reject(c, rest);
    } else {
        send_to(c, "ERR commande inconnue");
    }
}

static void handle_line(Client *c, char *line) {
    if (c->state == 0) step_hello(c, line);
    else if (c->state == 1) step_login(c, line);
    else step_command(c, line);
}

/* ---------- programme principal ---------- */

static void on_stop(int sig) { (void)sig; stop = 1; }

int main(int argc, char **argv) {
    User admin;
    int port = PORT_DEFAULT;

    if (argc >= 2 && strcmp(argv[1], "adduser") == 0) return adduser(argc, argv);
    if (argc >= 2) port = atoi(argv[1]);
    if (argc > 2 || port < 1 || port > 65535) {
        fprintf(stderr, "usage : %s [port]   ou   %s adduser <nom> [admin]\n", argv[0], argv[0]);
        return 1;
    }
    if (key_load("keys/server.key", &server_key) != 0 || server_key.d == 0) {
        fprintf(stderr, "erreur : keys/server.key introuvable (lancez ./keygen server)\n");
        return 1;
    }
    if (!find_admin(&admin)) {
        fprintf(stderr, "erreur : aucun administrateur (lancez ./server adduser <nom> admin)\n");
        return 1;
    }
    admin_n = admin.n;
    admin_e = admin.e;
    mkdir("data", 0700);

    signal(SIGPIPE, SIG_IGN);       /* un client parti ne doit pas tuer le serveur */
    signal(SIGINT, on_stop);        /* Ctrl+C : on s'arrete proprement */
    signal(SIGTERM, on_stop);

    int listener = net_listen(port);
    if (listener < 0) { perror("ecoute"); return 1; }
    for (int i = 0; i < MAX_CLIENTS; i++) clients[i].fd = -1;
    fprintf(stderr, "[serveur] en ecoute sur le port %d (admin : %s)\n", port, admin.name);

    while (!stop) {
        /* 1. On prepare la liste de ce qu'on surveille : le port d'ecoute + chaque client. */
        struct pollfd watch[MAX_CLIENTS + 1];
        int owner[MAX_CLIENTS + 1];         /* numero du client pour chaque case de watch */
        int count = 0;
        watch[count].fd = listener;
        watch[count].events = POLLIN;
        owner[count++] = -1;
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (clients[i].fd < 0) continue;
            watch[count].fd = clients[i].fd;
            watch[count].events = POLLIN;
            owner[count++] = i;
        }

        /* 2. On attend qu'il se passe quelque chose (au plus une demi-seconde). */
        if (poll(watch, (nfds_t)count, 500) < 0) continue;

        /* 3. On traite ce qui s'est passe. */
        for (int k = 0; k < count; k++) {
            if (watch[k].revents == 0) continue;

            if (owner[k] < 0) {                         /* quelqu'un se connecte */
                int fd = accept(listener, NULL, NULL);
                int slot = -1;
                for (int i = 0; i < MAX_CLIENTS && slot < 0; i++)
                    if (clients[i].fd < 0) slot = i;
                if (fd < 0) continue;
                if (slot < 0) { close(fd); continue; }  /* serveur plein */
                memset(&clients[slot], 0, sizeof clients[slot]);
                conn_init(&clients[slot].conn, fd);
                clients[slot].fd = fd;
                clients[slot].since = time(NULL);
                continue;
            }

            Client *c = &clients[owner[k]];             /* un client a envoye quelque chose */
            if (conn_fill(&c->conn) < 0) { drop(c); continue; }
            char line[LINE_MAX_LEN];
            int r;
            while (c->fd >= 0 && (r = conn_get(&c->conn, line, sizeof line)) != 0) {
                if (r < 0) { drop(c); break; }
                handle_line(c, line);
            }
        }

        /* 4. On deconnecte ceux qui n'ont pas fini de se connecter au bout de 10 secondes. */
        for (int i = 0; i < MAX_CLIENTS; i++)
            if (clients[i].fd >= 0 && clients[i].state < 2 && time(NULL) - clients[i].since > 10)
                drop(&clients[i]);
    }

    for (int i = 0; i < MAX_CLIENTS; i++)
        if (clients[i].fd >= 0) close(clients[i].fd);
    close(listener);
    fprintf(stderr, "[serveur] arrete\n");
    return 0;
}
