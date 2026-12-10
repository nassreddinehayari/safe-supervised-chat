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

static Conn conn;                 /* ma connexion au serveur */
static RsaKey me;                 /* ma cle RSA (avec la partie privee) */
static char my_name[USER_LEN + 1];
static int is_admin = 0;

/* ---------- ce que le serveur peut nous envoyer sans qu'on l'ait demande ---------- */

static int is_async(const char *line) {
    return strncmp(line, "MSG ", 4) == 0 || strncmp(line, "FILEDELIV ", 10) == 0
           || strncmp(line, "INFO ", 5) == 0;
}

/* Un fichier arrive : on le dechiffre avec NOTRE cle privee et on l'enregistre dans recus/ */
static void receive_file(char *from, char *name, char *hex) {
    unsigned char data[FILE_MAX + 1];
    char clean[NAME_LEN + 1], path[256];
    long size = rsa_decrypt_text(hex, me.n, me.d, data, sizeof data);
    if (size < 0 || filename_clean(name, clean, sizeof clean) != 0 || !name_valid(from)) {
        printf("[fichier] reception impossible (fichier illisible)\n");
        return;
    }
    mkdir("recus", 0755);
    snprintf(path, sizeof path, "recus/%s_%s", from, clean);
    FILE *f = fopen(path, "wb");
    if (f && fwrite(data, 1, (size_t)size, f) == (size_t)size)
        printf("[fichier] %s vous a envoye un fichier valide par l'admin : %s (%ld octets)\n", from, path, size);
    else
        printf("[fichier] ecriture de %s impossible\n", path);
    if (f) fclose(f);
}

static void handle_async(char *line) {
    char *rest = line;
    char *kind = take_word(&rest);
    if (strcmp(kind, "MSG") == 0) {
        char *from = take_word(&rest);
        printf("[%s] ", from ? from : "?");
        print_clean(rest);
        putchar('\n');
    } else if (strcmp(kind, "FILEDELIV") == 0) {
        char *from = take_word(&rest);
        char *name = take_word(&rest);
        char *hex = take_word(&rest);
        if (from && name && hex) receive_file(from, name, hex);
    } else {
        printf("[info] ");
        print_clean(rest);
        putchar('\n');
    }
    fflush(stdout);
}

/* Attend la reponse du serveur a notre commande. Si des messages arrivent entre-temps,
 * on les affiche et on continue d'attendre. */
static int wait_reply(char *line, int cap) {
    for (;;) {
        if (conn_wait(&conn, line, cap) != 0) return -1;
        if (!is_async(line)) return 0;
        handle_async(line);
    }
}

/* Envoie une commande et recupere la reponse. */
static int request(const char *command, char *reply, int cap) {
    if (conn_send(&conn, command) != 0) return -1;
    return wait_reply(reply, cap);
}

static void show(const char *line) {
    print_clean(line);
    putchar('\n');
}

/* ---------- commandes de tous les utilisateurs ---------- */

static void do_msg(char *args) {
    char reply[256], command[MSG_MAX + 64];
    if (!args || !strchr(args, ' ')) { puts("usage : /msg <utilisateur> <texte>"); return; }
    snprintf(command, sizeof command, "MSG %s", args);
    if (request(command, reply, sizeof reply) == 0) show(reply);
}

static void do_send(char *args) {
    char reply[256], command[2 * FILE_MAX + 2 * NAME_LEN + 64];
    unsigned char data[FILE_MAX + 1];
    char *rest = args ? args : "";
    char *to = take_word(&rest);
    char *path = take_word(&rest);
    if (!to || !path) { puts("usage : /send <utilisateur> <fichier>"); return; }

    FILE *f = fopen(path, "rb");
    if (!f) { printf("fichier %s introuvable\n", path); return; }
    size_t size = fread(data, 1, sizeof data, f);
    fclose(f);
    if (size == 0 || size > FILE_MAX) { printf("le fichier doit faire entre 1 et %d octets\n", FILE_MAX); return; }

    const char *base = strrchr(path, '/');             /* nom sans le dossier */
    base = base ? base + 1 : path;
    int len = snprintf(command, sizeof command, "FILE %s %.*s ", to, NAME_LEN, base);
    bytes_to_hex(data, size, command + len);           /* le contenu, en hexadecimal */
    if (request(command, reply, sizeof reply) == 0) show(reply);
}

/* ---------- commandes de l'administrateur ---------- */

/* /log : lit tous les messages (chiffres pour l'admin) et les dechiffre avec ma cle privee */
static void do_log(void) {
    char line[LINE_MAX_LEN];
    if (conn_send(&conn, "LOG") != 0) return;
    while (wait_reply(line, sizeof line) == 0 && strcmp(line, "END") != 0) {
        char *rest = line;
        char *tag = take_word(&rest);                  /* "LOGLINE" */
        char *id = take_word(&rest);
        char *from = take_word(&rest);
        char *to = take_word(&rest);
        char *when = take_word(&rest);                 /* l'heure : on ne l'affiche pas */
        if (!tag || strcmp(tag, "LOGLINE") != 0 || !id || !from || !to || !when) {
            if (tag) show(tag);                        /* par exemple une erreur */
            return;
        }
        unsigned char text[MSG_MAX + 1];
        long size = rsa_decrypt_text(rest, me.n, me.d, text, MSG_MAX);
        printf("#%s %s -> %s : ", id, from, to);
        if (size < 0) {
            puts("(illisible)");
        } else {
            text[size] = '\0';
            print_clean((char *)text);
            putchar('\n');
        }
    }
}

/* /files : liste des fichiers en attente */
static void do_files(void) {
    char line[LINE_MAX_LEN];
    if (conn_send(&conn, "FILES") != 0) return;
    while (wait_reply(line, sizeof line) == 0 && strcmp(line, "END") != 0) {
        char *rest = line;
        char *tag = take_word(&rest);                  /* "LIST" */
        char *id = take_word(&rest);
        char *from = take_word(&rest);
        char *to = take_word(&rest);
        char *name = take_word(&rest);
        if (!tag || strcmp(tag, "LIST") != 0 || !id || !from || !to || !name) return;
        printf("#%s : %s -> %s : %s\n", id, from, to, name);
    }
}

/* Telecharge le fichier en attente n° id et le dechiffre avec ma cle privee.
 * Retourne sa taille, ou -1. Remplit from, to et name. */
static long fetch_file(const char *id, unsigned char *data, int cap, char *from, char *to, char *name) {
    char line[LINE_MAX_LEN], command[64];
    snprintf(command, sizeof command, "GET %s", id);
    if (request(command, line, sizeof line) != 0) return -1;

    char *rest = line;
    char *tag = take_word(&rest);                      /* "DATA" */
    char *f = take_word(&rest);
    char *t = take_word(&rest);
    char *n = take_word(&rest);
    if (!tag || strcmp(tag, "DATA") != 0 || !f || !t || !n) {
        show(line);
        return -1;
    }
    snprintf(from, 64, "%s", f);
    snprintf(to, 64, "%s", t);
    snprintf(name, 128, "%s", n);
    long size = rsa_decrypt_text(rest, me.n, me.d, data, (size_t)cap);
    if (size < 0) puts("fichier illisible (mauvaise cle ?)");
    return size;
}

/* /view <id> : lire un fichier en attente */
static void do_view(char *id) {
    unsigned char data[FILE_MAX + 1];
    char from[64], to[64], name[128];
    if (!id) { puts("usage : /view <id>"); return; }
    long size = fetch_file(id, data, FILE_MAX, from, to, name);
    if (size < 0) return;
    data[size] = '\0';
    printf("--- %s -> %s : %s (%ld octets) ---\n", from, to, name, size);
    print_clean((char *)data);
    printf("\n--- fin ---\n");
}

/* /ok <id> : valider. Je lis le fichier, puis je le rechiffre avec la cle publique du destinataire. */
static void do_ok(char *id) {
    unsigned char data[FILE_MAX + 1];
    char from[64], to[64], name[128], command[100], line[256];
    char out[16 * FILE_MAX + 100];
    unsigned long long n, e;
    if (!id) { puts("usage : /ok <id>"); return; }

    long size = fetch_file(id, data, FILE_MAX, from, to, name);
    if (size < 0) return;

    snprintf(command, sizeof command, "KEY %s", to);   /* la cle publique du destinataire */
    if (request(command, line, sizeof line) != 0) return;
    if (sscanf(line, "KEY %llu %llu", &n, &e) != 2) { show(line); return; }

    int len = snprintf(out, sizeof out, "VALID %s ", id);
    rsa_encrypt_text(data, (size_t)size, n, e, out + len);
    if (request(out, line, sizeof line) == 0) show(line);
}

/* /no <id> : refuser */
static void do_no(char *id) {
    char command[64], reply[256];
    if (!id) { puts("usage : /no <id>"); return; }
    snprintf(command, sizeof command, "REJECT %s", id);
    if (request(command, reply, sizeof reply) == 0) show(reply);
}

static void do_who(void) {
    char reply[1024];
    if (request("WHO", reply, sizeof reply) == 0) show(reply);
}

static void do_help(void) {
    puts("/msg <user> <texte>    envoyer un message");
    puts("/send <user> <fichier> envoyer un fichier (1000 octets max, valide par l'admin)");
    puts("/who                   qui est en ligne");
    puts("/quit                  quitter");
    if (is_admin) {
        puts("--- administrateur ---");
        puts("/log                   lire tous les messages");
        puts("/files                 fichiers en attente");
        puts("/view <id>             lire un fichier en attente");
        puts("/ok <id>               valider et envoyer au destinataire");
        puts("/no <id>               refuser");
    }
}

/* Execute la commande tapee au clavier. Retourne 1 pour quitter. */
static int run_command(char *input) {
    char *rest = input;
    char *cmd = take_word(&rest);
    while (*rest == ' ') rest++;
    char *arg = *rest ? rest : NULL;                   /* tout ce qui suit la commande */

    if (strcmp(cmd, "/quit") == 0) return 1;
    if (strcmp(cmd, "/msg") == 0) do_msg(arg);
    else if (strcmp(cmd, "/send") == 0) do_send(arg);
    else if (strcmp(cmd, "/who") == 0) do_who();
    else if (strcmp(cmd, "/help") == 0) do_help();
    else if (is_admin && strcmp(cmd, "/log") == 0) do_log();
    else if (is_admin && strcmp(cmd, "/files") == 0) do_files();
    else if (is_admin && strcmp(cmd, "/view") == 0) do_view(arg);
    else if (is_admin && strcmp(cmd, "/ok") == 0) do_ok(arg);
    else if (is_admin && strcmp(cmd, "/no") == 0) do_no(arg);
    else puts("commande inconnue (tapez /help)");
    fflush(stdout);
    return 0;
}

/* ---------- connexion ---------- */

/* Diffie-Hellman + verification de la signature du serveur. 0 = ok. */
static int connect_secure(const char *host, int port, const RsaKey *server) {
    char line[256];
    unsigned long long server_pub, signature;
    int fd = net_connect(host, port);
    if (fd < 0) { perror("connexion"); return -1; }
    conn_init(&conn, fd);

    u64 secret = dh_random_secret();               /* mon secret, que je ne dis a personne */
    u64 client_pub = dh_public(secret);            /* ma valeur publique */
    snprintf(line, sizeof line, "HELLO %llu", client_pub);
    if (conn_send(&conn, line) != 0 || conn_wait(&conn, line, sizeof line) != 0
        || sscanf(line, "HELLO %llu %llu", &server_pub, &signature) != 2 || !dh_public_ok(server_pub)) {
        fprintf(stderr, "erreur : reponse du serveur invalide\n");
        return -1;
    }
    /* Le vrai serveur a signe nos deux valeurs avec sa cle privee. Je verifie avec sa cle
     * publique (que j'avais deja) : un pirate ne peut pas fabriquer cette signature. */
    if (!rsa_verify(handshake_hash(client_pub, server_pub) % server->n, signature, server->n, server->e)) {
        fprintf(stderr, "ALERTE : signature du serveur invalide, connexion refusee (attaque possible)\n");
        return -1;
    }
    puts("Serveur authentifie (signature RSA valide), canal chiffre etabli.");
    conn_secure(&conn, dh_shared(server_pub, secret), 1);
    return 0;
}

/* Envoie le hachage du mot de passe. Retourne 0 si accepte. */
static int do_login(void) {
    char password[128], line[256], command[160];
    if (read_password("Mot de passe : ", password, sizeof password) != 0) return -1;
    /* Seul le HACHAGE quitte cet ordinateur, et il voyage dans le canal chiffre. */
    snprintf(command, sizeof command, "LOGIN %s %llx", my_name, password_hash(my_name, password));
    memset(password, 0, sizeof password);
    if (conn_send(&conn, command) != 0 || conn_wait(&conn, line, sizeof line) != 0) return -1;
    if (strcmp(line, "OK admin") == 0) { is_admin = 1; return 0; }
    if (strcmp(line, "OK user") == 0) return 0;
    fprintf(stderr, "connexion refusee : %s\n", line);
    return -1;
}

int main(int argc, char **argv) {
    char path[64], line[LINE_MAX_LEN], input[1024];
    RsaKey server;

    if (argc < 2 || argc > 4 || !name_valid(argv[1])) {
        fprintf(stderr, "usage : %s <nom> [hote] [port]\n", argv[0]);
        return 1;
    }
    snprintf(my_name, sizeof my_name, "%s", argv[1]);
    const char *host = argc >= 3 ? argv[2] : "127.0.0.1";
    int port = argc == 4 ? atoi(argv[3]) : PORT_DEFAULT;
    if (port < 1 || port > 65535) { fprintf(stderr, "port invalide\n"); return 1; }

    snprintf(path, sizeof path, "keys/%s.key", my_name);
    if (key_load(path, &me) != 0 || me.d == 0) {
        fprintf(stderr, "erreur : %s introuvable (lancez ./keygen %s)\n", path, my_name);
        return 1;
    }
    if (key_load("keys/server.pub", &server) != 0) {
        fprintf(stderr, "erreur : keys/server.pub introuvable (copiez la cle publique du serveur)\n");
        return 1;
    }

    if (connect_secure(host, port, &server) != 0) return 1;
    if (do_login() != 0) { close(conn.fd); return 1; }
    printf("Connecte en tant que %s%s. Tapez /help.\n", my_name, is_admin ? " (administrateur)" : "");
    fflush(stdout);

    setvbuf(stdin, NULL, _IONBF, 0);       /* pas de tampon sur le clavier, pour que poll() soit juste */
    int quit = 0;
    while (!quit) {
        /* Des lignes sont deja arrivees du serveur : on les affiche d'abord. */
        int r = conn_get(&conn, line, sizeof line);
        if (r < 0) break;
        if (r == 1) {
            if (is_async(line)) handle_async(line);
            continue;
        }

        /* Sinon on attend : soit une frappe au clavier, soit un message du serveur. */
        struct pollfd watch[2] = { { 0, POLLIN, 0 }, { conn.fd, POLLIN, 0 } };
        if (poll(watch, 2, -1) < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (watch[1].revents != 0 && conn_fill(&conn) < 0) {
            puts("connexion perdue");
            break;
        }
        if (watch[0].revents != 0) {
            if (!fgets(input, sizeof input, stdin)) break;          /* fin de l'entree */
            input[strcspn(input, "\r\n")] = '\0';
            if (input[0] == '\0') continue;
            if (input[0] == '/') quit = run_command(input);
            else puts("commande inconnue (tapez /help)");
        }
    }
    conn_send(&conn, "QUIT");
    close(conn.fd);
    return 0;
}
