#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto.h"

/* Entier de 128 bits (extension de gcc) : sert uniquement a multiplier sans depasser. */
__extension__ typedef unsigned __int128 u128;

u64 mulmod(u64 a, u64 b, u64 m) {
    return (u64)((u128)a * b % m);
}

u64 powmod(u64 base, u64 exp, u64 m) {      /* exponentiation rapide */
    u64 result = 1 % m;
    base %= m;
    while (exp > 0) {
        if (exp & 1) result = mulmod(result, base, m);
        base = mulmod(base, base, m);
        exp >>= 1;
    }
    return result;
}

u64 rand64(void) {
    static FILE *f = NULL;
    u64 v = 0;
    if (!f) f = fopen("/dev/urandom", "rb");
    if (!f || fread(&v, sizeof v, 1, f) != 1) {
        fprintf(stderr, "erreur : impossible de lire /dev/urandom\n");
        exit(1);
    }
    return v;
}

/* ---------- RSA ---------- */

static int is_prime(u64 n) {                /* division par tous les entiers (n < 2^32) */
    if (n < 2) return 0;
    for (u64 i = 2; i * i <= n; i++)
        if (n % i == 0) return 0;
    return 1;
}

static u64 random_prime(void) {             /* premier entre 2^30 et 2^31 */
    u64 c = (rand64() % (1ULL << 30)) + (1ULL << 30);
    c |= 1;
    while (!is_prime(c)) c += 2;
    return c;
}

/* Inverse de a modulo m (algorithme d'Euclide etendu). -1 s'il n'existe pas. */
static long long mod_inverse(long long a, long long m) {
    long long old_r = a, r = m, old_s = 1, s = 0;
    while (r != 0) {
        long long q = old_r / r, t;
        t = old_r - q * r; old_r = r; r = t;
        t = old_s - q * s; old_s = s; s = t;
    }
    if (old_r != 1) return -1;
    old_s %= m;
    if (old_s < 0) old_s += m;
    return old_s;
}

void rsa_generate(RsaKey *k) {
    for (;;) {
        u64 p = random_prime(), q = random_prime();
        if (p == q) continue;
        long long phi = (long long)(p - 1) * (long long)(q - 1);
        long long d = mod_inverse(65537, phi);
        if (d < 0) continue;
        k->n = p * q;
        k->e = 65537;
        k->d = (u64)d;
        return;
    }
}

u64 rsa_sign(u64 value, const RsaKey *k) {
    return powmod(value % k->n, k->d, k->n);
}

int rsa_verify(u64 value, u64 sig, u64 n, u64 e) {
    return powmod(sig, e, n) == value % n;
}

void rsa_encrypt_text(const unsigned char *data, size_t len, u64 n, u64 e, char *out) {
    for (size_t i = 0; i < len; i++) {
        /* on ajoute 24 bits aleatoires devant l'octet : deux 'a' ne donnent pas le meme chiffre */
        u64 m = ((rand64() & 0xFFFFFFULL) << 8) | data[i];
        sprintf(out + 16 * i, "%016llx", powmod(m, e, n));
    }
    out[16 * len] = '\0';
}

long rsa_decrypt_text(const char *hex, u64 n, u64 d, unsigned char *out, size_t cap) {
    size_t len = strlen(hex);
    if (len % 16 != 0 || len / 16 > cap) return -1;
    for (size_t i = 0; i < len / 16; i++) {
        char block[17];
        memcpy(block, hex + 16 * i, 16);
        block[16] = '\0';
        char *end;
        u64 c = strtoull(block, &end, 16);
        if (*end != '\0') return -1;
        u64 m = powmod(c, d, n);
        if (m >> 32) return -1;                    /* mauvaise cle : resultat incoherent */
        out[i] = (unsigned char)(m & 0xFF);
    }
    return (long)(len / 16);
}

/* ---------- Diffie-Hellman ---------- */

u64 dh_random_secret(void) { return rand64() % (DH_P - 3) + 2; }
u64 dh_public(u64 secret) { return powmod(DH_G, secret, DH_P); }
u64 dh_shared(u64 peer_public, u64 secret) { return powmod(peer_public, secret, DH_P); }
int dh_public_ok(u64 pub) { return pub >= 2 && pub <= DH_P - 2; }

/* ---------- hachage ---------- */

u64 hash64(const char *s) {                 /* FNV-1a */
    u64 h = 1469598103934665603ULL;
    for (; *s; s++) {
        h ^= (unsigned char)*s;
        h *= 1099511628211ULL;
    }
    return h;
}

u64 password_hash(const char *user, const char *password) {
    char buf[512];
    u64 h = 0;
    for (int i = 0; i < 2000; i++) {           /* on repete : ralentit les essais d'un pirate */
        snprintf(buf, sizeof buf, "%llx:%s:%s", h, user, password);
        h = hash64(buf);
    }
    return h;
}

/* ---------- flux chiffrant ---------- */

void stream_init(Stream *s, u64 seed) {
    s->state = seed ? seed : 88172645463325252ULL;
}

unsigned char stream_byte(Stream *s) {      /* xorshift64* */
    u64 x = s->state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    s->state = x;
    return (unsigned char)((x * 2685821657736338717ULL) >> 56);
}

/* ---------- hexadecimal ---------- */

void bytes_to_hex(const unsigned char *in, size_t n, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 15];
    }
    out[2 * n] = '\0';
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

long hex_to_bytes(const char *hex, unsigned char *out, size_t cap) {
    size_t len = strlen(hex);
    if (len % 2 != 0 || len / 2 > cap) return -1;
    for (size_t i = 0; i < len / 2; i++) {
        int hi = hex_value(hex[2 * i]), lo = hex_value(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (unsigned char)(hi << 4 | lo);
    }
    return (long)(len / 2);
}
