/* crypto.h - Cryptographie PEDAGOGIQUE sur des entiers de 64 bits.
 * Ce code sert a comprendre RSA et Diffie-Hellman. Il n'est PAS sur en vrai
 * (nombres trop petits). Un vrai chat utiliserait OpenSSL. */
#ifndef CRYPTO_H
#define CRYPTO_H

#include <stddef.h>

typedef unsigned long long u64;

#define DH_P 2305843009213693951ULL   /* 2^61 - 1, nombre premier public */
#define DH_G 37ULL                    /* generateur public */

typedef struct { u64 n, e, d; } RsaKey;   /* cle publique : (n, e) ; cle privee : d */

/* Mathematiques */
u64 mulmod(u64 a, u64 b, u64 m);          /* (a * b) % m sans depassement */
u64 powmod(u64 base, u64 exp, u64 m);     /* base^exp % m */
u64 rand64(void);                         /* nombre aleatoire (/dev/urandom) */

/* RSA */
void rsa_generate(RsaKey *k);
u64 rsa_sign(u64 value, const RsaKey *k);                       /* value^d mod n */
int rsa_verify(u64 value, u64 sig, u64 n, u64 e);               /* 1 si valide */
/* Chiffre chaque octet avec (n, e). out recoit 16 caracteres hexa par octet. */
void rsa_encrypt_text(const unsigned char *data, size_t len, u64 n, u64 e, char *out);
/* Dechiffre ; renvoie la longueur ou -1 si la cle ne convient pas. */
long rsa_decrypt_text(const char *hex, u64 n, u64 d, unsigned char *out, size_t cap);

/* Diffie-Hellman */
u64 dh_random_secret(void);
u64 dh_public(u64 secret);                /* G^secret mod P */
u64 dh_shared(u64 peer_public, u64 secret);
int dh_public_ok(u64 pub);

/* Hachage (FNV-1a, simple) et mot de passe */
u64 hash64(const char *s);
u64 password_hash(const char *user, const char *password);

/* Chiffrement du canal : flux d'octets pseudo-aleatoires XOR (simple) */
typedef struct { u64 state; } Stream;
void stream_init(Stream *s, u64 seed);
unsigned char stream_byte(Stream *s);

/* Outils texte */
void bytes_to_hex(const unsigned char *in, size_t n, char *out);   /* out : 2n+1 */
long hex_to_bytes(const char *hex, unsigned char *out, size_t cap); /* -1 si invalide */

#endif
