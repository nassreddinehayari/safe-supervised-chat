#ifndef CRYPTO_H
#define CRYPTO_H

#include <stddef.h>

typedef unsigned long long u64;

#define DH_P 2305843009213693951ULL
#define DH_G 37ULL

typedef struct { u64 n, e, d; } RsaKey;

u64 mulmod(u64 a, u64 b, u64 m);
u64 powmod(u64 base, u64 exp, u64 m);
u64 rand64(void);

void rsa_generate(RsaKey *k);
u64 rsa_sign(u64 value, const RsaKey *k);
int rsa_verify(u64 value, u64 sig, u64 n, u64 e);

void rsa_encrypt_text(const unsigned char *data, size_t len, u64 n, u64 e, char *out);

long rsa_decrypt_text(const char *hex, u64 n, u64 d, unsigned char *out, size_t cap);

u64 dh_random_secret(void);
u64 dh_public(u64 secret);
u64 dh_shared(u64 peer_public, u64 secret);
int dh_public_ok(u64 pub);

u64 hash64(const char *s);
u64 password_hash(const char *user, const char *password);

typedef struct { u64 state; } Stream;
void stream_init(Stream *s, u64 seed);
unsigned char stream_byte(Stream *s);

void bytes_to_hex(const unsigned char *in, size_t n, char *out);
long hex_to_bytes(const char *hex, unsigned char *out, size_t cap);

#endif
