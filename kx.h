
#ifndef KX_H
#define KX_H

#include <sodium.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <stdio.h>

#include "helper.h"
#include "poet.h"

// Schluesseldatei mit genau der erwarteten Laenge lesen
static inline int kx_load_key(
    const char *filename,
    unsigned char *key,
    size_t key_len
) {
    int fd = open(filename, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        perror(filename);
        return -1;
    }

    struct stat st;
    int result = -1;

    if (fstat(fd, &st) == 0 &&
        S_ISREG(st.st_mode) &&
        st.st_size == (off_t)key_len &&
        read_exact(fd, key, key_len) == 0) {
        result = 0;
    }

    if (close(fd) != 0)
        result = -1;

    return result;
}

// 32-Byte-Sitzungsschluessel in einen
// POET-Schluessel ableiten
static inline int derive_poet_key(
    const unsigned char session_key[crypto_kx_SESSIONKEYBYTES],
    byte_t key[KEYLEN]
) {
    return crypto_generichash(
        key, KEYLEN,
        session_key, crypto_kx_SESSIONKEYBYTES,
        NULL, 0
    );
}

// CLIENT: Schluesselaustausch und Signaturpruefung
static inline int kx_client(
    int sock,
    byte_t key[KEYLEN]
) {
    unsigned char pk[crypto_kx_PUBLICKEYBYTES];
    unsigned char sk[crypto_kx_SECRETKEYBYTES];
    unsigned char server_pk[crypto_kx_PUBLICKEYBYTES];
    unsigned char signature[crypto_sign_BYTES];
    unsigned char trusted_pk[crypto_sign_PUBLICKEYBYTES];
    unsigned char tx[crypto_kx_SESSIONKEYBYTES];

    int result = -1;

    sodium_memzero(key, KEYLEN);
    sodium_memzero(sk, sizeof(sk));
    sodium_memzero(tx, sizeof(tx));

    do {
        // Vertrauenswuerdigen Signaturschluessel laden
        if (kx_load_key("server.pk", trusted_pk,
                        sizeof(trusted_pk)) != 0) {
            fprintf(stderr, "Cannot load server.pk\n");
            break;
        }

        // Temporaeres Schluesselpaar erzeugen
        if (crypto_kx_keypair(pk, sk) != 0)
            break;

        // Client Public Key senden
        if (write_all(sock, pk, sizeof(pk)) != 0)
            break;

        // Server Public Key empfangen
        if (read_exact(sock, server_pk,
                       sizeof(server_pk)) != 0)
            break;

        // Signatur empfangen
        if (read_exact(sock, signature,
                       sizeof(signature)) != 0)
            break;

        // Signatur des Servers verifizieren
        if (crypto_sign_verify_detached(
                signature,
                server_pk,
                sizeof(server_pk),
                trusted_pk) != 0) {

            fprintf(stderr,
                    "Invalid server signature! "
                    "Connection aborted.\n");
            break;
        }

        printf("Server signature verified.\n");

        // Sitzungsschluessel erst nach Pruefung berechnen
        if (crypto_kx_client_session_keys(
                NULL, tx, pk, sk, server_pk) != 0)
            break;

        // POET-Schluessel ableiten
        if (derive_poet_key(tx, key) != 0)
            break;

        result = 0;

    } while (0);

    // Geheime Schluessel immer loeschen
    sodium_memzero(sk, sizeof(sk));
    sodium_memzero(tx, sizeof(tx));

    if (result != 0)
        sodium_memzero(key, KEYLEN);

    return result;
}

// SERVER: Public Key signieren und Schluessel ableiten
static inline int kx_server(
    int sock,
    byte_t key[KEYLEN]
) {
    unsigned char pk[crypto_kx_PUBLICKEYBYTES];
    unsigned char sk[crypto_kx_SECRETKEYBYTES];
    unsigned char client_pk[crypto_kx_PUBLICKEYBYTES];
    unsigned char signature[crypto_sign_BYTES];
    unsigned char sign_sk[crypto_sign_SECRETKEYBYTES];
    unsigned char rx[crypto_kx_SESSIONKEYBYTES];

    int result = -1;

    sodium_memzero(key, KEYLEN);
    sodium_memzero(sk, sizeof(sk));
    sodium_memzero(sign_sk, sizeof(sign_sk));
    sodium_memzero(rx, sizeof(rx));

    do {
        // Privaten Signaturschluessel laden
        if (kx_load_key("server.sk", sign_sk,
                        sizeof(sign_sk)) != 0) {
            fprintf(stderr, "Cannot load server.sk\n");
            break;
        }

        // Temporaeres Schluesselpaar erzeugen
        if (crypto_kx_keypair(pk, sk) != 0)
            break;

        // Client Public Key empfangen
        if (read_exact(sock, client_pk,
                       sizeof(client_pk)) != 0)
            break;

        // Server Public Key signieren
        if (crypto_sign_detached(
                signature,
                NULL,
                pk,
                sizeof(pk),
                sign_sk) != 0)
            break;

        // Server Public Key senden
        if (write_all(sock, pk, sizeof(pk)) != 0)
            break;

        // Signatur senden
        if (write_all(sock, signature,
                      sizeof(signature)) != 0)
            break;

        // Gemeinsamen Sitzungsschluessel berechnen
        if (crypto_kx_server_session_keys(
                rx, NULL, pk, sk, client_pk) != 0)
            break;

        // POET-Schluessel ableiten
        if (derive_poet_key(rx, key) != 0)
            break;

        result = 0;

    } while (0);

    // Geheime Schluessel immer loeschen
    sodium_memzero(sk, sizeof(sk));
    sodium_memzero(sign_sk, sizeof(sign_sk));
    sodium_memzero(rx, sizeof(rx));

    if (result != 0)
        sodium_memzero(key, KEYLEN);

    return result;
}

#endif

