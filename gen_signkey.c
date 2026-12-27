#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>

// Schluessel in eine Datei schreiben.
// O_EXCL verhindert, dass vorhandene
// Schluessel versehentlich ueberschrieben werden.
static int save_key(const char *filename,
                    const unsigned char *key,
                    size_t key_len,
                    mode_t permissions) {

    int fd = open(filename,
                  O_WRONLY | O_CREAT | O_EXCL,
                  permissions);

    if (fd < 0) {
        perror(filename);
        return -1;
    }
    size_t written = 0;
    while (written < key_len) {
        ssize_t n = write(fd, key + written,
                          key_len - written);
        if (n <= 0) {
            perror("write");
            close(fd);
            unlink(filename);
            return -1;
        }
        written += (size_t)n;
    }

    if (close(fd) != 0) {
        perror("close");
        unlink(filename);
        return -1;
    }

    return 0;
}

int main(void) {

    if (sodium_init() < 0) {
        fprintf(stderr, "Libsodium initialization failed\n");
        return EXIT_FAILURE;
    }

    unsigned char pk[crypto_sign_PUBLICKEYBYTES];
    unsigned char sk[crypto_sign_SECRETKEYBYTES];

    // Signaturschluesselpaar erzeugen
    if (crypto_sign_keypair(pk, sk) != 0) {
        fprintf(stderr, "Key generation failed\n");
        return EXIT_FAILURE;
    }

    // Privaten Schluessel nur fuer Besitzer lesbar
    if (save_key("server.sk", sk, sizeof(sk), 0600) != 0) {
        sodium_memzero(sk, sizeof(sk));
        return EXIT_FAILURE;
    }

    // Oeffentlichen Schluessel speichern
    if (save_key("server.pk", pk, sizeof(pk), 0644) != 0) {
        unlink("server.sk");
        sodium_memzero(sk, sizeof(sk));
        return EXIT_FAILURE;
    }

    // Privaten Schluessel aus dem Speicher entfernen
    sodium_memzero(sk, sizeof(sk));

    printf("Signaturschluesselpaar erstellt!\n");
    printf("server.pk: %zu Bytes\n", sizeof(pk));
    printf("server.sk: %zu Bytes\n", sizeof(sk));

    return EXIT_SUCCESS;
}
