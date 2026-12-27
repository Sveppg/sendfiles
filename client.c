#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <unistd.h>
#include <sodium.h>

#include "helper.h"
#include "poet.h"
#include "kx.h"


// maybe method für aes
//byte_t *key = rx();
// local host 
int connect_server(void) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return -1;
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(SERVER_PORT);
    if (inet_pton(AF_INET, SERVER_IP, &addr.sin_addr) != 1 ||
        connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(sock);
        return -1;
    }
    return sock;
}

int send_file(int fd, int sock, const char *name, const byte_t key[KEYLEN]) {
    size_t name_len = strlen(name);
    if (name_len == 0 || name_len > MAX_FILENAME_LEN) return -1;

    // Associated data: 16-byte nonce, one-byte filename length, filename.
    // 16 byter header, 1 byte filename length und filename
    byte_t header[BLOCKLEN + 1 + MAX_FILENAME_LEN];
    if (getrandom(header, BLOCKLEN, 0) != BLOCKLEN) return -1;
    header[BLOCKLEN] = (byte_t)name_len;
    memcpy(header + BLOCKLEN + 1, name, name_len);
    size_t header_len = BLOCKLEN + 1 + name_len;

    poet_ctx_t ctx;
    keysetup_encrypt_only(&ctx, key);
    process_header(&ctx, header, header_len);
    if (write_all(sock, header, header_len) < 0) return -1;

    block current = {0}, next = {0}, encrypted = {0};
    ssize_t n = read_until_eof_or_full(fd, current, BLOCKLEN);
    if (n < 0) return -1;

    // enc final muss komplette byte länge empfangen
    while (n == BLOCKLEN) { 
        ssize_t following = read_until_eof_or_full(fd, next, BLOCKLEN);
        if (following < 0) return -1;
        if (following == 0) break; // final block
        encrypt_block(&ctx, current, encrypted);
        if (write_all(sock, encrypted, BLOCKLEN) < 0) return -1;
        memcpy(current, next, (size_t)following);
        n = following;
    }

    block tag; // 55L
    encrypt_final(&ctx, current, (uint64_t)n, encrypted, tag);
    if (write_all(sock, encrypted, (size_t)n) < 0 ||
        write_all(sock, tag, TAGLEN) < 0) return -1;
    // signalisiert ende, besser als eof
    if (shutdown(sock, SHUT_WR) != 0) return -1;
    byte_t response = 0;
    if (read_exact(sock, &response, 1) != 0 || response != 1) return -1;
    return 0;
}


int main(int argc, char **argv) {

    // Pruefen, ob ein Dateiname uebergeben wurde
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <file>\n", argv[0]);
        return EXIT_FAILURE;
    }

    // Libsodium initialisieren
    if (sodium_init() < 0) {
        fprintf(stderr, "Libsodium initialization failed\n");
        return EXIT_FAILURE;
    }

    // Dateinamen aus dem Pfad extrahieren
    char *copy = strdup(argv[1]);
    if (!copy)
        return EXIT_FAILURE;

    const char *name = basename(copy);

    // Datei zum Lesen oeffnen
    int fd = open(argv[1], O_RDONLY | O_CLOEXEC);

    if (fd < 0) {
        perror("open input");
        free(copy);
        return EXIT_FAILURE;
    }

    // TCP-Verbindung zum Server herstellen
    int sock = connect_server();

    if (sock < 0) {
        perror("connect");
        close(fd);
        free(copy);
        return EXIT_FAILURE;
    }

    // Speicher fuer den POET-Sitzungsschluessel
    byte_t key[KEYLEN] = {0};

    // 1. Libsodium-Schluesselaustausch
    int result = kx_client(sock, key);

    if (result != 0) {
        fprintf(stderr, "Key exchange failed\n");
    } else {

        // 2. Datei mit dem ausgehandelten
        //    Sitzungsschluessel verschluesseln
        result = send_file(fd, sock, name, key);
    }

    // Sitzungsschluessel sicher aus dem RAM entfernen
    sodium_memzero(key, sizeof(key));

    // Ergebnis ausgeben
    if (result != 0) {
        fprintf(stderr,
                "Upload failed (or tag/file rejected by server)\n");
    } else {
        printf("Upload authenticated and saved: %s\n", name);
    }

    // Ressourcen freigeben
    close(sock);
    close(fd);
    free(copy);

    return result == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
