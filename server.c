#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include "helper.h"
#include "poet.h"
#include "kx.h"

// Eine Datei und die dazugehoerigen Ressourcen pro Upload.
typedef struct {
    int encrypted_fd;
    int plain_fd;
    char encrypted_name[MAX_FILENAME_LEN + 5];
    char temp_name[32];
    bool encrypted_created;
    bool temp_created;
} upload_t;

// read_exact() und write_all() kommen aus helper.h.

// Keine Pfadtrenner, NUL-Zeichen, Steuerzeichen oder Punktverzeichnisse.
static bool valid_filename(const byte_t *name, size_t len) {
    if (len == 0 || (len == 1 && name[0] == '.') ||
        (len == 2 && name[0] == '.' && name[1] == '.')) return false;
    for (size_t i = 0; i < len; ++i) {
        if (name[i] == 0 || name[i] == '/' || name[i] == '\\' || name[i] < 32)
            return false;
    }
    return true;
}

static void init_upload(upload_t *u) {
    memset(u, 0, sizeof(*u));
    u->encrypted_fd = -1;
    u->plain_fd = -1;
    strcpy(u->temp_name, ".poet-upload-XXXXXX");
}

// Zentraler Cleanup: wird genau einmal nach der Verarbeitung aufgerufen.
static void cleanup_upload(upload_t *u) {
    if (u->plain_fd >= 0) close(u->plain_fd);
    if (u->encrypted_fd >= 0) close(u->encrypted_fd);
    if (u->temp_created) unlink(u->temp_name);
    if (u->encrypted_created) unlink(u->encrypted_name);
}

// Der Sender signalisiert das Ende mit shutdown(sock, SHUT_WR).
// Die letzten TAGLEN Bytes sind der POET-Authentifizierungs-Tag.
static int receive_payload(int sock, int fd, uint64_t *payload_len) {
    byte_t buffer[BUF_LEN];
    *payload_len = 0;
    for (;;) {
        ssize_t n = read(sock, buffer, sizeof(buffer));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return -1;
        if (n == 0) break;
        if (*payload_len > UINT64_MAX - (uint64_t)n) return -1;
        if (write_all(fd, buffer, (size_t)n) < 0) return -1;
        *payload_len += (uint64_t)n;
    }
    return *payload_len >= TAGLEN ? 0 : -1;
}

// Liest den vollstaendigen Header: IV (16), Dateinamenlaenge (1), Dateiname.
static int receive_header(int sock, byte_t *header,
                          size_t *header_len, char *filename) {
    if (read_exact(sock, header, BLOCKLEN + 1) < 0) return -1;
    size_t name_len = header[BLOCKLEN];
    if (name_len == 0 || name_len > MAX_FILENAME_LEN) return -1;
    if (read_exact(sock, header + BLOCKLEN + 1, name_len) < 0) return -1;
    if (!valid_filename(header + BLOCKLEN + 1, name_len)) return -1;
    memcpy(filename, header + BLOCKLEN + 1, name_len);
    filename[name_len] = '\0';
    *header_len = BLOCKLEN + 1 + name_len;
    return 0;
}

// POET decodiert alle Bloecke. Authentifizierung erfolgt in decrypt_final().
// Die Ausgabedatei ist bis zur erfolgreichen Pruefung nur temporaer.
static int decrypt_payload(int encrypted_fd, int plain_fd,
                           const byte_t *header, size_t header_len,
                           uint64_t payload_len, const byte_t key[KEYLEN]) {
    uint64_t cipher_len = payload_len - TAGLEN;
    uint64_t preceding = cipher_len == 0 ? 0 : (cipher_len - 1) / BLOCKLEN;
    size_t final_len = (size_t)(cipher_len - preceding * BLOCKLEN);

    if (lseek(encrypted_fd, BLOCKLEN, SEEK_SET) < 0) return -1;

    poet_ctx_t ctx;
    keysetup(&ctx, key);
    process_header(&ctx, header, header_len);

    block c = {0}, m = {0}, tag = {0};
    for (uint64_t i = 0; i < preceding; ++i) {
        if (read_exact(encrypted_fd, c, BLOCKLEN) < 0) return -1;
        decrypt_block(&ctx, c, m);
        if (write_all(plain_fd, m, BLOCKLEN) < 0) return -1;
    }
    if (read_exact(encrypted_fd, c, final_len) < 0) return -1;
    if (read_exact(encrypted_fd, tag, TAGLEN) < 0) return -1;
    if (decrypt_final(&ctx, c, final_len, tag, m) != SUCCESS) {
        fprintf(stderr, "POET-Tag ungueltig: Upload verworfen\n");
        return -1;
    }
    if (write_all(plain_fd, m, final_len) < 0) return -1;
    return fsync(plain_fd);
}

// Bearbeitung: keine eigene Ressourcenfreigabe, nur fruehe Returns.
static int process_upload(int sock, upload_t *u,
                          const byte_t *header, size_t header_len,
                          const char *filename, const byte_t key[KEYLEN]) {
    // .enc: IV || Ciphertext || Tag
    if (write_all(u->encrypted_fd, header, BLOCKLEN) < 0) return -1;
    uint64_t payload_len;
    if (receive_payload(sock, u->encrypted_fd, &payload_len) < 0) return -1;

    u->plain_fd = mkstemp(u->temp_name);
    if (u->plain_fd < 0) return -1;
    u->temp_created = true;
    if (fchmod(u->plain_fd, 0600) < 0) return -1;

    if (decrypt_payload(u->encrypted_fd, u->plain_fd, header,
                        header_len, payload_len, key) < 0) return -1;

    // Vor der Veroeffentlichung muss auch close() erfolgreich sein.
    int fd = u->plain_fd;
    u->plain_fd = -1;
    if (close(fd) < 0) return -1;

    // link() scheitert, wenn die Zieldatei bereits existiert.
    // Erst ein gueltiger POET-Tag erlaubt die Veroeffentlichung.
    if (link(u->temp_name, filename) < 0) return -1;
    return 0;
}

static int save_and_verify(int sock, const byte_t key[KEYLEN]) {
    byte_t header[BLOCKLEN + 1 + MAX_FILENAME_LEN];
    char filename[MAX_FILENAME_LEN + 1];
    size_t header_len;
    if (receive_header(sock, header, &header_len, filename) < 0) return -1;

    upload_t u;
    init_upload(&u);
    int len = snprintf(u.encrypted_name, sizeof(u.encrypted_name),
                       "%s.enc", filename);
    if (len < 0 || (size_t)len >= sizeof(u.encrypted_name)) return -1;

    // O_RDWR wird benoetigt, damit wir die .enc-Datei danach lesen koennen.
    u.encrypted_fd = open(u.encrypted_name,
                          O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW,
                          0600);
    if (u.encrypted_fd < 0) {
        perror("create .enc");
        return -1;
    }
    u.encrypted_created = true;

    int result = process_upload(sock, &u, header, header_len, filename, key);
    cleanup_upload(&u);
    return result;
}

static void *client_handler(void *ptr) {
    int sock = *(int *)ptr;
    free(ptr);

    // Verhindert unbegrenztes Blockieren einzelner read()-Aufrufe.
    struct timeval timeout = {.tv_sec = 30};
    (void)setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    byte_t key[KEYLEN] = {0};
    int ok = kx_server(sock, key);
    if (ok == 0) ok = save_and_verify(sock, key);
    sodium_memzero(key, sizeof(key));
    byte_t response = ok == 0 ? 1 : 0;
    // MSG_NOSIGNAL verhindert SIGPIPE bei vorzeitigem Client-Abbruch.
    (void)send(sock, &response, 1, MSG_NOSIGNAL);
    close(sock);
    return NULL;
}

int main(void) {
    if (sodium_init() < 0) return EXIT_FAILURE;
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) { perror("socket"); return EXIT_FAILURE; }

    int opt = 1;
    (void)setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(SERVER_PORT);
    if (inet_pton(AF_INET, SERVER_IP, &addr.sin_addr) != 1 ||
        bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0 ||
        listen(sock, 10) < 0) {
        perror("bind/listen");
        close(sock);
        return EXIT_FAILURE;
    }

    printf("POET server listening on %s:%d\n", SERVER_IP, SERVER_PORT);
    fflush(stdout);

    for (;;) {
        int incoming = accept(sock, NULL, NULL);
        if (incoming < 0) {
            if (errno == EINTR) continue;
            perror("accept");
            continue;
        }

        int *p = malloc(sizeof(*p));
        if (!p) { close(incoming); continue; }
        *p = incoming;

        pthread_t thread;
        int err = pthread_create(&thread, NULL, client_handler, p);
        if (err != 0) {
            errno = err;
            perror("pthread_create");
            close(incoming);
            free(p);
            continue;
        }
        (void)pthread_detach(thread);
    }
}
