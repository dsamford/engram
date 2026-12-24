/*
 * server.c - serve an embedded database over Bolt, from the program that
 * embeds it.
 *
 * The listener is over the SAME database this program's own sessions use: a
 * driver that connects and a session opened here see each other's writes.
 *
 * The database is opened with the security configuration file its first
 * argument names (`security = file`). Its [tls] section names the
 * certificate and key the listener presents, so a driver connects to
 * bolt+s://, over TLS, as it does to a deployed server. For this program it
 * also turns authentication off:
 *
 *     [auth]
 *     mode = "off"
 *
 *     [tls]
 *     certificate = "/etc/engram/tls/server.pem"
 *     private_key = "file:/run/secrets/engram-tls-key"
 *
 * An open port has to be asked for. This database authenticates nobody, so
 * serving it at all takes ENGRAM_SERVE_ALLOW_UNAUTHENTICATED, and serving it
 * anywhere but this machine would take ENGRAM_SERVE_ALLOW_OFF_LOOPBACK as
 * well. A database whose configuration requires authentication is held to
 * that configuration instead.
 *
 * Run as `server <configuration file>` it serves, says where, and stops.
 * With `--wait` after the file it serves until a line is read from standard
 * input: connect a driver to the address it prints.
 */

#include "engram.h"

#include <stdio.h>
#include <string.h>

#define S(literal) ((const uint8_t *)(literal)), (sizeof(literal) - 1)
#define Z(string) ((const uint8_t *)(string)), strlen(string)

int main(int argc, char **argv)
{
    engram_options options = 0;
    engram_database db = 0;
    engram_session session = 0;
    engram_server server = 0;
    engram_result result = 0;
    engram_error error = 0;
    const uint8_t *address = NULL;
    size_t address_len = 0;
    int32_t accepting = 0;
    int32_t stopped = 0;
    int32_t status;

    if (argc < 2) {
        fprintf(stderr, "usage: server <configuration file> [--wait]\n");
        return 2;
    }
    engram_options_new(&options, NULL);
    engram_options_set(options, S("security"), S("file"), NULL);
    engram_options_set(options, S("security.file"), Z(argv[1]), NULL);
    status = engram_database_open(options, &db, &error);
    engram_options_free(options);
    if (status != ENGRAM_OK) {
        const uint8_t *message = NULL;
        size_t len = 0;
        engram_error_message(error, &message, &len);
        fprintf(stderr, "could not open: %s\n", (const char *)message);
        engram_error_free(error);
        return 1;
    }
    engram_session_open(db, &session, NULL);
    if (engram_session_run(session, S("CREATE (:Greeting {text: 'hello, driver'})"), NULL, 0, 0, &result, NULL) !=
        ENGRAM_OK) {
        return 1;
    }
    engram_result_free(result);

    /* With no flag, serving a database that authenticates nobody is
     * refused - and the error says what to say to mean it. */
    status = engram_database_serve(db, S("127.0.0.1:0"), 0, &server, &error);
    if (status != ENGRAM_ERR_NOT_OFFERED) return 1;
    engram_error_free(error);

    /* Port 0 asks the system for a free port; the address says which. */
    status = engram_database_serve(db, S("127.0.0.1:0"), ENGRAM_SERVE_ALLOW_UNAUTHENTICATED, &server, &error);
    if (status != ENGRAM_OK) {
        const uint8_t *message = NULL;
        size_t len = 0;
        engram_error_message(error, &message, &len);
        fprintf(stderr, "could not serve: %s\n", (const char *)message);
        engram_error_free(error);
        return 1;
    }
    engram_server_address(server, &address, &address_len, NULL);
    engram_server_accepting(server, &accepting, NULL);
    printf("serving on bolt+s://%s (accepting: %d)\n", (const char *)address, (int)accepting);

    if (argc > 2 && strcmp(argv[2], "--wait") == 0) {
        char line[16];
        printf("press Enter to stop\n");
        /* Said now, not when the program ends: standard output into a pipe
         * is buffered, and what reads it is waiting for the address. */
        fflush(stdout);
        if (fgets(line, sizeof line, stdin) == NULL) {
            line[0] = 0;
        }
    }

    /* Stop this listener. The database and its sessions go on. */
    engram_server_shutdown(server, 5000, &stopped, NULL);
    engram_server_free(server);
    if (engram_session_run(session, S("MATCH (g:Greeting) RETURN g.text"), NULL, 0, 0, &result, NULL) != ENGRAM_OK) {
        return 1;
    }
    engram_result_free(result);

    engram_session_close(session);
    engram_database_close(db, ENGRAM_DEFAULT_CLOSE_GRACE_MS, NULL);
    return (accepting == 1 && stopped == 1 && address_len > 0) ? 0 : 1;
}
