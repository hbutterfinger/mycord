/* Start of old code / P1 of assignment
#include <stdbool.h>
#include <stdio.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <string.h>
#include <errno.h>
#include <stdlib.h>
#include <unistd.h>
#include <time.h>
#include <pthread.h>
#include <signal.h>
#include <ctype.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>

typedef enum MessageType {
    MSG_LOGIN = 0,
    MSG_LOGOUT = 1,
    MSG_MESSAGE_SEND = 2,
    MSG_MESSAGE_RECV = 10,
    MSG_DISCONNECT = 12,
    MSG_SYSTEM = 13
} message_type_t;

// a total of 1064 bytes to be sent as a message
typedef struct __attribute__((packed)) Message {
    uint32_t type;
    uint32_t timestamp;
    char username[32];
    char message[1024];
} message_t;

typedef struct Settings {
    struct sockaddr_in server;
    bool quiet;
    int socket_fd;
    bool running;
    char username[32];
} settings_t;

static char* COLOR_RED = "\033[31m";
static char* COLOR_GRAY = "\033[90m";
static char* COLOR_RESET = "\033[0m";
static settings_t settings = {0};
static pthread_t recv_thread;
static pthread_t main_thread;

void print_help_and_exit() {
    printf("usage: ./client [-h] [--port PORT] [--ip IP] [--domain DOMAIN] [--quiet]\n\n");
    printf("mycord client\n\n");
    printf("options:\n");
    printf("  --help                show this help message and exit\n");
    printf("  --port PORT           port to connect to (default: 8080)\n");
    printf("  --ip IP               IP to connect to (default: \"127.0.0.1\")\n");
    printf("  --domain DOMAIN       Domain name to connect to (if domain is specified, IP must not be)\n");
    printf("  --quiet               do not perform alerts or mention highlighting\n\n");
    printf("examples:\n");
    printf("  ./client --help (prints the above message)\n");
    printf("  ./client --port 1738 (connects to a mycord server at 127.0.0.1:1738)\n");
    printf("  ./client --domain example.com (connects to a mycord server at example.com:8080)\n");
    exit(0);
}

int process_args(int argc, char *argv[]) {
    // default settings
    int port = 8080; 
    settings.quiet = false;
    char ip_buf[INET_ADDRSTRLEN] = "127.0.0.1";
    char *domain = NULL;

    bool user_provided_ip = false; // to use to check if user is providing both ip and domain

    for (int i = 1; i < argc; ++i)
    {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) print_help_and_exit(); // check for help menu
        else if (strcmp(argv[i], "--quiet") == 0) settings.quiet = true; 
        else if (strcmp(argv[i], "--port") == 0) { // checks for the --port command, makes sure port exists
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: missing value for --port\n");
                return -1;
            }
            port = atoi(argv[++i]);
            if (port <= 0 || port > 65535) {
                fprintf(stderr, "Error: invalid port\n");
                return -1;
            }
        }
	else if (strcmp(argv[i], "--ip") == 0) { // checks to update ip
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: missing value for --ip\n");
                return -1;
            }
            user_provided_ip = true;
            strncpy(ip_buf, argv[++i], sizeof(ip_buf)-1);
            ip_buf[sizeof(ip_buf)-1] = '\0';
        }
        else if (strcmp(argv[i], "--domain") == 0) { // checks to update domain
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: missing value for --domain\n");
                return -1;
            }
            domain = argv[++i];
        }
        else { // all other arguments are invalid
            fprintf(stderr, "Error: unknown argument %s\n", argv[i]);
            return -1;
        }
    }
    
    if (domain && strcmp(ip_buf, "127.0.0.1") != 0) {
    	// if user provided both --ip and --domain, that's an error
    	if (user_provided_ip) {
            fprintf(stderr, "Error: --ip and --domain cannot both be specified\n");
            return -1;
        }
    }
    
    // fill server sockaddr_in
    memset(&settings.server, 0, sizeof(settings.server));
    settings.server.sin_family = AF_INET;
    settings.server.sin_port = htons((uint16_t)port);

    // either domain or ip is used, checks to see specified one is valid
    if (domain) { 
        struct hostent *he = gethostbyname(domain);
        if (!he) {
            fprintf(stderr, "Error: DNS resolution failed for domain %s\n", domain);
            return -1;
        }
        // find first IPv4 address
        if (he->h_addrtype != AF_INET || he->h_length == 0 || he->h_addr_list == NULL || he->h_addr_list[0] == NULL) {
            fprintf(stderr, "Error: no IPv4 address found for domain %s\n", domain);
            return -1;
        }
        memcpy(&settings.server.sin_addr, he->h_addr_list[0], sizeof(struct in_addr));
    } 
    else {
        if (inet_pton(AF_INET, ip_buf, &settings.server.sin_addr) != 1) {
            fprintf(stderr, "Error: invalid IP address %s\n", ip_buf);
            return -1;
        }
    }
    
    return 0;
}

int get_username() {
    // use whoami to get username
    FILE *fp = popen("whoami", "r");
    if (!fp) {
        fprintf(stderr, "Error: failed to get username\n");
        return -1;
    }
    char buf[128];
    if (!fgets(buf, sizeof(buf), fp)) {
        pclose(fp);
        fprintf(stderr, "Error: failed to get username\n");
        return -1;
    }
    pclose(fp);
    
    // remove newline
    char *nl = strchr(buf, '\n');
    if (nl) *nl = '\0';
    size_t len = strlen(buf);
    if (len >= sizeof(settings.username)) len = sizeof(settings.username)-1;
    strncpy(settings.username, buf, len);
    settings.username[len] = '\0';

    // validate username, making sure settings.username non-empty and all chars printable and alphanumeric
    if (settings.username[0] == '\0') {
        fprintf(stderr, "Error: username is empty\n");
        return -1;
    }
    for (size_t i = 0; i < strlen(settings.username); i++) {
        char c = settings.username[i];
        if (!isprint((unsigned char)c) || !isalnum((unsigned char)c)) {
            fprintf(stderr, "Error: invalid username\n");
            return -1;
        }
    }
    
    return 0;
}

void handle_signal(int signal) {
    settings.running = false;
    shutdown(settings.socket_fd, SHUT_RDWR);
    fclose(stdin);
}

ssize_t perform_full_read(void *buf, size_t n) {
    size_t total = 0;
    char *p = buf;
    while (total < n) {
        ssize_t r = read(settings.socket_fd, p + total, n - total);
        if (r < 0) {
            if (errno == EINTR) continue;
	    return -1;
        }
        if (r == 0) {
            // EOF
            return (ssize_t) total;
        }
        total += r;
    }
    return (ssize_t)total;
}

void* receive_messages_thread(void* arg) {
    // while some condition(s) are true (settings.running == true), successful read, no short reads, message type is not DISCONNECT
        // read message from the server (ensure no short reads)
    (void)arg;
    message_t msg;
    while (settings.running) {
        ssize_t r = perform_full_read(&msg, sizeof(message_t));
        if (r < 0) {
            fprintf(stderr, "Error: read failed: %s\n", strerror(errno));
            settings.running = false;
	    shutdown(settings.socket_fd, SHUT_RDWR);
            break;
        }
        if (r == 0) {
            // connection closed by server
            settings.running = false;
	    shutdown(settings.socket_fd, SHUT_RDWR);
            break;
        }
        if ((size_t)r < sizeof(message_t)) {
            fprintf(stderr, "Error: short read from server\n");
            settings.running = false;
	    shutdown(settings.socket_fd, SHUT_RDWR);
            break;
        }

        uint32_t type = ntohl(msg.type);
        uint32_t timestamp = ntohl(msg.timestamp);
            // double check to ensure null-terminated
        msg.username[sizeof(msg.username)-1] = '\0';
        msg.message[sizeof(msg.message)-1] = '\0';

        // check the message type
            // for message types, print the message and do highlight parsing (if not quiet)
            // for system types, print the message in gray with username SYSTEM
            // for disconnect types, print the reason in red with username DISCONNECT and exit
            // for anything else, print an error
        if (type == MSG_MESSAGE_RECV) { // [YYYY-MM-DD HH:MM:SS] username: message
            time_t t = (time_t)timestamp;
            struct tm tm_buf;
            localtime_r(&t, &tm_buf); 
            char timebuf[64];
            strftime(timebuf, sizeof(timebuf), "%Y-%m-%d %H:%M:%S", &tm_buf); // buffer, size, format str, struct tm*
            printf("[%s] %s: ", timebuf, msg.username); // prints details first
            if (settings.quiet) { // just print message as is
                printf("%s\n", msg.message);
                fflush(stdout);
            }
            else { // print message with mentions highlighted + alert
                const char *p = msg.message;
                size_t username_len = strlen(settings.username);
                // print characters one by one, checking for '@' followed by the username
                while (*p) {
                    if (*p == '@') {
                        const char *after = p + 1;
                        if (username_len > 0 && strncmp(after, settings.username, username_len) == 0) {
                            // ensure mention is exact, accept mention if next char after username is not alnum or end
                            const char nextchar = after[username_len];
                            if (nextchar == '\0' || !isalnum((unsigned char)nextchar)) {
                                // print bell + red + @username + reset
                                fwrite("\a", 1, 1, stdout);
                                printf("%s", COLOR_RED);
                                fwrite(p, 1, 1 + username_len, stdout);
                                printf("%s", COLOR_RESET);
                                p = after + username_len;
                                continue;
                            }
                        }
                    }
                    // normal char (not '@' or username after '@')
                    fwrite(p, 1, 1, stdout);
                    p++;
                }
                fwrite("\n", 1, 1, stdout);
                fflush(stdout);
            }
        } 
        else if (type == MSG_SYSTEM) { // gray [SYSTEM] message
            printf("%s[SYSTEM] %s%s\n", COLOR_GRAY, msg.message, COLOR_RESET);
            fflush(stdout);
        } 
        else if (type == MSG_DISCONNECT) { // red [DISCONNECT] reason
            printf("%s[DISCONNECT] %s%s\n", COLOR_RED, msg.message, COLOR_RESET);
            fflush(stdout);
            // server will close, settings.running = false
            settings.running = false;
            pthread_kill(main_thread, SIGINT); // killing main thread allows DISCONNECT to be received without hanging, currently cannot find a more elegant way to fix this without changing everything
	    shutdown(settings.socket_fd, SHUT_RDWR);
            break;
        } 
        else {
            fprintf(stderr, "Error: received unknown message type %u\n", type);
        }
    }
    return NULL;
}

// functions used for outbound message types
int send_login() {
    message_t out;
    memset(&out, 0, sizeof(out));
    out.type = htonl(MSG_LOGIN); // type
    strncpy(out.username, settings.username, sizeof(out.username)-1); // username
    ssize_t w = write(settings.socket_fd, &out, sizeof(out));
    if (w != sizeof(out)) {
        fprintf(stderr, "Error: failed to send LOGIN\n");
        return -1;
    }
    return 0;
}

int send_logout() {
    if (settings.socket_fd < 0) return 0;
    message_t out;
    memset(&out, 0, sizeof(out));
    out.type = htonl(MSG_LOGOUT); // type
    ssize_t w = write(settings.socket_fd, &out, sizeof(out)); // still works if socket is closed
    (void)w;
    return 0;
}

int send_message_send(const char *text) {
    message_t out;
    memset(&out, 0, sizeof(out));
    out.type = htonl(MSG_MESSAGE_SEND); // type
    strncpy(out.message, text, sizeof(out.message)-1); // message
    ssize_t w = write(settings.socket_fd, &out, sizeof(out));
    if (w != sizeof(out)) {
        fprintf(stderr, "Error: failed to send message\n");
        return -1;
    }
    return 0;
}

int main(int argc, char *argv[]) {
    // setup sigactions (ill-advised to use signal for this project, use sigaction with default (0) flags instead)
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    // parse arguments
    if (process_args(argc, argv) != 0) {
        return 1;
    }

    // get username
    if (get_username() != 0) {
        return 1;
    }

    // create socket
    settings.socket_fd = -1;
    settings.socket_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (settings.socket_fd < 0) {
	fprintf(stderr, "Error: socket failed: %s\n", strerror(errno));
        return 1;
    }

    // connect to server
    settings.running = true;
    if (connect(settings.socket_fd, (struct sockaddr*)&settings.server, sizeof(settings.server)) != 0) {
        fprintf(stderr, "Error: connect failed: %s\n", strerror(errno));
        close(settings.socket_fd);
        settings.socket_fd = -1;
        return 1;
    }

    // create and send login message
    if (send_login() != 0) {
        close(settings.socket_fd);
        settings.socket_fd = -1;
        return 1;
    }

    main_thread = pthread_self();
    // create and start receive messages thread
    if (pthread_create(&recv_thread, NULL, receive_messages_thread, NULL) != 0) {
        fprintf(stderr, "Error: failed to create receive thread\n");
        send_logout();
        close(settings.socket_fd);
        settings.socket_fd = -1;
        return 1;
    }

    // while some condition(s) are true
        // read a line from STDIN
        // do some error checking (handle EOF, EINTR, etc.)
        // send message to the server
    char* line = NULL;
    size_t len = 0; 
    ssize_t bytes_read; 
    while (settings.running) { // continues indicate retries, breaks indicate exits
        errno = 0;
	bytes_read = getline(&line, &len, stdin);
	if (!settings.running) break; // should handle hanging program
	if (bytes_read <= 0) {
            if (feof(stdin)) { // EOF, end loop, send logout, and exit
		settings.running = false;
		shutdown(settings.socket_fd, SHUT_RDWR);
                break;
            } 
            else if (errno == EINTR) {
                continue;
            } 
            else {
                fprintf(stderr, "Error: getline failed\n");
                settings.running = false;
		shutdown(settings.socket_fd, SHUT_RDWR);
                break;
            }
        }

        // remove newline if present
        if (bytes_read > 0 && line[bytes_read - 1] == '\n') {
            line[bytes_read - 1] = '\0';
            bytes_read--;
        }

        // validate that length is 1 to 1023
        if (bytes_read < 1 || bytes_read > 1023) {
            fprintf(stderr, "Error: message must be between 1 and 1023 characters\n");
            continue;
        }
        // validate all printable
        bool ok = true;
        for (ssize_t i = 0; i < bytes_read; i++) {
            if (!isprint((unsigned char)line[i])) {
                ok = false;
                break;
            }
        }
        if (!ok) { // send error when any char is non-printable
            fprintf(stderr, "Error: message contains non-printable characters\n");
            continue;
        }

        // send message
        if (settings.socket_fd >= 0) {
            if (send_message_send(line) != 0) {
                settings.running = false; // try to exit gracefully
                break;
            }
        } 
        else {
            fprintf(stderr, "Error: not connected to server\n");
            settings.running = false;
            break;
        }
    }

    free(line);

    // wait for the thread / clean up
    pthread_join(recv_thread, NULL);

    // cleanup and return
    if (settings.socket_fd >= 0) {
        send_logout();
        close(settings.socket_fd); // close socket
        settings.socket_fd = -1;
    }
    return 0;
}
*/ 

// Reimplementation of old code using GenAI

/* client.c - modernized mycord client
 *
 * Key features:
 *  - explicit serialization (no packed structs over-the-wire)
 *  - getaddrinfo() for hostname resolution (IPv4/IPv6)
 *  - robust send_all / recv_all loops
 *  - self-pipe signal handling to safely interrupt poll/getline
 *  - poll() used to wait on stdin and signal pipe (non-blocking)
 *  - safer username acquisition (getpwuid/getlogin_r)
 *  - pthread-based receiver with proper synchronization
 *
 * Protocol (wire layout, total 1064 bytes):
 *  4 bytes type (uint32_t, network byte order)
 *  4 bytes timestamp (uint32_t, network byte order)
 *  32 bytes username (NUL-padded)
 * 1024 bytes message (NUL-padded)
 */

#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include <pwd.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/poll.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <getopt.h>
#include <signal.h>
#include <pthread.h>
#include <ctype.h>
#include <fcntl.h>
#include <stdarg.h>

enum MessageType {
    MSG_LOGIN = 0,
    MSG_LOGOUT = 1,
    MSG_MESSAGE_SEND = 2,
    MSG_MESSAGE_RECV = 10,
    MSG_DISCONNECT = 12,
    MSG_SYSTEM = 13
};

enum {
    USERNAME_SZ = 32,
    MESSAGE_SZ  = 1024,
    MSG_TOTAL   = 4 + 4 + USERNAME_SZ + MESSAGE_SZ
};

static const char *COLOR_RED   = "\033[31m";
static const char *COLOR_GRAY  = "\033[90m";
static const char *COLOR_RESET = "\033[0m";

/* Global settings
 * We keep a minimal set of globals; all accesses that can race are protected.
 */
typedef struct {
    char username[USERNAME_SZ];
    atomic_bool running;
    int sockfd;
    bool quiet;
} settings_t;

static settings_t g_settings = {
    .username = {0},
    .running = ATOMIC_VAR_INIT(true),
    .sockfd = -1,
    .quiet = false
};

static pthread_t receiver_thread;
static pthread_mutex_t send_lock = PTHREAD_MUTEX_INITIALIZER;

/* self-pipe for signal handling */
static int sigpipe_fds[2] = {-1, -1};

/* Small logging helpers */
static void log_error(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "Error: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
}

static void log_info(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    printf("\n");
    va_end(ap);
}

/* send_all: loop until all bytes are written or error */
static ssize_t send_all(int fd, const void *buf, size_t len) {
    size_t total = 0;
    const uint8_t *p = buf;
    while (total < len) {
        ssize_t w = write(fd, p + total, len - total);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return (ssize_t)total;
        total += (size_t)w;
    }
    return (ssize_t)total;
}

/* recv_all: loop until len bytes read or error/EOF */
static ssize_t recv_all(int fd, void *buf, size_t len) {
    size_t total = 0;
    uint8_t *p = buf;
    while (total < len) {
        ssize_t r = read(fd, p + total, len - total);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return (ssize_t)total; /* EOF */
        total += (size_t)r;
    }
    return (ssize_t)total;
}

/* serialize a message into buffer (must be MSG_TOTAL bytes) */
static void serialize_message(uint8_t out[MSG_TOTAL],
                              uint32_t type, uint32_t timestamp,
                              const char username[USERNAME_SZ],
                              const char message[MESSAGE_SZ]) {
    uint32_t ntype = htonl(type);
    uint32_t nts = htonl(timestamp);

    memcpy(out + 0, &ntype, 4);
    memcpy(out + 4, &nts, 4);
    /* username: NUL-padded */
    memset(out + 8, 0, USERNAME_SZ);
    if (username) {
        strncpy((char*)(out + 8), username, USERNAME_SZ - 1);
    }
    /* message: NUL-padded */
    memset(out + 8 + USERNAME_SZ, 0, MESSAGE_SZ);
    if (message) {
        strncpy((char*)(out + 8 + USERNAME_SZ), message, MESSAGE_SZ - 1);
    }
}

/* deserialize into type/timestamp/username/message buffers (username/message are NUL-terminated) */
static void deserialize_message(const uint8_t in[MSG_TOTAL],
                                uint32_t *type, uint32_t *timestamp,
                                char username[USERNAME_SZ],
                                char message[MESSAGE_SZ]) {
    uint32_t ntype, nts;
    memcpy(&ntype, in + 0, 4);
    memcpy(&nts, in + 4, 4);
    *type = ntohl(ntype);
    *timestamp = ntohl(nts);
    /* copy username/message ensuring NUL termination */
    memcpy(username, in + 8, USERNAME_SZ);
    username[USERNAME_SZ - 1] = '\0';
    memcpy(message, in + 8 + USERNAME_SZ, MESSAGE_SZ);
    message[MESSAGE_SZ - 1] = '\0';
}

/* safely acquire username: prefer getpwuid, fallback to getlogin_r */
static int obtain_username(char out[USERNAME_SZ]) {
    struct passwd *pw = getpwuid(geteuid());
    if (pw && pw->pw_name) {
        strncpy(out, pw->pw_name, USERNAME_SZ - 1);
        out[USERNAME_SZ - 1] = '\0';
    } else {
        /* fallback */
        char tmp[128] = {0};
        if (getlogin_r(tmp, sizeof(tmp) - 1) == 0 && tmp[0] != '\0') {
            strncpy(out, tmp, USERNAME_SZ - 1);
            out[USERNAME_SZ - 1] = '\0';
        } else {
            log_error("unable to determine username");
            return -1;
        }
    }
    /* Validate username: allow alnum plus _ - . */
    size_t len = strlen(out);
    if (len == 0) {
        log_error("username empty");
        return -1;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)out[i];
        if (!(isalnum(c) || c == '_' || c == '-' || c == '.')) {
            log_error("username contains invalid character: '%c'", out[i]);
            return -1;
        }
    }
    return 0;
}

/* robust send of login */
static int send_login(void) {
    uint8_t buf[MSG_TOTAL];
    uint32_t ts = (uint32_t)time(NULL);
    serialize_message(buf, MSG_LOGIN, ts, g_settings.username, "");
    pthread_mutex_lock(&send_lock);
    ssize_t s = send_all(g_settings.sockfd, buf, MSG_TOTAL);
    pthread_mutex_unlock(&send_lock);
    if (s != MSG_TOTAL) {
        log_error("failed to send LOGIN: %s", (s < 0) ? strerror(errno) : "short write");
        return -1;
    }
    return 0;
}

static int send_logout(void) {
    if (g_settings.sockfd < 0) return 0;
    uint8_t buf[MSG_TOTAL];
    uint32_t ts = (uint32_t)time(NULL);
    serialize_message(buf, MSG_LOGOUT, ts, g_settings.username, "");
    pthread_mutex_lock(&send_lock);
    (void)send_all(g_settings.sockfd, buf, MSG_TOTAL);
    pthread_mutex_unlock(&send_lock);
    return 0;
}

static int send_message_send(const char *text) {
    if (!text) return -1;
    uint8_t buf[MSG_TOTAL];
    uint32_t ts = (uint32_t)time(NULL);
    serialize_message(buf, MSG_MESSAGE_SEND, ts, g_settings.username, text);
    pthread_mutex_lock(&send_lock);
    ssize_t s = send_all(g_settings.sockfd, buf, MSG_TOTAL);
    pthread_mutex_unlock(&send_lock);
    if (s != MSG_TOTAL) {
        log_error("failed to send MESSAGE: %s", (s < 0) ? strerror(errno) : "short write");
        return -1;
    }
    return 0;
}

static void wake_main_thread(void) {
    if (sigpipe_fds[1] != -1) {
        ssize_t r;
        do {
            r = write(sigpipe_fds[1], "x", 1);
        } while (r < 0 && errno == EINTR);
    }
}

/* receive thread: loop, recv MSG_TOTAL bytes, deserialize, print */
static void *receiver_main(void *arg) {
    (void)arg;
    uint8_t buf[MSG_TOTAL];
    while (atomic_load(&g_settings.running)) {
        ssize_t r = recv_all(g_settings.sockfd, buf, MSG_TOTAL);
        if (r < 0) {
            log_error("socket read failed: %s", strerror(errno));
            break;
        }
        if (r == 0) {
            /* server closed connection */
            log_info("server closed connection");
            break;
        }
        if (r != MSG_TOTAL) {
            log_error("short read from server");
            break;
        }
        uint32_t type, ts;
        char username[USERNAME_SZ];
        char message[MESSAGE_SZ];
        deserialize_message(buf, &type, &ts, username, message);

        if (type == MSG_MESSAGE_RECV) {
            time_t t = (time_t)ts;
            struct tm tm_buf;
            localtime_r(&t, &tm_buf);
            char timebuf[64];
            strftime(timebuf, sizeof(timebuf), "%Y-%m-%d %H:%M:%S", &tm_buf);
            printf("[%s] %s: ", timebuf, username);
            fflush(stdout);
            if (g_settings.quiet) {
                printf("%s\n", message);
            } else {
                /* highlight @username mentions */
                const char *p = message;
                size_t mylen = strlen(g_settings.username);
                while (*p) {
                    if (*p == '@') {
                        const char *after = p + 1;
                        if (mylen > 0 && strncmp(after, g_settings.username, mylen) == 0) {
                            /* ensure boundary after username */
                            char nextc = after[mylen];
                            if (nextc == '\0' || !isalnum((unsigned char)nextc)) {
                                /* beep and color */
                                putchar('\a');
                                fputs(COLOR_RED, stdout);
                                fwrite(p, 1, 1 + mylen, stdout);
                                fputs(COLOR_RESET, stdout);
                                p = after + mylen;
                                continue;
                            }
                        }
                    }
                    putchar(*p++);
                }
                putchar('\n');
            }
            fflush(stdout);
        } else if (type == MSG_SYSTEM) {
            printf("%s[SYSTEM] %s%s\n", COLOR_GRAY, message, COLOR_RESET);
            fflush(stdout);
        } else if (type == MSG_DISCONNECT) {
            printf("%s[DISCONNECT] %s%s\n", COLOR_RED, message, COLOR_RESET);
            fflush(stdout);
            /* server asked us to disconnect */
            atomic_store(&g_settings.running, false);
            /* wake main thread by shutting down socket (main polls on pipe/stdin, will see running==false) */
	    wake_main_thread();
	    shutdown(g_settings.sockfd, SHUT_RDWR);
            break;
        } else {
            log_error("received unknown message type %u", type);
        }
    }
    /* ensure main sees running==false */
    atomic_store(&g_settings.running, false);
    return NULL;
}

/* signal handler: safe operations only (write to pipe) */
static void handle_signal(int signo) {
    (void)signo;
    /* write single byte to pipe to notify main thread */
    if (sigpipe_fds[1] != -1) {
        ssize_t r;
        do { r = write(sigpipe_fds[1], "x", 1); } while (r < 0 && errno == EINTR);
    }
}

/* parse CLI using getopt_long */
static void print_usage(FILE *f, const char *prog) {
    fprintf(f,
        "usage: %s [--help] [--ip IP | --domain DOMAIN] [--port PORT] [--quiet]\n"
        "  --help          show this help message and exit\n"
        "  --ip IP         ip address to connect to (mutually exclusive with --domain)\n"
        "  --domain NAME   domain name to resolve and connect to\n"
        "  --port PORT     destination port (default 8080)\n"
        "  --quiet         suppress mention alerts\n",
        prog);
}

/* resolve & connect: returns connected socket or -1 */
static int resolve_and_connect(const char *ip_or_domain, const char *domain, const char *portstr) {
    struct addrinfo hints = {0}, *res = NULL, *rp;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;

    int gai_err;
    if (domain) {
        gai_err = getaddrinfo(domain, portstr, &hints, &res);
    } else {
        gai_err = getaddrinfo(ip_or_domain, portstr, &hints, &res);
    }
    if (gai_err != 0) {
        log_error("getaddrinfo failed: %s", gai_strerror(gai_err));
        return -1;
    }

    int sfd = -1;
    for (rp = res; rp != NULL; rp = rp->ai_next) {
        sfd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sfd == -1) continue;
        if (connect(sfd, rp->ai_addr, rp->ai_addrlen) == 0) {
            /* connected */
            break;
        }
        close(sfd);
        sfd = -1;
    }
    freeaddrinfo(res);
    if (sfd == -1) {
        log_error("failed to connect to host");
        return -1;
    }
    return sfd;
}

int main(int argc, char *argv[]) {
    const char *prog = argv[0];
    const char *ip = NULL;
    const char *domain = NULL;
    uint16_t port = 8080;
    g_settings.quiet = false;

    static struct option long_opts[] = {
        {"help",   no_argument,       0, 'h'},
        {"ip",     required_argument, 0, 'i'},
        {"domain", required_argument, 0, 'd'},
        {"port",   required_argument, 0, 'p'},
        {"quiet",  no_argument,       0, 'q'},
        {0,0,0,0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "hi:d:p:q", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'h': print_usage(stdout, prog); return 0;
            case 'i': ip = optarg; break;
            case 'd': domain = optarg; break;
            case 'p': {
                long v = strtol(optarg, NULL, 10);
                if (v <= 0 || v > 65535) { log_error("invalid port: %s", optarg); return 1; }
                port = (uint16_t)v;
                break;
            }
            case 'q': g_settings.quiet = true; break;
            default:
                print_usage(stderr, prog);
                return 1;
        }
    }
    if (ip && domain) {
        log_error("--ip and --domain are mutually exclusive");
        return 1;
    }

    /* obtain username */
    if (obtain_username(g_settings.username) != 0) return 1;

    /* create self-pipe for signal handling */
    if (pipe(sigpipe_fds) != 0) {
        log_error("pipe() failed: %s", strerror(errno));
        return 1;
    }
    /* set read end non-blocking so poll behaves well */
    int flags = fcntl(sigpipe_fds[0], F_GETFL, 0);
    fcntl(sigpipe_fds[0], F_SETFL, flags | O_NONBLOCK);

    /* install signal handlers: handle SIGINT and SIGTERM */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    /* block signals in child threads (will inherit mask) -- we don't want receiver thread to handle signals */
    sigset_t blockset;
    sigemptyset(&blockset);
    sigaddset(&blockset, SIGINT);
    sigaddset(&blockset, SIGTERM);
    /* We will set this mask for threads we create by blocking in main before spawn; but main will handle signals through pipe. */
    pthread_sigmask(SIG_BLOCK, &blockset, NULL);

    /* connect */
    char portstr[8];
    snprintf(portstr, sizeof(portstr), "%u", (unsigned)port);
    int sfd = resolve_and_connect(ip, domain, portstr);
    if (sfd < 0) {
        close(sigpipe_fds[0]); close(sigpipe_fds[1]);
        return 1;
    }
    g_settings.sockfd = sfd;

    /* send login */
    if (send_login() != 0) {
        close(g_settings.sockfd);
        close(sigpipe_fds[0]); close(sigpipe_fds[1]);
        return 1;
    }

    /* start receiver thread (which will not receive signals) */
    if (pthread_create(&receiver_thread, NULL, receiver_main, NULL) != 0) {
        log_error("failed to create receiver thread");
        send_logout();
        close(g_settings.sockfd);
        close(sigpipe_fds[0]); close(sigpipe_fds[1]);
        return 1;
    }

    /* unblock signals in main so they invoke the handler that writes the pipe */
    pthread_sigmask(SIG_UNBLOCK, &blockset, NULL);

    /* Main loop: poll on STDIN and the self-pipe read end. Use poll to avoid blocking indefinitely on getline() when shutting down. */
    struct pollfd pfds[2];
    pfds[0].fd = STDIN_FILENO;
    pfds[0].events = POLLIN;
    pfds[1].fd = sigpipe_fds[0];
    pfds[1].events = POLLIN;

    /* We'll read input line-by-line using getline() but only when poll reports data on stdin. */
    char *line = NULL;
    size_t linecap = 0;
    ssize_t nread;

    /* Repeatedly poll until running becomes false */
    while (atomic_load(&g_settings.running)) {
        int rv = poll(pfds, 2, -1);
        if (rv < 0) {
            if (errno == EINTR) continue;
            log_error("poll failed: %s", strerror(errno));
            break;
        }
        /* check signal pipe first */
        if (pfds[1].revents & POLLIN) {
            /* drain pipe */
            char drain[64];
            while (read(sigpipe_fds[0], drain, sizeof(drain)) > 0) {}
            /* main thread should initiate shutdown */
            atomic_store(&g_settings.running, false);
            break;
        }
        if (pfds[0].revents & POLLIN) {
            /* read a line safely */
            errno = 0;
            nread = getline(&line, &linecap, stdin);
            if (nread < 0) {
                if (feof(stdin)) {
                    atomic_store(&g_settings.running, false);
                    break;
                }
                if (errno == EINTR) continue;
                log_error("getline failed: %s", strerror(errno));
                atomic_store(&g_settings.running, false);
                break;
            }
            /* trim newline */
            if (nread > 0 && line[nread - 1] == '\n') {
                line[nread - 1] = '\0';
                --nread;
            }
            /* validate length */
            if (nread < 1 || nread > MESSAGE_SZ - 1) {
                log_error("message must be between 1 and %d characters", MESSAGE_SZ - 1);
                continue;
            }
            /* validate printable */
            bool ok = true;
            for (ssize_t i = 0; i < nread; ++i) {
                if (!isprint((unsigned char)line[i])) { ok = false; break; }
            }
            if (!ok) { log_error("message contains non-printable characters"); continue; }

            /* send */
            if (g_settings.sockfd >= 0) {
                if (send_message_send(line) != 0) {
                    atomic_store(&g_settings.running, false);
                    break;
                }
            } else {
                log_error("not connected");
                atomic_store(&g_settings.running, false);
                break;
            }
        }
    }

    free(line);

    /* shutdown socket to wake receiver if blocked */
    if (g_settings.sockfd >= 0) {
        shutdown(g_settings.sockfd, SHUT_RDWR);
    }

    /* join receiver thread */
    pthread_join(receiver_thread, NULL);

    /* send logout and close */
    if (g_settings.sockfd >= 0) {
        send_logout();
        close(g_settings.sockfd);
        g_settings.sockfd = -1;
    }

    /* cleanup pipe fds */
    if (sigpipe_fds[0] != -1) close(sigpipe_fds[0]);
    if (sigpipe_fds[1] != -1) close(sigpipe_fds[1]);

    return 0;
}

