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
