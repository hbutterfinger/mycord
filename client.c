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

    for (int i = 0; i < argc; i++)
    {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) print_help_and_exit(); // check for help menu
        else if (strcmp(argv[i], "--quiet") == 0) settings.quiet = true; 
        else if (strcmp(argv[i], "--port") == 0) { // checks for the --port command, makes sure port exists
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: missing value for --port\n");
                return -1;
            }
            port = atoi(argv[i++]);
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
            strncpy(ip_buf, argv[i++], sizeof(ip_buf)-1);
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
    return;
}

ssize_t perform_full_read(void *buf, size_t n) {
    return -1;
}

void* receive_messages_thread(void* arg) {
    // while some condition(s) are true
        // read message from the server (ensure no short reads)
        // check the message type
            // for message types, print the message and do highlight parsing (if not quiet)
            // for system types, print the message in gray with username SYSTEM
            // for disconnect types, print the reason in red with username DISCONNECT and exit
            // for anything else, print an error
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

    // create and send login message

    // create and start receive messages thread

    // while some condition(s) are true
        // read a line from STDIN
        // do some error checking (handle EOF, EINTR, etc.)
        // send message to the server
    
    // wait for the thread / clean up

    // cleanup and return
}
