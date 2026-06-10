#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <pthread.h>
#include <time.h>

#define SERVER_IP "127.0.0.1"
#define SERVER_PORT 8080
#define BOT_PASSWORD "default_bot_password"
#define BOT_ARCH "x64"
#define PING_INTERVAL 10

void *ping_thread(void *arg) {
    int sock = *(int *)arg;
    char *ping_msg = "PING\n";
    while (1) {
        if (send(sock, ping_msg, strlen(ping_msg), 0) < 0) {
            perror("Send PING failed");
            break;
        }
        sleep(PING_INTERVAL);
    }
    return NULL;
}

int main() {
    int sock;
    struct sockaddr_in server_addr;
    char buffer[1024];

    // Create socket
    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock == -1) {
        perror("Could not create socket");
        return 1;
    }

    server_addr.sin_addr.s_addr = inet_addr(SERVER_IP);
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(SERVER_PORT);

    // Connect to server
    if (connect(sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("Connect failed");
        return 1;
    }

    printf("Connected to server\n");

    // Send Password|Arch
    snprintf(buffer, sizeof(buffer), "%s|%s\n", BOT_PASSWORD, BOT_ARCH);
    if (send(sock, buffer, strlen(buffer), 0) < 0) {
        perror("Send auth failed");
        return 1;
    }

    // Start ping thread
    pthread_t thread_id;
    if (pthread_create(&thread_id, NULL, ping_thread, (void *)&sock) < 0) {
        perror("Could not create ping thread");
        return 1;
    }

    // Listen for commands
    while (1) {
        memset(buffer, 0, sizeof(buffer));
        int read_size = recv(sock, buffer, sizeof(buffer) - 1, 0);
        if (read_size > 0) {
            printf("Command received: %s", buffer);
            // In a real bot, we would parse and execute the command here.
            // For now, we just print it.
        } else if (read_size == 0) {
            printf("Server disconnected\n");
            break;
        } else {
            perror("Recv failed");
            break;
        }
    }

    close(sock);
    return 0;
}
