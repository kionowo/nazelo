#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 4) return 64;
    WSADATA data;
    int startup = WSAStartup(MAKEWORD(2, 2), &data);
    if (startup) { fprintf(stderr, "WSAStartup error=%d\n", startup); return 65; }
    int family = atoi(argv[1]) == 6 ? AF_INET6 : AF_INET;
    int udp = !strcmp(argv[2], "udp");
    SOCKET s = socket(family, udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) { fprintf(stderr, "socket error=%d\n", WSAGetLastError()); return 66; }
    struct sockaddr_storage storage;
    memset(&storage, 0, sizeof(storage));
    int length;
    if (family == AF_INET6) {
        struct sockaddr_in6 *target = (struct sockaddr_in6 *)&storage;
        target->sin6_family = AF_INET6;
        target->sin6_port = htons((unsigned short)atoi(argv[3]));
        target->sin6_addr = in6addr_loopback;
        length = sizeof(*target);
    } else {
        struct sockaddr_in *target = (struct sockaddr_in *)&storage;
        target->sin_family = AF_INET;
        target->sin_port = htons((unsigned short)atoi(argv[3]));
        target->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        length = sizeof(*target);
    }
    u_long nonblocking = 1;
    ioctlsocket(s, FIONBIO, &nonblocking);
    puts("network-attempted=1"); fflush(stdout);
    int rc = udp ? sendto(s, "probe", 5, 0, (struct sockaddr *)&storage, length)
                 : connect(s, (struct sockaddr *)&storage, length);
    int error = rc == SOCKET_ERROR ? WSAGetLastError() : 0;
    if (!udp && error == WSAEWOULDBLOCK) {
        fd_set writable, failed;
        FD_ZERO(&writable); FD_ZERO(&failed);
        FD_SET(s, &writable); FD_SET(s, &failed);
        struct timeval deadline = {2, 0};
        int ready = select(0, NULL, &writable, &failed, &deadline);
        if (ready > 0) {
            int bytes = sizeof(error);
            getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&error, &bytes);
        } else {
            error = ready == 0 ? WSAETIMEDOUT : WSAGetLastError();
        }
    }
    printf("result=%d winsock_error=%d\n", rc, error);
    closesocket(s);
    WSACleanup();
    return 0;
}
