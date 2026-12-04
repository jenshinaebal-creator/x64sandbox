// Winsock connect/send/recv against the sandbox's simulated network.
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons(80);
    a.sin_addr.s_addr = inet_addr("93.184.216.34");

    int c = connect(s, (struct sockaddr*)&a, sizeof(a));
    const char* req = "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n";
    send(s, req, (int)strlen(req), 0);

    char buf[512];
    int n = recv(s, buf, sizeof(buf) - 1, 0);
    if (n > 0) buf[n] = 0;
    else buf[0] = 0;

    char msg[1024];
    sprintf(msg, "connect=%d recv=%d resp=%s", c, n, buf);
    MessageBoxA(0, msg, "net test", 0);

    closesocket(s);
    WSACleanup();
    return 0;
}
