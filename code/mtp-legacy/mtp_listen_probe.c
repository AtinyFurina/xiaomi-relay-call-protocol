#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <arpa/inet.h>

extern int MTPEntryInit(void*);
extern uint32_t MTPEntryListen(void*, void*, void*);
extern uint32_t NetbusInit(const void*);

typedef struct { uint32_t role; uint16_t f4; uint16_t f6; uint8_t f8; uint8_t f9; uint8_t pad[6]; uint32_t f10; uint8_t pad2[20]; void* p[8]; } MTPConfig;

int main(int argc, char** argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int do_netbus = (argc>1) ? atoi(argv[1]) : 1;

    MTPConfig cfg; memset(&cfg, 0, sizeof(cfg));
    cfg.role = 1; cfg.f4 = 1; cfg.f6 = 1;
    printf("=== MTPEntryInit ===\n");
    printf("MTPEntryInit ret=%d\n", MTPEntryInit(&cfg));

    if (do_netbus) {
        uint8_t nb[256]; memset(nb, 0, sizeof(nb));
        nb[0] = 1;
        printf("NetbusInit(byte0=1) ret=%u\n", NetbusInit(nb));
    }

    // ServerInfo (字节级填充，避开结构对齐歧义)
    uint8_t si[0x50]; memset(si, 0, sizeof(si));
    *(uint32_t*)(si + 0x00) = 1;                       // id
    *(uint32_t*)(si + 0x04) = 1;                       // count
    *(uint16_t*)(si + 0x08) = 0x0302;                  // addr[0].type
    *(uint16_t*)(si + 0x0c) = 5000;                    // addr[0].udp_port
    *(uint16_t*)(si + 0x0e) = 5001;                    // addr[0].tcp_port
    *(uint32_t*)(si + 0x10) = inet_addr("127.0.0.1");  // addr[0].ip

    // AuthInfo
    static char auth[] = "test";
    uint8_t ai[0x40]; memset(ai, 0, sizeof(ai));
    *(void**)(ai + 0x00)   = auth;   // auth_string
    *(uint32_t*)(ai + 0x08) = 4;     // auth_len
    *(uint16_t*)(ai + 0x2e) = 0x20;  // token_len (32)

    // CalleeKey (0x44)
    uint8_t ck[0x44]; memset(ck, 0, sizeof(ck));
    memcpy(ck + 0x00, "testdid", 7);
    *(uint16_t*)(ck + 0x42) = 7;     // did_len

    printf("=== MTPEntryListen ===\n");
    uint32_t ret = MTPEntryListen(si, ai, ck);
    printf("MTPEntryListen ret=0x%08x (%d)\n", ret, ret);
    return 0;
}
