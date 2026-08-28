/* ===== REDACTED FOR PUBLIC RELEASE =====
 * uid -> '0000000000'; did -> 'XXXXXXXX' placeholders. Restore real values to run.
 */

#include <stdio.h>
#include <string.h>
#include <stdint.h>
extern int MTPEntryInit(void* config);
extern int MTPEntryConnect(void* serverInfo, void* authInfo, void* callerKey);
typedef struct { uint32_t role; uint16_t f4; uint16_t f6; uint8_t f8; uint8_t f9; uint8_t pad[6]; uint32_t f10; uint8_t pad2[20]; void* p[8]; } MTPConfig;
int main(void) {
    MTPConfig cfg; memset(&cfg,0,sizeof(cfg));
    cfg.role = 1; cfg.f4 = 1; cfg.f6 = 1;
    int r = MTPEntryInit(&cfg);
    printf("MTPEntryInit ret=%d\n", r);

    uint8_t serverInfo[256]; memset(serverInfo, 0, sizeof(serverInfo));
    uint8_t authInfo[512];   memset(authInfo, 0, sizeof(authInfo));
    uint8_t callerKey[256];  memset(callerKey, 0, sizeof(callerKey));

    // 修正：authInfo 的 0x2e = 0x20（uint16，第一个检查）
    *(uint16_t*)(authInfo+0x2e) = 0x20;
    // authInfo: auth string length @ 0x8（<=0x300），0x2e=0x20（uint16）
    *(uint32_t*)(authInfo+0x8) = 10;
    memcpy(authInfo+0xc, "0000000000", 10);  // uid
    *(uint16_t*)(authInfo+0x2e) = 32;  // token length
    memset(authInfo+0x30, 0, 32);      // token 占位

    // serverInfo: 0x4 = 信令地址数量=1
    *(uint32_t*)(serverInfo+0x4) = 1;

    // callerKey 精确布局:
    // 0x42 did_len(u16<=65), 0x44 did data
    // 0x5a uid_len(u16<=21), 0x5c uid data
    // 0x82 uuid_len(u16<=37), 0x84 uuid data
    // 0x96 connect_id_len(u16==16), 0x98 connect_id data
    *(uint16_t*)(callerKey+0x42) = 8; memcpy(callerKey+0x44, "XXXXXXXX", 8);  // did
    *(uint16_t*)(callerKey+0x5a) = 10; memcpy(callerKey+0x5c, "0000000000", 10);  // uid
    *(uint16_t*)(callerKey+0x82) = 16;  // uuid_len
    memcpy(callerKey+0x84, "0123456789abcdef", 16);  // connect_id = 16字节 hex(0-9a-f)
    *(uint16_t*)(callerKey+0x96) = 16;  // connect_id_len = 16

    printf("calling MTPEntryConnect...\n");
    int ret = MTPEntryConnect(serverInfo, authInfo, callerKey);
    printf("MTPEntryConnect ret = 0x%08x\n", (unsigned)ret);
    return 0;
}
