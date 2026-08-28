// M1 最小验证：链接 micontinuity_sdk，调用 MTPEntryInit
#include <stdio.h>
#include <string.h>
#include <stdint.h>

// MTPEntryInit 逆向签名：int MTPEntryInit(void* config)
extern int MTPEntryInit(void* config);
extern int MTPEntryDeinit(void);
extern void MTPImportSrand(void);

// config 结构体（逆向布局，0x68 字节）
typedef struct {
    uint32_t role;      // 0x00
    uint16_t f4;        // 0x04
    uint16_t f6;        // 0x06
    uint8_t  f8;        // 0x08
    uint8_t  f9;        // 0x09
    uint8_t  pad[6];    // 0x0a-0x0f
    uint32_t f10;       // 0x10
    uint8_t  pad2[20];  // 0x14-0x27
    void* p28;          // 0x28
    void* p30;          // 0x30
    void* p38;          // 0x38
    void* p40;          // 0x40
    void* p48;          // 0x48
    void* p50;          // 0x50
    void* p58;          // 0x58
    void* p60;          // 0x60
} MTPConfig;

int main(void) {
    MTPConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.role = 0;   // 角色，先试 0
    cfg.f4 = 1;
    cfg.f6 = 1;     // 长度字段（f6 >= f4 校验）

    printf("probe: calling MTPEntryInit...\n");
    int ret = MTPEntryInit(&cfg);
    printf("probe: MTPEntryInit ret = %d (0x%x)\n", ret, ret);
    return 0;
}
