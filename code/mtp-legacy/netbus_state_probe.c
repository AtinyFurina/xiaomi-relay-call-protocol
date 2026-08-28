#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>

extern uint32_t NetbusInit(const void*);
extern uint32_t NetbusRegisterService(uint32_t, const void*, const void*);
extern uint32_t NetbusGetRuntimeStateInfo(void*);
extern uint32_t NetbusGetVersion(void*);

static void hexdump(const char* tag, const void* p, int n) {
    const uint8_t* b = (const uint8_t*)p;
    printf("%s (%d bytes):\n", tag, n);
    for (int i = 0; i < n; i += 16) {
        printf("  %04x:", i);
        for (int j = 0; j < 16 && i+j < n; j++) printf(" %02x", b[i+j]);
        printf("\n");
    }
}

int main() {
    setvbuf(stdout, NULL, _IONBF, 0);

    uint8_t params[256]; memset(params, 0, sizeof(params));
    params[0] = 1; // is_controllable_device
    printf("NetbusInit ret=%u\n", NetbusInit(params));

    // 注册服务
    struct AppInfo { char* appName; void* sign; };
    struct Callback { void* ctx; void (*fn)(void*, uint32_t, const char*, uint32_t); };
    struct AppInfo ai; memset(&ai, 0, sizeof(ai));
    ai.appName = "com.xiaomi.hyperConnect";
    uint32_t ret = NetbusRegisterService(0x00070020, &ai, NULL);
    printf("NetbusRegisterService ret=0x%08x\n", ret);

    // 查询运行时状态
    uint8_t state[512]; memset(state, 0, sizeof(state));
    uint32_t sr = NetbusGetRuntimeStateInfo(state);
    printf("NetbusGetRuntimeStateInfo ret=0x%08x\n", sr);
    hexdump("RuntimeStateInfo", state, 64);


    // 版本
    uint8_t ver[64]; memset(ver, 0, sizeof(ver));
    uint32_t vr = NetbusGetVersion(ver);
    printf("NetbusGetVersion ret=0x%08x\n", vr);
    hexdump("Version", ver, 32);

    return 0;
}
