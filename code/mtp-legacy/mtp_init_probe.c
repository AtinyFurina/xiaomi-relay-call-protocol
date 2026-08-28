#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>
#include <stdlib.h>

extern uint32_t NetbusInit(const void*);
extern uint32_t NetbusRegisterService(uint32_t, const void*, const void*);
extern uint32_t MiContEnableRuntime(void);
extern int MTPEntryInit(void*);

// ServiceIdResultCallback = { void* ctx(0x0); void(*onResult)(ctx, code, msg, serviceId)(0x8); }
typedef void (*OnResultFn)(void*, uint32_t, const char*, uint32_t);
typedef struct { void* ctx; OnResultFn onResult; } Callback;
static void OnResult(void* ctx, uint32_t code, const char* msg, uint32_t sid) {
    printf("  [OnResult] ctx=%p sid=%08x code=%u msg=%s\n", ctx, sid, code, msg?msg:"(null)");
}

typedef struct { char* appName; void* sign; } AppInfo;

typedef struct { uint32_t role; uint16_t f4; uint16_t f6; uint8_t f8; uint8_t f9; uint8_t pad[6]; uint32_t f10; uint8_t pad2[20]; void* p[8]; } MTPConfig;

int main(int argc, char** argv) {
    int mode = (argc>1)? atoi(argv[1]) : 0;
    printf("=== mode=%d ===\n", mode);

    MTPConfig cfg; memset(&cfg,0,sizeof(cfg));
    cfg.role=1; cfg.f4=1; cfg.f6=1;
    printf("MTPEntryInit ret=%d\n", MTPEntryInit(&cfg));

    if (mode & 1) {
        printf("calling MiContEnableRuntime()...\n");
        uint32_t r = MiContEnableRuntime();
        printf("MiContEnableRuntime ret=%u (0x%08x)\n", r, r);
    }
    if (mode & 2) {
        // zeroed NetbusInitParams
        uint8_t params[256]; memset(params,0,sizeof(params));
        printf("calling NetbusInit(byte0=%u)...\n", params[0]);
        uint32_t r = NetbusInit(params);
        printf("NetbusInit ret=%u (0x%08x)\n", r, r);
    }
    if (mode & 4) {
        uint8_t params[256]; memset(params,0,sizeof(params));
        params[0] = 1;  // is_controllable_device
        printf("calling NetbusInit(byte0=1)...\n");
        uint32_t r = NetbusInit(params);
        printf("NetbusInit(byte0=1) ret=%u (0x%08x)\n", r, r);
    }

    AppInfo ai; memset(&ai,0,sizeof(ai));
    ai.appName = "com.xiaomi.hyperConnect";
    Callback cb; cb.ctx = (void*)0x1234; cb.onResult = OnResult;
    printf("calling NetbusRegisterService(0x00070020)...\n");
    uint32_t ret = NetbusRegisterService(0x00070020, &ai, &cb);
    printf("NetbusRegisterService ret=%u (0x%08x)\n", ret, ret);
    return 0;
}
