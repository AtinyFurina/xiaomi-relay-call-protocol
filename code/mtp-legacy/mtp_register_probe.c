#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>

// NetbusRegisterService(uint serviceId, AppInfo*, ServiceIdResultCallback*)
extern uint32_t NetbusRegisterService(uint32_t, const void*, void*);

// AppInfo: { char* appName(0x0), SignInfo* sign(0x8) }
typedef struct { uint8_t flags; uint8_t pad[7]; pthread_rwlock_t rwlock; uint8_t rest[0x120]; } SignInfo;
typedef struct { char* appName; SignInfo* sign; } AppInfo;

// 回调：OnResult(self, serviceId, code, msg)
typedef void (*OnResultFn)(void*, uint32_t, uint32_t, const char*);
typedef struct { void** vtable; void* inner; } Callback;
static void OnResult(void* self, uint32_t sid, uint32_t code, const char* msg) {
    printf("OnResult: sid=%08x code=%u msg=%s\n", sid, code, msg ? msg : "(null)");
}
static void* cbt_vtable[1] = { (void*)&OnResult };

extern int MTPEntryInit(void* config);
typedef struct { uint32_t role; uint16_t f4; uint16_t f6; uint8_t f8; uint8_t f9; uint8_t pad[6]; uint32_t f10; uint8_t pad2[20]; void* p[8]; } MTPConfig;

int main(void) {
    MTPConfig cfg; memset(&cfg,0,sizeof(cfg));
    cfg.role = 1; cfg.f4 = 1; cfg.f6 = 1;
    printf("MTPEntryInit ret=%d\n", MTPEntryInit(&cfg));

    SignInfo sign; memset(&sign, 0, sizeof(sign));
    sign.flags = 1;   // bit0=1（"已设置"标志）
    pthread_rwlock_init(&sign.rwlock, NULL);
    AppInfo ai; memset(&ai, 0, sizeof(ai));
    ai.appName = "com.xiaomi.test";
    ai.sign = &sign;

    Callback cb; cb.vtable = cbt_vtable; cb.inner = &sign;  // inner = flags+rwlock 结构
    printf("calling NetbusRegisterService(0x00070020)...\n");
    uint32_t ret = NetbusRegisterService(0x00070020, &ai, &cb);
    printf("ret = 0x%08x\n", ret);
    return 0;
}
