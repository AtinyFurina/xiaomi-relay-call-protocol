#import <Foundation/Foundation.h>
#include <cstdio>
#include <cstring>
#include <cstdint>

// AppInfo：0xe0 字节大结构
struct AppInfo { uint8_t data[0x100]; };
// 回调
struct Callback { void** vtable; };

// mangled 符号
extern "C" uint32_t NetbusRegisterService(uint32_t, const AppInfo*, Callback*);
extern "C" void* _ZN4lyra8identity21business_auth_service19BusinessAuthService11GetInstanceEv();
extern "C" uint32_t _ZN4lyra8identity21business_auth_service23BusinessAuthServiceImpl17GetCurrentAppInfoER7AppInfo(void* self, AppInfo*);
extern "C" int MTPEntryInit(void* config);

int main() {
    // 1. 初始化 SDK
    struct { uint32_t role; uint16_t f4,f6; uint8_t f8,f9; uint8_t pad[6]; uint32_t f10; uint8_t pad2[20]; void* p[8]; } cfg;
    memset(&cfg, 0, sizeof(cfg)); cfg.role=1; cfg.f4=1; cfg.f6=1;
    printf("MTPEntryInit=%d\n", MTPEntryInit(&cfg));

    // 2. 获取 bundle id（验证 ExecuteEnv 是否识别）
    NSString* bid = [[NSBundle mainBundle] bundleIdentifier];
    printf("bundleIdentifier = %s\n", bid ? [bid UTF8String] : "(nil)");

    // 3. 获取 SDK 填充的 AppInfo
    void* svc = _ZN4lyra8identity21business_auth_service19BusinessAuthService11GetInstanceEv();
    AppInfo ai; memset(&ai, 0, sizeof(ai));
    uint32_t r = _ZN4lyra8identity21business_auth_service23BusinessAuthServiceImpl17GetCurrentAppInfoER7AppInfo(svc, &ai);
    printf("GetCurrentAppInfo ret=%u\n", r);

    // 4. 注册服务
    uint32_t ret = NetbusRegisterService(0x00070020, &ai, nullptr);
    printf("NetbusRegisterService ret = 0x%08x\n", ret);
    return 0;
}
