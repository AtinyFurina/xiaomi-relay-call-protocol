// ===== REDACTED FOR PUBLIC RELEASE =====
// Home-dir path uses /Users/YOUR_USERNAME/ placeholder. Adjust to your user.

// e0_extract: dump the official app's device identity pairs from the SDK's own
// storage loader. Runs with bundle id com.xiaomi.hyperConnect so that
// GetStorageFilePath() -> ~/Library/Caches/com.xiaomi.hyperConnect/storage.lyra
// and GetServiceName()/GetAccountName() -> the right keychain item.
//
// Flow: MTPEntryInit -> StoreManager::Get() (ctor calls Deserialize = load+decrypt)
//        -> StoreManagerImpl::ForEach(callback) dumps every pair to
//        /tmp/storage_plain.bin in the harness-parser format:
//        [4B BE pair count][ per pair: 4B BE klen][k][4B BE vlen][v]
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <dlfcn.h>
#include <signal.h>
#include <unistd.h>
#include <vector>
#include <pthread.h>
#include <objc/message.h>
#include <objc/runtime.h>

extern "C" int MTPEntryInit(void*);

static uintptr_t g_sbase = 0;
static FILE* g_out = nullptr;
static void W(const char* fmt, ...) {
    if (!g_out) g_out = fopen("/tmp/e0_extract.log", "a");
    va_list ap; va_start(ap, fmt);
    vfprintf(g_out, fmt, ap); vfprintf(stdout, fmt, ap);
    va_end(ap);
    fflush(g_out);
}

// ---- minimal crash-skip handler (SDK faults skipped, everything else fatal) ----
static void crash_handler(int sig, siginfo_t* si, void* ctx) {
    ucontext_t* uc2 = (ucontext_t*)ctx;
    uint64_t pc = uc2->uc_mcontext->__ss.__pc;
    bool inSdk = g_sbase && pc >= g_sbase && pc < g_sbase + 0x9bc000;
    if (inSdk) {
        static int g_skips = 0;
        g_skips++;
        if (g_skips > 400) _exit(1);
        W("[SKIP] pc off=0x%llx n=%d\n", pc - g_sbase, g_skips);
        uc2->uc_mcontext->__ss.__pc = pc + 4;
        return;
    }
    W("[FATAL] pc=%llx sig=%d\n", pc, sig);
    _exit(1);
}

// ---- hand-rolled std::function in the SDK's LLVM18 ABI ----
// ForEach's disassembly: ldr x0, [func+0x18]  -> the __base object;
// vtable = [base+0], operator() = [vtable+0x30], invoked as fn(base, key, value).
struct SdkFuncBase { uint64_t vt; uint64_t tag; };
static void sdkfunc_destroy(SdkFuncBase* f) { (void)f; }
static SdkFuncBase* sdkfunc_clone(SdkFuncBase* f) { return f; }
static const void* sdkfunc_target_type(SdkFuncBase* f) { return (void*)f->tag; }
static std::vector<std::pair<std::string,std::string>> g_pairs;
static int sdkfunc_invoke(SdkFuncBase* f, unsigned long a, unsigned long b,
                          unsigned long c, unsigned long d, unsigned long e) {
    (void)f; (void)c; (void)d; (void)e;
    // a = &key, b = &value (LLVM18 SSO strings)
    auto readStr = [](unsigned long p) -> std::string {
        if (!p || p < 0x10000) return "";
        const unsigned char* obj = (const unsigned char*)p;
        const char* data = (const char*)p;
        if (obj[23] & 0x80) data = *(const char* const*)p;
        size_t n = obj[23] & 0x80 ? *(const size_t*)((char*)p + 8) : (obj[23] & 0x7f);
        return std::string(data, n);
    };
    std::string k = readStr(a);
    std::string v = readStr(b);
    W("pair: %s = %zu bytes\n", k.c_str(), v.size());
    g_pairs.emplace_back(k, v);
    return 1;  // continue iteration
}
static uint64_t g_sdkfunc_vt[8];
static SdkFuncBase g_func_base;
static unsigned char g_func_obj[32];   // std::function: [+0x18] = &base
static void* make_sdk_func() {
    if (!g_sdkfunc_vt[2]) {
        g_sdkfunc_vt[0] = (uint64_t)&sdkfunc_destroy;
        g_sdkfunc_vt[1] = (uint64_t)&sdkfunc_destroy;
        g_sdkfunc_vt[2] = (uint64_t)&sdkfunc_clone;
        g_sdkfunc_vt[3] = (uint64_t)&sdkfunc_clone;
        g_sdkfunc_vt[4] = (uint64_t)&sdkfunc_destroy;
        g_sdkfunc_vt[5] = (uint64_t)&sdkfunc_destroy;
        g_sdkfunc_vt[6] = (uint64_t)&sdkfunc_invoke;
        g_sdkfunc_vt[7] = (uint64_t)&sdkfunc_target_type;
    }
    memset(g_func_obj, 0, sizeof(g_func_obj));
    g_func_base.vt = (uint64_t)g_sdkfunc_vt;
    g_func_base.tag = 0x1234;
    *(uint64_t*)(g_func_obj + 0x10) = (uint64_t)&g_func_base;   // __buf_ heap ptr (safety)
    *(uint64_t*)(g_func_obj + 0x18) = (uint64_t)&g_func_base;   // __f_ (what ForEach reads)
    return g_func_obj;
}

int main() {
    static char g_altstack[SIGSTKSZ * 4];
    stack_t ss; memset(&ss, 0, sizeof(ss));
    ss.ss_sp = g_altstack; ss.ss_size = sizeof(g_altstack);
    sigaltstack(&ss, nullptr);
    struct sigaction sa; memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = crash_handler; sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigaction(SIGSEGV, &sa, nullptr); sigaction(SIGBUS, &sa, nullptr);
    sigaction(SIGILL, &sa, nullptr); sigaction(SIGTRAP, &sa, nullptr);
    sigaction(SIGFPE, &sa, nullptr); sigaction(SIGSYS, &sa, nullptr);
    sigaction(SIGPIPE, &sa, nullptr);

    { Dl_info di0; if (dladdr((void*)&MTPEntryInit, &di0)) g_sbase = (uintptr_t)di0.dli_fbase; }
    W("sbase=0x%llx\n", (unsigned long long)g_sbase);

    struct { uint32_t role; uint16_t f4,f6; uint8_t f8,f9; uint8_t pad[6]; uint32_t f10; uint8_t pad2[20]; void* p[8]; } cfg;
    memset(&cfg, 0, sizeof(cfg)); cfg.role=1; cfg.f4=1; cfg.f6=1;
    W("MTPEntryInit=%d\n", MTPEntryInit(&cfg));

    // StoreManager::Get -> ctor -> Deserialize (loads + decrypts storage.lyra)
    typedef void* (*GetFn)();
    void* mgr = ((GetFn)(g_sbase + 0x751dc0))();
    W("StoreManager=%p\n", mgr);
    if (!mgr) return 2;

    // ForEach(std::function<bool(const string&, const string&)> const&)
    typedef void (*ForEachFn)(void*, const void*);
    void* fn = make_sdk_func();
    ((ForEachFn)(g_sbase + 0x7538c4))(mgr, fn);
    W("pairs collected: %zu\n", g_pairs.size());

    // ---- direct diagnostics: key + decrypt scan ----
    {
        // LoadSymmetricKey() -> NSData* (autoreleased); print length only
        typedef void* (*KeyFn)();
        void* kd = ((KeyFn)(g_sbase + 0x7543dc))();
        long klen = kd ? ((long(*)(void*, void*))objc_msgSend)(kd, sel_registerName("length")) : -1;
        W("LoadSymmetricKey len=%ld\n", klen);

        // read the storage file via the SDK-computed path's symlink
        FILE* ff = fopen("/Users/YOUR_USERNAME/Library/Caches/com.xiaomi.hyperConnect/storage.lyra", "rb");
        static unsigned char fbuf[65536];
        size_t fn2 = 0;
        if (ff) { fn2 = fread(fbuf, 1, sizeof(fbuf), ff); fclose(ff); }
        W("file n=%zu\n", fn2);

        // Crypto::Decrypt(const std::string* ct, std::string* out) -> bool, offsets 0..64
        typedef bool (*DecFn)(const std::string*, std::string*);
        DecFn dec = (DecFn)(g_sbase + 0x75476c);
        for (int off = 0; off < 64; off++) {
            std::string ct((const char*)fbuf + off, fn2 - off);
            std::string out;
            bool ok = dec(&ct, &out);
            if (ok && !out.empty()) {
                W("DECRYPT-OK off=%d plain=%zu\n", off, out.size());
                FILE* pf = fopen("/tmp/storage_plain.bin", "wb");
                fwrite(out.data(), 1, out.size(), pf); fclose(pf);
                W("wrote /tmp/storage_plain.bin\n");
                break;
            }
        }
        W("decrypt scan done\n");
    }

    if (!g_pairs.empty()) {
        FILE* pf = fopen("/tmp/storage_plain.bin", "wb");
        uint32_t cnt = (uint32_t)g_pairs.size();
        uint8_t hdr[4] = { (uint8_t)(cnt >> 24), (uint8_t)(cnt >> 16), (uint8_t)(cnt >> 8), (uint8_t)cnt };
        fwrite(hdr, 1, 4, pf);
        for (auto& kv : g_pairs) {
            uint32_t kl = (uint32_t)kv.first.size();
            uint8_t kh[4] = { (uint8_t)(kl >> 24), (uint8_t)(kl >> 16), (uint8_t)(kl >> 8), (uint8_t)kl };
            fwrite(kh, 1, 4, pf);
            fwrite(kv.first.data(), 1, kl, pf);
            uint32_t vl = (uint32_t)kv.second.size();
            uint8_t vh[4] = { (uint8_t)(vl >> 24), (uint8_t)(vl >> 16), (uint8_t)(vl >> 8), (uint8_t)vl };
            fwrite(vh, 1, 4, pf);
            fwrite(kv.second.data(), 1, vl, pf);
        }
        fclose(pf);
        W("wrote /tmp/storage_plain.bin pairs=%u\n", cnt);
    }
    W("DONE pairs=%zu\n", g_pairs.size());
    fflush(stdout);
    _exit(0);   // force exit: SDK worker threads would keep the process alive
}
