// ===== REDACTED FOR PUBLIC RELEASE =====
// Account UID -> '0000000000'; device IDs -> 'XXXXXXXX'; LAN IPs -> 192.168.1.10/20 placeholders.
// Restore your own real values to run. See code/README.md.

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdarg>
#include <signal.h>
#include <unistd.h>
#include <execinfo.h>
#include <sys/time.h>
static void* g_auth_file = nullptr;
static uint64_t g_fake_impl_vtable[16];
static uint64_t g_fake_impl_obj[2];
static uint64_t g_fake_target_obj[2];
static int g_auth_patched = 0;
static uintptr_t g_sbase = 0;
static uint64_t g_tgt_obj[2];
static unsigned long long g_first_fault_pc = 0;
#include <dlfcn.h>
#include <pthread.h>
#include <mach/mach.h>
static uint64_t g_live_thread;
static void crash_handler(int sig, siginfo_t* si, void* ctx) {
    ucontext_t* uc2 = (ucontext_t*)ctx;
    unsigned long long pc = uc2->uc_mcontext->__ss.__pc;
    unsigned long long sp = uc2->uc_mcontext->__ss.__sp;
    unsigned long long lr = uc2->uc_mcontext->__ss.__lr;
    unsigned long long far_ = (unsigned long long)si->si_addr;
    unsigned long long esr = uc2->uc_mcontext->__es.__esr;
    unsigned int ins0 = *(volatile unsigned int*)pc;
    if (sig == SIGABRT) {
        FILE* af = fopen("/tmp/skips.log", "a");
        if (af) { fprintf(af, "ABORT pc=%llx sp=%llx lr=%llx\n", pc, sp, lr); fflush(af); fclose(af); }
        _exit(1);
    }
    // HandlerImpl::Post fault repair: [handler+8] (x21) may be a dead thread.
    if (sig == SIGSEGV && g_live_thread) {
        if (pc == g_sbase + 0x78910c) {   // ldr x8,[x21] -> reroute x21 to the live DRAIN thread
            static int rep = 0;
            if (rep < 10) {
                rep++;
                FILE* rf = fopen("/tmp/skips.log", "a");
                if (rf) { fprintf(rf, "REPAIR post-thread: x21=%llx -> %llx\n",
                                 (unsigned long long)uc2->uc_mcontext->__ss.__x[21], g_live_thread); fflush(rf); fclose(rf); }
            }
            uc2->uc_mcontext->__ss.__x[21] = g_live_thread;
            uc2->uc_mcontext->__ss.__pc = pc + 4;
            return;
        }
        if (pc == g_sbase + 0x789110) {   // ldr x8,[x8,#0x40] after a skipped first load
            uint64_t th = uc2->uc_mcontext->__ss.__x[21];
            if (th && th > 0x10000 && th < 0x7fffffffffffULL) {
                void* vt = *(void**)th;
                uc2->uc_mcontext->__ss.__x[8] = (uint64_t)*(void**)((char*)vt + 0x40);
                uc2->uc_mcontext->__ss.__pc = pc + 4;
                return;
            }
        }
    }
    {
        static int sl = 0;
        if (sl < 5) {
            sl++;
            void* sa = pthread_get_stackaddr_np(pthread_self());
            size_t ss = pthread_get_stacksize_np(pthread_self());
            FILE* sfl = fopen("/tmp/skips.log", "a");
            if (sfl) {
                fprintf(sfl, "STACKINFO sp=%llx base=%p size=%zu\n", sp, sa, ss);
                volatile char v1 = *(volatile char*)sp;
                volatile char v2 = *(volatile char*)(sp - 0x20);
                volatile char v3 = *(volatile char*)(sp + 0x200);
                fprintf(sfl, "STACKPROBE read ok v1=%d v2=%d v3=%d\n", v1, v2, v3);
                *(volatile char*)sp = v1;   // WRITE probe: if the page is RO this faults (nested)
                fprintf(sfl, "STACKPROBE write ok\n");
                vm_address_t vaddr = (vm_address_t)sp;
                vm_size_t vsz = 0;
                vm_region_basic_info_data_64_t vinfo; mach_msg_type_number_t vcnt = VM_REGION_BASIC_INFO_COUNT_64;
                mach_port_t vobj = 0;
                kern_return_t kr = vm_region_64(mach_task_self(), &vaddr, &vsz, VM_REGION_BASIC_INFO_64,
                                                (vm_region_info_t)&vinfo, &vcnt, &vobj);
                fprintf(sfl, "VMREGION kr=%d addr=%llx size=%llx prot=%d max=%d\n",
                        kr, (unsigned long long)vaddr, (unsigned long long)vsz, vinfo.protection, vinfo.max_protection);
                vm_address_t paddr = (vm_address_t)pc;
                vm_size_t psz = 0;
                vm_region_basic_info_data_64_t pinfo; mach_msg_type_number_t pcnt = VM_REGION_BASIC_INFO_COUNT_64;
                mach_port_t pobj = 0;
                kern_return_t kr2 = vm_region_64(mach_task_self(), &paddr, &psz, VM_REGION_BASIC_INFO_64,
                                                 (vm_region_info_t)&pinfo, &pcnt, &pobj);
                fprintf(sfl, "PCREGION kr=%d addr=%llx size=%llx prot=%d max=%d g_sbase=%llx\n",
                        kr2, (unsigned long long)paddr, (unsigned long long)psz, pinfo.protection, pinfo.max_protection,
                        (unsigned long long)g_sbase);
                fflush(sfl); fclose(sfl);
            }
        }
    }
    bool inSdk = g_sbase && pc >= g_sbase && pc < g_sbase + 0x9bc000;
    bool skippable = (sig == SIGSEGV || sig == SIGBUS || sig == SIGTRAP || sig == SIGILL || sig == SIGFPE) && inSdk;
    if (skippable) {
        static int g_skips = 0;
        g_skips++;
        static FILE* sf = nullptr;
        if (!sf) sf = fopen("/tmp/skips.log", "a");
        if (sf && g_skips <= 60) {
            fprintf(sf, "SKIP %d pc=%llx off=%llx sig=%d sp=%llx lr=%llx far=%llx esr=%llx ins=%08x\n", g_skips, pc, pc - g_sbase, sig, sp, lr, far_, esr, ins0);
            if (g_skips == 1) {
                fprintf(sf, "   x0=%llx x1=%llx x2=%llx x3=%llx x4=%llx x5=%llx x6=%llx x7=%llx\n",
                        uc2->uc_mcontext->__ss.__x[0], uc2->uc_mcontext->__ss.__x[1],
                        uc2->uc_mcontext->__ss.__x[2], uc2->uc_mcontext->__ss.__x[3],
                        uc2->uc_mcontext->__ss.__x[4], uc2->uc_mcontext->__ss.__x[5],
                        uc2->uc_mcontext->__ss.__x[6], uc2->uc_mcontext->__ss.__x[7]);
                fprintf(sf, "   x8=%llx x9=%llx x10=%llx x11=%llx x12=%llx x13=%llx x14=%llx x15=%llx\n",
                        uc2->uc_mcontext->__ss.__x[8], uc2->uc_mcontext->__ss.__x[9],
                        uc2->uc_mcontext->__ss.__x[10], uc2->uc_mcontext->__ss.__x[11],
                        uc2->uc_mcontext->__ss.__x[12], uc2->uc_mcontext->__ss.__x[13],
                        uc2->uc_mcontext->__ss.__x[14], uc2->uc_mcontext->__ss.__x[15]);
                fprintf(sf, "   x16=%llx x17=%llx x18=%llx x19=%llx x20=%llx x21=%llx x22=%llx x23=%llx\n",
                        uc2->uc_mcontext->__ss.__x[16], uc2->uc_mcontext->__ss.__x[17],
                        uc2->uc_mcontext->__ss.__x[18], uc2->uc_mcontext->__ss.__x[19],
                        uc2->uc_mcontext->__ss.__x[20], uc2->uc_mcontext->__ss.__x[21],
                        uc2->uc_mcontext->__ss.__x[22], uc2->uc_mcontext->__ss.__x[23]);
                fprintf(sf, "   x24=%llx x25=%llx x26=%llx x27=%llx x28=%llx x29=%llx x30=%llx\n",
                        uc2->uc_mcontext->__ss.__x[24], uc2->uc_mcontext->__ss.__x[25],
                        uc2->uc_mcontext->__ss.__x[26], uc2->uc_mcontext->__ss.__x[27],
                        uc2->uc_mcontext->__ss.__x[28], uc2->uc_mcontext->__ss.__fp,
                        uc2->uc_mcontext->__ss.__lr);
            }
            fflush(sf);
        }
        if (g_skips > 300) _exit(1);
        uc2->uc_mcontext->__ss.__pc = pc + 4;
        return;
    }
    {
        static FILE* ff = nullptr;
        if (!ff) ff = fopen("/tmp/skips.log", "a");
        if (ff) {
            fprintf(ff, "FATAL pc=%llx sig=%d sp=%llx lr=%llx far=%llx sbase=%llx\n", pc, sig, sp, lr, far_, (unsigned long long)g_sbase);
            Dl_info di; memset(&di, 0, sizeof(di));
            if (dladdr((void*)pc, &di)) {
                fprintf(ff, "  img=%s base=%p sym=%s\n",
                        di.dli_fname ? di.dli_fname : "?", di.dli_fbase,
                        di.dli_sname ? di.dli_sname : "?");
            }
            Dl_info di2; memset(&di2, 0, sizeof(di2));
            if (dladdr((void*)lr, &di2)) {
                fprintf(ff, "  lr img=%s base=%p lr_off=%llx\n",
                        di2.dli_fname ? di2.dli_fname : "?", di2.dli_fbase,
                        (unsigned long long)(lr - (unsigned long long)di2.dli_fbase));
            }
            fflush(ff);
        }
    }
    _exit(1);
}
#include <sys/mman.h>
#include <sys/time.h>
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#include <dns_sd.h>
#include <malloc/malloc.h>
#include <mach/mach.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <dlfcn.h>
#include <string>
#include <functional>
#import <Foundation/Foundation.h>
#include <vector>
#include <map>

static FILE* g_out = nullptr;
static void W(const char* fmt, ...) {
    if (!g_out) g_out = fopen("/tmp/e0_out.txt", "a");
    va_list ap; va_start(ap, fmt);
    vfprintf(g_out, fmt, ap);
    va_end(ap);
    fflush(g_out);
}

extern "C" {
  int MTPEntryInit(void* config);
  uint32_t NetbusInit(const void*);
  uint32_t RegisterChannelListener(const char*, const void*, const void*, const void*);
  uint32_t UnregisterChannelListener(const char*, unsigned int);
  uint32_t HasRegistereChannelListener(const char*, bool*);
  const char* NetbusGetErrMsg(uint32_t);
}


static uint32_t be32(const unsigned char* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

// ---- fake IMiAccount ----
struct FakeAccount;
// LLVM18-libc++ short-string layout, readable by BOTH abi:ne180100 and ne200100:
// chars at +0, size at +8, byte23 = size<<1 (bit7=0 => short)
struct SSO18 { unsigned char b[24]; };
static SSO18 mkSSO(const char* s, size_t n) {
    // LLVM18 libc++ short string: data at +0 (whole 24-byte object is the buffer),
    // SIZE DIRECTLY at byte 23 (ne180100 ABI does NOT shift). Do NOT touch [8].
    static SSO18 r;               // static: never touches the (possibly corrupted) stack
    memset(&r, 0, 24);
    memcpy(r.b, s, n);
    r.b[23] = (unsigned char)n;
    return r;
}
static char g_feat[128];
static SSO18 mkLongSSO(const char* s, size_t n) {
    static SSO18 r;              // static: never touches the stack
    memset(&r, 0, 24);
    memcpy(g_feat, s, n);
    ((uint64_t*)r.b)[0] = (uint64_t)g_feat;   // long string: ptr at +0
    ((uint64_t*)r.b)[1] = n;                  // size at +8
    ((uint64_t*)r.b)[2] = 0x8000000000000000ULL | n;  // cap at +16, MSB=1 => long
    return r;
}
static void acc_getTokenInfo(FakeAccount*, void* out) { memset(out, 0, 8); }                // slot2 (0x10): 8-byte field at impl+0x58 (mutex at +0x60, do NOT touch!)
static void acc_setTokenBack(FakeAccount*, void* out) { memset(out, 0, 8); }                // slot3 (0x18)
static SSO18 acc_getUid(FakeAccount*) { return mkSSO("0000000000", 10); }                   // slot4 (0x20): sret string in x8
struct MiServiceTokenInfo {
    unsigned char s0[24];  // token  (long: {ptr,size,cap|0x8000...})
    unsigned char s1[24];  // security (empty: all zero)
    unsigned char s2[24];  // cUserId (long)
    uint64_t extra; uint8_t pad[0x18];
};
static char g_tok0[512], g_tok1[512], g_tok2[512];
extern "C" {
    MiServiceTokenInfo g_refreshT;      // pre-filled token info for the slot7 refresh path
    unsigned char g_uidSSO[24];         // pre-built SSO18 uid for the slot7 getuid path
}
static void setLongStr(unsigned char* out, const std::string& s, char* buf) {
    memset(out, 0, 24);
    if (s.empty()) return;
    memcpy(buf, s.data(), s.size());
    ((uint64_t*)out)[0] = (uint64_t)buf;
    ((uint64_t*)out)[1] = s.size();
    ((uint64_t*)out)[2] = 0x8000000000000000ULL | s.size();
}
// ---- passport token fetch (one-time interactive login) ----
static std::string httpGet(const std::string& url) {
    __block std::string out;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    NSMutableURLRequest* req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:[NSString stringWithUTF8String:url.c_str()]]];
    [req setValue:@"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15" forHTTPHeaderField:@"User-Agent"];
    [[[NSURLSession sharedSession] dataTaskWithRequest:req completionHandler:^(NSData* d, NSURLResponse* r, NSError* e) {
        if (d) out.assign((const char*)d.bytes, d.length);
        dispatch_semaphore_signal(sem);
    }] resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 30LL * NSEC_PER_SEC));
    return out;
}
static std::string jsonField(const std::string& j, const char* key) {
    std::string k = "\"" + std::string(key) + "\":\"";
    size_t p = j.find(k);
    if (p == std::string::npos) return "";
    p += k.size();
    size_t e = j.find('"', p);
    if (e == std::string::npos) return "";
    return j.substr(p, e - p);
}
static std::string urlDecode(const std::string& s) {
    std::string o;
    for (size_t i = 0; i < s.size(); i++) {
        if (s[i] == '%' && i + 2 < s.size()) {
            int v; sscanf(s.c_str() + i + 1, "%2x", &v);
            o += (char)v; i += 2;
        } else if (s[i] == '+') o += ' ';
        else o += s[i];
    }
    return o;
}
static std::string g_cachedToken;
static std::string g_cachedSecurity;
static std::string g_cachedCUserId;
static std::string g_cachedSid;

static std::string readFile(const char* path) {
    FILE* f = fopen(path, "rb");
    if (!f) return "";
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    std::string s(n, 0);
    if (n > 0) fread(&s[0], 1, n, f);
    fclose(f);
    return s;
}

static void tryFetchToken(const std::string& sid) {
    if (!g_cachedToken.empty()) return;
    // 1. cached final token file
    std::string cached = readFile("/tmp/mi_token.txt");
    if (!cached.empty()) {
        // format: sid\n token\n security\n cUserId\n
        size_t p1 = cached.find('\n');
        size_t p2 = cached.find('\n', p1 + 1);
        size_t p3 = cached.find('\n', p2 + 1);
        if (p1 != std::string::npos) {
            g_cachedSid = cached.substr(0, p1);
            g_cachedToken = p2 != std::string::npos ? cached.substr(p1 + 1, p2 - p1 - 1) : cached.substr(p1 + 1);
            g_cachedSecurity = p2 != std::string::npos && p3 != std::string::npos ? cached.substr(p2 + 1, p3 - p2 - 1) : "";
            g_cachedCUserId = p3 != std::string::npos ? cached.substr(p3 + 1) : "";
            while (!g_cachedCUserId.empty() && (g_cachedCUserId.back() == '\n' || g_cachedCUserId.back() == '\r')) g_cachedCUserId.pop_back();
            W("token loaded from cache sid=%s len=%zu\n", g_cachedSid.c_str(), g_cachedToken.size());
        }
        return;
    }
    // 2. wait for the sign file (user pastes the sts redirect URL)
    for (int i = 0; i < 150; i++) {  // up to ~5 min
        std::string signUrl = readFile("/tmp/mi_sign.txt");
        if (!signUrl.empty()) {
            // extract sign=... from URL
            std::string sig;
            size_t sp = signUrl.find("sign=");
            if (sp != std::string::npos) {
                sig = signUrl.substr(sp + 5);
                size_t ep = sig.find_first_of("& \r\n");
                if (ep != std::string::npos) sig = sig.substr(0, ep);
            }
            W("got sign len=%zu\n", sig.size());
            if (!sig.empty()) {
                std::string sts = "https://sts-idm.api.io.mi.com/sts?sign=" + sig + "&sid=" + sid;
                std::string resp = httpGet(sts);
                W("sts resp: %.600s\n", resp.c_str());
                std::string tok = jsonField(resp, "serviceToken");
                if (tok.empty()) tok = jsonField(resp, "securityToken");
                std::string sec = jsonField(resp, "ssecurity");
                std::string cid = jsonField(resp, "cUserId");
                if (!tok.empty()) {
                    g_cachedToken = tok;
                    g_cachedSecurity = sec;
                    g_cachedCUserId = cid;
                    g_cachedSid = sid;
                    FILE* f = fopen("/tmp/mi_token.txt", "wb");
                    if (f) {
                        fprintf(f, "%s\n%s\n%s\n%s\n", sid.c_str(), tok.c_str(), sec.c_str(), cid.c_str());
                        fclose(f);
                    }
                    W("token obtained len=%zu\n", tok.size());
                } else {
                    W("sts no serviceToken, keep waiting\n");
                    remove("/tmp/mi_sign.txt");
                }
            }
            break;
        }
        sleep(2);
    }
}

static void acc_getServiceToken(FakeAccount*, const std::string* sid, void* cb) {           // slot6 (0x30)
    std::string sidStr = "miconnect";
    if (sid) {
        // safe sid read: byte23 bit7 => long string => data at *(char**)sid
        const unsigned char* obj = (const unsigned char*)sid;
        const char* data = (const char*)sid;
        if (obj[23] & 0x80) data = *(const char* const*)sid;
        for (int i = 0; i < 64; i++) {
            unsigned char c; memcpy(&c, data + i, 1);
            if (!c) break;
            sidStr += (char)c;
        }
    }
    tryFetchToken(sidStr);
    W("[CH] sidStr='%s' cachedSid='%s' toklen=%zu\n", sidStr.c_str(), g_cachedSid.c_str(), g_cachedToken.size());
    MiServiceTokenInfo t; memset(&t, 0, sizeof(t));
    if (!g_cachedToken.empty()) {
        setLongStr(t.s0, g_cachedToken, g_tok0);
        setLongStr(t.s1, g_cachedSecurity, g_tok1);
        setLongStr(t.s2, g_cachedCUserId, g_tok2);
        // mirror into the refresh static for the slot7 dmsdk path
        setLongStr(g_refreshT.s0, g_cachedToken, g_tok0);
        setLongStr(g_refreshT.s1, g_cachedSecurity, g_tok1);
        setLongStr(g_refreshT.s2, g_cachedCUserId, g_tok2);
    }
    // Manual std::function invocation: libc++ __func vtable layout is
    // [0]~dtor [1]~dtor-del [2]__clone [3]__clone(void*) [4]operator() [5]destroy [6]destroy_dealloc [7]target [8]target_type
    // The operator() takes (this, int, MiServiceTokenInfo&&) => x1=int, x2=&t
    int code = g_cachedToken.empty() ? -1 : 0;
    void* f = *(void**)cb;
    void* ret = __builtin_return_address(0);
    W("[CH] token-cb code=%d token_len=%zu f=%p cb=%p ret=%p\n", code, g_cachedToken.size(), f, cb, ret);
    unsigned char cbb[32], fb[88];
    memcpy(cbb, cb, 32);
    if (f) memcpy(fb, f, 88);
    char tmp[512]; size_t o = 0;
    for (int i = 0; i < 32; i++) o += snprintf(tmp + o, sizeof(tmp) - o, "%02x", cbb[i]);
    W("[CH] cb-bytes: %s\n", tmp);
    if (f) {
        o = 0;
        for (int i = 0; i < 88; i++) o += snprintf(tmp + o, sizeof(tmp) - o, "%02x", fb[i]);
        W("[CH] f-bytes: %s\n", tmp);
    }
    typedef void (*CallFn)(void*, void*, void*);
    CallFn fn = *(CallFn*)((char*)f + 0x30);
    W("[CH] token-cb fn=%p this=cb=%p sbase=%llx\n", fn, cb, (unsigned long long)g_sbase);
    if (g_sbase && (uintptr_t)fn >= g_sbase && (uintptr_t)fn < g_sbase + 0x4000000) {
        // SDK LLVM18 lambda: (int&&, MiServiceTokenInfo const&) -> pass POINTERS
        int code_arg = code;
        fn(cb, &code_arg, &t);
        W("[CH] token-cb SDK-ABI ptr-mode done\n");
    } else {
        // patched/probe invoke: legacy value passing
        ((void (*)(void*, int, void*))fn)(cb, code, &t);
        W("[CH] token-cb legacy done\n");
    }
}
// slot7 (0x38): ABI duality -- the SDK calls it as GetUid (sret in x8),
// dmsdk calls it as RefreshServiceToken(sid in x1, callback in x2).
extern "C" void acc_slot7_async(void* cb, void* refreshT) {
    typedef void (*Invoke)(void*, int, void*);
    void* vt = *(void**)cb;
    void* fn = *(void**)((char*)vt + 0x30);
    void* rt = refreshT;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), ^{
        // NOTE: code=-1 was the empirically-correct behavior — it let the SDK's
        // cert fetch fire (GetCertSavingFromNetwork). code=0 stalled the flow earlier.
        ((Invoke)fn)(cb, -1, rt);
    });
}
__attribute__((naked)) static void acc_slot7() {
    __asm__ volatile(
        "mov   x10, #0x10000\n"
        "cmp   x2, x10\n"
        "b.lo  2f\n"
        "mov   x10, #0x7fffffffffff\n"
        "cmp   x2, x10\n"
        "b.hi  2f\n"
        // dmsdk convention: async dispatch (real app answers async; sync re-entry loops forever)
        "adrp  x4, _g_refreshT@PAGE\n"
        "add   x4, x4, _g_refreshT@PAGEOFF\n"
        "mov   x0, x2\n"
        "mov   x1, x4\n"
        "adrp  x5, _acc_slot7_async@PAGE\n"
        "add   x5, x5, _acc_slot7_async@PAGEOFF\n"
        "blr   x5\n"
        "ret\n"
        "2:\n"
        // SDK convention: write the pre-built SSO18 uid to [x8]
        "adrp  x4, _g_uidSSO@PAGE\n"
        "add   x4, x4, _g_uidSSO@PAGEOFF\n"
        "ldp   x5, x6, [x4]\n"
        "stp   x5, x6, [x8]\n"
        "ldr   w7, [x4, #16]\n"
        "str   w7, [x8, #16]\n"
        "ret\n"
    );
}
static SSO18 acc_getUidFeature(FakeAccount*) { return mkLongSSO("GJWrWPLp/Jy6vV4wir0la82URDrhQxm4ZJLM1tZDZoQ=", 44); }  // slot10 (0x50): sret encrypted-uid (account-stable, from old identity-cred)
static SSO18 acc_getRegion(FakeAccount*) { return mkSSO("CN", 2); }                         // slot9 (0x48): sret
static uint64_t acc_stub() { return 0; }

struct AccountVtbl {
    void* s0; void* s1; void* s2; void* s3; void* s4; void* s5;
    void* s6; void* s7; void* s8; void* s9; void* s10; void* s11; void* s12;
};
static AccountVtbl g_accvtbl = {
    (void*)&acc_stub, (void*)&acc_stub,
    (void*)&acc_getTokenInfo, (void*)&acc_setTokenBack, (void*)&acc_getUid, (void*)&acc_stub,
    (void*)&acc_getServiceToken, (void*)&acc_slot7, (void*)&acc_stub, (void*)&acc_getRegion,
    (void*)&acc_getUidFeature, (void*)&acc_stub, (void*)&acc_stub,
};
struct FakeAccount { AccountVtbl* vtbl; };
static FakeAccount g_acc = { &g_accvtbl };

namespace darwin { namespace account {
struct IMiAccountMediator { static IMiAccountMediator* GetInstance(); };
}}

// ---- C ABI structs (verified) ----
struct AppInfo { uint8_t data[0x100]; };
struct ChannelListener { void* vtbl[24]; };
static void dumpObj(const char* tag, const void* p) {
    if (!p) { W("[CH] %s ptr=null\n", tag); return; }
    uintptr_t v = (uintptr_t)p;
    if (v < 0x10000 || v > 0x00007ffffffff000ULL) { W("[CH] %s ptr=%p (wild, skip)\n", tag, p); return; }
    unsigned char b[32];
    memcpy(b, p, sizeof(b));   // the OBJECT itself is valid memory; dump raw
    char buf[160]; size_t off = 0;
    off += snprintf(buf + off, sizeof(buf) - off, "[CH] %s obj=", tag);
    for (int i = 0; i < 32; i++) off += snprintf(buf + off, sizeof(buf) - off, "%02x", b[i]);
    W("%s\n", buf);
}
extern "C" uint32_t ch_stub0() { W("[CH t=%lu] slot0 called\n", (unsigned long)time(0)); return 0; }
extern "C" uint32_t ch_stub1(void* a) { W("[CH t=%lu] slot1 a=%p\n", (unsigned long)time(0), a); return 0; }
extern "C" uint32_t ch_stub2(void* a, void* b) { W("[CH t=%lu] slot2 a=%p b=%p\n", (unsigned long)time(0), a, b); dumpObj("slot2.a", a); dumpObj("slot2.b", b); return 0; }
extern "C" uint32_t ch_stub3(void* a, void* b, void* c) { W("[CH t=%lu] slot3 a=%p b=%p c=%p\n", (unsigned long)time(0), a, b, c); dumpObj("slot3.a", a); dumpObj("slot3.b", b); dumpObj("slot3.c", c); return 0; }
extern "C" uint32_t ch_stub4(void* a, void* b, void* c, void* d) { W("[CH t=%lu] slot4 a=%p b=%p c=%p d=%p\n", (unsigned long)time(0), a, b, c, d); dumpObj("slot4.a", a); dumpObj("slot4.b", b); dumpObj("slot4.c", c); dumpObj("slot4.d", d); return 0; }
extern "C" uint32_t ch_stub5(void* a, void* b, void* c, void* d, void* e) {
    W("[CH t=%lu] slot5 a=%p b=%p c=%p d=%p e=%p\n", (unsigned long)time(0), a, b, c, d, e);
    dumpObj("slot5.a", a); dumpObj("slot5.b", b); dumpObj("slot5.c", c); dumpObj("slot5.d", d); dumpObj("slot5.e", e);
    if (b) { void* p2 = *(void**)((char*)b + 0x10); void* p3 = *(void**)((char*)b + 0x18); W("[CH] slot5.b+0x10=%p +0x18=%p\n", p2, p3); }
    void* fr[20]; int n = backtrace(fr, 20);
    FILE* fb = fopen("/tmp/slot5_bt.txt", "a");
    if (fb) { fprintf(fb, "=== t=%lu a=%p b=%p ===\n", (unsigned long)time(0), a, b); backtrace_symbols_fd(fr, n, fileno(fb)); fclose(fb); }
    return 0;
}
extern "C" uint32_t ch_stub6(void* a, void* b, void* c, void* d, void* e, void* f) { W("[CH t=%lu] slot6 a=%p b=%p c=%p d=%p e=%p f=%p\n", (unsigned long)time(0), a, b, c, d, e, f); dumpObj("slot6.a", a); dumpObj("slot6.b", b); dumpObj("slot6.c", c); return 0; }
struct ServerChannelOptions {
    uint32_t f0;
    uint32_t pad4;
    void* begin_node;   // = &opt+0x10 (embedded end node) for empty flattened map
    void* end_left;     // 0
    void* end_right;    // 0
    void* end_parent;   // 0
    uint32_t is_black;  // 0
    uint32_t pad32;
    uint64_t size;      // 0
    uint8_t tail[0x80];
};


// ---- dial test: ConnectionLinkAddr {medium@0, ip SSO-string@8 (len at byte23), port@0x30, direct@0x32} ----
struct ConnectionLinkAddr {
    uint32_t medium;
    uint32_t pad4;
    unsigned char ip[24];   // LLVM18 short string: chars inline, size directly at byte 23
    uint8_t  pad20[8];
    uint64_t pad28;
    uint16_t port;
    uint8_t  direct;
    uint8_t  pad33[0xd];
};
extern "C" uint32_t CreateChannelByAddr(const void*, const char*, const void*, const void*, const void*, int*);
extern "C" uint32_t CreateChannel(const char*, const char*, const void*, const void*, const void*, int*);
extern "C" uint32_t RegisterDiscoveryListener(unsigned int, unsigned int, bool, const void*);
extern "C" uint32_t GetAllDeviceList(unsigned int, void**, unsigned long*);
extern "C" void ReleaseDeviceList(void*);
extern "C" void NetbusDump();
extern "C" uint32_t DestroyChannel(int, unsigned int, const void*);



static void fake_impl_noop(void* impl, void* fn, int prio) { (void)impl; (void)fn; (void)prio; }
__attribute__((naked)) static void sdk_call_sret0(void* sret, void* fn) {
    __asm__ volatile("mov x8, x0; br x1");
}
__attribute__((naked)) static void sdk_call_sret4(void* sret, void* thiz, void* a1, void* a2, void* a3, void* fn) {
    // x0=sret, x1=thiz, x2=a1, x3=a2, x4=a3, x5=fn
    __asm__ volatile(
        "mov x8, x0\n"
        "mov x0, x1\n"
        "mov x1, x2\n"
        "mov x2, x3\n"
        "mov x3, x4\n"
        "br  x5\n");
}
static void setup_fake_impl(void* auth) {
    if (!g_fake_impl_obj[1]) {
        g_fake_impl_vtable[8] = (uint64_t)&fake_impl_noop;   // target vtable slot +0x40 = Post
        g_fake_target_obj[0] = (uint64_t)g_fake_impl_vtable;
        g_fake_impl_obj[1] = (uint64_t)g_fake_target_obj;    // impl[8] = target
    }
    void* cur = *(void**)((char*)auth + 0x140);
    if (!cur) {
        *(void**)((char*)auth + 0x140) = (void*)g_fake_impl_obj;
        g_auth_patched++;
        return;
    }
    if (cur == (void*)g_fake_impl_obj) return;   // ours, already has target
    void* tgt = *(void**)((char*)cur + 8);       // real impl: fix its target if missing
    if (!tgt) { *(void**)((char*)cur + 8) = (void*)g_fake_target_obj; g_auth_patched++; }
}
// ---- auth injection: lazily create + attach IConnectionAuth on the logi conn ----
extern "C" __attribute__((noinline)) void* auth_tramp(void* conn) {
    typedef void* (*GetFn)(void*);
    void* auth = ((GetFn)(g_sbase + 0x13226c))(conn);   // LogiConnectionData::GetConnectionAuth
    if (!auth && g_sbase) {
        typedef void* (*CreateFn)();
        auth = ((CreateFn)(g_sbase + 0x48e1c0))();       // IConnectionAuth::Create
        setup_fake_impl(auth);
        if (auth) {
            static unsigned char ctrl[64];
            static bool built = false;
            if (!built) {
                memset(ctrl, 0, sizeof(ctrl));
                *(void**)(ctrl + 0)  = (void*)(g_sbase + 0x9d2100 + 16);   // ctrl vtable
                *(uint64_t*)(ctrl + 8)  = 1000000;                           // shared count (never hit 0)
                *(uint64_t*)(ctrl + 16) = 1000000;                           // weak count (never hit 0)
                *(void**)(ctrl + 24) = (void*)(g_sbase + 0x48e2d8);         // Release deleter
                built = true;
            }
            *(void**)(ctrl + 40) = auth;                                    // the T*
            void* spair[2] = { auth, ctrl };                                 // shared_ptr {ptr, ctrl}
            typedef void (*SetFn)(void*, const void*);
            ((SetFn)(g_sbase + 0x132274))(conn, spair);                     // SetConnectionAuth
        }
    }
    return auth;
}


// ---- hand-rolled std::function in the SDK's LLVM18 ABI (system libc++ slots differ) ----
struct SdkFuncObj { uint64_t vt; uint64_t cap; };
static SdkFuncObj* sdkfunc_clone(SdkFuncObj* f) {
    SdkFuncObj* n = (SdkFuncObj*)malloc(sizeof(SdkFuncObj));
    memcpy(n, f, sizeof(SdkFuncObj));
    return n;
}
static void sdkfunc_destroy(SdkFuncObj* f) { free(f); }
static void* sdkfunc_target(SdkFuncObj* f) { return (void*)f->cap; }
static const void* sdkfunc_target_type(SdkFuncObj* f) { return (void*)f->cap; }
static void* g_cur_handler = nullptr;
static void* g_inner_buf = nullptr;
static int sdkfunc_invoke(SdkFuncObj* f, unsigned long a, unsigned long b, unsigned long c, unsigned long d, unsigned long e) {
    W("[SDKFUNC] invoke tag=%llx f=%p a=%lx b=%lx c=%lx d=%lx e=%lx [a]=%lx [a+8]=%lx\n",
      f->cap, f, a, b, c, d, e,
      (a > 0x10000 && a < 0x7fffffffffffULL) ? *(unsigned long*)a : 0,
      (a > 0x10000 && a < 0x7fffffffffffULL) ? *(unsigned long*)(a + 8) : 0);
    if (f->cap == 0xF40 && a > 0x10000 && a < 0x7fffffffffffULL) {
        unsigned char dbg[32];
        memcpy(dbg, (void*)a, sizeof(dbg));
        char tmp[96]; size_t o = 0;
        for (int i = 0; i < 32; i++) o += snprintf(tmp + o, sizeof(tmp) - o, "%02x", dbg[i]);
        W("[F40] a-bytes: %s\n", tmp);
    }
    if (f->cap == 0xF38) {   // channel RECEIVE-registration: a = &std::function<void(AuthHandshakeFrame const&)>
        // SaveParams builds the $_0 receive lambda {vt=0x9f2820, closure=auth} and hands it
        // to ch.f38; the real channel stores it on the conn via SetFunAuthDataReceive.
        if (g_cur_handler && a > 0x10000 && a < 0x7fffffffffffULL) {
            W("[RX] f38 a=%lx [a]=%lx [a+8]=%lx handler=%p\n",
              a, *(unsigned long*)a, *(unsigned long*)(a + 8), g_cur_handler);
            typedef void (*SetRxFn)(void*, void*);
            ((SetRxFn)(g_sbase + 0x13235c))(g_cur_handler, (void*)a);
            W("[RX] SetFunAuthDataReceive done\n");
        }
    }
    if (f->cap == 0xF18) {   // channel SEND hook: wrap AuthHandshakeFrame -> LogiConnInnerFrame -> DoLogiSendProtocolFrame
        Dl_info dr3; void* rr3 = __builtin_return_address(0);
        const char* rn3 = dladdr(rr3, &dr3) ? dr3.dli_fname : "?";
        long ro3 = dladdr(rr3, &dr3) ? (long)((char*)rr3 - (char*)dr3.dli_fbase) : -1;
        W("[F18] a=%lx b=%lx c=%lx d=%lx e=%lx caller=%s+0x%lx\n", a, b, c, d, e, rn3, ro3);
        void* fr = (a > 0x10000 && a < 0x7fffffffffffULL) ? *(void**)a : 0;   // shared_ptr -> frame
        if (fr && g_cur_handler) {
            unsigned long long fvt = *(unsigned long long*)fr;
            W("[F18] frame=%p vtable=%llx (expect %llx)\n", fr, fvt, g_sbase + 0x9f22e8);
            if (fvt == g_sbase + 0x9f22e8) {   // AuthHandshakeFrame
                static unsigned char ibuf[0x200];
                memset(ibuf, 0, sizeof(ibuf));
                // LogiConnInnerFrame ctor 0x1ee350: (this, flags=0, direct=0) -> vtable 0x9ddb80, flags@8=2
                ((void(*)(void*, unsigned long long, unsigned int))(g_sbase + 0x1ee350))(ibuf, 0, 0);
                // SetConnAuthHandshakeFrame 0x15f9e8: frame_type@0x18 = 6 + attach handshake
                ((void(*)(void*, void*))(g_sbase + 0x15f9e8))(ibuf, fr);
                W("[F18] inner frame_type=%u vtable=%llx\n", *(unsigned int*)(ibuf + 0x18), *(unsigned long long*)ibuf);
                // DoLogiSendProtocolFrame 0x137af0: this=WHOLE conn (=handler+0x310), frame, direct=false
                void* whole = (char*)g_cur_handler + 0x310;
                int sr = ((int(*)(void*, void*, bool))(g_sbase + 0x137af0))(whole, ibuf, false);
                W("[F18] DoLogiSendProtocolFrame whole=%p ret=%d\n", whole, sr);
            } else {
                W("[F18] non-auth frame vtable=%llx (skip)\n", fvt);
            }
        } else {
            W("[F18] fr=%p handler=%p (skip)\n", fr, g_cur_handler);
        }
    }
    return 0;
}
static uint64_t g_sdkfunc_vt[8];
static SdkFuncObj* make_sdk_func(uint64_t tag) {
    if (!g_sdkfunc_vt[2]) {
        g_sdkfunc_vt[0] = (uint64_t)&sdkfunc_destroy;
        g_sdkfunc_vt[1] = (uint64_t)&sdkfunc_destroy;   // destroy_dealloc
        g_sdkfunc_vt[2] = (uint64_t)&sdkfunc_clone;     // +0x10
        g_sdkfunc_vt[3] = (uint64_t)&sdkfunc_clone;     // +0x18 clone(void*)
        g_sdkfunc_vt[4] = (uint64_t)&sdkfunc_destroy;   // +0x20 destroy
        g_sdkfunc_vt[5] = (uint64_t)&sdkfunc_destroy;   // +0x28 destroy_deallocate
        g_sdkfunc_vt[6] = (uint64_t)&sdkfunc_invoke;    // +0x30 operator()
        g_sdkfunc_vt[7] = (uint64_t)&sdkfunc_target_type; // +0x38 target_type
    }
    SdkFuncObj* f = (SdkFuncObj*)malloc(sizeof(SdkFuncObj));
    f->vt = (uint64_t)g_sdkfunc_vt;
    f->cap = tag;
    return f;
}
static void set_func_field(void* field32, uint64_t tag) {
    SdkFuncObj* f = make_sdk_func(tag);
    *(uint64_t*)((char*)field32 + 0x00) = (uint64_t)f;   // __buf[0] = __func ptr
    *(uint64_t*)((char*)field32 + 0x18) = (uint64_t)f;   // __f = __func ptr
}
// ---- auth driving: ConnAuthParams / ConnAuthChannel for ConnectionAuth::StartAuthClient ----
struct ConnAuthParams {
    uint32_t trust; uint32_t f4; uint32_t f8; uint32_t fc;   // trust at +0x0 (TrustLevel2AuthType ldr w,[x1])
    std::string s10;
    std::string s28;
    std::function<int(const unsigned char*, unsigned long, unsigned char*, unsigned long)> f40;
    std::string s60;
    uint64_t f78; uint16_t f80; uint8_t pad82[6];
};
struct ConnAuthChannel {
    void* o0;                 // +0x0: owner object (vtable slot 0x18 = crypto fn)
    uint64_t p1; uint64_t p2; // +0x8..+0x18: unknown fields (SDK reads f18 at +0x18)
    std::function<int(const unsigned char*, unsigned long, unsigned char*, unsigned long)> f18;
    std::function<int(const unsigned char*, unsigned long, unsigned char*, unsigned long)> f38;
};
static int g_auth_fn_calls = 0;
static int auth_fn_crypto(const unsigned char* a, unsigned long b, unsigned char* c, unsigned long d) {
    g_auth_fn_calls++;
    W("[AUTHFN%d] a=%p len=%lu out=%p cap=%lu\n", g_auth_fn_calls, (void*)a, b, (void*)c, d);
    if (a && b) {
        size_t n = b < 128 ? b : 128;
        char* hx = (char*)malloc(n*3+1);
        for (size_t i = 0; i < n; i++) snprintf(hx + i*2, 3, "%02x", a[i]);
        hx[n*2] = 0;
        W("[AUTHFN%d] data: %s\n", g_auth_fn_calls, hx);
        free(hx);
    }
    return 0;
}
static uint64_t g_crypto_vt[8];
static uint64_t g_crypto_obj[2];
static int auth_crypto_obj(void* self, void* buf) { W("[AUTHCRYPTO] self=%p buf=%p\n", self, buf); return 0; }
static void init_auth_channel(ConnAuthChannel* ch) {
    if (!g_crypto_obj[0]) { g_crypto_vt[3] = (uint64_t)&auth_crypto_obj; g_crypto_obj[0] = (uint64_t)g_crypto_vt; }
    ch->o0 = (void*)g_crypto_obj;
}
static void rebind_das(void* auth);
static void* g_pending_conn = nullptr;
static void* g_pump_impl = nullptr;
static void* g_pump_cand = nullptr;
static unsigned long g_pump_cand_ts = 0;
static bool g_first_k5 = false;
static void* g_pump_target = nullptr;
static void* g_tgt_map[64];
static int g_tgt_cnt[64];
static int g_tgt_next = 0;
static void* g_last_injected = nullptr;
static void* g_fired_obj = nullptr;
static unsigned long g_dial_time = 0;

// ---- SDK console logger hijack: install own sink + level 0 ----
static FILE* g_sdklogf = nullptr;
extern "C" __attribute__((noinline)) void sdk_log_body(const char* tag, unsigned long long line, unsigned long long level, const char* fmt, const char* a1, unsigned long long a2, unsigned long long a3, unsigned long long a4);
__attribute__((naked)) static void sdk_log_sink(void) {
    __asm__ volatile(
        "ldr x4, [sp, #16]\n\t"
        "b _sdk_log_body");
}
extern "C" __attribute__((noinline)) void sdk_log_body(const char* tag, unsigned long long line, unsigned long long level, const char* fmt, const char* a1, unsigned long long a2, unsigned long long a3, unsigned long long a4) {
    if (!g_sdklogf) g_sdklogf = fopen("/tmp/sdk.log", "a");
    if (g_sdklogf) {
        int a1isStr = fmt && fmt[0] == '%' && fmt[1] == 's';
        fprintf(g_sdklogf, "L%llu [%s:%llu] fmt=%s a1=%s a2=%llx a3=%llx a4=%llx\n",
                level, tag ? tag : "?", line, fmt ? fmt : "?",
                (a1isStr && a1) ? a1 : (a1 ? "<ptr>" : "(nil)"), a2, a3, a4);
        fflush(g_sdklogf);
    }
}
__attribute__((noinline)) static void my_exec_lambda(void* h, void* l);
static volatile int g_boot_done = 0;
// called as the FIRST instruction of HandlerImpl::Execute (patched): ensure the impl's Thread is started
extern "C" uint64_t g_execute_cont = 0;
extern "C" __attribute__((noinline)) void my_pre_execute_c(void* impl) {
    if (impl && (unsigned long long)impl > 0x10000 && (unsigned long long)impl < 0x7fffffffffffULL) {
        void* th = *(void**)((char*)impl + 8);
        if (th && (unsigned long long)th > 0x10000 && (unsigned long long)th < 0x7fffffffffffULL) {
            static void* stp_[32]; static int spn_ = 0; int seen = 0;
            for (int si = 0; si < spn_; si++) if (stp_[si] == th) { seen = 1; break; }
            if (!seen && spn_ < 32) {
                stp_[spn_++] = th;
                ((void(*)(void*))(g_sbase + 0x7a280c))(th);
                W("[EXECPRE] started impl=%p th=%p (n=%d)\n", impl, th, spn_);
            }
        }
    }
}
__attribute__((noinline)) static void my_skip_stub(void) {
    static int n = 0;
    if (n < 20) { n++; W("[SKIPSTUB] executed n=%d\n", n); }
}
__attribute__((noinline)) static int my_send_dispatch(void* h, void* d) {
    unsigned long long vt = (h && (unsigned long long)h > 0x10000 && (unsigned long long)h < 0x7fffffffffffULL) ? *(unsigned long long*)h : 0;
    // vtables live in __DATA_CONST/__DATA (sbase+0x9bc000..sbase+0xa30000), NOT __TEXT!
    if (vt >= g_sbase && vt < g_sbase + 0xa30000) {
        void* tgt = *(void**)(vt + 0x10);
        if (tgt && (unsigned long long)tgt >= g_sbase && (unsigned long long)tgt < g_sbase + 0xa30000) {
            if (tgt == (void*)(g_sbase + 0xb5b8c)) {
                static int ic = 0; static void* lastm = 0;
                if (ic < 12) { ic++; W("[SENDDISP] identify OnMessage: h=%p msg=%p same=%d\n", h, d, d == lastm); lastm = d; }
            }
            int r = ((int(*)(void*, void*))tgt)(h, d);
            if (tgt == (void*)(g_sbase + 0xb5cd0)) {
                static int ac = 0;
                if (ac < 8) { ac++; W("[SENDDISP] ADV OnMessage ret=0x%x h=%p\n", r, h); }
            }
            return r;
        }
    }
    static int sn = 0;
    if (sn < 10) { sn++; W("[SENDDISP] bad handler %p vt=%llx (skip)\n", h, vt); }
    // mark the message done so Thread::Send's wait loop exits: [message+0x48] = ptr to the caller's flag
    if (d && (unsigned long long)d > 0x10000 && (unsigned long long)d < 0x7fffffffffffULL) {
        unsigned char* f = *(unsigned char**)((char*)d + 0x48);
        if (f && (unsigned long long)f > 0x10000 && (unsigned long long)f < 0x7fffffffffffULL) {
            *f = 1;
            if (sn <= 10) W("[SENDDISP] done-flag set at %p\n", f);
        }
    }
    return 0;
}
typedef int (*Send5Fn)(void*, void*, void*, void*, void*);
__attribute__((noinline)) static int my_send_guard(void* th, void* a1, void* a2, void* a3, void* a4) {
    unsigned long long vt = (th && (unsigned long long)th > 0x10000 && (unsigned long long)th < 0x7fffffffffffULL) ? *(unsigned long long*)th : 0;
    if (vt >= g_sbase && vt < g_sbase + 0xa30000) {
        void* send = *(void**)(vt + 0x40);
        if (send && (unsigned long long)send >= g_sbase && (unsigned long long)send < g_sbase + 0xa30000) {
            return ((Send5Fn)send)(th, a1, a2, a3, a4);
        }
    }
    static int sg = 0;
    if (sg < 10) { sg++; W("[SENDGUARD] bad thread %p vt=%llx (skip)\n", th, vt); }
    return 0;
}
static volatile int g_drain_mode = 0;
static void* g_drain_threads[64]; static int g_drain_n = 0;
static void heap_scan_inject(void);
extern "C" __attribute__((noinline)) void my_boot_drain_c(void) {
    g_drain_mode = 1;
    heap_scan_inject();
    g_drain_mode = 0;
    W("[DRAIN] %d threads started, waiting for queues...\n", g_drain_n);
    for (int w = 0; w < 60; w++) {
        int busy = 0;
        for (int i = 0; i < g_drain_n; i++) {
            unsigned long long c = *(unsigned long long*)((char*)g_drain_threads[i] + 0x130);
            if (c) busy = 1;
        }
        if (!busy) { W("[DRAIN] queues drained at %d\n", w); break; }
        usleep(50000);
    }
    if (g_drain_n > 0) { g_live_thread = (uint64_t)g_drain_threads[0]; W("[DRAIN] live thread=%llx\n", g_live_thread); }
    W("[DRAIN] done (n=%d)\n", g_drain_n);
}
__attribute__((naked)) static void my_boot_drain(void) {
    __asm__ volatile(
        "bl _my_boot_drain_c\n\t"
        "ldr x30, [sp, #0x58]\n\t"   // x30 slot: ldp x29,x30,[sp,#0x50] reads x29 at +0x50, x30 at +0x58
        "ldp x28, x27, [sp], #0x60\n\t"
        "ret");
}
extern "C" __attribute__((noinline)) uint32_t my_doinit_fail_log(uint32_t code) {
    void* impl = *(void**)(g_sbase + 0xa231a0);
    W("[DOINIT-FAIL] code=0x%x thread=%p channel=%p msg=%p\n", code,
      impl ? *(void**)((char*)impl + 0x1a0) : nullptr,
      impl ? *(void**)((char*)impl + 0x1a8) : nullptr,
      impl ? *(void**)((char*)impl + 0x198) : nullptr);
    return code;
}
__attribute__((naked)) static void doinit_fail_tail(void) {
    __asm__ volatile(
        "bl _my_doinit_fail_log\n\t"
        "ldp x29, x30, [sp, #0x60]\n\t"
        "ldp x20, x19, [sp, #0x50]\n\t"
        "ldp x22, x21, [sp, #0x40]\n\t"
        "ldp x24, x23, [sp, #0x30]\n\t"
        "add sp, sp, #0x70\n\t"
        "ret");
}
static uint64_t g_link_init_fn = 0, g_repo_init_fn = 0;
extern "C" __attribute__((noinline)) uint32_t link_init_wrap(void* self, const void* params, const void* dlp, void* chan, void* th) {
    uint32_t r = ((uint32_t(*)(void*, const void*, const void*, void*, void*))g_link_init_fn)(self, params, dlp, chan, th);
    W("[STAGE] UnifiedDeviceLink::Init ret=0x%x\n", r);
    return r;
}
extern "C" __attribute__((noinline)) uint32_t repo_init_wrap(void* self) {
    uint32_t r = ((uint32_t(*)(void*))g_repo_init_fn)(self);
    W("[STAGE] UnifiedDeviceRepo::Init ret=0x%x\n", r);
    return r;
}
__attribute__((naked)) static void chan_vtd0_wrap(void) {
    __asm__ volatile(
        "sub sp, sp, #16\n\t"
        "str x30, [sp]\n\t"
        "mov x9, x8\n\t"
        "blr x9\n\t"
        "bl _chan_vtd0_log\n\t"
        "ldr x30, [sp]\n\t"
        "add sp, sp, #16\n\t"
        "ret");
}
__attribute__((naked)) static void hlink_netbus_wrap(void) {
    __asm__ volatile(
        "sub sp, sp, #16\n\t"
        "str x30, [sp]\n\t"
        "mov x9, x8\n\t"
        "blr x9\n\t"
        "bl _hlink_netbus_log\n\t"
        "ldr x30, [sp]\n\t"
        "add sp, sp, #16\n\t"
        "ret");
}
extern "C" __attribute__((noinline)) uint32_t hlink_netbus_log(uint32_t code) {
    static int hc = 0;
    if (hc < 8) { hc++; W("[HLINK] IHyperNetbus::Init ret=0x%x\n", code); }
    return code;
}
__attribute__((naked)) static void hlink_cont_wrap(void) {
    __asm__ volatile(
        "sub sp, sp, #16\n\t"
        "str x30, [sp]\n\t"
        "mov x9, x8\n\t"
        "blr x9\n\t"
        "bl _hlink_cont_log\n\t"
        "ldr x30, [sp]\n\t"
        "add sp, sp, #16\n\t"
        "ret");
}
extern "C" __attribute__((noinline)) uint32_t hlink_cont_log(uint32_t code) {
    W("[HLINK] IHyperContinuity::Init ret=0x%x\n", code);
    return code;
}
extern "C" __attribute__((noinline)) uint32_t chan_vtd0_log(uint32_t code) {
    W("[STAGE] channel vt[0xd0] ret=0x%x\n", code);
    return code;
}
extern "C" uint64_t g_doinit_cont = 0;
extern "C" __attribute__((noinline)) void my_doinit_fail2_log(uint32_t code, void* impl) {
    W("[DOINIT2-FAIL] code=0x%x devmgr=%p evtmgr=%p runtime=%p errth=%p advth=%p\n",
      code, *(void**)((char*)impl + 0x120), *(void**)((char*)impl + 0x90),
      *(void**)((char*)impl + 0xd8), *(void**)((char*)impl + 0x2e8),
      *(void**)((char*)impl + 0x168));
}
__attribute__((naked)) static void doinit_fail2(void) {
    __asm__ volatile(
        "mov x0, x21\n\t"
        "mov x1, x19\n\t"
        "bl _my_doinit_fail2_log\n\t"
        "mov x0, x19\n\t"
        "adrp x9, _g_doinit_cont@PAGE\n\t"
        "ldr x9, [x9, _g_doinit_cont@PAGEOFF]\n\t"
        "br x9");
}
__attribute__((naked)) static void di_vt18_wrap(void) {
    __asm__ volatile(
        "sub sp, sp, #16\n\t"
        "str x30, [sp]\n\t"
        "mov x9, x8\n\t"
        "blr x9\n\t"
        "bl _di_vt18_log\n\t"
        "ldr x30, [sp]\n\t"
        "add sp, sp, #16\n\t"
        "ret");
}
extern "C" __attribute__((noinline)) uint64_t di_vt18_log(uint64_t r) {
    W("[DI] mediator vt[0x18] ret=%p g_acc=%p g_accvtbl=%p\n", (void*)r, (void*)&g_acc, (void*)&g_accvtbl);
    if (r > 0x10000 && r < 0x7fffffffffffULL) {
        uint64_t vt = *(uint64_t*)r;
        W("[DI]   acct vt=%llx slot10=%llx slot18=%llx\n", vt,
          *(uint64_t*)(vt + 0x10), *(uint64_t*)(vt + 0x18));
    }
    return r;
}
__attribute__((naked)) static void di_br_wrap(void) {
    __asm__ volatile(
        "sub sp, sp, #16\n\t"
        "str x30, [sp]\n\t"
        "mov x9, x2\n\t"
        "blr x9\n\t"
        "mov x11, x0\n\t"
        "bl _di_br_log\n\t"
        "ldr x30, [sp]\n\t"
        "mov x0, x11\n\t"
        "add sp, sp, #16\n\t"
        "ret");
}
extern "C" __attribute__((noinline)) uint32_t di_br_log(uint32_t code) {
    W("[DI] account vt[0x10] ret=0x%x\n", code);
    return code;
}
static uint64_t g_invoke_fn = 0;
extern "C" __attribute__((noinline)) uint32_t inv_identify_wrap(void* th, void* loc, void* handler) {
    uint32_t pre = *(uint32_t*)((char*)loc - 0xc);
    W("[IDENTIFY] InvokeInternal th=%p loc=%p handler=%p result_slot=%p pre=0x%x\n",
      th, loc, handler, (char*)loc - 0xc, pre);
    uint32_t r = ((uint32_t(*)(void*, void*, void*))g_invoke_fn)(th, loc, handler);
    uint32_t post = *(uint32_t*)((char*)loc - 0xc);
    W("[IDENTIFY] InvokeInternal ret=%u loc+0x1c=%u post=0x%x\n",
      r, *(uint32_t*)((char*)loc + 0x1c), post);
    return r;
}
extern "C" uint64_t g_identify_cont = 0;
extern "C" uint64_t g_identify_cont2 = 0;
__attribute__((naked)) static void identify_onmsg_wrap2(void) {
    __asm__ volatile(
        "stp x20, x19, [sp, #-0x20]!\n\t"
        "stp x29, x30, [sp, #0x10]\n\t"
        "add x29, sp, #0x10\n\t"
        "adrp x9, _g_identify_cont2@PAGE\n\t"
        "ldr x9, [x9, _g_identify_cont2@PAGEOFF]\n\t"
        "br x9");
}
__attribute__((naked)) static void identify_onmsg_wrap(void) {
    __asm__ volatile(
        "mov x22, x0\n\t"
        "mov x1, x30\n\t"
        "bl _identify_onmsg_log\n\t"
        "add sp, sp, #8\n\t"
        "mov x0, x22\n\t"
        "stp x20, x19, [sp, #-0x20]!\n\t"
        "adrp x9, _g_identify_cont@PAGE\n\t"
        "ldr x9, [x9, _g_identify_cont@PAGEOFF]\n\t"
        "br x9");
}
extern "C" __attribute__((noinline)) void identify_onmsg_log(unsigned long long caller) {
    static int c = 0;
    if (c < 20) { c++; W("[IDENTIFY] OnMessage entered caller=%llx\n", caller); }
}
extern "C" uint64_t g_onmsg_fail = 0, g_onmsg_cont = 0;
extern "C" __attribute__((noinline)) uint32_t onmsg_check_log(uint32_t code) {
    static int cc = 0;
    cc++;
    if (cc < 5) {
        unsigned long long mysp = 0;
        __asm__ volatile("mov %0, sp" : "=r"(mysp));
        W("[ONMSG] ret=0x%x n=%d sp=%llx cont=%llx want=%llx\n",
          code, cc, mysp, g_onmsg_cont, g_sbase + 0xb5bc4);
    }
    return code;
}
__attribute__((naked)) static void onmsg_check2(void) {
    __asm__ volatile(
        "bl _onmsg_check_log\n\t"
        "add sp, sp, #8\n\t"
        "cbz w0, 1f\n\t"
        "adrp x9, _g_onmsg_fail@PAGE\n\t"
        "ldr x9, [x9, _g_onmsg_fail@PAGEOFF]\n\t"
        "br x9\n\t"
        "1:\n\t"
        "adrp x9, _g_onmsg_cont@PAGE\n\t"
        "ldr x9, [x9, _g_onmsg_cont@PAGEOFF]\n\t"
        "br x9");
}
extern "C" __attribute__((noinline)) int my_attr_init(void* attr) {
    typedef int (*F1)(void*);
    typedef int (*F2)(void*, unsigned long);
    int r = ((F1)(g_sbase + 0x829eb0))(attr);
    if (r == 0) r = ((F2)(g_sbase + 0x829ec8))(attr, 0x400000);   // 4MB thread stacks
    return r;
}
extern "C" uint64_t g_onmsg_store_cont = 0;
extern "C" __attribute__((noinline)) uint32_t onmsg_store_log(uint32_t code, void* self) {
    static int c2 = 0;
    if (c2 < 4) { c2++; W("[ONMSG-STORE] code=0x%x self=%p\n", code, self); }
    return code;
}
__attribute__((naked)) static void onmsg_store_stub(void) {
    __asm__ volatile(
        "mov x0, x20\n\t"
        "mov x1, x19\n\t"
        "bl _onmsg_store_log\n\t"
        "mov w20, w0\n\t"
        "str w20, [x19, #0xc]\n\t"
        "adrp x9, _g_onmsg_store_cont@PAGE\n\t"
        "ldr x9, [x9, _g_onmsg_store_cont@PAGEOFF]\n\t"
        "br x9");
}
extern "C" uint64_t g_onmsg_store2_cont = 0;
__attribute__((naked)) static void onmsg_store2_stub(void) {
    __asm__ volatile(
        "mov x0, x20\n\t"
        "mov x1, x19\n\t"
        "bl _onmsg_store_log\n\t"
        "mov w20, w0\n\t"
        "str w20, [x19, #0xc]\n\t"
        "adrp x9, _g_onmsg_store2_cont@PAGE\n\t"
        "ldr x9, [x9, _g_onmsg_store2_cont@PAGEOFF]\n\t"
        "br x9");
}
extern "C" uint64_t g_adv_entry_cont = 0;
extern "C" __attribute__((noinline)) void adv_entry_log(void* self, void* f8) {
    static int c3 = 0;
    if (c3 < 3) { c3++; W("[ADV-ENTRY] self=%p [self+8]=%p\n", self, f8); }
}
__attribute__((naked)) static void adv_entry_stub(void) {
    __asm__ volatile(
        "stp x20, x19, [sp, #-0x20]!\n\t"
        "stp x29, x30, [sp, #0x10]\n\t"
        "add x29, sp, #0x10\n\t"
        "stp x0, x1, [sp, #-0x10]!\n\t"
        "ldr x1, [x0, #8]\n\t"
        "bl _adv_entry_log\n\t"
        "ldp x0, x1, [sp], #0x10\n\t"
        "adrp x9, _g_adv_entry_cont@PAGE\n\t"
        "ldr x9, [x9, _g_adv_entry_cont@PAGEOFF]\n\t"
        "br x9");
}
extern "C" uint64_t g_fault_site_cont = 0;
extern "C" __attribute__((noinline)) uint64_t fault_site_log(uint64_t v, void* x20v, uint64_t lrv, uint64_t fpx) {
    static int c4 = 0;
    if (c4 < 3) {
        c4++;
        W("[FAULTSITE] x0=%llx x20=%p x30=%llx off=%llx x29=%llx\n", v, x20v, lrv, lrv - g_sbase, fpx);
        for (int i = 0; i < 6 && fpx > 0x10000 && fpx < 0x7fffffffffffULL; i++) {
            uint64_t nxt = *(uint64_t*)(fpx + 8);
            uint64_t lrv2 = *(uint64_t*)(fpx + 0x10);
            W("   fp[%d]=%llx next=%llx saved_lr=%llx\n", i, fpx, nxt, lrv2);
            if (i == 0 && lrv2 > 0x10000 && lrv2 < 0x7fffffffffffULL) {
                uint64_t vt = *(uint64_t*)lrv2;
                W("   [saved_lr]=%llx (vtbl) slot10=%llx slot18=%llx\n", vt,
                  vt > 0x10000 ? *(uint64_t*)(vt + 0x10) : 0,
                  vt > 0x10000 ? *(uint64_t*)(vt + 0x18) : 0);
                W("   code_before_saved_lr: [-4]=%08x [-8]=%08x [-0xc]=%08x [-0x10]=%08x\n",
                  *(uint32_t*)(lrv2 - 4), *(uint32_t*)(lrv2 - 8),
                  *(uint32_t*)(lrv2 - 0xc), *(uint32_t*)(lrv2 - 0x10));
            }
            fpx = nxt;
        }
    }
    return v;
}
__attribute__((naked)) static void fault_site_stub(void) {
    __asm__ volatile(
        "mov x1, x20\n\t"
        "mov x2, x30\n\t"
        "mov x3, x29\n\t"
        "bl _fault_site_log\n\t"
        "cbz x20, 1f\n\t"
        "str x0, [x20, #0x170]\n\t"
        "1:\n\t"
        "adrp x9, _g_fault_site_cont@PAGE\n\t"
        "ldr x9, [x9, _g_fault_site_cont@PAGEOFF]\n\t"
        "br x9");
}
extern "C" __attribute__((noinline)) uint32_t dm_vt10_log(uint32_t code, uint64_t lrv) {
    static int c5 = 0;
    if (c5 < 3) { c5++; W("[DM-VT10] ret=0x%x x30=%llx off=%llx\n", code, lrv, lrv - g_sbase); }
    return code;
}
__attribute__((naked)) static void dm_vt10_stub(void) {
    __asm__ volatile(
        "mov x1, x30\n\t"
        "bl _dm_vt10_log\n\t"
        "adrp x9, _g_dm_vt10_cont@PAGE\n\t"
        "ldr x9, [x9, _g_dm_vt10_cont@PAGEOFF]\n\t"
        "br x9");
}
extern "C" uint64_t g_dm_vt10_cont = 0;

extern "C" uint64_t g_dm_cont[8] = {0};
#define DM_STUB(N) \
    __attribute__((naked)) static void dm_vt_stub_##N(void) { \
        __asm__ volatile( \
            "mov x2, x30\n\t" \
            "mov x1, x0\n\t" \
            "mov x0, #" #N "\n\t" \
            "bl _dm_vtX_log\n\t" \
            "adrp x9, _g_dm_cont@PAGE\n\t" \
            "add x9, x9, _g_dm_cont@PAGEOFF\n\t" \
            "ldr x9, [x9, #" #N "*8]\n\t" \
            "br x9"); \
    }
DM_STUB(0)
DM_STUB(1)
DM_STUB(2)
DM_STUB(3)
DM_STUB(4)
DM_STUB(5)
extern "C" __attribute__((noinline)) uint32_t dm_vtX_log(int idx, uint32_t code, uint64_t lrv) {
    static const char* tags[6] = { "DM-VT18", "DM-VT38", "DM-VT40", "DM-VT20", "DM-VT28", "DM-VT30" };
    static int c6 = 0;
    if (c6 < 12) { c6++; W("[%s] ret=0x%x x30=%llx off=%llx\n", tags[idx], code, lrv, lrv - g_sbase); }
    return code;
}
static void patch_sdk_code() {
    if (!g_sbase) return;
    {   // patch DeviceAuthServiceImpl::StartAuthClient +0x84: bl Handler::Execute -> bl my_exec_lambda
        void* pp = (void*)((g_sbase + 0x58fad0) & ~0x3fffULL);
        int mpr = mprotect(pp, 0x4000, PROT_READ | PROT_WRITE);   // drop X, gain W (W^X-safe)
        W("[PATCH] page=%p mprotect(RW)=%d target=%p\n", pp, mpr, (void*)(g_sbase + 0x58fad0));
        if (mpr == 0) {
            uint32_t* ins = (uint32_t*)(g_sbase + 0x58fad0);
            long disp = ((char*)&my_exec_lambda - (char*)(g_sbase + 0x58fad0)) / 4;
            if (disp >= -(1L<<25) && disp < (1L<<25)) {
                *ins = 0x94000000u | ((uint32_t)disp & 0x03ffffffu);
                W("[PATCH] 0x58fad0 -> my_exec_lambda disp=%ld ins=%08x\n", disp, *ins);
                sys_icache_invalidate((void*)ins, 4);
            } else W("[PATCH] disp out of range %ld\n", disp);
            int mr = mprotect(pp, 0x4000, PROT_READ | PROT_EXEC);
            W("[PATCH] restore RX=%d\n", mr);
        }
        // second patch (REVERTED): restore HandlerImpl::Execute's original prologue
        // (the C-wrapper clobbered x0/x1/x30 and destroyed the frame; DRAIN+repair already cover dead threads)
        {
            void* pp2 = (void*)((g_sbase + 0x789444) & ~0x3fffULL);
            int mpr2 = mprotect(pp2, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH2] page=%p mprotect(RW)=%d\n", pp2, mpr2);
            if (mpr2 == 0) {
                uint32_t* ins2 = (uint32_t*)(g_sbase + 0x789444);
                ins2[0] = 0xd10103ffu;   // sub sp, sp, #0x40
                W("[PATCH2] 789444 restored original prologue\n");
                sys_icache_invalidate((void*)ins2, 4);
                mprotect(pp2, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // third patch: DmsdkModuleImpl::Init (0x5d0210) +0xC0: skip DeviceModule/AccountModule registrations
        // (their singletons are NULL in the partial boot -> crash at 5d02d8)
        {
            void* pp3 = (void*)((g_sbase + 0x5d02d0) & ~0x3fffULL);
            int mpr3 = mprotect(pp3, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH3] page=%p mprotect(RW)=%d\n", pp3, mpr3);
            if (mpr3 == 0) {
                uint32_t* ins3 = (uint32_t*)(g_sbase + 0x5d02d0);
                long disp3 = (0x5d02f8 - 0x5d02d0) / 4;
                *ins3 = 0x14000000u | ((uint32_t)disp3 & 0x03ffffffu);
                W("[PATCH3] 5d02d0 -> b 5d02f8 ins=%08x\n", *ins3);
                sys_icache_invalidate((void*)ins3, 4);
                mprotect(pp3, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // fourth patch: HandleDefaultMessage +0xD4 (0x789de0): the queued handler list holds dead
        // objects in the partial boot -> treat as null and skip stale messages cleanly
        {
            void* pp4 = (void*)((g_sbase + 0x789de0) & ~0x3fffULL);
            int mpr4 = mprotect(pp4, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH4] page=%p mprotect(RW)=%d\n", pp4, mpr4);
            if (mpr4 == 0) {
                uint32_t* ins4 = (uint32_t*)(g_sbase + 0x789de0);
                long disp4 = ((char*)&my_skip_stub - (char*)(g_sbase + 0x789de0)) / 4;
                if (disp4 >= -(1L<<25) && disp4 < (1L<<25)) {
                    *ins4 = 0x94000000u | ((uint32_t)disp4 & 0x03ffffffu);
                    W("[PATCH4] 789de0 -> bl my_skip_stub disp=%ld ins=%08x\n", disp4, *ins4);
                    sys_icache_invalidate((void*)ins4, 4);
                } else W("[PATCH4] disp out of range %ld\n", disp4);
                mprotect(pp4, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // fifth patch: Thread::Send's dispatch (0x7a30ac blr) -> validating dispatcher
        {
            void* pp5 = (void*)((g_sbase + 0x7a30ac) & ~0x3fffULL);
            int mpr5 = mprotect(pp5, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH5] page=%p mprotect(RW)=%d\n", pp5, mpr5);
            if (mpr5 == 0) {
                uint32_t* ins5 = (uint32_t*)(g_sbase + 0x7a30ac);
                long disp5 = ((char*)&my_send_dispatch - (char*)(g_sbase + 0x7a30ac)) / 4;
                if (disp5 >= -(1L<<25) && disp5 < (1L<<25)) {
                    *ins5 = 0x94000000u | ((uint32_t)disp5 & 0x03ffffffu);
                    W("[PATCH5] 7a30ac -> my_send_dispatch disp=%ld ins=%08x\n", disp5, *ins5);
                    sys_icache_invalidate((void*)ins5, 4);
                } else W("[PATCH5] disp out of range %ld\n", disp5);
                mprotect(pp5, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // sixth patch: MessageQueue::Dispatch's blr (0x79e69c) -> validating dispatcher
        {
            void* pp6 = (void*)((g_sbase + 0x79e69c) & ~0x3fffULL);
            int mpr6 = mprotect(pp6, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH6] page=%p mprotect(RW)=%d\n", pp6, mpr6);
            if (mpr6 == 0) {
                uint32_t* ins6 = (uint32_t*)(g_sbase + 0x79e69c);
                long disp6 = ((char*)&my_send_dispatch - (char*)(g_sbase + 0x79e69c)) / 4;
                if (disp6 >= -(1L<<25) && disp6 < (1L<<25)) {
                    *ins6 = 0x94000000u | ((uint32_t)disp6 & 0x03ffffffu);
                    W("[PATCH6] 79e69c -> my_send_dispatch disp=%ld ins=%08x\n", disp6, *ins6);
                    sys_icache_invalidate((void*)ins6, 4);
                } else W("[PATCH6] disp out of range %ld\n", disp6);
                mprotect(pp6, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // seventh patch: DeviceStateManager::Create (0x50d828) null-member dispatch -> skip to 0x50d83c
        {
            void* pp7 = (void*)((g_sbase + 0x50d828) & ~0x3fffULL);
            int mpr7 = mprotect(pp7, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH7] page=%p mprotect(RW)=%d\n", pp7, mpr7);
            if (mpr7 == 0) {
                uint32_t* ins7 = (uint32_t*)(g_sbase + 0x50d828);
                long disp7 = (0x50d83c - 0x50d828) / 4;
                *ins7 = 0x14000000u | ((uint32_t)disp7 & 0x03ffffffu);
                W("[PATCH7] 50d828 -> b 50d83c ins=%08x\n", *ins7);
                sys_icache_invalidate((void*)ins7, 4);
                mprotect(pp7, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // eighth patch: RESTORE the original Send dispatch at 0x78910c
        // (the earlier guard replaced ldr x8,[x21]; ldr x8,[x8,#0x40]; mov x1,sp
        //  with a bl whose arg registers did not carry x21 - self-inflicted crash)
        {
            void* pp8 = (void*)((g_sbase + 0x78910c) & ~0x3fffULL);
            int mpr8 = mprotect(pp8, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH8] page=%p mprotect(RW)=%d\n", pp8, mpr8);
            if (mpr8 == 0) {
                uint32_t* ins8 = (uint32_t*)(g_sbase + 0x78910c);
                ins8[0] = 0xf94002a8u;   // ldr x8, [x21]
                ins8[1] = 0xf9402108u;   // ldr x8, [x8, #0x40]
                ins8[2] = 0x910003e1u;   // mov x1, sp
                W("[PATCH8] 78910c restored original Send dispatch\n");
                sys_icache_invalidate((void*)ins8, 12);
                mprotect(pp8, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // eleventh patch: stage-level logging in DoInit (3 call sites, 4 bytes each)
        g_link_init_fn = g_sbase + 0xa32b0;
        g_repo_init_fn = g_sbase + 0xa4f00;
        {
            void* ppB = (void*)((g_sbase + 0xa63a0) & ~0x3fffULL);
            int mprB = mprotect(ppB, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH11] page=%p mprotect(RW)=%d\n", ppB, mprB);
            if (mprB == 0) {
                uint32_t* i1 = (uint32_t*)(g_sbase + 0xa63a0);
                uint32_t* i2 = (uint32_t*)(g_sbase + 0xa63ac);
                uint32_t* i3 = (uint32_t*)(g_sbase + 0xa63e4);
                long d1 = ((char*)&link_init_wrap - (char*)(g_sbase + 0xa63a0)) / 4;
                long d2 = ((char*)&repo_init_wrap - (char*)(g_sbase + 0xa63ac)) / 4;
                long d3 = ((char*)&chan_vtd0_wrap - (char*)(g_sbase + 0xa63e4)) / 4;
                long d4 = ((char*)&hlink_netbus_wrap - (char*)(g_sbase + 0xb41fc)) / 4;
                long d5 = ((char*)&hlink_cont_wrap - (char*)(g_sbase + 0xb422c)) / 4;
                if (d1 >= -(1L << 25) && d1 < (1L << 25) && d2 >= -(1L << 25) && d2 < (1L << 25) && d3 >= -(1L << 25) && d3 < (1L << 25)) {
                    i1[0] = 0x94000000u | ((uint32_t)d1 & 0x03ffffffu);
                    i2[0] = 0x94000000u | ((uint32_t)d2 & 0x03ffffffu);
                    i3[0] = 0x94000000u | ((uint32_t)d3 & 0x03ffffffu);
                    if (d4 >= -(1L << 25) && d4 < (1L << 25) && d5 >= -(1L << 25) && d5 < (1L << 25)) {
                        uint32_t* i4 = (uint32_t*)(g_sbase + 0xb41fc);
                        uint32_t* i5 = (uint32_t*)(g_sbase + 0xb422c);
                        void* ppB2 = (void*)((g_sbase + 0xb41fc) & ~0x3fffULL);
                        int mprB2 = mprotect(ppB2, 0x4000, PROT_READ | PROT_WRITE);
                        W("[PATCH11] hlink page=%p mprotect(RW)=%d\n", ppB2, mprB2);
                        if (mprB2 != 0) { W("[PATCH11] hlink page mprotect FAILED\n"); }
                        else {
                        i4[0] = 0x94000000u | ((uint32_t)d4 & 0x03ffffffu);
                        i5[0] = 0x94000000u | ((uint32_t)d5 & 0x03ffffffu);
                        W("[PATCH11] link_init/ repo_init/ chan_vtd0/ hlink wrapped\n");
                        sys_icache_invalidate(i4, 4); sys_icache_invalidate(i5, 4);
                        mprotect(ppB2, 0x4000, PROT_READ | PROT_EXEC);
                        }
                    } else W("[PATCH11] hlink disp out of range %ld %ld\n", d4, d5);
                    sys_icache_invalidate(i1, 4); sys_icache_invalidate(i2, 4); sys_icache_invalidate(i3, 4);
                } else W("[PATCH11] disp out of range %ld %ld %ld\n", d1, d2, d3);
                mprotect(ppB, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // fourteenth patch: InitIdentify InvokeInternal + OnMessage entry -> log
        g_invoke_fn = g_sbase + 0x7a33c8;
        g_identify_cont = g_sbase + 0xb5b90;
        {
            void* ppE = (void*)((g_sbase + 0xb4850) & ~0x3fffULL);
            int mprE = mprotect(ppE, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH14] page=%p mprotect(RW)=%d\n", ppE, mprE);
            if (mprE == 0) {
                uint32_t* k1 = (uint32_t*)(g_sbase + 0xb4850);
                long f1 = ((char*)&inv_identify_wrap - (char*)(g_sbase + 0xb4850)) / 4;
                if (f1 >= -(1L << 25) && f1 < (1L << 25)) {
                    k1[0] = 0x94000000u | ((uint32_t)f1 & 0x03ffffffu);
                    W("[PATCH14] InvokeInternal wrapped\n");
                    sys_icache_invalidate(k1, 4);
                } else W("[PATCH14] disp out of range %ld\n", f1);
                mprotect(ppE, 0x4000, PROT_READ | PROT_EXEC);
            }
            void* ppF = (void*)((g_sbase + 0xb5b8c) & ~0x3fffULL);
            int mprF = mprotect(ppF, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH14b] page=%p mprotect(RW)=%d\n", ppF, mprF);
            if (mprF == 0) {
                uint32_t* k2 = (uint32_t*)(g_sbase + 0xb5b8c);
                k2[0] = 0xa9be4ff4u;   // restore original stp x20, x19, [sp, #-0x20]!
                W("[PATCH14b] OnMessage entry RESTORED\n");
                sys_icache_invalidate(k2, 4);
                mprotect(ppF, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // seventeenth patch: Thread::Start's pthread_attr_init (0x7a2870) -> also set 4MB stack
        {
            void* ppJ = (void*)((g_sbase + 0x7a2870) & ~0x3fffULL);
            int mprJ = mprotect(ppJ, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH17] page=%p mprotect(RW)=%d\n", ppJ, mprJ);
            if (mprJ == 0) {
                uint32_t* p1 = (uint32_t*)(g_sbase + 0x7a2870);
                long q1 = ((char*)&my_attr_init - (char*)(g_sbase + 0x7a2870)) / 4;
                if (q1 >= -(1L << 25) && q1 < (1L << 25)) {
                    p1[0] = 0x94000000u | ((uint32_t)q1 & 0x03ffffffu);
                    W("[PATCH17] 7a2870 attr_init -> my_attr_init (4MB)\n");
                    sys_icache_invalidate(p1, 4);
                } else W("[PATCH17] disp out of range %ld\n", q1);
                mprotect(ppJ, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // sixteenth patch: PlatformThread stack size 64KB -> 256KB (two sites)
        {
            void* ppH = (void*)((g_sbase + 0x299938) & ~0x3fffULL);
            int mprH = mprotect(ppH, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH16] page=%p mprotect(RW)=%d\n", ppH, mprH);
            if (mprH == 0) {
                uint32_t* n1 = (uint32_t*)(g_sbase + 0x299938);
                n1[0] = 0x52a00081u;   // mov w1, #0x40000 (256KB stack)
                W("[PATCH16] 299938 stack 0x10000 -> 0x40000\n");
                sys_icache_invalidate(n1, 4);
                mprotect(ppH, 0x4000, PROT_READ | PROT_EXEC);
            }
            void* ppI = (void*)((g_sbase + 0x29e64c) & ~0x3fffULL);
            int mprI = mprotect(ppI, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH16b] page=%p mprotect(RW)=%d\n", ppI, mprI);
            if (mprI == 0) {
                uint32_t* n2 = (uint32_t*)(g_sbase + 0x29e64c);
                n2[0] = 0x52a00081u;
                W("[PATCH16b] 29e64c stack 0x10000 -> 0x40000\n");
                sys_icache_invalidate(n2, 4);
                mprotect(ppI, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // twenty-third patch: wrap the 6 remaining DeviceModuleImpl::Init vt calls with x30 logs
        {
            uint32_t offs[6] = { 0x74ec00, 0x74ec10, 0x74ec24, 0x74ec48, 0x74ec94, 0x74ecd4 };
            uint32_t conts[6] = { 0x74ec04, 0x74ec14, 0x74ec28, 0x74ec4c, 0x74ec98, 0x74ecd8 };
            void* stubs[6] = { (void*)&dm_vt_stub_0, (void*)&dm_vt_stub_1, (void*)&dm_vt_stub_2,
                               (void*)&dm_vt_stub_3, (void*)&dm_vt_stub_4, (void*)&dm_vt_stub_5 };
            void* ppP = (void*)((g_sbase + 0x74ec00) & ~0x3fffULL);
            int mprP = mprotect(ppP, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH23] page=%p mprotect(RW)=%d\n", ppP, mprP);
            if (mprP == 0) {
                for (int si = 0; si < 6; si++) {
                    g_dm_cont[si] = g_sbase + conts[si];
                    uint32_t* dm1 = (uint32_t*)(g_sbase + offs[si]);
                    long dmd = ((char*)stubs[si] - (char*)(g_sbase + offs[si])) / 4;
                    if (dmd >= -(1L << 25) && dmd < (1L << 25)) {
                        dm1[0] = 0x94000000u | ((uint32_t)dmd & 0x03ffffffu);
                        W("[PATCH23] site %d (%x) wrapped\n", si, offs[si]);
                        sys_icache_invalidate(dm1, 4);
                    } else W("[PATCH23] disp out of range %ld at %x\n", dmd, offs[si]);
                }
                mprotect(ppP, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // eighteenth patch: OnMessage -> skip PrivacyManager::GetInstance (0xb5bc4 bl -> b 0xb5bd4)
        {
            void* ppK = (void*)((g_sbase + 0xb5bc4) & ~0x3fffULL);
            int mprK = mprotect(ppK, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH18] page=%p mprotect(RW)=%d\n", ppK, mprK);
            if (mprK == 0) {
                uint32_t* r1 = (uint32_t*)(g_sbase + 0xb5bc4);
                r1[0] = 0x14000004u;   // b 0xb5bd4 (skip PrivacyManager GetInstance+vt0)
                W("[PATCH18] b5bc4 skip PrivacyManager\n");
                sys_icache_invalidate(r1, 4);
                mprotect(ppK, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // twenty-first patch: log ADV OnMessage entry (0xb5cd0 stp)
        g_adv_entry_cont = g_sbase + 0xb5cdc;
        {
            void* ppN = (void*)((g_sbase + 0xb5cd0) & ~0x3fffULL);
            int mprN = mprotect(ppN, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH21] page=%p mprotect(RW)=%d\n", ppN, mprN);
            if (mprN == 0) {
                uint32_t* a1 = (uint32_t*)(g_sbase + 0xb5cd0);
                long u1 = ((char*)&adv_entry_stub - (char*)(g_sbase + 0xb5cd0)) / 4;
                if (u1 >= -(1L << 25) && u1 < (1L << 25)) {
                    a1[0] = 0x14000000u | ((uint32_t)u1 & 0x03ffffffu);
                    W("[PATCH21] adv-entry stub installed\n");
                    sys_icache_invalidate(a1, 4);
                } else W("[PATCH21] disp out of range %ld\n", u1);
                mprotect(ppN, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // twenty-second patch: fault site probe (0xb5ce8 str x0,[x20,#0x170])
        g_fault_site_cont = g_sbase + 0xb5cec;
        {
            void* ppO = (void*)((g_sbase + 0xb5ce8) & ~0x3fffULL);
            int mprO = mprotect(ppO, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH22] page=%p mprotect(RW)=%d\n", ppO, mprO);
            if (mprO == 0) {
                uint32_t* fs1 = (uint32_t*)(g_sbase + 0xb5ce8);
                fs1[0] = 0xf900ba80u;   // restore original str x0, [x20, #0x170] - let it fault
                W("[PATCH22] fault site RESTORED (let it fault)\n");
                sys_icache_invalidate(fs1, 4);
                mprotect(ppO, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // nineteenth patch: log the fail-path store (0xb5bb4 str w20,[x19,#0xc])
        g_onmsg_store_cont = g_sbase + 0xb5bb8;
        {
            void* ppL = (void*)((g_sbase + 0xb5bb4) & ~0x3fffULL);
            int mprL = mprotect(ppL, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH19] page=%p mprotect(RW)=%d\n", ppL, mprL);
            if (mprL == 0) {
                uint32_t* s1 = (uint32_t*)(g_sbase + 0xb5bb4);
                long t1 = ((char*)&onmsg_store_stub - (char*)(g_sbase + 0xb5bb4)) / 4;
                if (t1 >= -(1L << 25) && t1 < (1L << 25)) {
                    s1[0] = 0x14000000u | ((uint32_t)t1 & 0x03ffffffu);
                    W("[PATCH19] store-stub installed\n");
                    sys_icache_invalidate(s1, 4);
                } else W("[PATCH19] disp out of range %ld\n", t1);
                mprotect(ppL, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // twentieth patch: log the success-path store (0xb5c1c str w20,[x19,#0xc])
        g_onmsg_store2_cont = g_sbase + 0xb5c20;
        {
            void* ppM = (void*)((g_sbase + 0xb5c1c) & ~0x3fffULL);
            int mprM = mprotect(ppM, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH20] page=%p mprotect(RW)=%d\n", ppM, mprM);
            if (mprM == 0) {
                uint32_t* s2 = (uint32_t*)(g_sbase + 0xb5c1c);
                long t2 = ((char*)&onmsg_store2_stub - (char*)(g_sbase + 0xb5c1c)) / 4;
                if (t2 >= -(1L << 25) && t2 < (1L << 25)) {
                    s2[0] = 0x14000000u | ((uint32_t)t2 & 0x03ffffffu);
                    W("[PATCH20] store2-stub installed\n");
                    sys_icache_invalidate(s2, 4);
                } else W("[PATCH20] disp out of range %ld\n", t2);
                mprotect(ppM, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // fifteenth patch: OnMessage DeviceModule Init check (0xb5bb0 cbz) -> log code
        g_onmsg_fail = g_sbase + 0xb5bb4;
        g_onmsg_cont = g_sbase + 0xb5bc4;
        {
            void* ppG = (void*)((g_sbase + 0xb5bb0) & ~0x3fffULL);
            int mprG = mprotect(ppG, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH15] page=%p mprotect(RW)=%d\n", ppG, mprG);
            if (mprG == 0) {
                uint32_t* m1 = (uint32_t*)(g_sbase + 0xb5bb0);
                m1[0] = 0x340000a0u;   // restore original cbz w0, 0xb5bc4
                W("[PATCH15] onmsg check RESTORED\n");
                sys_icache_invalidate(m1, 4);
                mprotect(ppG, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // thirteenth patch: DeviceInfoImpl::Init account calls (0x751430 blr, 0x751450 br) -> log
        {
            void* ppD = (void*)((g_sbase + 0x751430) & ~0x3fffULL);
            int mprD = mprotect(ppD, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH13] page=%p mprotect(RW)=%d\n", ppD, mprD);
            if (mprD == 0) {
                uint32_t* j1 = (uint32_t*)(g_sbase + 0x751430);
                uint32_t* j2 = (uint32_t*)(g_sbase + 0x751450);
                long e1 = ((char*)&di_vt18_wrap - (char*)(g_sbase + 0x751430)) / 4;
                long e2 = ((char*)&di_br_wrap - (char*)(g_sbase + 0x751450)) / 4;
                if (e1 >= -(1L << 25) && e1 < (1L << 25) && e2 >= -(1L << 25) && e2 < (1L << 25)) {
                    j1[0] = 0x94000000u | ((uint32_t)e1 & 0x03ffffffu);
                    j2[0] = 0x14000000u | ((uint32_t)e2 & 0x03ffffffu);
                    W("[PATCH13] di vt18 + br wrapped\n");
                    sys_icache_invalidate(j1, 4); sys_icache_invalidate(j2, 4);
                } else W("[PATCH13] disp out of range %ld %ld\n", e1, e2);
                mprotect(ppD, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // twelfth patch: NetbusImpl::DoInit failure converge point (0xb4bb0 mov x0,x19) -> log stage
        g_doinit_cont = g_sbase + 0xb4bb4;
        {
            void* ppC = (void*)((g_sbase + 0xb4bb0) & ~0x3fffULL);
            int mprC = mprotect(ppC, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH12] page=%p mprotect(RW)=%d\n", ppC, mprC);
            if (mprC == 0) {
                uint32_t* insC = (uint32_t*)(g_sbase + 0xb4bb0);
                long dispC = ((char*)&doinit_fail2 - (char*)(g_sbase + 0xb4bb0)) / 4;
                if (dispC >= -(1L << 25) && dispC < (1L << 25)) {
                    insC[0] = 0x14000000u | ((uint32_t)dispC & 0x03ffffffu);
                    W("[PATCH12] b4bb0 -> doinit_fail2 disp=%ld ins=%08x\n", dispC, insC[0]);
                    sys_icache_invalidate((void*)insC, 4);
                } else W("[PATCH12] disp out of range %ld\n", dispC);
                mprotect(ppC, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // tenth patch: UnifiedImpl::DoInit failure epilogue (0xa63ec) -> log stage + tail
        {
            void* ppA = (void*)((g_sbase + 0xa63ec) & ~0x3fffULL);
            int mprA = mprotect(ppA, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH10] page=%p mprotect(RW)=%d\n", ppA, mprA);
            if (mprA == 0) {
                uint32_t* insA = (uint32_t*)(g_sbase + 0xa63ec);
                long dispA = ((char*)&doinit_fail_tail - (char*)(g_sbase + 0xa63ec)) / 4;
                if (dispA >= -(1L << 25) && dispA < (1L << 25)) {
                    insA[0] = 0x14000000u | ((uint32_t)dispA & 0x03ffffffu);
                    W("[PATCH10] a63ec -> doinit_fail_tail disp=%ld ins=%08x\n", dispA, insA[0]);
                    sys_icache_invalidate((void*)insA, 4);
                } else W("[PATCH10] disp out of range %ld\n", dispA);
                mprotect(ppA, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
        // ninth patch: MTPEntryInit tail (0x2d0d80 ldp) -> bl my_boot_drain (start threads + drain while frame alive)
        {
            void* pp9 = (void*)((g_sbase + 0x2d0d80) & ~0x3fffULL);
            int mpr9 = mprotect(pp9, 0x4000, PROT_READ | PROT_WRITE);
            W("[PATCH9] page=%p mprotect(RW)=%d\n", pp9, mpr9);
            if (mpr9 == 0) {
                uint32_t* ins9 = (uint32_t*)(g_sbase + 0x2d0d80);
                long disp9 = ((char*)&my_boot_drain - (char*)(g_sbase + 0x2d0d80)) / 4;
                if (disp9 >= -(1L<<25) && disp9 < (1L<<25)) {
                    *ins9 = 0x94000000u | ((uint32_t)disp9 & 0x03ffffffu);
                    W("[PATCH9] 2d0d80 -> my_boot_drain disp=%ld ins=%08x\n", disp9, *ins9);
                    sys_icache_invalidate((void*)ins9, 4);
                } else W("[PATCH9] disp out of range %ld\n", disp9);
                mprotect(pp9, 0x4000, PROT_READ | PROT_EXEC);
            }
        }
    }
}

static void hijack_sdk_logger() {
    if (!g_sbase) return;
    void* pg = (void*)((g_sbase + 0xa21c70) & ~0x3fffULL);   // __TEXT,__const pages 0xa21000..0xa2e000: keep writable forever
    mprotect(pg, 0xe000, PROT_READ | PROT_WRITE | PROT_EXEC);
    *(volatile uint32_t*)(g_sbase + 0xa21c70) = 0;                 // console logger threshold: 0 = log everything
    *(volatile unsigned char*)(g_sbase + 0xa2dd68) = 0;             // MTP output threshold byte: 0 = log everything
    *(volatile void**)(g_sbase + 0xa2de0c) = (void*)&sdk_log_sink;   // MTP output sink pointer

    W("[LOG] sdk logger hijacked console=%u mtpthr=%u sink=%p\n", *(volatile uint32_t*)(g_sbase + 0xa21c70),
      *(volatile unsigned char*)(g_sbase + 0xa2dd68), *(volatile void**)(g_sbase + 0xa2de0c));
}

static uint64_t g_tgt_vt[24];
static void my_execute(void* tgt, void* sp, void* prio, uint32_t z, void* hd);
static void my_post(void* tgt, void* sp, void* prio);
__attribute__((noinline)) static void my_exec_lambda(void* h, void* l);
static void try_start_auth(void* obj) {
    g_cur_handler = obj;
    // readiness gate: a fully-bound conn has its LogiConnContext at +0x328
    // (heap-scan often catches half-constructed conns whose ctx is still NULL)
    unsigned long long ctx = *(unsigned long long*)((char*)obj + 0x328);
    if (!ctx) { W("[TRY_AUTH] skip obj=%p ctx=0 not ready\n", obj); return; }
    void* auth = *(void**)((char*)obj + 0x218);
    if (!auth) return;
    if (*(uint64_t*)auth != g_sbase + 0x9f2498) { W("[TRY_AUTH] stale auth=%p v=[%llx]\n", auth, *(uint64_t*)auth); return; }
    if (*(uint32_t*)((char*)auth + 0x18) != 0) { W("[TRY_AUTH] auth already started\n"); return; }
    uint32_t st = *(uint32_t*)((char*)obj + 0xd0);
    W("[TRY_AUTH] obj=%p auth=%p status=%u\n", obj, auth, st);
    // account gate probe: peer uid feature + IsSameAccount
    {
        void* puf = ((void*(*)(void*))(g_sbase + 0x1316e8))(obj);
        if (puf) {
            unsigned char dbg[48];
            memcpy(dbg, puf, 48);
            char tmp[150]; size_t o = 0;
            for (int i = 0; i < 48; i++) o += snprintf(tmp + o, sizeof(tmp) - o, "%02x", dbg[i]);
            W("[TRY_AUTH] peeruf=%p bytes: %s\n", puf, tmp);
            std::string tag = "PreStartAuthClient";
            int same = ((int(*)(const void*, const void*))(g_sbase + 0x4e8acc))(puf, &tag);
            W("[TRY_AUTH] IsSameAccount=%d\n", same);
        } else {
            W("[TRY_AUTH] peeruf=NULL\n");
        }
    }
    // conn's EMBEDDED handler at +0x10: the heap-scan can grab the conn before the
    // base ctor finishes (vptr written early, handler vtable later). Wait for it,
    // then make sure its target is live (account-state + crypto tasks post here).
    {
        // [conn+0x10] = the Handler POINTER (heap); Handler::Execute derefs it.
        // Wait until the SDK allocates it (heap-scan can beat the async init).
        int waited = 0;
        void* h = nullptr;
        while (waited < 300) {
            h = *(void**)((char*)obj + 0x10);
            if (h && (unsigned long long)h > 0x10000 && (unsigned long long)h < 0x7fffffffffffULL) break;
            usleep(10000); waited++;
        }
        W("[TRY_AUTH] handler wait=%d h=%p\n", waited, h);
        if (h) {
            void* tgt = *(void**)((char*)h + 8);
            W("[TRY_AUTH] conn handler target=%p tgtvt=%llx\n", tgt,
              tgt ? *(unsigned long long*)tgt : 0);
            if (!tgt) {
                *(void**)((char*)h + 8) = (void*)g_tgt_obj;
                W("[TRY_AUTH] conn handler target REBOUND -> g_tgt_obj\n");
            }
        }
    }
    ConnAuthParams p; memset(&p, 0, sizeof(p));
    p.trust = 16;
    p.s10 = "com.android.phone:relayPhoneCall";
    p.s28 = "XXXXXXXX";
    // REAL SDK crypto: PreStartAuthClient-style __func {vt=0x9d2160, cap=conn};
    // its operator() posts the crypto job to the conn's handler and returns.
    {
        SdkFuncObj* cf = (SdkFuncObj*)malloc(sizeof(SdkFuncObj));
        cf->vt = g_sbase + 0x9d2160;
        cf->cap = (uint64_t)obj;
        *(uint64_t*)((char*)&p.f40 + 0x00) = (uint64_t)cf;
        *(uint64_t*)((char*)&p.f40 + 0x18) = (uint64_t)cf;
    }
    ConnAuthChannel ch; memset(&ch, 0, sizeof(ch));
    init_auth_channel(&ch);
    set_func_field(&ch.f18, 0xF18);
    set_func_field(&ch.f38, 0xF38);
    int cap3 = 3;
    std::function<void(const void*)> cb = [cap3](const void* r) { (void)cap3; W("[AUTHCB] result r=%p\n", r); };
    //rebind_das(auth);   // EXPERIMENT: let the REAL DAS object dispatch (the wrapper broke the impl chain)
    setup_fake_impl(auth);
    void** vt = *(void***)auth;
    typedef int (*StartFn)(void*, const void*, const void*, const void*);
    int r = ((StartFn)(vt[2]))(auth, &p, &ch, &cb);
    W("[START_AUTH] ret=%d auth=%p\n", r, auth);
}

// ---- DAS worker: an SDK-wrapped pumping thread; the DAS init binds its handler HERE ----
static void* g_worker_thread_obj = nullptr;
static volatile int g_auth_ready = 0;
static unsigned char g_ctrl[64];
static void* das_worker(void* arg) {
    while (1) usleep(1000000);
    return nullptr;
}

// ---- hand-rolled DAS target: slot18(0x90)=Execute(5 args), slot8(0x40)=Post ----
static int g_tgt_calls = 0;
static void my_execute(void* tgt, void* sp, void* prio, uint32_t z, void* hd) {
    g_tgt_calls++;
    W("[MYEXEC%d] tgt=%p prio=%p hd=%p\n", g_tgt_calls, tgt, prio, hd);
    if (hd) {
        void* fn = *(void**)((char*)hd + 0x20);
        if (fn) {
            uint64_t vt = *(uint64_t*)fn;
            void (*invoke)(void*) = (void(*)(void*))(*(uint64_t*)((char*)vt + 0x28));
            if (invoke) invoke(fn);
        }
    }
}
static void my_post(void* tgt, void* sp, void* prio) {
    W("[MYPOST] tgt=%p prio=%p\n", tgt, prio);
}

// synchronous executor for the DAS auth lambda (replaces Handler::Execute which blocks in Thread::Send)
__attribute__((noinline)) static void my_exec_lambda(void* h, void* l) {
    W("[MYEXECL] h=%p l=%p\n", h, l);
    if (l) {
        unsigned char dbg[0x40];
        memcpy(dbg, (void*)l, 0x40);
        char tmp[220]; size_t o = 0;
        for (int i = 0; i < 0x40; i++) o += snprintf(tmp + o, sizeof(tmp) - o, "%02x", dbg[i]);
        W("[MYEXECL] l=%p raw: %s\n", l, tmp);
        void* fn = *(void**)((char*)l + 0x18);
        W("[MYEXECL] fn=%p\n", fn);
        if (fn && (unsigned long long)fn > 0x10000 && (unsigned long long)fn < 0x7fffffffffffULL) {
            unsigned char dbg2[0x40];
            memcpy(dbg2, fn, 0x40);
            char tmp2[220]; size_t o2 = 0;
            for (int i = 0; i < 0x40; i++) o2 += snprintf(tmp2 + o2, sizeof(tmp2) - o2, "%02x", dbg2[i]);
            W("[MYEXECL] fn raw: %s\n", tmp2);
            unsigned long long vt = *(unsigned long long*)fn;
            unsigned long long cand = *(unsigned long long*)(vt + 0x30);
            W("[MYEXECL] vt=%llx invoke=%llx\n", vt, cand);
            if (cand >= g_sbase && cand < g_sbase + 0x9bc000) {
                ((void(*)(void*))cand)(fn);
                W("[MYEXECL] invoke done\n");
            } else W("[MYEXECL] invoke not SDK code, skip\n");
        }
    }
}
static void rebind_das(void* auth) {
    void* das = *(void**)((char*)auth + 0x30);
    if (!das) return;
    if (!g_tgt_obj[0]) {
        g_tgt_vt[18] = (uint64_t)&my_execute;   // slot 0x90
        g_tgt_vt[8]  = (uint64_t)&my_post;      // slot 0x40
        g_tgt_obj[0] = (uint64_t)g_tgt_vt;
    }
    static void* g_my_impl[2];
    static void* g_impl_slot = nullptr;
    static void* g_my_wrapper[1];
    g_my_impl[0] = (void*)(g_sbase + 0xa0a240);
    g_my_impl[1] = (void*)g_tgt_obj;
    g_impl_slot = (void*)g_my_impl;
    g_my_wrapper[0] = (void*)&g_impl_slot;   // the SDK derefs twice: [das0]->[0]->[0]=this
    *(void**)das = g_my_wrapper;
    W("[DAS] rebind done das=%p -> wrapper=%p impl=%p tgt=%p READBACK das0=%p w0=%p i0=%llx i8=%p\n",
      das, (void*)g_my_wrapper, (void*)g_my_impl, (void*)g_tgt_obj,
      *(void**)das, *(void**)g_my_wrapper, *(unsigned long long*)g_my_impl, *(void**)((char*)g_my_impl + 8));
}

// ---- heap-scan auth injection: find LogiConnectionData objects and set their IConnectionAuth ----
static int g_injected = 0;
static unsigned long g_range_total = 0;
static void record_ranges(task_t task, void* ctx, unsigned type, vm_range_t* ranges, unsigned count) {
    g_range_total += count;
    uint64_t needles[11] = {
        g_sbase + 0x9d1ce8,   // LogiConnClientHandler vtable ptr (real runtime object)
        g_sbase + 0x9d26f0,   // LogiConnHandler
        g_sbase + 0x9d49a8,   // LogiConnServerHandler
        g_sbase + 0x9d2620,   // LogiConnectionData direct
        g_sbase + 0x9f2498,   // ConnectionAuth vtable ptr
        g_sbase + 0xa0a240,   // HandlerImpl vptr (thread impls)
        g_sbase + 0x9ff2a8,   // ClientAuthHandler vptr (device_auth_service)
        g_sbase + 0xa0b010,   // base_tools::Thread vptr -> purge its stale queue
        g_sbase + 0xa0b068,   // Thread subclass vtables (Send at slot8)
        g_sbase + 0xa0b110,
        g_sbase + 0xa0b1b8,
    };
    static int g_ch_patched = 0;
    for (unsigned i = 0; i < count; i++) {
        uintptr_t start = ranges[i].address, end = start + ranges[i].size;
        for (uintptr_t p = (start + 7) & ~7ULL; p + 8 <= end; p += 8) {
            uint64_t v = *(volatile uint64_t*)p;
            if ((v & ~0xfffULL) == ((g_sbase + 0x9ff000) & ~0xfffULL)) {
                static int vlog = 0;
                if (vlog < 8) { vlog++; W("HEAPSCAN 9ff-vptr %llx at %p\n", v, (void*)p); }
            }
            int k = 0;
            for (; k < 11; k++) if (v == needles[k]) break;
            if (k == 11) continue;
            if (k >= 7) {   // Thread (any subclass)
                if (g_drain_mode) {   // boot-drain: START it so its queue processes while the boot frame is alive
                    int seen = 0;
                    for (int si = 0; si < g_drain_n; si++) if (g_drain_threads[si] == (void*)p) { seen = 1; break; }
                    if (!seen && g_drain_n < 64) {
                        g_drain_threads[g_drain_n++] = (void*)p;
                        ((void(*)(void*))(g_sbase + 0x7a280c))((void*)p);   // Thread::Start
                        W("[DRAIN] thread %p started (n=%d)\n", (void*)p, g_drain_n);
                    }
                } else {   // purge the stale queue (empty circular list = head->sentinel)
                    *(void**)((char*)p + 0x128) = (void*)((char*)p + 0x120);
                    *(unsigned long long*)((char*)p + 0x130) = 0;
                }
                continue;
            }
            if (k == 5) continue;   // HandlerImpl impls: nothing needed
            if (k == 6) {           // ClientAuthHandler: force the cert-refresh flag 0x24
                uint16_t fl = *(volatile uint16_t*)((char*)p + 0x18);
                if (!(fl & 0x24)) {
                    *(volatile uint16_t*)((char*)p + 0x18) = (uint16_t)(fl | 0x24);
                    g_ch_patched++;
                    W("HEAPSCAN ClientAuthHandler %p flags %04x -> %04x (patched %d)\n",
                      (void*)p, fl, (uint16_t)(fl | 0x24), g_ch_patched);
                }
                continue;
            }
            void* obj = (void*)p;
            if (k < 4) {
                if (g_last_injected != obj) g_last_injected = obj;
            }
            if (k == 4) {   // ConnectionAuth: keep its member-Handler impl safe
                if (!*(void**)((char*)obj + 0x140))
                    setup_fake_impl(obj);
                continue;
            }
            void* a = *(void**)((char*)obj + 0x218);
            void* c = *(void**)((char*)obj + 0x220);
            if (a || c) continue;   // already has an auth
            // write {auth, ctrl}
            *(void**)((char*)obj + 0x218) = ((void**)ctx)[0];
            *(void**)((char*)obj + 0x220) = ((void**)ctx)[1];
            g_injected++;
            W("HEAPSCAN injected conn data at %p\n", obj);
        }
    }
}
static void heap_scan_inject() {
    if (!g_sbase) return;
    if (!g_auth_file && g_sbase) {
        typedef void* (*CreateFn)();
        g_auth_file = ((CreateFn)(g_sbase + 0x48e1c0))();
        setup_fake_impl(g_auth_file);
        if (!g_auth_file) return;
        //rebind_das(g_auth_file);  // EXPERIMENT: keep the REAL DAS chain intact
        memset(g_ctrl, 0, sizeof(g_ctrl));
        *(void**)(g_ctrl + 0)  = (void*)(g_sbase + 0x9d2100 + 16);
        *(uint64_t*)(g_ctrl + 8)  = 1000000;
        *(uint64_t*)(g_ctrl + 16) = 1000000;
        *(void**)(g_ctrl + 24) = (void*)(g_sbase + 0x48e2d8);
        *(void**)(g_ctrl + 40) = g_auth_file;
    }
    if (!g_auth_file) return;
    g_first_k5 = true;              // reset the per-pass first-match flag
    setup_fake_impl(g_auth_file);   // re-apply every cycle (paranoia, conditional)
    void* ctx[2] = { g_auth_file, g_ctrl };
    // self-test: plant a fake object with the vtable signature (MALLOC'd so the zones see it)
    static unsigned char* fake_obj = nullptr;
    if (!fake_obj) {
        fake_obj = (unsigned char*)malloc(0x300);
        memset(fake_obj, 0, 0x300);
        *(void**)(fake_obj) = (void*)(g_sbase + 0x9d1ce8);
        W("HEAPSCAN fake planted at %p vtable=%p\n", fake_obj, (void*)(g_sbase + 0x9d1ce8));
    }
    vm_address_t* addrs = nullptr;
    unsigned zcount = 0;
    if (malloc_get_all_zones(mach_task_self(), nullptr, &addrs, &zcount) != KERN_SUCCESS) return;
    static bool zlog = false;
    if (!zlog) { W("HEAPSCAN zones=%u\n", zcount); zlog = true; }
    for (unsigned z = 0; z < zcount; z++) {
        malloc_zone_t* zone = (malloc_zone_t*)addrs[z];
        if (!zlog) W("HEAPSCAN zone[%u]=%s\n", z, zone->zone_name ? zone->zone_name : "?");
        if (!zone || !zone->introspect || !zone->introspect->enumerator) continue;
        zone->introspect->enumerator(mach_task_self(), ctx, MALLOC_PTR_IN_USE_RANGE_TYPE,
                                     (vm_address_t)zone, nullptr, &record_ranges);
    }
    static bool tlog = false;
    if (!tlog) { W("HEAPSCAN total ranges=%lu\n", g_range_total); tlog = true; }
}

// continuous background scanner: inject the auth the moment a LogiConnectionData appears
static volatile int g_scan_paused = 0;
static void* scan_thread(void*) {
    while (true) {
        if (!g_scan_paused) {
            heap_scan_inject();
            usleep(10000);    // 10ms: beat the auth-state read race
        } else {
            usleep(500000);
        }
    }
    return nullptr;
}

static void atexit_log(void) {
    void* fr[24]; int n = backtrace(fr, 24);
    FILE* af = fopen("/tmp/skips.log", "a");
    if (af) {
        fprintf(af, "EXIT via exit()\n");
        for (int i = 0; i < n; i++) fprintf(af, "  %d %p\n", i, fr[i]);
        fclose(af);
    }
}

// ---- netbus service registration helpers (file scope) ----
struct RegSignInfo { uint8_t flags; uint8_t pad[7]; pthread_rwlock_t rwlock; uint8_t rest[0x120]; };
struct RegAppInfo { char* appName; RegSignInfo* sign; };
extern "C" uint32_t NetbusRegisterService(uint32_t, const void*, void*);
extern "C" uint32_t IsAdvertising(uint32_t);
extern "C" uint32_t GetAdvertisingConfig(uint32_t, void*);
struct RegCb { void** vtable; void* inner; };
static RegCb regcb; static void* regcb_vt[2];
static void OnRegResult(void* self, uint32_t sid, uint32_t code, const char* msg) {
    W("[REG] OnResult sid=0x%08x code=%u msg=%s\n", sid, code, msg ? msg : "(null)");
}
static RegSignInfo regsign; static RegAppInfo regai;

int main() {
    atexit(atexit_log);
    static char g_altstack[SIGSTKSZ * 4];
    stack_t ss; memset(&ss, 0, sizeof(ss));
    ss.ss_sp = g_altstack; ss.ss_size = sizeof(g_altstack);
    sigaltstack(&ss, nullptr);
    struct sigaction sa; memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = crash_handler; sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigaction(SIGABRT, &sa, 0);
    sigaction(SIGSEGV, &sa, nullptr); sigaction(SIGBUS, &sa, nullptr);
    sigaction(SIGILL, &sa, nullptr);
    sigaction(SIGTRAP, &sa, nullptr); sigaction(SIGFPE, &sa, nullptr);
    sigaction(SIGSYS, &sa, nullptr);  sigaction(SIGEMT, &sa, nullptr);
    sigaction(SIGPIPE, &sa, nullptr); sigaction(SIGXCPU, &sa, nullptr);

    freopen("/tmp/e0_gui.log", "a", stdout);
    freopen("/tmp/e0_gui.log", "a", stderr);
    // pre-build the SSO18 uid for the naked slot7
    memset(g_uidSSO, 0, 24);
    memcpy(g_uidSSO, "0000000000", 10);
    g_uidSSO[23] = 10;
    memset(&g_refreshT, 0, sizeof(g_refreshT));
    struct { uint32_t role; uint16_t f4,f6; uint8_t f8,f9; uint8_t pad[6]; uint32_t f10; uint8_t pad2[20]; void* p[8]; } cfg;
    memset(&cfg, 0, sizeof(cfg)); cfg.role=1; cfg.f4=1; cfg.f6=1;
    { Dl_info di0; if (dladdr((void*)&MTPEntryInit, &di0)) g_sbase = (uintptr_t)di0.dli_fbase; }
    W("sbase=0x%llx\n", (unsigned long long)g_sbase);
    patch_sdk_code();
    W("MTPEntryInit=%d\n", MTPEntryInit(&cfg));
    W("[TRACE] after MTPEntryInit\n");
    hijack_sdk_logger();
    W("[TRACE] after hijack\n");

    // inject identity pairs (device cert/ticket) into StoreManager BEFORE NetbusInit
    {
        FILE* pf = fopen("/tmp/storage_plain.bin", "rb");
        if (pf) {
            fseek(pf, 0, SEEK_END); long plen = ftell(pf); fseek(pf, 0, SEEK_SET);
            std::vector<unsigned char> pb(plen);
            fread(pb.data(), 1, plen, pf); fclose(pf);
            std::vector<std::pair<std::string,std::string>> pairs;
            size_t off = 4;
            while (off + 8 <= pb.size()) {
                uint32_t kl = be32(&pb[off]); off += 4;
                if (off + kl > pb.size()) break;
                std::string k((char*)&pb[off], kl); off += kl;
                uint32_t vl = be32(&pb[off]); off += 4;
                if (off + vl > pb.size()) break;
                std::string v((char*)&pb[off], vl); off += vl;
                pairs.emplace_back(k, v);
            }
            Dl_info di2; dladdr((void*)&MTPEntryInit, &di2);
            uintptr_t sbase = (uintptr_t)di2.dli_fbase;
            typedef void* (*GetFn)();
            void* mgr = ((GetFn)(sbase + 0x751dc0))();
            typedef int (*SetFn)(void*, const std::string&, const std::string&);
            SetFn setFn = (SetFn)(sbase + 0x7530e0);
            int nok = 0;
            for (auto& kv : pairs) { if (setFn(mgr, kv.first, kv.second) == 0) nok++; }
            W("store injected %zu pairs ok=%d mgr=%p\n", pairs.size(), nok, mgr);
        } else W("no storage_plain.bin (identity NOT injected)\n");
    }
    W("[TRACE] after store injection\n");

    // inject fake account BEFORE NetbusInit
    darwin::account::IMiAccountMediator* mediator = darwin::account::IMiAccountMediator::GetInstance();
    Dl_info info; dladdr((void*)&darwin::account::IMiAccountMediator::GetInstance, &info);
    uint64_t mibase = (uint64_t)info.dli_fbase;
    typedef void (*SetMiAccountFn)(void*, void*);
    SetMiAccountFn setMiAccount = (SetMiAccountFn)(mibase + 0x12a0);
    setMiAccount(mediator, &g_acc);
    W("account injected mediator=%p mibase=0x%llx\n", mediator, mibase);

    uint8_t nb[256]; memset(nb,0,sizeof(nb)); nb[0]=1;
    W("NetbusInit=%u\n", NetbusInit(nb));
    W("[TRACE] after NetbusInit\n");

    AppInfo ai; memset(&ai, 0, sizeof(ai));
    *(const char**)(ai.data) = "com.xiaomi.hyperConnect";

    ChannelListener listener; memset(&listener, 0, sizeof(listener));
    listener.vtbl[0] = (void*)&ch_stub0;
    listener.vtbl[1] = (void*)&ch_stub1;
    listener.vtbl[2] = (void*)&ch_stub2;   // 0x10 non-zero (IsValid SIMD: all 4 chunks non-zero)
    listener.vtbl[3] = (void*)&ch_stub3;   // 0x18 non-zero
    listener.vtbl[4] = (void*)&ch_stub4;   // 0x20 non-zero
    listener.vtbl[5] = (void*)&ch_stub5;   // 0x28 non-zero
    listener.vtbl[6] = (void*)&ch_stub6;   // 0x30 non-zero
    listener.vtbl[7] = (void*)&ch_stub5;   // 0x38 non-zero
    listener.vtbl[8] = (void*)&ch_stub4;   // 0x40 non-zero

    ServerChannelOptions opt; memset(&opt, 0, sizeof(opt));
    opt.f0 = 48;   // trust_level must be in {16,32,40,48,64} for LogiConn IsValid (hetero_channel uses 48)
    opt.begin_node = (void*)((char*)&opt + 0x10);

    // ---- E1: register the service (proven-safe short name first; full name is
    //      added at the END of the boot, after the dial phase) ----
    const char* svc = "relayCall";
    uint32_t rl = RegisterChannelListener(svc, &ai, &opt, &listener);
    for (int rtry = 0; rtry < 10 && rl != 0; rtry++) {
        W("RegisterChannelListener(%s) ret=0x%08x (%d) msg=%s (retry %d)\n", svc, rl, rl, NetbusGetErrMsg(rl), rtry);
        usleep(500000);
        heap_scan_inject();
        rl = RegisterChannelListener(svc, &ai, &opt, &listener);
    }
    W("RegisterChannelListener(%s) final ret=0x%08x (%d) msg=%s\n", svc, rl, rl, NetbusGetErrMsg(rl));
    bool has=false;
    uint32_t h = HasRegistereChannelListener(svc, &has);
    W("HasRegistereChannelListener(%s) ret=0x%08x has=%d\n", svc, h, has);

    // ---- E1b: register the relayCall service in the netbus registry (advertisement) ----
    if (getenv("E0_REGISTER") != nullptr) {
    memset(&regsign, 0, sizeof(regsign));
    regsign.flags = 1;
    pthread_rwlock_init(&regsign.rwlock, NULL);
    regai.appName = (char*)"com.xiaomi.hyperConnect";
    regai.sign = &regsign;
    regcb_vt[0] = (void*)&OnRegResult;
    regcb.vtable = regcb_vt;
    regcb.inner = &regsign;
    uint32_t rr = NetbusRegisterService(0x00070020, &regai, &regcb);
    W("NetbusRegisterService(0x00070020) ret=0x%08x msg=%s\n", rr, NetbusGetErrMsg(rr));
    } else W("E0_REGISTER not set, skipping RegisterService\n");

    // ---- E1c: advertising self-check ----
    if (getenv("E0_REGISTER") != nullptr) {
        static unsigned char acbuf[0x200];
        memset(acbuf, 0, sizeof(acbuf));
        uint32_t ia = IsAdvertising(0x80);
        uint32_t gc = GetAdvertisingConfig(0x80, acbuf);
        W("[ADV] IsAdvertising(0x80)=0x%08x GetAdvertisingConfig(0x80)=0x%08x\n", ia, gc);
    }

    // account module self-check: state + fire OnAccountLogin (restored from the proven boot sequence)
    {
        Dl_info di3; dladdr((void*)&MTPEntryInit, &di3);
        uintptr_t sbase3 = (uintptr_t)di3.dli_fbase;
        g_sbase = sbase3;
        typedef void* (*GetAMFn)();
        void* am = ((GetAMFn)(sbase3 + 0x4e85c4))();   // AccountModule::GetInstance
        W("account module=%p\n", am);
        if (am) {
            void* vtbl = *(void**)am;
            for (int i = 0; i < 18; i++) {
                void* slot = *(void**)((char*)vtbl + i * 8);
                long off = slot ? (long)((char*)slot - (char*)sbase3) : -1;
                W("am vtbl[%d] off=0x%lx\n", i, off);
            }
            typedef int (*StateFn)(void*);
            StateFn sf = *(StateFn*)((char*)vtbl + 0x18);
            int st = sf(am);
            W("account state before=%d\n", st);
            // fire OnAccountLogin (vtbl slot 17, off 0x88) with the uid
            typedef void (*LoginFn)(void*, void*);
            ((LoginFn)(*(void**)((char*)vtbl + 0x88)))(am, g_uidSSO);
            W("OnAccountLogin(uid) fired\n");
            int st2 = sf(am);
            W("account state after=%d\n", st2);
        }
    }

    // cloud device list probe
    {
        void* devlist = nullptr; unsigned long n = 0;
        uint32_t rd = GetAllDeviceList(0, &devlist, &n);
        W("GetAllDeviceList ret=0x%08x n=%lu list=%p\n", rd, n, devlist);
        if (rd == 0 && devlist && n > 0) ReleaseDeviceList(devlist);
    }

    // discovery listeners (ble + wlan)
    {
        uint32_t rd2 = RegisterDiscoveryListener(2 /*ble*/, 0, false, &listener);
        W("RegisterDiscoveryListener(ble) ret=0x%08x(%d) msg=%s\n", rd2, rd2, NetbusGetErrMsg(rd2));
        uint32_t rd3 = RegisterDiscoveryListener(0x80 /*wifi_lan*/, 0, false, &listener);
        W("RegisterDiscoveryListener(wlan) ret=0x%08x(%d) msg=%s\n", rd3, rd3, NetbusGetErrMsg(rd3));
    }

    pthread_t wt;
    pthread_create(&wt, nullptr, &das_worker, nullptr);
    pthread_t st;
    pthread_create(&st, nullptr, &scan_thread, nullptr);
    g_boot_done = 1;

    // ---- bounded dial phase: phone (corrected name) + PC (reference peer) ----
    static int g_dialed[16]; static int g_dialed_n = 0;
    for (int round = 0; round < 2; round++) {
        // resolve the phone's current ip via mDNS
        char ipbuf[64] = "192.168.1.10";
        {
            struct addrinfo hints, *res = nullptr;
            memset(&hints, 0, sizeof(hints));
            hints.ai_family = AF_INET;
            hints.ai_socktype = SOCK_DGRAM;
            if (getaddrinfo("XXXXXXXX.local", nullptr, &hints, &res) == 0 && res) {
                struct sockaddr_in* ssa = (struct sockaddr_in*)res->ai_addr;
                inet_ntop(AF_INET, &ssa->sin_addr, ipbuf, sizeof(ipbuf));
                W("resolved XXXXXXXX.local -> %s\n", ipbuf);
                freeaddrinfo(res);
            }
        }
        struct ClientOptions {
            uint32_t medium;      // +0: connect_medium_type (wifi_lan=0x80)
            uint32_t trust;       // +4: trust_level in [1,64]
            uint8_t  pad[0x20];   // +8..0x27
            void*    begin_node;  // +0x28 = &end_left (root)
            void*    end_left;    // +0x30 = 0 (empty tree)
            uint64_t size;        // +0x38 = 0
            uint8_t  comparator;  // +0x40
        } copt;
        memset(&copt, 0, sizeof(copt));
        copt.medium = 0x80;
        copt.trust = 16;
        copt.begin_node = &copt.end_left;
        // phone dials: its server listener is com.android.phone:relayCall
        // (per its own AdapterServiceListener filters in live logcat)
        int pports[] = {47658, 47659};
        for (int port : pports) {
            ConnectionLinkAddr la; memset(&la, 0, sizeof(la));
            la.medium = 0x100;  // direct-LAN kcp
            strcpy((char*)la.ip, ipbuf);
            la.ip[23] = (unsigned char)strlen(ipbuf);
            la.port = port;
            int chid = -1;
            uint32_t r = CreateChannelByAddr(&la, "com.android.phone:relayCall", &ai, &copt, &listener, &chid);
            W("DIAL-PHONE %s:%d svc=com.android.phone:relayCall -> ret=0x%08x(%d) ch=%d msg=%s\n",
              ipbuf, port, r, r, chid, NetbusGetErrMsg(r));
            if (chid >= 0 && g_dialed_n < 16) g_dialed[g_dialed_n++] = chid;
            heap_scan_inject();
            sleep(3);
        }
        // PC dial: reference peer (its MiTelephone listener is com.windows.phone:relayCall,
        // port 56450 from its mDNS TXT AppData)
        {
            ConnectionLinkAddr la; memset(&la, 0, sizeof(la));
            la.medium = 0x100;
            strcpy((char*)la.ip, "192.168.1.20");
            la.ip[23] = (unsigned char)strlen("192.168.1.20");
            la.port = 56450;
            int chid = -1;
            uint32_t r = CreateChannelByAddr(&la, "com.windows.phone:relayCall", &ai, &copt, &listener, &chid);
            W("DIAL-PC 192.168.1.20:56450 svc=com.windows.phone:relayCall -> ret=0x%08x(%d) ch=%d msg=%s\n",
              r, r, chid, NetbusGetErrMsg(r));
            if (chid >= 0 && g_dialed_n < 16) g_dialed[g_dialed_n++] = chid;
            heap_scan_inject();
            sleep(5);
        }
    }

    // ---- cleanup: destroy the dial channels so the SDK stops retrying them ----
    {
        for (int i = 0; i < g_dialed_n; i++) {
            uint32_t dr = DestroyChannel(g_dialed[i], 0, nullptr);
            W("DestroyChannel(ch=%d) ret=0x%08x msg=%s\n", g_dialed[i], dr, NetbusGetErrMsg(dr));
        }
    }

    // ---- wait phase: phone should dial IN when it discovers us ----
    g_scan_paused = 1;

    // ---- E1-fullname: now also register the FULL service name ----
    {
        const char* fsvc = "com.windows.phone:relayCall";
        uint32_t frl = RegisterChannelListener(fsvc, &ai, &opt, &listener);
        W("RegisterChannelListener(%s) late ret=0x%08x (%d) msg=%s\n", fsvc, frl, frl, NetbusGetErrMsg(frl));
        bool fhas = false;
        uint32_t fh = HasRegistereChannelListener(fsvc, &fhas);
        W("HasRegistere(%s) late ret=0x%08x has=%d\n", fsvc, fh, fhas);
    }

    W("[WAIT] dial phase done, listener armed, scanner paused. waiting for phone dial-in...\n");
    unsigned long tick = 0;
    while (1) {
        sleep(30);
        tick++;
        if (tick % 4 == 0) {   // every 2 min
            bool has2 = false;
            uint32_t h2 = HasRegistereChannelListener(svc, &has2);
            W("[WAIT] t=%lu still-registered=%d hasret=0x%08x\n", tick, has2, h2);
        }
    }
    return 0;
}
