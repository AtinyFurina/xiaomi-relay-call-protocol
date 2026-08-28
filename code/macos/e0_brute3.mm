// ===== REDACTED FOR PUBLIC RELEASE =====
// Home-dir path uses /Users/YOUR_USERNAME/ placeholder. Adjust to your user.

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <dlfcn.h>
#include <Security/Security.h>

extern "C" int MTPEntryInit(void*);
static unsigned char g_buf[40000];
static size_t g_n = 0;

static uint32_t be32(const unsigned char* p) {
    return (((uint32_t)p[0]) << 24) | (((uint32_t)p[1]) << 16) | (((uint32_t)p[2]) << 8) | ((uint32_t)p[3]);
}

static void list_items() {
    // metadata only (no secret values)
    CFMutableDictionaryRef q = CFDictionaryCreateMutable(nullptr, 0, nullptr, nullptr);
    CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue);
    CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitAll);
    CFTypeRef out = nullptr;
    OSStatus st = SecItemCopyMatching(q, &out);
    fprintf(stdout, "list st=%d\n", (int)st);
    if (st == errSecSuccess && out) {
        CFArrayRef arr = (CFArrayRef)out;
        CFIndex n = CFArrayGetCount(arr);
        for (CFIndex i = 0; i < n; i++) {
            CFDictionaryRef d = (CFDictionaryRef)CFArrayGetValueAtIndex(arr, i);
            CFStringRef svc = (CFStringRef)CFDictionaryGetValue(d, kSecAttrService);
            CFStringRef acct = (CFStringRef)CFDictionaryGetValue(d, kSecAttrAccount);
            char sb[256] = {0}, ab[256] = {0};
            if (svc) CFStringGetCString(svc, sb, sizeof(sb), kCFStringEncodingUTF8);
            if (acct) CFStringGetCString(acct, ab, sizeof(ab), kCFStringEncodingUTF8);
            fprintf(stdout, "  item svc=%s acct=%s\n", sb, ab);
        }
    }
    if (out) CFRelease(out);
    CFRelease(q);
}

int main() {
    FILE* f = fopen("/Users/YOUR_USERNAME/Library/Caches/com.xiaomi.hyperConnect/storage.lyra", "rb");
    if (f) { g_n = fread(g_buf, 1, sizeof(g_buf), f); fclose(f); }
    Dl_info di; dladdr((void*)&MTPEntryInit, &di);
    uintptr_t base = (uintptr_t)di.dli_fbase;
    fprintf(stdout, "n=%zu base=0x%llx\n", g_n, (unsigned long long)base);

    // ---- Path A: Crypto::Decrypt(const std::string* ct, std::string* out) -> bool ----
    // Loads the symmetric key from the keychain itself (ACL now open for this binary),
    // then runs AesGcmDecrypt. Try every header offset 0..127.
    typedef bool (*DecFn)(const std::string*, std::string*);
    DecFn dec = (DecFn)(base + 0x75476c);
    int tries = 0;
    for (int off = 0; off < 128; off++) {
        std::string ct((const char*)g_buf + off, g_n - off);
        std::string out;
        bool ok = dec(&ct, &out);
        tries++;
        // validate: plaintext = BE u32 pair count, then pairs of BE-u32-length strings;
        // keys must be printable ASCII
        if (ok && out.size() > 32 && out.size() < 40000) {
            uint32_t cnt = be32((const unsigned char*)out.data());
            bool keyok = (cnt > 0 && cnt < 64);
            size_t po = 4;
            for (uint32_t i = 0; keyok && i < cnt && po + 8 <= out.size(); i++) {
                uint32_t kl = be32((const unsigned char*)out.data() + po); po += 4;
                if (kl == 0 || kl > 200 || po + kl > out.size()) { keyok = false; break; }
                for (uint32_t j = 0; j < kl; j++) {
                    unsigned char c = out[po + j];
                    if (c < 0x20 || c > 0x7e) { keyok = false; break; }
                }
                if (!keyok) break;
                po += kl;
                if (po + 4 > out.size()) { keyok = false; break; }
                uint32_t vl = be32((const unsigned char*)out.data() + po); po += 4;
                if (po + vl > out.size()) { keyok = false; break; }
                po += vl;
            }
            if (keyok) {
                fprintf(stdout, "SUCCESS off=%d plain=%zu pairs=%u tries=%d\n", off, out.size(), cnt, tries);
                FILE* pf = fopen("/tmp/storage_plain.bin", "wb");
                fwrite(out.data(), 1, out.size(), pf); fclose(pf);
                return 0;
            }
        }
    }

    // ---- Path B: fall back to the raw key + AesGcmDecrypt (previous method) ----
    fprintf(stdout, "PATH_A failed, trying PATH_B (manual key + AesGcmDecrypt)...\n");
    {
        unsigned char key[64]; size_t keylen = 0;
        const char* svc_candidates[] = {"com.xiaomi.hyperConnect.storage", "hyperConnect.storage"};
        // try both protection classes: default first, then data-protection keychain
        for (int dp = 0; dp < 2 && !keylen; dp++) {
            for (const char* svc : svc_candidates) {
                CFMutableDictionaryRef q = CFDictionaryCreateMutable(nullptr, 0, nullptr, nullptr);
                CFStringRef s = CFStringCreateWithCString(nullptr, svc, kCFStringEncodingUTF8);
                CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
                CFDictionarySetValue(q, kSecAttrService, s);
                CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
                CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);
                if (dp == 1) {
                    // kSecUseDataProtectionKeychain = CFSTR("useDataProtectionKeychain")
                    CFStringRef udp = CFSTR("useDataProtectionKeychain");
                    CFDictionarySetValue(q, udp, kCFBooleanTrue);
                }
                CFTypeRef out = nullptr;
                OSStatus st = SecItemCopyMatching(q, &out);
                CFRelease(q); CFRelease(s);
                fprintf(stdout, "svc=%s dp=%d st=%d\n", svc, dp, (int)st);
                if (st == errSecSuccess && out) {
                    CFDataRef d = (CFDataRef)out;
                    CFIndex L = CFDataGetLength(d);
                    if (L > 0 && L <= (CFIndex)sizeof(key)) {
                        CFDataGetBytes(d, CFRangeMake(0, L), key);
                        keylen = (size_t)L;
                    }
                    CFRelease(out);
                    if (keylen) break;
                }
            }
        }
        if (!keylen) { list_items(); return 2; }
        fprintf(stdout, "keylen=%zu (not printed)\n", keylen);
        typedef std::string (*DecFn2)(const unsigned char*, size_t, const unsigned char*, size_t);
        DecFn2 dec2 = (DecFn2)(base + 0x75766c);
        for (int off = 0; off < 128; off++) {
            for (int la : {0, 4, 8, -4, -8, -12, -16, -20, -24, -28, -32}) {
                long len = (long)g_n - off + la;
                if (len < 29 || len > (long)g_n) continue;
                std::string out = dec2(g_buf + off, (size_t)len, key, keylen);
                tries++;
                if (!out.empty() && out.size() > 32) {
                    fprintf(stdout, "SUCCESS_B off=%d len=%ld plain=%zu tries=%d\n", off, len, out.size(), tries);
                    FILE* p = fopen("/tmp/storage_plain.bin", "wb");
                    fwrite(out.data(), 1, out.size(), p); fclose(p);
                    return 0;
                }
            }
        }
    }
    fprintf(stdout, "ALL FAILED tries=%d\n", tries);
    return 1;
}
