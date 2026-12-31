// HatchNullGuard — com.facebook.hatch (Muse from Meta / HatchApp) 闪退兜底补丁
//
// 崩溃特征（iPhone 12 Pro / iOS 16.6 + RootHide/relaxin + Encore-Lite，21.0.0）：
//   EXC_BAD_ACCESS / SIGSEGV, KERN_INVALID_ADDRESS at 0x20
//   frame 0: libobjc.A.dylib  objc_retain + 16
//   frame 1: HatchApp +0x8c4168 -> objc_retainAutoreleasedReturnValue
//            (上游 0x8c415c 为 objc_msgSend，0x8c4150 selector = loadHTMLString:baseURL:)
// 用户观察到「切换账号就掉」：账号切换流程里的 WebView / Swift String<->NSURL
// 桥接返回了 isa 被清零或已释放的对象，ARC retain 时读 [isa + 0x20] 崩在 0x20。
//
// 本补丁只注入 com.facebook.hatch，在 objc_retain /
// objc_retainAutoreleasedReturnValue / objc_storeStrong 入口做极轻量 isa 预检，
// 发现非法 isa 时返回 NULL 并记录「镜像+文件偏移」方便后续精确定位。
//
// 这是兜底止血，不是 Encore-Lite 兼容层根因修复。
// 放一个文件 /var/tmp/HatchNullGuard.disable 可临时关闭全部 hook。

#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

typedef void *hg_id;
typedef hg_id (*hg_retain_fn)(hg_id);
typedef void (*hg_store_strong_fn)(hg_id *, hg_id);
typedef void (*hg_hook_fn)(void *, void *, void **);

static hg_retain_fn orig_retain = NULL;
static hg_retain_fn orig_retainAutoreleased = NULL;
static hg_store_strong_fn orig_storeStrong = NULL;
static volatile int hg_blocked_count = 0;
static const int HG_MAX_LOGS = 120;

static void hg_log(const char *fmt, ...) {
    FILE *f = fopen("/var/tmp/HatchNullGuard.log", "a");
    if (!f) f = fopen("/tmp/HatchNullGuard.log", "a");
    if (!f) return;
    struct timeval tv;
    gettimeofday(&tv, NULL);
    fprintf(f, "[%ld.%06ld] pid=%d ", (long)tv.tv_sec, (long)tv.tv_usec, (int)getpid());
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

// 把运行地址转成「镜像名+文件偏移」，直接对应崩溃日志里的 imageOffset
static void hg_format_caller(void *addr, char *buf, size_t len) {
    uintptr_t a = (uintptr_t)addr;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const struct mach_header *h = _dyld_get_image_header(i);
        if (!h) continue;
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        uintptr_t base = (uintptr_t)h + (uintptr_t)slide;
        // 主程序 __TEXT vmaddr = 0x100000000，slide 后 base 即映射起点；
        // 偏移 = addr - base - 0x100000000 对应 Mach-O 文件偏移。
        if (a >= base && a - base < 0x100000000ULL) {
            uintptr_t off = a - base - 0x100000000ULL;
            const char *name = _dyld_get_image_name(i);
            const char *slash = name ? strrchr(name, '/') : NULL;
            snprintf(buf, len, "%s+0x%llx",
                     slash ? slash + 1 : (name ? name : "?"),
                     (unsigned long long)off);
            return;
        }
    }
    snprintf(buf, len, "%p", addr);
}

// 极轻量预检：objc_retain 自身也会读 isa，这里只是提前一步做同样的 load。
static inline int hg_is_bad_object(hg_id obj) {
    uintptr_t p = (uintptr_t)obj;
    if (p < 0x1000) return 1;          // NULL / NULL + 小偏移（0x20 崩溃）
    if (p & 1) return 0;               // arm64 tagged pointer，合法
    uintptr_t isa = *(volatile uintptr_t *)p;
    uintptr_t isa_lo = isa & 0x0000FFFFFFFFFFFFULL;
    // arm64e 上 isa 带 PAC 高位；低 48 位才是类真实地址，用户态类指针 > 0x1_0000_0000。
    // isa 为 0 / 小整数 = 已释放清零或野指针，正是 0x20 崩溃来源。
    if (isa_lo < 0x100000000ULL) return 1;
    return 0;
}

static void hg_report(const char *kind, hg_id obj, void *caller) {
    int n = __sync_fetch_and_add(&hg_blocked_count, 1);
    if (n >= HG_MAX_LOGS) return;
    uintptr_t isa = 0;
    uintptr_t p = (uintptr_t)obj;
    if (p >= 0x1000 && !(p & 1)) {
        isa = *(volatile uintptr_t *)p;
    }
    char where[256];
    hg_format_caller(caller, where, sizeof(where));
    hg_log("BLOCK %s obj=%p isa=0x%llx caller=%s (#%d)",
           kind, obj, (unsigned long long)isa, where, n + 1);
}

static hg_id hg_objc_retain(hg_id obj) {
    if (hg_is_bad_object(obj)) {
        hg_report("objc_retain", obj, __builtin_return_address(0));
        return NULL;
    }
    return orig_retain(obj);
}

static hg_id hg_objc_retainAutoreleasedReturnValue(hg_id obj) {
    if (hg_is_bad_object(obj)) {
        hg_report("objc_retainAutoreleasedReturnValue", obj, __builtin_return_address(0));
        return NULL;
    }
    return orig_retainAutoreleased(obj);
}

static void hg_objc_storeStrong(hg_id *location, hg_id obj) {
    if (hg_is_bad_object(obj)) {
        hg_report("objc_storeStrong", obj, __builtin_return_address(0));
        orig_storeStrong(location, NULL);   // 正常释放旧值并置 NULL
        return;
    }
    orig_storeStrong(location, obj);
}

// ElleKit 在 RootHide 隐根下的真实路径是 <jbroot>/usr/lib/libellekit.dylib，
// 不能写死 /var/jb；从已加载镜像里找，再 dlsym 取 MSHookFunction。
static hg_hook_fn hg_resolve_hookfn(void) {
    void *p = dlsym(RTLD_DEFAULT, "MSHookFunction");
    if (p) return (hg_hook_fn)p;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *name = _dyld_get_image_name(i);
        if (name && strstr(name, "libellekit.dylib")) {
            void *h = dlopen(name, RTLD_NOW | RTLD_NOLOAD);
            if (h) {
                p = dlsym(h, "MSHookFunction");
                if (p) return (hg_hook_fn)p;
            }
        }
    }
    return NULL;
}

__attribute__((constructor)) static void hg_init(void) {
    // 双保险：即使 filter 配错，也绝不注入到其它进程。
    if (strcmp(getprogname(), "HatchApp") != 0) return;
    if (access("/var/tmp/HatchNullGuard.disable", F_OK) == 0) return;

    hg_hook_fn hookfn = hg_resolve_hookfn();
    void *sym_retain = dlsym(RTLD_DEFAULT, "objc_retain");
    void *sym_autoreleased = dlsym(RTLD_DEFAULT, "objc_retainAutoreleasedReturnValue");
    void *sym_storeStrong = dlsym(RTLD_DEFAULT, "objc_storeStrong");

    hg_log("BOOT pid=%d hookfn=%p retain=%p autoreleased=%p storeStrong=%p",
           (int)getpid(), (void *)hookfn, sym_retain, sym_autoreleased, sym_storeStrong);

    if (!hookfn || !sym_retain) return;

    hookfn(sym_retain, (void *)hg_objc_retain, (void **)&orig_retain);
    if (sym_autoreleased) {
        hookfn(sym_autoreleased, (void *)hg_objc_retainAutoreleasedReturnValue,
               (void **)&orig_retainAutoreleased);
    }
    if (sym_storeStrong) {
        hookfn(sym_storeStrong, (void *)hg_objc_storeStrong, (void **)&orig_storeStrong);
    }
    hg_log("INSTALLED retain=%p autoreleased=%p storeStrong=%p",
           (void *)orig_retain, (void *)orig_retainAutoreleased, (void *)orig_storeStrong);
}
