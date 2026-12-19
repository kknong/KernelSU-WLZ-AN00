/* SPDX-License-Identifier: Apache-2.0 */
/* Modified from IonStack-HW (Copyright 2026 qwe28256, Apache-2.0) for WLZ-AN00 KernelSU. */
// load_ko_lio.c ???LIO-AL00 ???kernelsu.ko ?????????//
// ???Honor ???load_ko.c ?????????
//   1) ?????? /proc/kallsyms???LIO ???shell ??????????????????SHN_UNDEF ???????????????????????? =
//      ????????????(gen_symtab.py ??????) + KASLR slide?????? exploit ???perf/bootid ??????????????????//   2) ?????????UND ?????????SHN_ABS + ???????????????????????????????????????__ksymtab ?????????//   3) ????????????__versions???????????????empty_versions.py ???????????????//   4) init_module(buf,len,params)???flags=0???IGNORE_* ?????? FORCE_LOAD ????????????????????????//
// ??????:
//   ./load_ko_lio kernelsu.ko <slide_hex> [params] [flags]
//   slide ??? 0x105c080000
//
// v2 (2026-11-15 EXECROOT ????????? exploit ???euid=0 ???execve ?????????//   exec ????????????ruid=???shell???euid=0???cap_effective=full???bprm ??????????????????//   fsuid=0???????????? SELinux permissive???exploit ??????????????????modules_disabled=0???//   ?????????????????????????????? syscall?????????????????????????????????//     1) setresuid/setresgid ??????????????????CAP_SETUID/SETGID ???????????????//     2) sysfs ???sig_enforce=0?????? 5 ???logcat ?????? DAC ???????????????AVC??????
//     3) init_module ?????????/proc/modules???//     4) ?????? checkreqprot=0???????????????????????? byte1=0x11??????
//     5) LOADER_REENFORCE=1 ?????? echo 1 > /sys/fs/selinux/enforce???//
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <elf.h>

#include "ksu_syms.h"
#include "ksu_exports.h"

#ifndef SYS_init_module
#define SYS_init_module 105
#endif
#ifndef SYS_finit_module
#define SYS_finit_module 273
#endif

#define LOG(...) do { printf(__VA_ARGS__); fflush(stdout); fsync(STDOUT_FILENO); } while (0)

/* LIO-AL00 5.10.43: do_init_module accesses mod->init at +0x160
 *   ffffffc01023bf10: ldr x0, [x19, #0x160]   ; x0 = mod->init
 *   ffffffc01023bf14: cbz x0, skip
 *   ffffffc01023bf18: bl  do_one_initcall
 * Our kernelsu.ko was built against a tree where this_module.init sits at
 * +0x158 (see .rela.gnu.linkonce.this_module).  If we leave it, the kernel
 * reads NULL -> module reaches Live but init_module() never runs.
 * Ported from GhostLock-P50Pro ksu.c (KSU_MOD_INIT_OFF). */
#ifndef KSU_MOD_INIT_OFF
#define KSU_MOD_INIT_OFF 0x160ULL
#endif

/* v3: ?????????????????? ??????adb ??????/???????????????????????????loader ?????????????????? * ?????????/data/local/tmp/loader_steps?????????????????? run ??????????????????*/
static void lmark(const char *s)
{
    int fd = open("/data/local/tmp/loader_steps", O_WRONLY | O_CREAT | O_APPEND,
                  0644);
    if (fd >= 0) {
        (void)!write(fd, s, strlen(s));
        fsync(fd);
        close(fd);
    }
}

static unsigned long lookup(const char *name)
{
    for (int i = 0; i < (int)KSU_SYMS_COUNT; i++) {
        if (!strcmp(ksu_syms[i].name, name))
            return ksu_syms[i].addr;
    }
    return 0;
}

static int is_exported_sym(const char *name)
{
    for (int i = 0; i < (int)KSU_EXPORTS_COUNT; i++) {
        if (!strcmp(ksu_exports[i], name))
            return 1;
    }
    return 0;
}

static unsigned long g_slide;

/* v2: ???1 ?????????sysfs/selinuxfs ???????????????1=?????????????????????*/
static int write_node(const char *path, const char *val)
{
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) { LOG("[!] open-w %s: errno=%d\n", path, errno); return 0; }
    if (write(fd, val, strlen(val)) != (ssize_t)strlen(val)) {
        LOG("[!] write %s <- %s: errno=%d\n", path, val, errno);
        close(fd);
        return 0;
    }
    close(fd);
    char cur = '?';
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) { (void)!read(fd, &cur, 1); close(fd); }
    LOG("[*] %s now=%c\n", path, cur);
    return cur == val[0];
}

/* v2: ???/proc/modules ?????????????????????shell ?????????????????????????????????*/
static int module_listed(const char *needle)
{
    int fd = open("/proc/modules", O_RDONLY | O_CLOEXEC);
    if (fd < 0) { LOG("[!] open /proc/modules: errno=%d\n", errno); return 0; }
    char buf[16384];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    return strstr(buf, needle) != NULL;
}

/* v6: ???init_module ???????????? /dev/kmsg ???lseek(SEEK_DATA) ????????????????????????
 * init ???????????? ???????????????init ?????????????????????????????????????????? printk ?????????????????? * ???????????????????????????exec???hook ????????????dmesg ????????????????????????????????????*/
static int g_kmsg_fd = -1;

static void kmsg_mark(void)
{
    g_kmsg_fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (g_kmsg_fd < 0) { LOG("[!] open /dev/kmsg: errno=%d\n", errno); return; }
    off_t r = lseek(g_kmsg_fd, 0, SEEK_DATA);
    LOG("[*] kmsg mark ok (seek=%ld)\n", (long)r);
}

static void kmsg_dump_new(const char *tag)
{
    if (g_kmsg_fd < 0) return;
    static char buf[65536];
    int total = 0;
    ssize_t n;
    LOG("[*] ---- new kmsg [%s] ----\n", tag);
    while ((n = read(g_kmsg_fd, buf, sizeof(buf) - 1)) > 0) {
        buf[n] = 0;
        printf("  %s", buf);
        fflush(stdout);
        total++;
    }
    fsync(STDOUT_FILENO);
    LOG("[*] ---- end new kmsg [%s] count=%d ----\n", tag, total);
    close(g_kmsg_fd);
    g_kmsg_fd = -1;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 3) {
        LOG("usage: %s <module.ko> <slide_hex> [params] [flags]\n", argv[0]);
        return 2;
    }
    const char *path = argv[1];
    g_slide = strtoul(argv[2], NULL, 0);
    /* join argv[3..] so the PC-side bat can pass params as separate args:
     *   load_ko <ko> <slide_hex> allow_shell=1 lio_manager_uid=10030 ... */
    static char params_buf[1024];
    params_buf[0] = 0;
    for (int ai = 3; ai < argc; ai++) {
        if (ai > 3)
            strncat(params_buf, " ", sizeof(params_buf) - strlen(params_buf) - 1);
        strncat(params_buf, argv[ai], sizeof(params_buf) - strlen(params_buf) - 1);
    }
    const char *params = params_buf;
    int flags = 0;
    lmark("L0-enter\n");

    /* v2 #1???exec ????????????????????????ruid=shell, euid=0, caps=full?????? ??????????????????     * ??????????????????euid=0 + full caps ?????? init_module??????*/
    if (setresuid(0, 0, 0) == 0 && setresgid(0, 0, 0) == 0) {
        LOG("[+] legalized: uid=%d euid=%d gid=%d\n", getuid(), geteuid(), getgid());
        lmark("L1-legal\n");
    } else {
        LOG("[!] setresuid/gid errno=%d (?????????euid=%d caps=full ?????????\n",
            errno, geteuid());
    }

    /* v2 #2???sig_enforce ???0???sysfs ???????????????permissive ???AVC ????????????
     * ???5 ???logcat ?????? DAC ???????????????*/
    if (getenv("LOADER_NO_SIGCLR") == NULL) {
        if (!write_node("/sys/module/module/parameters/sig_enforce", "0")) {
            LOG("[!] sig_enforce ?????? 0???MODULE_SIG_FORCE ?????? EKEYREJECTED\n");
        }
    }

    int fd = open(path, O_RDONLY);
    if (fd < 0) { LOG("open %s: %m\n", path); return 2; }
    struct stat st;
    if (fstat(fd, &st)) { LOG("fstat: %m\n"); return 2; }
    size_t len = st.st_size;
    uint8_t *buf = malloc(len);
    if (!buf) { LOG("malloc %zu: %m\n", len); return 2; }
    ssize_t off = 0;
    while (off < (ssize_t)len) {
        ssize_t r = read(fd, buf + off, len - off);
        if (r <= 0) { LOG("read: %m\n"); return 2; }
        off += r;
    }
    close(fd);
    lmark("L3-koread\n");
    LOG("[*] %s: %zu bytes, slide=%#lx\n", path, len, g_slide);

    Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) || eh->e_machine != EM_AARCH64) {
        LOG("not an aarch64 ELF\n");
        return 2;
    }
    Elf64_Shdr *sh = (Elf64_Shdr *)(buf + eh->e_shoff);
    Elf64_Shdr *symtab = NULL;
    int has_versions = 0;
    char *strtab = NULL;
    char *shstr = (char *)(buf + sh[eh->e_shstrndx].sh_offset);
    for (int i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_type == SHT_SYMTAB) {
            symtab = &sh[i];
            strtab = (char *)(buf + sh[sh[i].sh_link].sh_offset);
        }
        const char *nm = shstr + sh[i].sh_name;
        if (!strcmp(nm, ".versions") || !strcmp(nm, "__versions")) {
            if (sh[i].sh_size) {
                has_versions = 1;
                /* v7 (2026-12-16): preserve __versions by default so the
                 * kernel's CONFIG_MODVERSIONS CRC check runs against the
                 * module's (target-Module.symvers) CRCs.  Dropping them is
                 * now an explicit legacy escape hatch:
                 *   LOADER_DROP_VERSIONS=1 */
                if (getenv("LOADER_DROP_VERSIONS") != NULL) {
                    LOG("[*] empty %s: 0x%lx bytes -> 0 (LOADER_DROP_VERSIONS)\n",
                        nm, (unsigned long)sh[i].sh_size);
                    sh[i].sh_size = 0;
                    sh[i].sh_info = 0;
                    sh[i].sh_entsize = 0;
                } else {
                    LOG("[*] keep %s: 0x%lx bytes (CRC check active)\n",
                        nm, (unsigned long)sh[i].sh_size);
                }
            }
        }
    }
    if (!symtab) { LOG("no symtab\n"); return 2; }

    /* v4: fix .rela.gnu.linkonce.this_module init_module relocation.
     * The .ko's own struct module layout differs from this device kernel's,
     * so the kernel would read mod->init at the wrong offset (NULL) and
     * silently skip init_module().  Re-point the relocation at the offset
     * do_init_module actually uses. */
    {
        Elf64_Sym *symv = (Elf64_Sym *)(buf + symtab->sh_offset);
        size_t symcnt = symtab->sh_size / sizeof(Elf64_Sym);
        int reloc_fixed = 0;
        for (int i = 0; i < eh->e_shnum; i++) {
            if (sh[i].sh_type != SHT_RELA) continue;
            const char *rnm = shstr + sh[i].sh_name;
            if (!strstr(rnm, "this_module")) continue;
            Elf64_Rela *ra = (Elf64_Rela *)(buf + sh[i].sh_offset);
            size_t n = sh[i].sh_size / sizeof(Elf64_Rela);
            if (sh[i].sh_entsize && sh[i].sh_entsize != sizeof(Elf64_Rela))
                n = sh[i].sh_size / sh[i].sh_entsize;
            for (size_t r = 0; r < n; r++) {
                unsigned long symidx = ELF64_R_SYM(ra[r].r_info);
                if (!symidx || symidx >= symcnt) continue;
                const char *snm = strtab + symv[symidx].st_name;
                /* CFI builds name it "init_module.cfi_jt" */
                if (strncmp(snm, "init_module", 11) != 0) continue;
                unsigned long old = ra[r].r_offset;
                if (old != KSU_MOD_INIT_OFF) {
                    ra[r].r_offset = KSU_MOD_INIT_OFF;
                    LOG("[*] this_module init reloc: %#lx -> %#lx\n", old, KSU_MOD_INIT_OFF);
                    reloc_fixed++;
                }
            }
        }
        if (!reloc_fixed) LOG("[*] this_module init reloc already at %#lx (or not found)\n", KSU_MOD_INIT_OFF);
        lmark("L3b-initreloc\n");
    }

    size_t nsyms = symtab->sh_size / sizeof(Elf64_Sym);
    Elf64_Sym *syms = (Elf64_Sym *)(buf + symtab->sh_offset);
    int nundef = 0, npatch = 0, nmiss = 0, nleft = 0;
    /* v8 (2026-12-16): with a non-empty __versions section, leave exported
     * imports as SHN_UNDEF so the kernel resolves them and runs
     * check_version()/check_modstruct_version() (real CRC enforcement).
     * Non-exported imports cannot be resolved via ksymtab, so the loader
     * still patches them to SHN_ABS through its kallsyms table.
     * Legacy modules without __versions (or LOADER_DROP_VERSIONS /
     * LOADER_FORCE_ABS) keep the old all-ABS patching path. */
    int legacy_abs = (getenv("LOADER_FORCE_ABS") != NULL) ||
                     (getenv("LOADER_DROP_VERSIONS") != NULL) || !has_versions;
    for (size_t i = 0; i < nsyms; i++) {
        if (syms[i].st_shndx != SHN_UNDEF || !syms[i].st_name)
            continue;
        const char *nm = strtab + syms[i].st_name;
        if (!*nm)
            continue;
        nundef++;
        if (!legacy_abs && is_exported_sym(nm)) {
            nleft++;
            continue;
        }
        unsigned long a = lookup(nm);
        if (!a) {
            LOG("[!] UNRESOLVED: %s\n", nm);
            nmiss++;
            continue;
        }
        syms[i].st_shndx = SHN_ABS;
        syms[i].st_value = a + g_slide;
        syms[i].st_size = 0;
        npatch++;
    }
    LOG("[*] UND=%d patched=%d left_und=%d missing=%d (table=%d exports=%d mode=%s)\n",
        nundef, npatch, nleft, nmiss, (int)KSU_SYMS_COUNT, (int)KSU_EXPORTS_COUNT,
        legacy_abs ? "legacy-abs" : "kernel-crc");
    if (nmiss) {
        LOG("[-] aborting: unresolved symbols would fail init_module\n");
        lmark("L4-missing\n");
        return 3;
    }
    lmark("L4-patched\n");

    long rc;
    lmark("L5-preinit\n");
    kmsg_mark();
    if (flags == 0) {
        LOG("[*] init_module(buf,len,params) flags=0\n");
        rc = syscall(SYS_init_module, buf, len, params);
    } else {
        const char *tmp = "/data/local/tmp/.ksu_lio.ko";
        int w = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (w < 0) { LOG("open %s: %m\n", tmp); return 2; }
        if (write(w, buf, len) != (ssize_t)len) { LOG("write: %m\n"); return 2; }
        fsync(w); close(w);
        int m = open(tmp, O_RDONLY | O_CLOEXEC);
        if (m < 0) { LOG("reopen: %m\n"); return 2; }
        LOG("[*] finit_module flags=%d\n", flags);
        rc = syscall(SYS_finit_module, m, params, flags);
    }
    kmsg_dump_new("after-init");
    if (rc == 0) {
        LOG("[+] module loaded OK\n");
        lmark("L6-loaded\n");
        /* v2 #3???proc/modules ?????????init_module ?????? 0 ???????????????????????????*/
        if (module_listed("kernelsu")) {
            LOG("[+] /proc/modules ?????????kernelsu ***\n");
        } else {
            LOG("[!] /proc/modules ?????? kernelsu??????????????? ??????????????????\n");
        }
        /* v2 #4?????????????????????checkreqprot ????????????byte1=0x11 ???0??????         * ?????????re-enforce ????????????Enforcing ???shell ???????????? selinuxfs??????*/
        write_node("/sys/fs/selinux/checkreqprot", "0");
        /* v2 #5???????????????permissive ?????????magiskpolicy/ksud staging???         * LOADER_REENFORCE=1 ???????????????Enforcing???*/
        if (getenv("LOADER_REENFORCE") != NULL) {
            if (write_node("/sys/fs/selinux/enforce", "1")) {
                LOG("[+] SELinux ?????????Enforcing\n");
            } else {
                LOG("[!] Enforcing ???????????????????????????permissive\n");
            }
        } else {
            LOG("[!] note: SELinux stays permissive (staging); re-enforce manually if needed\n");
        }
        return 0;
    }
    int e = errno;
    LOG("[-] load failed: errno=%d (%s)\n", e, strerror(e));
    {
        char mb[32];
        snprintf(mb, sizeof(mb), "L5-initfail-%d\n", e);
        lmark(mb);
    }
    if (e == EKEYREJECTED) LOG("    sig_enforce ?????? 1\n");
    if (e == ENOEXEC) LOG("    vermagic/modstruct ?????????\n");
    if (e == ENOENT) LOG("    ???????????????????????????dmesg???\n");
    if (e == EINVAL) LOG("    ?????????????????????\n");
    if (e == EPERM) LOG("    modules ??????/lockdown\n");
    if (e == EEXIST) LOG("    ?????????\n");
    return 4;
}
