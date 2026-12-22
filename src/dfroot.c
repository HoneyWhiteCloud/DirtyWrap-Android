#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/kmod.h>
#include <linux/kprobes.h>
#include <linux/module.h>
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("DFRoot LKM");

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);
typedef unsigned long (*module_kallsyms_lookup_name_t)(const char *name);
struct subprocess_info;
typedef struct subprocess_info *(*umh_setup_t)(
                             const char *path, char **argv, char **envp, gfp_t gfp,
                             int (*init)(struct subprocess_info *info, struct cred *new),
                             void (*cleanup)(struct subprocess_info *info), void *data);
typedef int (*umh_exec_t)(struct subprocess_info *info, int wait);
typedef int  (*insn_patch_t)(void *addrs[], u32 insns[], int cnt);

static insn_patch_t insn_patch_text;

#define MAX_TEXT_PATCHES 6

struct text_patch {
    void *addrs[3];
    u32 original[3];
};

static struct text_patch text_patches[MAX_TEXT_PATCHES];
static unsigned int text_patch_count;

static __nocfi int patch_fn_ret_zero(void *fn)
{
    struct text_patch *patch;
    u32 insns[3];
    int ret;

    if (text_patch_count >= MAX_TEXT_PATCHES)
        return -EINVAL;

    patch = &text_patches[text_patch_count++];
    patch->addrs[0] = fn;
    patch->addrs[1] = (u8 *)fn + 4;
    patch->addrs[2] = (u8 *)fn + 8;
    memcpy(patch->original, fn, sizeof(patch->original));

    insns[0] = 0xD503245F;  // BTI C  (valid landing pad, NOP when BTI not enforced)
    insns[1] = 0xD2800000;  // MOV x0, #0
    insns[2] = 0xD65F03C0;  // RET

    ret = insn_patch_text(patch->addrs, insns, 3);
    if (ret)
        pr_warn("dfroot: patch failed at %px: %d\n", fn, ret);
    return ret;
}

static __nocfi void restore_text_patches(void)
{
    struct text_patch *patch;
    int ret;

    while (text_patch_count) {
        patch = &text_patches[--text_patch_count];
        ret = insn_patch_text(patch->addrs, patch->original, 3);
        if (ret)
            pr_err("dfroot: failed to restore patch at %px: %d\n",
                   patch->addrs[0], ret);
    }
}

static int __nocfi __init dfroot_init(void)
{
    kallsyms_lookup_name_t get_addr;
    umh_setup_t umh_setup;
    umh_exec_t  umh_exec;
    bool *selinux_state;
    bool selinux_original;
    module_kallsyms_lookup_name_t mkln;
    struct kprobe kln_kp;
    void *avc_fn, *avc_noaudit_fn, *oplus_exe_fn, *oplus_root_fn, *defex_enforce_fn, *defex_umh_fn;
    struct subprocess_info *info;
    int ret;

    // UMH command to run
    static const char sh[] = "/system/bin/sh";
    static char cmd[512];
    static char *envp[] = { "PATH=/system/bin", NULL };
    static char *argv[] = { (char *)sh, "-c", cmd, NULL };
    snprintf(cmd, sizeof(cmd),
             "touch /dev/dfm0; echo -n 'u:r:init:s0' > /proc/self/attr/exec; "
             "for d in /data/local/tmp/dwroot /data/user_de/0/dw.root; do "
             "  if [ -x $d/bootstrap ]; then exec $d/bootstrap; fi; "
             "done");

    // Symbol finder
    kln_kp = (struct kprobe){ .symbol_name = "kallsyms_lookup_name" };
    if (register_kprobe(&kln_kp) < 0) {
        pr_err("dfroot: kallsyms_lookup_name not found\n");
        return -EINVAL;
    }
    get_addr = (kallsyms_lookup_name_t)kln_kp.addr;
    unregister_kprobe(&kln_kp);

    insn_patch_text = (insn_patch_t)get_addr("aarch64_insn_patch_text");
    if (!insn_patch_text) {
        pr_err("dfroot: aarch64_insn_patch_text not found\n");
        return -EINVAL;
    }

    mkln = (module_kallsyms_lookup_name_t)get_addr("module_kallsyms_lookup_name");

    // Resolve every symbol needed by the mandatory paths before changing state.
    selinux_state = (bool *)get_addr("selinux_state");
    umh_setup = (umh_setup_t)get_addr("call_usermodehelper_setup");
    umh_exec  = (umh_exec_t)get_addr("call_usermodehelper_exec");
    if (!selinux_state) {
        pr_err("dfroot: selinux_state not found\n");
        return -EINVAL;
    }
    if (!umh_setup || !umh_exec) {
        pr_err("dfroot: usermodehelper symbols missing (setup=%px exec=%px)\n",
               umh_setup, umh_exec);
        return -EINVAL;
    }

    avc_fn = (void *)get_addr("avc_has_perm");
    avc_noaudit_fn = (void *)get_addr("avc_has_perm_noaudit");
    oplus_exe_fn = (void *)(mkln ? mkln("oplus_exe_block_ret_handler") : 0);
    oplus_root_fn = (void *)(mkln ? mkln("oplus_root_check_post_handler") : 0);
    defex_enforce_fn = (void *)get_addr("task_defex_enforce");
    defex_umh_fn = (void *)get_addr("task_defex_user_exec");

    // Disable SELinux
    selinux_original = READ_ONCE(*selinux_state);
    WRITE_ONCE(*selinux_state, false);
    pr_info("dfroot: selinux_state permissive\n");

    // Some kernels ship CONFIG_SECURITY_SELINUX_DEVELOP=n, so the selinux_state
    // write above is a no-op there — patch the SELinux checks themselves instead
    // (both: most denials surface through the noaudit path first).
    if (READ_ONCE(*selinux_state)) {
        if (!avc_fn)
            pr_err("dfroot: avc_has_perm not found, skipping\n");
        else {
            ret = patch_fn_ret_zero(avc_fn);
            if (ret)
                goto fail;
            pr_info("dfroot: avc_has_perm patched\n");
        }

        if (!avc_noaudit_fn)
            pr_err("dfroot: avc_has_perm_noaudit not found, skipping\n");
        else {
            ret = patch_fn_ret_zero(avc_noaudit_fn);
            if (ret)
                goto fail;
            pr_info("dfroot: avc_has_perm_noaudit patched\n");
        }
    }

    // Oppo/OnePlus
    if (!oplus_exe_fn)
        pr_err("dfroot: oplus_exe_block_ret_handler not found, skipping\n");
    else {
        ret = patch_fn_ret_zero(oplus_exe_fn);
        if (ret)
            goto fail;
        pr_info("dfroot: oplus_exe_block_ret_handler patched\n");
    }

    if (!oplus_root_fn)
        pr_err("dfroot: oplus_root_check_post_handler not found, skipping\n");
    else {
        ret = patch_fn_ret_zero(oplus_root_fn);
        if (ret)
            goto fail;
        pr_info("dfroot: oplus_root_check_post_handler patched\n");
    }

    // Samsung
    if (!defex_enforce_fn)
        pr_err("dfroot: task_defex_enforce not found, skipping\n");
    else {
        ret = patch_fn_ret_zero(defex_enforce_fn);
        if (ret)
            goto fail;
        pr_info("dfroot: task_defex_enforce patched\n");
    }

    if (!defex_umh_fn)
        pr_err("dfroot: task_defex_user_exec not found, skipping\n");
    else {
        ret = patch_fn_ret_zero(defex_umh_fn);
        if (ret)
            goto fail;
        pr_info("dfroot: task_defex_user_exec patched\n");
    }

    // Run UMH command
    info = umh_setup(sh, argv, envp, GFP_KERNEL, NULL, NULL, NULL);
    if (!info) {
        pr_err("dfroot: usermodehelper_setup: returned NULL\n");
        ret = -EINVAL;
        goto fail;
    }
    // bypass CONFIG_STATIC_USERMODEHELPER_PATH="" overriding path to ""
    info->path = sh;

    ret = umh_exec(info, UMH_WAIT_EXEC);
    pr_info("dfroot: usermodehelper_exec returned %d\n", ret);
    if (ret)
        goto fail;
    
    /* intentionally fail init to unload immediately; avoids triggering
     * mrdump module-loaded callbacks on MTK devices */
    return -ENODEV;

fail:
    restore_text_patches();
    WRITE_ONCE(*selinux_state, selinux_original);
    return ret;
}

/* some kernels' cfi_init walks both __cfi_jt_init_module and __cfi_jt_cleanup_module
 * at load time; without a module_exit, the cleanup_module CFI jump table entry is
 * absent and cfi_init crashes in strcmp */
static void __exit dfroot_exit(void) {}

module_init(dfroot_init);
module_exit(dfroot_exit);
