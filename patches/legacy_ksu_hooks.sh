#!/usr/bin/env bash
# Patches author: weishu <twsxtd@gmail.com>
# Shell author: xiaoleGun <1592501605@qq.com>
#               bdqllW <bdqllT@gmail.com>
# Tested kernel versions: 5.4, 4.19, 4.14, 4.9

set -euo pipefail

_sed_i() {
    if sed --version >/dev/null 2>&1; then
        sed -i "$@"
    else
        sed -i '' "$@"
    fi
}

patch_files=(
    fs/exec.c
    fs/open.c
    fs/read_write.c
    fs/stat.c
    kernel/reboot.c
    drivers/input/input.c
)

for i in "${patch_files[@]}"; do
    [ -f "$i" ] || { echo "Warning: $i not found, skipping"; continue; }

    if grep -qE "ksu_handle_|CONFIG_KSU" "$i"; then
        echo "Warning: $i already contains KernelSU hooks"
        continue
    fi

    case $i in

    # fs/ changes
    ## exec.c
    fs/exec.c)
        _sed_i '/static int do_execveat_common/i\
#ifdef CONFIG_KSU\
extern bool ksu_execveat_hook __read_mostly;\
extern int ksu_handle_execveat(int *fd, struct filename **filename_ptr, void *argv,\
			void *envp, int *flags);\
extern int ksu_handle_execveat_sucompat(int *fd, struct filename **filename_ptr,\
				 void *argv, void *envp, int *flags);\
#endif' fs/exec.c
        if grep -q "return __do_execve_file(fd, filename, argv, envp, flags, NULL);" fs/exec.c; then
            _sed_i '/return __do_execve_file(fd, filename, argv, envp, flags, NULL);/i\
	#ifdef CONFIG_KSU\
	if (unlikely(ksu_execveat_hook))\
		ksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\
	else\
		ksu_handle_execveat_sucompat(&fd, &filename, &argv, &envp, &flags);\
	#endif' fs/exec.c
        else
            _sed_i '/if (IS_ERR(filename))/i\
	#ifdef CONFIG_KSU\
	if (unlikely(ksu_execveat_hook))\
		ksu_handle_execveat(&fd, &filename, &argv, &envp, &flags);\
	else\
		ksu_handle_execveat_sucompat(&fd, &filename, &argv, &envp, &flags);\
	#endif' fs/exec.c
        fi
        ;;

    ## open.c
    fs/open.c)
        if grep -q "long do_faccessat(int dfd, const char __user \*filename, int mode)" fs/open.c; then
            _sed_i '/long do_faccessat(int dfd, const char __user \*filename, int mode)/i\
#ifdef CONFIG_KSU\
extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user, int *mode,\
			 int *flags);\
#endif' fs/open.c
        else
            _sed_i '/SYSCALL_DEFINE3(faccessat, int, dfd, const char __user \*, filename, int, mode)/i\
#ifdef CONFIG_KSU\
extern int ksu_handle_faccessat(int *dfd, const char __user **filename_user, int *mode,\
			 int *flags);\
#endif' fs/open.c
        fi
        _sed_i '/if (mode & ~S_IRWXO)/i\
	#ifdef CONFIG_KSU\
	ksu_handle_faccessat(&dfd, &filename, &mode, NULL);\
	#endif' fs/open.c
        ;;

    ## read_write.c
    fs/read_write.c)
        _sed_i '/ssize_t vfs_read(struct file/i\
#ifdef CONFIG_KSU\
extern bool ksu_vfs_read_hook __read_mostly;\
extern int ksu_handle_vfs_read(struct file **file_ptr, char __user **buf_ptr,\
		size_t *count_ptr, loff_t **pos);\
#endif' fs/read_write.c
        _sed_i '/ssize_t vfs_read(struct file/,/ssize_t ret;/{/ssize_t ret;/a\
        #ifdef CONFIG_KSU\
        if (unlikely(ksu_vfs_read_hook))\
            ksu_handle_vfs_read(&file, &buf, &count, &pos);\
        #endif
        }' fs/read_write.c
        ;;

    ## stat.c
    fs/stat.c)
        if grep -q "int vfs_statx(int dfd, const char __user \*filename, int flags," fs/stat.c; then
            _sed_i '/int vfs_statx(int dfd, const char __user \*filename, int flags,/i\
#ifdef CONFIG_KSU\
extern int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);\
#endif' fs/stat.c
            _sed_i '/unsigned int lookup_flags = LOOKUP_FOLLOW | LOOKUP_AUTOMOUNT;/a\
\
	#ifdef CONFIG_KSU\
	ksu_handle_stat(&dfd, &filename, &flags);\
	#endif' fs/stat.c
        else
            _sed_i '/int vfs_fstatat(int dfd, const char __user \*filename, struct kstat \*stat,/i\
#ifdef CONFIG_KSU\
extern int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags);\
#endif' fs/stat.c
            _sed_i '/if ((flag & ~(AT_SYMLINK_NOFOLLOW | AT_NO_AUTOMOUNT |/i\
	#ifdef CONFIG_KSU\
	ksu_handle_stat(&dfd, &filename, &flag);\
	#endif' fs/stat.c
        fi

        # --- Android 17 init.rc single-read fix (KernelSU-Next #1732) -------
        # On Android 17 init reads /system/etc/init/hw/init.rc in one
        # read_iter() sized by fstat(). The stock append logic waits for an
        # EOF read that never comes, so ksud post-fs-data / modules never run
        # even though su works. KernelSU-Next legacy already ships
        # ksu_handle_newfstat_ret / ksu_handle_fstat64_ret which inflate the
        # reported st_size by the injected rc length; wire them into the
        # syscalls here (manual-hook builds only; kprobe builds use the
        # fstat kretprobe instead).
        if grep -q '^SYSCALL_DEFINE2(newfstat,' fs/stat.c && \
           ! grep -q 'ksu_handle_newfstat_ret(&' fs/stat.c; then
            _sed_i '/^SYSCALL_DEFINE2(newfstat,/i\
#ifdef CONFIG_KSU\
extern void ksu_handle_newfstat_ret(unsigned int *fd, struct stat __user **statbuf_ptr);\
#if defined(__ARCH_WANT_STAT64) || defined(__ARCH_WANT_COMPAT_STAT64)\
extern void ksu_handle_fstat64_ret(unsigned long *fd, struct stat64 __user **statbuf_ptr);\
#endif\
#endif' fs/stat.c
            _sed_i '/^SYSCALL_DEFINE2(newfstat,/,/^}/ { /return error;/i\
	#ifdef CONFIG_KSU\
	if (!error)\
		ksu_handle_newfstat_ret(\&fd, \&statbuf);\
	#endif
}' fs/stat.c
            echo "KernelSU hooks: wired newfstat init.rc size spoof"
        else
            echo "KernelSU hooks: newfstat spoof already present or newfstat not found"
        fi
        if grep -q '^SYSCALL_DEFINE2(fstat64,' fs/stat.c && \
           ! grep -q 'ksu_handle_fstat64_ret(&' fs/stat.c; then
            _sed_i '/^SYSCALL_DEFINE2(fstat64,/,/^}/ { /return error;/i\
	#ifdef CONFIG_KSU\
	if (!error)\
		ksu_handle_fstat64_ret(\&fd, \&statbuf);\
	#endif
}' fs/stat.c
            echo "KernelSU hooks: wired fstat64 init.rc size spoof"
        fi
        ;;

    # kernel/ changes
    ## reboot.c
    # KernelSU-Next legacy's Kbuild checks kernel/reboot.c for this hook when
    # CONFIG_KSU_MANUAL_HOOK=y, and the manager uses a reboot() supercall with
    # KernelSU magic numbers to obtain the driver fd. It must run before the
    # CAP_SYS_BOOT check (the fd-install request may come from the manager).
    kernel/reboot.c)
        _sed_i '/^SYSCALL_DEFINE4(reboot,/i\
#ifdef CONFIG_KSU\
extern int ksu_handle_sys_reboot(int magic1, int magic2, unsigned int cmd,\
				  void __user **arg);\
#endif' kernel/reboot.c
        _sed_i '/^SYSCALL_DEFINE4(reboot,/,/^}/ { /int ret = 0;/a\
	#ifdef CONFIG_KSU\
	ksu_handle_sys_reboot(magic1, magic2, cmd, \&arg);\
	#endif
}' kernel/reboot.c
        echo "KernelSU hooks: wired sys_reboot supercall"
        ;;

    # drivers/input changes
    ## input.c
    drivers/input/input.c)
        _sed_i '/static void input_handle_event/i\
#ifdef CONFIG_KSU\
extern bool ksu_input_hook __read_mostly;\
extern int ksu_handle_input_handle_event(unsigned int *type, unsigned int *code, int *value);\
#endif' drivers/input/input.c
        _sed_i '/int disposition = input_get_disposition(dev, type, code, &value);/a\
	#ifdef CONFIG_KSU\
	if (unlikely(ksu_input_hook))\
		ksu_handle_input_handle_event(&type, &code, &value);\
	#endif' drivers/input/input.c
        ;;
    esac

done
