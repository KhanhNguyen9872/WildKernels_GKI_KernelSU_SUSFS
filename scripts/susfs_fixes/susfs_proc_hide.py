#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Add built-in SUSFS /proc/susfs_hide_modules (hide module names from
/proc/modules, /proc/kallsyms, /sys/module and hide the control node itself).

Targets GKI 5.10/5.15/6.1/6.6/6.12 with simonpunk/susfs4ksu v2.4.0 sources
already copied/applied into the kernel common tree.  Invoked from apply.sh.
Idempotent: every edit carries a marker and is skipped when already present.
"""
import sys
from pathlib import Path

MARK = "SUSFS_PROC_HIDE"

PROC_NODE = "susfs_hide_modules"
PROC_NODE_LEN = len(PROC_NODE)

KALLSYMS_SYMBOLS = [
    "susfs_hide_modules_proc_show",
    "susfs_hide_modules_proc_open",
    "susfs_hide_modules_proc_write",
    "susfs_hide_modules_proc_ops",
    "susfs_hidden_modules",
    "susfs_hidden_modules_count",
    "susfs_hidden_modules_lock",
    "susfs_hide_modules_apply_cmd",
    "susfs_hide_modules_name_valid",
    "susfs_hide_modules_init",
    "susfs_is_hidden_module",
    "susfs_proc_entry_hidden",
    "susfs_kernfs_hide_module",
]


def die(msg):
    print("[susfs_proc_hide] ERROR: " + msg, file=sys.stderr)
    sys.exit(1)


def read_text(path: Path) -> str:
    if not path.is_file():
        die(f"missing file: {path}")
    return path.read_text(encoding="utf-8", errors="surrogateescape")


def write_text(path: Path, text: str):
    path.write_text(text, encoding="utf-8", errors="surrogateescape", newline="")


def replace_once(text: str, old: str, new: str, what: str) -> str:
    n = text.count(old)
    if n != 1:
        die(f"{what}: expected 1 match, got {n}")
    return text.replace(old, new, 1)


def insert_before(text: str, anchor: str, addition: str, what: str) -> str:
    return replace_once(text, anchor, addition + anchor, what)


def patch_susfs_c(common: Path):
    p = common / "fs" / "susfs.c"
    s = read_text(p)
    if f"/* {MARK}_BEGIN */" in s:
        return
    # Extra includes
    anchor = "#include <linux/seq_file.h>\n"
    add_inc = (
        f"/* {MARK}: proc node + spinlock */\n"
        "#include <linux/kernel.h>\n"
        "#include <linux/proc_fs.h>\n"
        "#include <linux/spinlock.h>\n"
    )
    if "#include <linux/proc_fs.h>" not in s:
        s = replace_once(s, anchor, anchor + add_inc, "susfs.c includes")

    code = r"""/* SUSFS_PROC_HIDE_BEGIN */
#define SUSFS_HIDDEN_MODULES_MAX 16
#define SUSFS_HIDDEN_MOD_NAME_LEN 56

static char susfs_hidden_modules[SUSFS_HIDDEN_MODULES_MAX][SUSFS_HIDDEN_MOD_NAME_LEN];
static int susfs_hidden_modules_count;
static DEFINE_SPINLOCK(susfs_hidden_modules_lock);

bool susfs_is_hidden_module(const char *name)
{
	unsigned long flags;
	bool hit = false;
	int i;

	if (!name || !name[0])
		return false;
	spin_lock_irqsave(&susfs_hidden_modules_lock, flags);
	for (i = 0; i < susfs_hidden_modules_count; i++) {
		if (!strncmp(susfs_hidden_modules[i], name,
			     SUSFS_HIDDEN_MOD_NAME_LEN)) {
			hit = true;
			break;
		}
	}
	spin_unlock_irqrestore(&susfs_hidden_modules_lock, flags);
	return hit;
}

static int susfs_hide_modules_name_valid(const char *name)
{
	size_t len;

	if (!name || !name[0])
		return -EINVAL;
	len = strnlen(name, SUSFS_HIDDEN_MOD_NAME_LEN);
	if (len == 0 || len >= SUSFS_HIDDEN_MOD_NAME_LEN)
		return -EINVAL;
	if (strpbrk(name, " \t\r\n"))
		return -EINVAL;
	return 0;
}

static int susfs_hide_modules_add_locked(const char *name)
{
	int i;

	for (i = 0; i < susfs_hidden_modules_count; i++) {
		if (!strcmp(susfs_hidden_modules[i], name))
			return 0;
	}
	if (susfs_hidden_modules_count >= SUSFS_HIDDEN_MODULES_MAX)
		return -ENOSPC;
	memset(susfs_hidden_modules[susfs_hidden_modules_count], 0,
	       SUSFS_HIDDEN_MOD_NAME_LEN);
	strscpy(susfs_hidden_modules[susfs_hidden_modules_count], name,
		SUSFS_HIDDEN_MOD_NAME_LEN);
	susfs_hidden_modules_count++;
	return 0;
}

static int susfs_hide_modules_del_locked(const char *name)
{
	int i;

	for (i = 0; i < susfs_hidden_modules_count; i++) {
		if (strcmp(susfs_hidden_modules[i], name))
			continue;
		if (i + 1 < susfs_hidden_modules_count)
			memmove(susfs_hidden_modules[i],
				susfs_hidden_modules[i + 1],
				(size_t)(susfs_hidden_modules_count - i - 1) *
				SUSFS_HIDDEN_MOD_NAME_LEN);
		susfs_hidden_modules_count--;
		memset(susfs_hidden_modules[susfs_hidden_modules_count], 0,
		       SUSFS_HIDDEN_MOD_NAME_LEN);
		return 0;
	}
	return -ENOENT;
}

static int susfs_hide_modules_apply_cmd(char *cmd)
{
	unsigned long flags;
	char *end, *arg;
	int rc = 0;

	while (*cmd == ' ' || *cmd == '\t')
		cmd++;
	end = cmd + strlen(cmd);
	while (end > cmd && (end[-1] == ' ' || end[-1] == '\t' ||
			     end[-1] == '\r' || end[-1] == '\n'))
		*--end = '\0';
	if (!cmd[0])
		return -EINVAL;

	if (!strcmp(cmd, "clear")) {
		spin_lock_irqsave(&susfs_hidden_modules_lock, flags);
		memset(susfs_hidden_modules, 0, sizeof(susfs_hidden_modules));
		susfs_hidden_modules_count = 0;
		spin_unlock_irqrestore(&susfs_hidden_modules_lock, flags);
		return 0;
	}

	if (!strncmp(cmd, "set ", 4)) {
		char *tok;

		arg = cmd + 4;
		spin_lock_irqsave(&susfs_hidden_modules_lock, flags);
		memset(susfs_hidden_modules, 0, sizeof(susfs_hidden_modules));
		susfs_hidden_modules_count = 0;
		while (*arg) {
			while (*arg == ' ' || *arg == '\t')
				arg++;
			if (!*arg)
				break;
			tok = arg;
			while (*arg && *arg != ' ' && *arg != '\t')
				arg++;
			if (*arg)
				*arg++ = '\0';
			if (susfs_hide_modules_name_valid(tok)) {
				rc = -EINVAL;
				break;
			}
			rc = susfs_hide_modules_add_locked(tok);
			if (rc)
				break;
		}
		spin_unlock_irqrestore(&susfs_hidden_modules_lock, flags);
		return rc;
	}

	if (!strncmp(cmd, "add ", 4) || !strncmp(cmd, "del ", 4)) {
		bool adding = cmd[0] == 'a';

		arg = cmd + 4;
		while (*arg == ' ' || *arg == '\t')
			arg++;
		if (susfs_hide_modules_name_valid(arg))
			return -EINVAL;
		spin_lock_irqsave(&susfs_hidden_modules_lock, flags);
		if (adding)
			rc = susfs_hide_modules_add_locked(arg);
		else
			rc = susfs_hide_modules_del_locked(arg);
		spin_unlock_irqrestore(&susfs_hidden_modules_lock, flags);
		return rc;
	}
	return -EINVAL;
}

static int susfs_hide_modules_proc_show(struct seq_file *m, void *v)
{
	char buf[SUSFS_HIDDEN_MODULES_MAX * SUSFS_HIDDEN_MOD_NAME_LEN + 32];
	unsigned long flags;
	int i, n = 0;

	n += scnprintf(buf + n, sizeof(buf) - n, "names:");
	spin_lock_irqsave(&susfs_hidden_modules_lock, flags);
	for (i = 0; i < susfs_hidden_modules_count; i++)
		n += scnprintf(buf + n, sizeof(buf) - n, " %s",
			       susfs_hidden_modules[i]);
	spin_unlock_irqrestore(&susfs_hidden_modules_lock, flags);
	scnprintf(buf + n, sizeof(buf) - n, "\n");
	seq_puts(m, buf);
	return 0;
}

static int susfs_hide_modules_proc_open(struct inode *inode, struct file *file)
{
	if (!uid_eq(current_uid(), GLOBAL_ROOT_UID))
		return -ENOENT;
	return single_open(file, susfs_hide_modules_proc_show, NULL);
}

static ssize_t susfs_hide_modules_proc_write(struct file *file,
					     const char __user *ubuf,
					     size_t len, loff_t *ppos)
{
	char cmd[128];
	int rc;

	if (!uid_eq(current_uid(), GLOBAL_ROOT_UID))
		return -ENOENT;
	if (len == 0)
		return 0;
	if (len >= sizeof(cmd))
		return -EINVAL;
	if (copy_from_user(cmd, ubuf, len))
		return -EFAULT;
	cmd[len] = '\0';
	rc = susfs_hide_modules_apply_cmd(cmd);
	if (rc)
		return rc;
	return (ssize_t)len;
}

static const struct proc_ops susfs_hide_modules_proc_ops = {
	.proc_open = susfs_hide_modules_proc_open,
	.proc_read = seq_read,
	.proc_write = susfs_hide_modules_proc_write,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static void susfs_hide_modules_init(void)
{
	struct proc_dir_entry *de;

	de = proc_create("susfs_hide_modules", 0600, NULL,
			 &susfs_hide_modules_proc_ops);
	if (!de)
		pr_warn("susfs: failed to create /proc/susfs_hide_modules\n");
	else
		SUSFS_LOGI("created /proc/susfs_hide_modules\n");
}
/* SUSFS_PROC_HIDE_END */

"""
    anchor2 = "/* susfs_init */\n"
    s = replace_once(s, anchor2, code + anchor2, "susfs.c init anchor")
    old_init = (
        "void susfs_init(void) {\\\n"
        "\tSUSFS_LOGI(\"Initializing susfs_extra_works\\n\");\n"
        "\tINIT_WORK(&susfs_extra_works, susfs_run_extra_works);\n"
        "\tSUSFS_LOGI(\"susfs is initialized! version: \" SUSFS_VERSION \" \\n\");\n"
        "}\n"
    )
    new_init = (
        "void susfs_init(void) {\\\n"
        "\tSUSFS_LOGI(\"Initializing susfs_extra_works\\n\");\n"
        "\tINIT_WORK(&susfs_extra_works, susfs_run_extra_works);\n"
        "\tsusfs_hide_modules_init();\n"
        "\tSUSFS_LOGI(\"susfs is initialized! version: \" SUSFS_VERSION \" \\n\");\n"
        "}\n"
    )
    s = replace_once(s, old_init, new_init, "susfs_init body")
    write_text(p, s)


def patch_susfs_h(common: Path):
    p = common / "include" / "linux" / "susfs.h"
    s = read_text(p)
    if f"/* {MARK} */" in s:
        return
    anchor = "\n#endif\n"
    if not s.rstrip("\n").endswith("#endif"):
        die("susfs.h: #endif tail not found")
    idx = s.rfind("#endif")
    addition = (
        f"\n/* {MARK} */\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "bool susfs_is_hidden_module(const char *name);\n"
        "#endif\n"
    )
    s = s[:idx] + addition + s[idx:]
    write_text(p, s)


def patch_module_procfs(common: Path):
    p = common / "kernel" / "module" / "procfs.c"
    if not p.is_file():
        p = common / "kernel" / "module.c"
    s = read_text(p)
    if MARK in s:
        return
    anchor_fn = "static int m_show(struct seq_file *m, void *p)\n"
    decl = (
        f"/* {MARK} */\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "extern bool susfs_is_hidden_module(const char *name);\n"
        "#endif\n"
    )
    s = replace_once(s, anchor_fn, decl + anchor_fn, "m_show decl anchor")
    old = (
        "\t/* We always ignore unformed modules. */\n"
        "\tif (mod->state == MODULE_STATE_UNFORMED)\n"
        "\t\treturn 0;\n"
    )
    new = old + (
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\tif (susfs_is_hidden_module(mod->name))\n"
        "\t\treturn 0;\n"
        "#endif\n"
    )
    s = replace_once(s, old, new, "m_show hide check")
    write_text(p, s)


def patch_kallsyms(common: Path):
    p = common / "kernel" / "kallsyms.c"
    s = read_text(p)
    if f"{MARK}" in s:
        return
    anchor = "static unsigned int kallsyms_expand_symbol(unsigned int off,\n"
    decl = (
        f"/* {MARK} */\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "extern bool susfs_is_hidden_module(const char *name);\n"
        "#endif\n"
    )
    s = replace_once(s, anchor, decl + anchor, "kernel/kallsyms.c decl anchor")
    old = (
        "\t/* Some debugging symbols have no name.  Ignore them. */\n"
        "\tif (!iter->name[0])\n"
        "\t\treturn 0;\n"
    )
    new = old + (
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\tif (iter->module_name[0] && susfs_is_hidden_module(iter->module_name))\n"
        "\t\treturn 0;\n"
        "#endif\n"
    )
    s = replace_once(s, old, new, "s_show hide check")
    write_text(p, s)


def patch_kernfs_dir(common: Path):
    p = common / "fs" / "kernfs" / "dir.c"
    s = read_text(p)
    if f"{MARK}" in s:
        return
    anchor = "#include \"kernfs-internal.h\"\n"
    helper = (
        f"\n/* {MARK} */\n"
        "#include <linux/cred.h>\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "extern bool susfs_is_hidden_module(const char *name);\n"
        "extern struct kernfs_node *sysfs_root_kn;\n"
        "static bool susfs_kernfs_hide_module(struct kernfs_node *parent,\n"
        "\t\t\t\t     const char *name)\n"
        "{\n"
        "\tif (!parent || !parent->parent || !name)\n"
        "\t\treturn false;\n"
        "\tif (parent->parent != sysfs_root_kn || strcmp(parent->name, \"module\"))\n"
        "\t\treturn false;\n"
        "\tif (uid_eq(current_uid(), GLOBAL_ROOT_UID))\n"
        "\t\treturn false;\n"
        "\treturn susfs_is_hidden_module(name);\n"
        "}\n"
        "#endif\n"
    )
    s = replace_once(s, anchor, anchor + helper, "kernfs dir include anchor")

    hook = (
        "\n#ifdef CONFIG_KSU_SUSFS\n"
        "\tif (susfs_kernfs_hide_module(kn->parent, kn->name))\n"
        "\t\tgoto out_bad;\n"
        "#endif\n"
    )
    # 5.10: mutex_lock(&kernfs_mutex); 5.15: kernfs_rwsem(root); 6.x: root->kernfs_rwsem
    variants = [
        ("\tkn = kernfs_dentry_node(dentry);\n\tmutex_lock(&kernfs_mutex);\n",
         "\tkn = kernfs_dentry_node(dentry);\n\tmutex_lock(&kernfs_mutex);\n" + hook,
         "\t\tmutex_unlock(&kernfs_mutex);\n"),
        ("\tkn = kernfs_dentry_node(dentry);\n\troot = kernfs_root(kn);\n\tdown_read(kernfs_rwsem(root));\n",
         "\tkn = kernfs_dentry_node(dentry);\n\troot = kernfs_root(kn);\n\tdown_read(kernfs_rwsem(root));\n" + hook,
         "\t\tup_read(kernfs_rwsem(root));\n"),
        ("\tkn = kernfs_dentry_node(dentry);\n\troot = kernfs_root(kn);\n\tdown_read(&root->kernfs_rwsem);\n",
         "\tkn = kernfs_dentry_node(dentry);\n\troot = kernfs_root(kn);\n\tdown_read(&root->kernfs_rwsem);\n" + hook,
         "\t\tup_read(&root->kernfs_rwsem);\n"),
    ]
    unlock = None
    for old, new, unlock_expr in variants:
        n = s.count(old)
        if n == 1:
            s = s.replace(old, new, 1)
            unlock = unlock_expr
            break
        if n > 1:
            die(f"kernfs revalidate variant matched {n} times")
    if unlock is None:
        die("kernfs revalidate anchor not found")

    old_lookup = "\tkn = kernfs_find_ns(parent, dentry->d_name.name, ns);\n"
    n = s.count(old_lookup)
    if n != 1:
        die(f"kernfs lookup anchor matched {n} times")
    new_lookup = old_lookup + (
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\tif (kn && susfs_kernfs_hide_module(parent, dentry->d_name.name)) {\n"
        f"{unlock}"
        "\t\treturn ERR_PTR(-ENOENT);\n"
        "\t}\n"
        "#endif\n"
    )
    s = s.replace(old_lookup, new_lookup, 1)

    old_rd = (
        "\t\tctx->pos = pos->hash;\n"
        "\t\tfile->private_data = pos;\n"
        "\t\tkernfs_get(pos);\n"
    )
    n = s.count(old_rd)
    if n != 1:
        die(f"kernfs readdir anchor matched {n} times")
    new_rd = (
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\t\tif (susfs_kernfs_hide_module(parent, name)) {\n"
        "\t\t\tctx->pos = pos->hash;\n"
        "\t\t\tfile->private_data = pos;\n"
        "\t\t\tkernfs_get(pos);\n"
        "\t\t\tcontinue;\n"
        "\t\t}\n"
        "#endif\n"
        + old_rd
    )
    s = s.replace(old_rd, new_rd, 1)
    write_text(p, s)


def patch_proc_generic(common: Path):
    p = common / "fs" / "proc" / "generic.c"
    s = read_text(p)
    if f"{MARK}" in s:
        return
    anchor = "#include \"internal.h\"\n"
    helper = (
        f"\n/* {MARK} */\n"
        "#include <linux/cred.h>\n"
        "#include <linux/string.h>\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "static bool susfs_proc_entry_hidden(const struct proc_dir_entry *de)\n"
        "{\n"
        "\tif (!de || uid_eq(current_uid(), GLOBAL_ROOT_UID))\n"
        "\t\treturn false;\n"
        "\treturn de->namelen == %d &&\n"
        "\t       !memcmp(de->name, \"%s\", %d);\n"
        "}\n"
        "#endif\n"
    ) % (PROC_NODE_LEN, PROC_NODE, PROC_NODE_LEN)
    s = replace_once(s, anchor, anchor + helper, "proc generic include anchor")

    old = (
        "\tde = pde_subdir_find(de, dentry->d_name.name, dentry->d_name.len);\n"
        "\tif (de) {\n"
        "\t\tpde_get(de);\n"
    )
    new = (
        "\tde = pde_subdir_find(de, dentry->d_name.name, dentry->d_name.len);\n"
        "\tif (de) {\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\t\tif (susfs_proc_entry_hidden(de)) {\n"
        "\t\t\tread_unlock(&proc_subdir_lock);\n"
        "\t\t\treturn ERR_PTR(-ENOENT);\n"
        "\t\t}\n"
        "#endif\n"
        "\t\tpde_get(de);\n"
    )
    s = replace_once(s, old, new, "proc lookup hide")

    old = (
        "\tdo {\n"
        "\t\tstruct proc_dir_entry *next;\n"
        "\t\tpde_get(de);\n"
        "\t\tread_unlock(&proc_subdir_lock);\n"
    )
    new = (
        "\tdo {\n"
        "\t\tstruct proc_dir_entry *next;\n"
        "#ifdef CONFIG_KSU_SUSFS\n"
        "\t\tif (susfs_proc_entry_hidden(de)) {\n"
        "\t\t\tde = pde_subdir_next(de);\n"
        "\t\t\tctx->pos++;\n"
        "\t\t\tcontinue;\n"
        "\t\t}\n"
        "#endif\n"
        "\t\tpde_get(de);\n"
        "\t\tread_unlock(&proc_subdir_lock);\n"
    )
    s = replace_once(s, old, new, "proc readdir hide")
    write_text(p, s)


def patch_scripts_kallsyms(common: Path):
    p = common / "scripts" / "kallsyms.c"
    s = read_text(p)
    if any(name in s for name in KALLSYMS_SYMBOLS):
        return
    start = s.find("static const char * const ksu_susfs_prefixes[] = {")
    if start < 0:
        die("scripts/kallsyms.c: ksu_susfs_prefixes[] not found (SUSFS patch missing?)")
    end = s.find("\n\t\tNULL\n\t};", start)
    if end < 0:
        end = s.find("\n\t\tNULL\n", start)
    if end < 0:
        die("scripts/kallsyms.c: ksu_susfs_prefixes NULL terminator not found")
    entries = "".join(f'\t\t"{name}",\n' for name in KALLSYMS_SYMBOLS)
    s = s[:end + 1] + entries + s[end + 1:]
    write_text(p, s)


def main():
    if len(sys.argv) != 2:
        die("usage: susfs_proc_hide.py <kernel_common_dir>")
    common = Path(sys.argv[1])
    if not (common / "fs" / "susfs.c").is_file():
        die(f"not a SUSFS kernel tree: {common}")
    patch_susfs_c(common)
    patch_susfs_h(common)
    patch_module_procfs(common)
    patch_kallsyms(common)
    patch_kernfs_dir(common)
    patch_proc_generic(common)
    patch_scripts_kallsyms(common)
    print("[+] SUSFS built-in /proc/susfs_hide_modules applied")


if __name__ == "__main__":
    main()
