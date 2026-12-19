#include <linux/kallsyms.h>
#include <linux/module.h>

#include "infra/symbol_resolver.h"

/*
 * Target 5.10: kallsyms_lookup_name() is directly callable from the module
 * (direct call, no indirect branch -> no CFI check / no __nocfi needed).
 * The old `.cfi_jt` variant walker (kallsyms_on_each_symbol indirect call)
 * was only used by the removed sys_call_table hook and is gone.
 */
unsigned long find_kernel_symbol_exact(const char *symbol_name)
{
    if (!symbol_name || !symbol_name[0])
        return 0;
    return kallsyms_lookup_name(symbol_name);
}

void __init ksu_init_symbol_resolver(void)
{
}
