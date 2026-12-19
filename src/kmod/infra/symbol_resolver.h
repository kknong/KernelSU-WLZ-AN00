#ifndef __KSU_SYMBOL_RESOLVER_H
#define __KSU_SYMBOL_RESOLVER_H

unsigned long find_kernel_symbol_exact(const char *symbol_name);
void ksu_init_symbol_resolver(void);

#endif
