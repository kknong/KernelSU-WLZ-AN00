# 编译期布局断言（只编译 .o，不链接 ko、不加载）
# 使用 kbuild 的 srctree/objtree，避免硬编码本机路径；可选 FLASK_INC 传入 flask 头文件目录
obj-m += layout_check.o

ccflags-y += -I$(src)/include \
             -I$(srctree) \
             -I$(objtree) \
             -I$(srctree)/security/selinux/include \
             -DCONFIG_HW_RTG_SCHED -DCONFIG_SCHED_STAT_YIELD \
             -DCONFIG_SECURITY_SELINUX_SIDTAB_HASH_BITS=9
ifneq ($(FLASK_INC),)
ccflags-y += -I$(FLASK_INC)
endif
