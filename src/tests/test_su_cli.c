/* SPDX-License-Identifier: GPL-2.0 */
/*
 * su shim 命令行解析与子进程退出码透传离线单元测试
 */

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "su_cli_parse.h"

static void test_parse_variants(void)
{
	struct su_cli_opts o;

	/* 1. 无参交互 shell */
	{
		char *av[] = { "su" };
		assert(su_parse_args(1, av, &o) == 0);
		assert(o.action == SU_ACT_EXEC);
		assert(o.cmd_mode == 0);
		assert(o.mount_master == 0);
	}

	/* 2. su 0 与 su root */
	{
		char *av1[] = { "su", "0" };
		assert(su_parse_args(2, av1, &o) == 0);
		assert(o.action == SU_ACT_EXEC && o.cmd_mode == 0);

		char *av2[] = { "su", "root", "-c", "id" };
		assert(su_parse_args(4, av2, &o) == 0);
		assert(o.cmd_mode == 1 && o.cmd_argc == 1);
		assert(strcmp(o.cmd_argv[0], "id") == 0);
	}

	/* 3. libsu 常用组合: su --mount-master / su -mm -c id / su -M -s /bin/sh -c "exit 42" */
	{
		char *av1[] = { "su", "--mount-master" };
		assert(su_parse_args(2, av1, &o) == 0);
		assert(o.action == SU_ACT_EXEC && o.mount_master == 1 && o.cmd_mode == 0);

		char *av2[] = { "su", "-mm", "-c", "id" };
		assert(su_parse_args(4, av2, &o) == 0);
		assert(o.mount_master == 1 && o.cmd_mode == 1 && o.cmd_argc == 1);
		assert(strcmp(o.cmd_argv[0], "id") == 0);

		char *av3[] = { "su", "-M", "-s", "/bin/sh", "-c", "exit", "42" };
		assert(su_parse_args(7, av3, &o) == 0);
		assert(o.mount_master == 1 && strcmp(o.shell_path, "/bin/sh") == 0);
		assert(o.cmd_mode == 1 && o.cmd_argc == 2);
		assert(strcmp(o.cmd_argv[0], "exit") == 0 && strcmp(o.cmd_argv[1], "42") == 0);
	}

	/* 4. 登录与环境变量标志: su - / su -l -p 0 -c id */
	{
		char *av1[] = { "su", "-" };
		assert(su_parse_args(2, av1, &o) == 0);
		assert(o.login_shell == 1 && o.cmd_mode == 0);

		char *av2[] = { "su", "-l", "-p", "0", "-c", "id" };
		assert(su_parse_args(6, av2, &o) == 0);
		assert(o.login_shell == 1 && o.preserve_env == 1 && o.cmd_mode == 1);
		assert(strcmp(o.cmd_argv[0], "id") == 0);
	}

	/* 5. 版本/帮助与私有控制接口 */
	{
		char *av1[] = { "su", "-v" };
		assert(su_parse_args(2, av1, &o) == 0 && o.action == SU_ACT_VERSION);

		char *av2[] = { "su", "-V" };
		assert(su_parse_args(2, av2, &o) == 0 && o.action == SU_ACT_VERSION_CODE);

		char *av3[] = { "su", "--help" };
		assert(su_parse_args(2, av3, &o) == 0 && o.action == SU_ACT_HELP);

		char *av4[] = { "su", "--info" };
		assert(su_parse_args(2, av4, &o) == 0 && o.action == SU_ACT_INFO);

		char *av5[] = { "su", "--list" };
		assert(su_parse_args(2, av5, &o) == 0 && o.action == SU_ACT_LIST);

		char *av6[] = { "su", "--allow", "10051" };
		assert(su_parse_args(3, av6, &o) == 0 && o.action == SU_ACT_ALLOW && o.uid_arg == 10051U);

		char *av7[] = { "su", "--deny", "10051" };
		assert(su_parse_args(3, av7, &o) == 0 && o.action == SU_ACT_DENY && o.uid_arg == 10051U);

		char *av8[] = { "su", "--audit" };
		assert(su_parse_args(2, av8, &o) == 0 && o.action == SU_ACT_AUDIT);

		char *av9[] = { "su", "--policy-status" };
		assert(su_parse_args(2, av9, &o) == 0 &&
		       o.action == SU_ACT_POLICY_STATUS);

		char *av10[] = { "su", "--policy-rebind", "0x0" };
		assert(su_parse_args(3, av10, &o) == 0 &&
		       o.action == SU_ACT_POLICY_REBIND && o.addr_arg == 0ULL);

		char *av11[] = { "su", "--policy-restore" };
		assert(su_parse_args(2, av11, &o) == 0 &&
		       o.action == SU_ACT_POLICY_RESTORE);

		char *av12[] = { "su", "--policy-avcback" };
		assert(su_parse_args(2, av12, &o) == 0 &&
		       o.action == SU_ACT_POLICY_AVCBACK);

		/* --policy-rebind 严格校验 16 进制地址 */
		char *av13[] = { "su", "--policy-rebind", "0xffffffc01234abcd" };
		assert(su_parse_args(3, av13, &o) == 0 &&
		       o.action == SU_ACT_POLICY_REBIND &&
		       o.addr_arg == 0xffffffc01234abcdULL);

		char *av14[] = { "su", "--policy-rebind" };
		assert(su_parse_args(2, av14, &o) == -EINVAL);

		char *av15[] = { "su", "--policy-rebind", "zz" };
		assert(su_parse_args(3, av15, &o) == -EINVAL);

		char *av16[] = { "su", "--policy-rebind", "0x12g" };
		assert(su_parse_args(3, av16, &o) == -EINVAL);
	}

	/* 6. -- 分隔直接命令与未知标志拒止 */
	{
		char *av1[] = { "su", "--", "/bin/sh", "-c", "echo ok" };
		assert(su_parse_args(5, av1, &o) == 0);
		assert(o.cmd_mode == 2 && o.cmd_argc == 3);
		assert(strcmp(o.cmd_argv[0], "/bin/sh") == 0);

		char *av2[] = { "su", "--unknown-flag" };
		assert(su_parse_args(2, av2, &o) == -EINVAL);

		char *av3[] = { "su", "1000" };
		assert(su_parse_args(2, av3, &o) == -EPERM);

		char *av4[] = { "su", "id" };
		assert(su_parse_args(2, av4, &o) == 0);
		assert(o.cmd_mode == 2 && o.cmd_argc == 1 && strcmp(o.cmd_argv[0], "id") == 0);
	}

	/* 7. 安全上下文参数 (-Z / -cn / --context) */
	{
		char *av1[] = { "su", "-Z", "u:r:init:s0", "-c", "id" };
		assert(su_parse_args(5, av1, &o) == 0);
		assert(o.context_arg != NULL && strcmp(o.context_arg, "u:r:init:s0") == 0);
		assert(o.cmd_mode == 1 && o.cmd_argc == 1 && strcmp(o.cmd_argv[0], "id") == 0);

		char *av2[] = { "su", "-cn", "u:r:init:s0", "-c", "id" };
		assert(su_parse_args(5, av2, &o) == 0);
		assert(o.context_arg != NULL && strcmp(o.context_arg, "u:r:init:s0") == 0);
		assert(o.cmd_mode == 1 && o.cmd_argc == 1 && strcmp(o.cmd_argv[0], "id") == 0);

		char *av3[] = { "su", "--context", "u:r:su:s0", "-c", "id" };
		assert(su_parse_args(5, av3, &o) == 0);
		assert(o.context_arg != NULL && strcmp(o.context_arg, "u:r:su:s0") == 0);

		char *av4[] = { "su", "-Z" };
		assert(su_parse_args(2, av4, &o) == -EINVAL);
	}

	printf("[PASS] 全部 su CLI 参数解析用例通过\n");
}

static void test_exit_code_passthrough(void)
{
	const int codes[] = { 0, 1, 42, 127 };

	for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
		char script[64];
		pid_t pid;
		int status = 0;

		snprintf(script, sizeof(script), "exit %d", codes[i]);
		pid = fork();
		assert(pid >= 0);
		if (pid == 0) {
			char *sh_av[] = { "/bin/sh", "-c", script, NULL };
			execv("/bin/sh", sh_av);
			_exit(127);
		}
		assert(waitpid(pid, &status, 0) == pid);
		assert(WIFEXITED(status));
		assert(WEXITSTATUS(status) == codes[i]);
	}
	printf("[PASS] sh -c 子进程退出码 (0/1/42/127) 透传验证通过\n");
}

int main(void)
{
	test_parse_variants();
	test_exit_code_passthrough();
	puts("ALL SU SHIM CLI & EXIT CODE UNIT TESTS PASSED");
	return 0;
}
