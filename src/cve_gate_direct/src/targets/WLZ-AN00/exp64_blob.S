/* SPDX-License-Identifier: Apache-2.0 */
/* Modified from IonStack-HW (Copyright 2026 qwe28256, Apache-2.0) for WLZ-AN00 KernelSU. */
.section .rodata
.balign 16

.global embedded_exp64_start
.type embedded_exp64_start, %object
embedded_exp64_start:
.incbin "build/embed/cve_exp64_arm64"

.global embedded_exp64_end
.type embedded_exp64_end, %object
embedded_exp64_end:
.byte 0
