/* SPDX-License-Identifier: Apache-2.0 */
/* Modified from IonStack-HW (Copyright 2026 qwe28256, Apache-2.0) for WLZ-AN00 KernelSU. */
.section .rodata
.balign 16

.global embedded_hu_start
.type embedded_hu_start, %object
embedded_hu_start:
.incbin "build/embed/hu_arm64"

.global embedded_hu_end
.type embedded_hu_end, %object
embedded_hu_end:
.byte 0
