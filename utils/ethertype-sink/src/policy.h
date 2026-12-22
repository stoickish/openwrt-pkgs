// SPDX-License-Identifier: ISC
#ifndef ETHERTYPE_SINK_POLICY_H_
#define ETHERTYPE_SINK_POLICY_H_

#include <linux/audit.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/syscall.h>

#if defined(__aarch64__) && defined(__AARCH64EL__)
#define SINK_ARCH AUDIT_ARCH_AARCH64
#elif defined(__ARMEL__)
#define SINK_ARCH AUDIT_ARCH_ARM
#elif defined(__ARMEB__)
#define SINK_ARCH AUDIT_ARCH_ARMEB
#elif defined(__mips__)
#if _MIPS_SIM == _ABI64
#define SINK_MIPS_ABI AUDIT_ARCH_MIPS64
#elif _MIPS_SIM == _ABIN32
#define SINK_MIPS_ABI AUDIT_ARCH_MIPS64N32
#elif _MIPS_SIM == _ABIO32
#define SINK_MIPS_ABI AUDIT_ARCH_MIPS
#else
#error Unknown MIPS ABI
#endif
#ifdef __MIPSEL__
#define SINK_ARCH (SINK_MIPS_ABI | __AUDIT_ARCH_LE)
#else
#define SINK_ARCH SINK_MIPS_ABI
#endif
#elif defined(__x86_64__)
#define SINK_ARCH AUDIT_ARCH_X86_64
#elif defined(__i386__)
#define SINK_ARCH AUDIT_ARCH_I386
#elif defined(__riscv) && __riscv_xlen == 64
#define SINK_ARCH AUDIT_ARCH_RISCV64
#else
#error Unsupported seccomp architecture
#endif

#define ALLOW_CALL(nr) \
  BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
  BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)

// After initialization only link notifications, poll and process exit remain.
// Reject every transmit path, including write(), sendmsg() and socketcall().
static int RestrictCalls(void) {
  struct sock_filter rules[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SINK_ARCH, 1, 0),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL),
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
      ALLOW_CALL(SYS_read),
#ifdef SYS_poll
      ALLOW_CALL(SYS_poll),
#endif
#ifdef SYS_ppoll
      ALLOW_CALL(SYS_ppoll),
#endif
#ifdef SYS_ppoll_time64
      ALLOW_CALL(SYS_ppoll_time64),
#endif
      ALLOW_CALL(SYS_exit),
      ALLOW_CALL(SYS_exit_group),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
  };
  struct sock_fprog program = {
      .len = sizeof(rules) / sizeof(rules[0]), .filter = rules};
  return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program);
}
#undef ALLOW_CALL

#endif  // ETHERTYPE_SINK_POLICY_H_
