#pragma once

// clang-format off
#include <windows.h>

// clang-format on
#define spoof_arg(x) (ULONG_PTR)(x)

/* Pivot transfer for the synthetic ROP chain. `call [rbx]` (ff 13) reads the
 * same [rbx] target as the classic `jmp [rbx]` (ff 23) but pushes a return
 * address first. The desync `restore` path reloads RSP from RBP, so the extra
 * slot is discarded. Hunt-Sleeping-Beacons marks a frame address whose bytes
 * are one of the jmp-deref forms (ff 23, ff 65 00, ff 27, ff 26, 41 ff 24 24,
 * 41 ff 65 00, 41 ff 26, 41 ff 27); ff 13 is not among them. */
#define PIVOT_CALL_RBX 0x13ffu /* ff 13 : call qword ptr [rbx] */
#define ADD_RSP_0x38 952402760 /* 4883c438 reversed : 38c48348 */
#define RET 0xc3

typedef struct {
  PVOID KernelBaseAddress;
  PVOID KernelBaseAddressEnd;

  PVOID RtlUserThreadStartAddress;
  PVOID BaseThreadInitThunkAddress;

  PVOID FirstFrameFunctionPointer;
  PVOID SecondFrameFunctionPointer;
  PVOID JmpRbxGadget;
  PVOID AddRspXGadget;

  UINT64 FirstFrameSize;
  UINT64 FirstFrameRandomOffset;
  UINT64 SecondFrameSize;
  UINT64 SecondFrameRandomOffset;

  UINT64 JmpRbxGadgetFrameSize;
  UINT64 AddRspXGadgetFrameSize;

  UINT64 RtlUserThreadStartFrameSize;
  UINT64 BaseThreadInitThunkFrameSize;

  UINT64 StackOffsetWhereRbpIsPushed;

  PVOID JmpRbxGadgetRef;
  PVOID SpoofFunctionPointer;
  PVOID ReturnAddress;

  UINT64 Nargs;
  PVOID Arg01;
  PVOID Arg02;
  PVOID Arg03;
  PVOID Arg04;
  PVOID Arg05;
  PVOID Arg06;
  PVOID Arg07;
  PVOID Arg08;
  UINT64 SSN; /* syscall number for indirect syscall targets (syscall; ret
                 gadget) */
} SPOOFER, *PSPOOFER;

/* Crystal-Kit hook ABI (not part of upstream SilentMoonwalk). */
typedef struct {
  PVOID ptr;
  DWORD ssn;
  int argc;
  ULONG_PTR args[10];
} FUNCTION_CALL;

ULONG_PTR spoof_call(FUNCTION_CALL *call);
