/*
 * syscall_amd64.S — enter the Windows kernel through an ntdll syscall;ret
 * gadget. Windows x64 ABI: rcx = ssn, rdx = gadget, r8 = args, r9d = nargs.
 *
 * The native call reads r10, rdx, r8, r9 and the stack for arguments. The ABI
 * gives every call 32 bytes of shadow space; stack arguments start after it.
 * The allocation is 16-byte aligned and the copy keeps 8-byte granularity.
 */

.intel_syntax noprefix
.text
.globl c2_nt_invoke
.p2align 4
c2_nt_invoke:
  push rbx
  push rsi
  push rdi
  push r12
  push r13
  push r14
  push r15

  mov r12d, ecx
  mov r11, rdx
  mov rsi, r8
  mov r13d, r9d

  xor r14d, r14d
  mov r14, 0x20
  cmp r13, 4
  jbe 1f
  lea rax, [r13 * 8 - 32]
  add r14, rax
1:
  add r14, 15
  and r14, -16
  sub rsp, r14

  mov rdi, rsp
  xor eax, eax
  mov rcx, r14
  rep stosb

  test r13, r13
  jz 5f
  mov r10, [rsi]
  cmp r13, 1
  je 5f
  mov rdx, [rsi + 8]
  cmp r13, 2
  je 5f
  mov r8, [rsi + 16]
  cmp r13, 3
  je 5f
  mov r9, [rsi + 24]

  lea rdi, [rsp + 0x20]
  lea rbx, [rsi + 32]
  mov rcx, r13
  sub rcx, 4
2:
  test rcx, rcx
  jz 5f
  mov rax, [rbx]
  mov [rdi], rax
  add rbx, 8
  add rdi, 8
  dec rcx
  jmp 2b
5:
  mov eax, r12d
  call r11

  add rsp, r14
  pop r15
  pop r14
  pop r13
  pop r12
  pop rdi
  pop rsi
  pop rbx
  ret
