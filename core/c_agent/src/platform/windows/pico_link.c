/*
 * PICO link shim.
 *
 * Crystal Palace binds the raw frame-transition blob to an undefined COFF
 * function symbol. The common spoofer source calls a generic thunk, and the
 * thunk tail-jumps through a function-typed symbol that linkfunc binds to the
 * raw blob.
 */
__asm__(".text\n"
        ".def c2_frame_dispatch\n"
        ".globl c2_frame_dispatch\n"
        ".scl 2\n"
        ".type 32\n"
        ".endef\n"
        "c2_frame_dispatch:\n"
        "  jmp call_frame_entry\n"
        ".def call_frame_entry\n"
        ".scl 2\n"
        ".type 32\n"
        ".endef\n");
