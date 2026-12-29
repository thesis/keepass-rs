//! Clearing the registers a call leaves data in.
//!
//! Each function here is naked: only the instructions below, with nothing
//! before or after. A compiler may save a register at the start of a
//! function and put it back at the end, after the clearing.

/// Whether [`clear`] knows this processor's registers. No locked stack is
/// made where it does not.
pub(crate) const CAN_CLEAR: bool = cfg!(any(target_arch = "x86_64", target_arch = "aarch64"));

/// Zeros every register that a called function may leave changed.
///
/// Ciphers and copies leave pieces of a key stream in the vector registers.
/// Whatever saves those next, such as a signal or the dynamic linker, would
/// write them to ordinary memory. The registers a function has to restore
/// hold the caller's values again by now.
///
/// Inlined, so that it too saves nothing at its start.
#[inline(always)]
pub(crate) fn clear() {
    #[cfg(all(target_arch = "x86_64", not(miri)))]
    {
        let clear = if std::arch::is_x86_feature_detected!("avx512f") {
            x86_64::with_avx512
        } else if std::arch::is_x86_feature_detected!("avx") {
            x86_64::with_avx
        } else {
            x86_64::with_sse
        };
        // SAFETY: the processor has the registers this one zeros.
        unsafe { clear() };
    }
    #[cfg(all(target_arch = "aarch64", not(miri)))]
    aarch64::clear();
}

/// Under the `sysv64` rules a function may change every vector register, on
/// Windows too.
#[cfg(all(target_arch = "x86_64", not(miri)))]
mod x86_64 {
    use std::arch::naked_asm;

    macro_rules! zero_general_and_return {
        ($($vector:literal,)*) => {
            naked_asm!(
                $($vector,)*
                "xor eax, eax", "xor ecx, ecx", "xor edx, edx", "xor esi, esi", "xor edi, edi",
                "xor r8d, r8d", "xor r9d, r9d", "xor r10d, r10d", "xor r11d, r11d",
                "ret",
            )
        };
    }

    /// # Safety
    ///
    /// The processor must have AVX-512F.
    #[unsafe(naked)]
    pub(super) unsafe extern "sysv64" fn with_avx512() {
        zero_general_and_return!(
            // Not reached by `vzeroall`: 16 more registers, and the masks.
            "vpxord zmm16, zmm16, zmm16",
            "vpxord zmm17, zmm17, zmm17",
            "vpxord zmm18, zmm18, zmm18",
            "vpxord zmm19, zmm19, zmm19",
            "vpxord zmm20, zmm20, zmm20",
            "vpxord zmm21, zmm21, zmm21",
            "vpxord zmm22, zmm22, zmm22",
            "vpxord zmm23, zmm23, zmm23",
            "vpxord zmm24, zmm24, zmm24",
            "vpxord zmm25, zmm25, zmm25",
            "vpxord zmm26, zmm26, zmm26",
            "vpxord zmm27, zmm27, zmm27",
            "vpxord zmm28, zmm28, zmm28",
            "vpxord zmm29, zmm29, zmm29",
            "vpxord zmm30, zmm30, zmm30",
            "vpxord zmm31, zmm31, zmm31",
            "kxorw k0, k0, k0",
            "kxorw k1, k1, k1",
            "kxorw k2, k2, k2",
            "kxorw k3, k3, k3",
            "kxorw k4, k4, k4",
            "kxorw k5, k5, k5",
            "kxorw k6, k6, k6",
            "kxorw k7, k7, k7",
            "vzeroall",
        )
    }

    /// # Safety
    ///
    /// The processor must have AVX.
    #[unsafe(naked)]
    pub(super) unsafe extern "sysv64" fn with_avx() {
        zero_general_and_return!("vzeroall",)
    }

    /// # Safety
    ///
    /// None. It has the type of the others.
    #[unsafe(naked)]
    pub(super) unsafe extern "sysv64" fn with_sse() {
        zero_general_and_return!(
            "pxor xmm0, xmm0",
            "pxor xmm1, xmm1",
            "pxor xmm2, xmm2",
            "pxor xmm3, xmm3",
            "pxor xmm4, xmm4",
            "pxor xmm5, xmm5",
            "pxor xmm6, xmm6",
            "pxor xmm7, xmm7",
            "pxor xmm8, xmm8",
            "pxor xmm9, xmm9",
            "pxor xmm10, xmm10",
            "pxor xmm11, xmm11",
            "pxor xmm12, xmm12",
            "pxor xmm13, xmm13",
            "pxor xmm14, xmm14",
            "pxor xmm15, xmm15",
        )
    }
}

#[cfg(all(target_arch = "aarch64", not(miri)))]
mod aarch64 {
    use std::arch::naked_asm;

    /// The caller expects the low halves of v8 to v15 back, so those go to
    /// the stack, which is a locked one, for a moment. Writing a `v`
    /// register also zeros the rest of the longer SVE register it is part
    /// of. x18 belongs to the system.
    #[unsafe(naked)]
    pub(super) extern "C" fn clear() {
        naked_asm!(
            "stp d8, d9, [sp, #-64]!",
            "stp d10, d11, [sp, #16]",
            "stp d12, d13, [sp, #32]",
            "stp d14, d15, [sp, #48]",
            "movi v0.2d, #0",
            "movi v1.2d, #0",
            "movi v2.2d, #0",
            "movi v3.2d, #0",
            "movi v4.2d, #0",
            "movi v5.2d, #0",
            "movi v6.2d, #0",
            "movi v7.2d, #0",
            "movi v8.2d, #0",
            "movi v9.2d, #0",
            "movi v10.2d, #0",
            "movi v11.2d, #0",
            "movi v12.2d, #0",
            "movi v13.2d, #0",
            "movi v14.2d, #0",
            "movi v15.2d, #0",
            "movi v16.2d, #0",
            "movi v17.2d, #0",
            "movi v18.2d, #0",
            "movi v19.2d, #0",
            "movi v20.2d, #0",
            "movi v21.2d, #0",
            "movi v22.2d, #0",
            "movi v23.2d, #0",
            "movi v24.2d, #0",
            "movi v25.2d, #0",
            "movi v26.2d, #0",
            "movi v27.2d, #0",
            "movi v28.2d, #0",
            "movi v29.2d, #0",
            "movi v30.2d, #0",
            "movi v31.2d, #0",
            "ldp d10, d11, [sp, #16]",
            "ldp d12, d13, [sp, #32]",
            "ldp d14, d15, [sp, #48]",
            "ldp d8, d9, [sp], #64",
            "mov x0, xzr",
            "mov x1, xzr",
            "mov x2, xzr",
            "mov x3, xzr",
            "mov x4, xzr",
            "mov x5, xzr",
            "mov x6, xzr",
            "mov x7, xzr",
            "mov x8, xzr",
            "mov x9, xzr",
            "mov x10, xzr",
            "mov x11, xzr",
            "mov x12, xzr",
            "mov x13, xzr",
            "mov x14, xzr",
            "mov x15, xzr",
            "mov x16, xzr",
            "mov x17, xzr",
            "ret",
        )
    }
}

#[cfg(all(test, not(miri), any(target_arch = "x86_64", target_arch = "aarch64")))]
#[allow(clippy::arithmetic_side_effects, clippy::unwrap_used)]
mod tests {
    use crate::stack::{tests::LEAVE_REGISTERS, LockedStack};
    use std::cell::{Cell, RefCell};

    /// The vector registers, 64 bytes for each, then the general ones.
    #[repr(C, align(64))]
    struct Registers {
        vector: [[u8; 64]; 32],
        general: [[u8; 8]; 18],
    }

    impl Registers {
        fn empty() -> Self {
            Self {
                vector: [[0; 64]; 32],
                general: [[0; 8]; 18],
            }
        }
    }

    const PATTERN: u8 = 0xd7;
    /// What work on a locked stack leaves in the registers. It differs from
    /// the other, so that a register the caller gets back is no finding.
    ///
    /// There are two, for one call each. An address in a register can have
    /// the byte of one of them by chance. Only what the work left has both,
    /// in the same place.
    const INSIDE: [u8; 2] = [0xb9, 0x46];

    /// How many bytes of the pattern are in the registers after `between`,
    /// which starts with it in all of them. Leaves out those that a function
    /// has to restore: they have the pattern again, as they should.
    fn left_after(between: Between) -> usize {
        let mut after = Registers::empty();
        // SAFETY: `between` runs on this processor.
        unsafe { fill_call_store(&[PATTERN; 64], between, &mut after) };
        let count = |bytes: &[u8]| bytes.iter().filter(|b| **b == PATTERN).count();
        let vector = after.vector.iter().enumerate().map(|(i, register)| {
            let restored = if cfg!(target_arch = "aarch64") && (8..16).contains(&i) {
                8
            } else if cfg!(windows) && (6..16).contains(&i) {
                16
            } else {
                0
            };
            count(register.split_at(restored).1)
        });
        // The fourth and fifth are rsi and rdi.
        let general = after.general.iter().enumerate().map(|(i, register)| {
            let restored = cfg!(windows) && (3..5).contains(&i);
            count(if restored { &[] } else { register })
        });
        vector.sum::<usize>() + general.sum::<usize>()
    }

    #[cfg(target_arch = "x86_64")]
    type Between = unsafe extern "sysv64" fn();
    #[cfg(target_arch = "aarch64")]
    type Between = unsafe extern "C" fn();

    #[cfg(target_arch = "x86_64")]
    #[unsafe(naked)]
    unsafe extern "sysv64" fn nothing() {
        std::arch::naked_asm!("ret")
    }
    #[cfg(target_arch = "aarch64")]
    #[unsafe(naked)]
    unsafe extern "C" fn nothing() {
        std::arch::naked_asm!("ret")
    }

    /// Puts the pattern in every register, calls `between`, and stores them.
    ///
    /// # Safety
    ///
    /// The processor must have the registers that `between` zeros.
    #[cfg(target_arch = "x86_64")]
    unsafe fn fill_call_store(pattern: &[u8; 64], between: Between, after: &mut Registers) {
        macro_rules! run {
            ($kind:literal, $($i:literal)*) => {
                // SAFETY: r12 and r13 are put back, and all else that
                // changes is declared. Two pushes keep the stack aligned.
                // `after` has 64 bytes for each vector register, then 8 for
                // each general one.
                unsafe {
                    std::arch::asm!(
                        "push r12", "push r13", "mov r12, rsi", "mov r13, rdx",
                        $(concat!("vmovups ", $kind, $i, ", [rdi]"),)*
                        "mov rax, [rdi]", "mov rcx, rax", "mov rdx, rax", "mov rsi, rax", "mov rdi, rax",
                        "mov r8, rax", "mov r9, rax", "mov r10, rax", "mov r11, rax",
                        "call r13",
                        "mov [r12 + 2048], rax", "mov [r12 + 2056], rcx", "mov [r12 + 2064], rdx",
                        "mov [r12 + 2072], rsi", "mov [r12 + 2080], rdi", "mov [r12 + 2088], r8",
                        "mov [r12 + 2096], r9", "mov [r12 + 2104], r10", "mov [r12 + 2112], r11",
                        $(concat!("vmovups [r12 + 64 * ", $i, "], ", $kind, $i),)*
                        "pop r13", "pop r12",
                        in("rdi") pattern.as_ptr(),
                        in("rsi") std::ptr::from_mut(after),
                        in("rdx") between,
                        clobber_abi("sysv64"),
                    )
                }
            };
        }
        if std::arch::is_x86_feature_detected!("avx512f") {
            run!("zmm", 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31);
        } else {
            assert!(std::arch::is_x86_feature_detected!("avx"), "this test needs AVX");
            run!("ymm", 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15);
        }
    }

    /// As above.
    ///
    /// # Safety
    ///
    /// The processor must have the registers that `between` zeros.
    #[cfg(target_arch = "aarch64")]
    unsafe fn fill_call_store(pattern: &[u8; 64], between: Between, after: &mut Registers) {
        macro_rules! run {
            ($($v:literal)*; $($x:literal)*) => {
                // SAFETY: as above, with x19 and x20 put back.
                unsafe {
                    std::arch::asm!(
                        "stp x19, x20, [sp, #-16]!", "mov x19, x1", "mov x20, x2",
                        $(concat!("ldr q", $v, ", [x0]"),)*
                        "ldr x17, [x0]",
                        $(concat!("mov x", $x, ", x17"),)*
                        "blr x20",
                        $(concat!("str x", $x, ", [x19, #(2048 + 8 * ", $x, ")]"),)*
                        "str x17, [x19, #(2048 + 8 * 17)]",
                        $(concat!("str q", $v, ", [x19, #(64 * ", $v, ")]"),)*
                        "ldp x19, x20, [sp], #16",
                        in("x0") pattern.as_ptr(),
                        in("x1") std::ptr::from_mut(after),
                        in("x2") between,
                        clobber_abi("C"),
                    )
                }
            };
        }
        run!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31;
            0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16);
    }

    #[test]
    fn no_register_keeps_what_it_had() {
        #[cfg(target_arch = "x86_64")]
        let avx512 = std::arch::is_x86_feature_detected!("avx512f");
        let before = left_after(nothing);
        println!("{before} bytes of the pattern stay when nothing clears them");
        assert!(before > 400, "the test sees too little: {before}");
        #[cfg(target_arch = "x86_64")]
        {
            // Without AVX it knows of no register that is longer than 16
            // bytes, so that one only runs.
            left_after(super::x86_64::with_sse);
            assert_eq!(
                left_after(super::x86_64::with_avx),
                if avx512 { 16 * 64 } else { 0 }
            );
            if avx512 {
                assert_eq!(left_after(super::x86_64::with_avx512), 0);
            }
            println!("AVX-512: {avx512}");
        }
        #[cfg(target_arch = "aarch64")]
        assert_eq!(left_after(super::aarch64::clear), 0);
    }
    /// A whole call on a locked stack, as every operation makes, which ends
    /// its work with the pattern in the registers.
    fn call_on_locked_stack() {
        let mut inside = Registers::empty();
        let work = || {
            // SAFETY: `nothing` needs no register.
            unsafe { fill_call_store(&[LEFT_INSIDE.get(); 64], nothing, &mut inside) };
            Ok(())
        };
        STACK.with_borrow_mut(|stack| stack.run(work).unwrap());
    }

    #[cfg(target_arch = "x86_64")]
    unsafe extern "sysv64" fn a_call() {
        call_on_locked_stack();
    }
    #[cfg(target_arch = "aarch64")]
    unsafe extern "C" fn a_call() {
        call_on_locked_stack();
    }

    thread_local! {
        static LEFT_INSIDE: Cell<u8> = const { Cell::new(0) };
        static STACK: RefCell<LockedStack> = RefCell::new(LockedStack::new().unwrap());
    }

    /// This fails if a call on a locked stack leaves out the clearing, which
    /// the test above does not notice.
    #[test]
    fn a_call_on_a_locked_stack_clears_the_registers() {
        let left_by_a_call = || {
            let [first, second] = INSIDE.map(|inside| {
                LEFT_INSIDE.set(inside);
                let mut after = Registers::empty();
                // SAFETY: `a_call` needs no register.
                unsafe { fill_call_store(&[PATTERN; 64], a_call, &mut after) };
                let general = after.general.as_flattened();
                [after.vector.as_flattened(), general].concat()
            });
            let both = first.into_iter().zip(second);
            both.filter(|(a, b)| [*a, *b] == INSIDE).count()
        };
        LEAVE_REGISTERS.set(true);
        let without = left_by_a_call();
        LEAVE_REGISTERS.set(false);
        let with = left_by_a_call();
        println!("after a call: {without} bytes of the pattern without clearing, {with} with it");
        assert!(without >= 16, "the test sees too little: {without}");
        assert_eq!(with, 0);
    }
}
