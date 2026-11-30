//! riscv32 and riscv64: `ecall`, number in `a7`, arguments in `a0`..`a5`.

use core::arch::asm;

macro_rules! define {
    ($name:ident $(, $arg:ident in $reg:tt)*) => {
        /// # Safety
        ///
        /// The system call and its arguments must be valid: see `syscall!`.
        #[inline]
        pub(crate) unsafe fn $name(nr: usize $(, $arg: usize)*) -> usize {
            let ret;
            // SAFETY: the caller upholds the system call's own contract.
            unsafe {
                asm!(
                    "ecall",
                    in("a7") nr,
                    $(in($reg) $arg,)*
                    lateout("a0") ret,
                    options(nostack, preserves_flags),
                );
            }
            ret
        }
    };
}

define!(syscall0);
define!(syscall1, a in "a0");
define!(syscall2, a in "a0", b in "a1");
define!(syscall3, a in "a0", b in "a1", c in "a2");
define!(syscall4, a in "a0", b in "a1", c in "a2", d in "a3");
define!(syscall5, a in "a0", b in "a1", c in "a2", d in "a3", e in "a4");
define!(syscall6, a in "a0", b in "a1", c in "a2", d in "a3", e in "a4", f in "a5");
