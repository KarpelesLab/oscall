//! The register sets whose length the processor decides: `xsave`'s on x86
//! (`NT_X86_XSTATE`, with the tiles of AMX), the scalable vectors of
//! aarch64 (`NT_ARM_SVE`, `NT_ARM_SSVE`) and the array of SME
//! (`NT_ARM_ZA`, with `ZT0` of SME2 beside it, `NT_ARM_ZT`), and the
//! vectors of RISC-V (`NT_RISCV_VECTOR`).
//!
//! Each is read into a buffer the caller provides, which a view checks and
//! names the parts of, wherever the processor put them; the view changes
//! them in place, and is written back as it is. The parsers are plain
//! arithmetic on bytes, compiled for the unit tests on every architecture
//! and public on their own.

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
pub use x86::*;
#[cfg(any(test, target_arch = "x86_64", target_arch = "x86"))]
#[cfg_attr(
    not(any(target_arch = "x86_64", target_arch = "x86")),
    allow(dead_code)
)]
mod x86 {
    use crate::{ErrorKind, Result};

    /// Where the header of `xsave` is, after the 512 bytes of `fxsave`.
    const HEADER: usize = 512;
    /// Where the first part past the header is.
    const EXTENDED: usize = HEADER + 64;
    /// Where the kernel writes `XCR0` in the bytes `fxsave` leaves to
    /// software (`USER_XSTATE_XCR0_WORD` of `sw_usable_bytes`).
    const XCR0: usize = 464;
    /// The parts of the state this view names: 0 (x87) to 18 (the tiles
    /// of AMX).
    const PARTS: usize = 19;
    /// The size of a tile of AMX in the part [`xfeature::XTILE_DATA`]: 16
    /// rows of 64 bytes, the most palette 1 has.
    pub const TILE_SIZE: usize = 1024;

    /// The parts of the state of `xsave`, by their number: the bits of
    /// `XSTATE_BV` and of `XCR0`.
    pub mod xfeature {
        /// The x87 unit, in the area of `fxsave`.
        pub const X87: u32 = 0;
        /// The `xmm` registers and `mxcsr`, in the area of `fxsave`.
        pub const SSE: u32 = 1;
        /// The upper halves of the `ymm` registers (AVX).
        pub const AVX: u32 = 2;
        /// The bounds registers of MPX.
        pub const BNDREGS: u32 = 3;
        /// The configuration of MPX.
        pub const BNDCSR: u32 = 4;
        /// The mask registers `k0` to `k7` (AVX-512).
        pub const OPMASK: u32 = 5;
        /// The upper 256 bits of `zmm0` to `zmm15` (AVX-512).
        pub const ZMM_HI256: u32 = 6;
        /// `zmm16` to `zmm31`, whole (AVX-512).
        pub const HI16_ZMM: u32 = 7;
        /// The protection keys register of the thread.
        pub const PKRU: u32 = 9;
        /// The configuration of the tiles of AMX (64 bytes,
        /// `ldtilecfg`'s).
        pub const XTILE_CFG: u32 = 17;
        /// The tiles of AMX, `tmm0` to `tmm7` (8 KiB).
        pub const XTILE_DATA: u32 = 18;
    }

    /// How the tiles of AMX are shaped: the 64 bytes `ldtilecfg` loads
    /// and `sttilecfg` stores, the part [`xfeature::XTILE_CFG`] of
    /// `xsave`'s state. Palette 0 is the initial state, with no tile
    /// usable; palette 1 has 8 tiles of up to 16 rows of 64 bytes, of
    /// which the first 8 of `colsb` and `rows` say the size.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct TileConfig {
        /// The palette, at byte 0.
        pub palette: u8,
        /// The row at which an instruction that was interrupted starts
        /// again, at byte 1.
        pub start_row: u8,
        /// The bytes of a row of each tile, at byte 16.
        pub colsb: [u16; 16],
        /// The rows of each tile, at byte 48.
        pub rows: [u8; 16],
    }

    impl TileConfig {
        /// The configuration in the 64 bytes of the part. Bytes 2 to 15
        /// are reserved (zero).
        pub fn from_bytes(bytes: &[u8; 64]) -> Self {
            Self {
                palette: bytes[0],
                start_row: bytes[1],
                colsb: core::array::from_fn(|i| {
                    u16::from_le_bytes([bytes[16 + 2 * i], bytes[17 + 2 * i]])
                }),
                rows: core::array::from_fn(|i| bytes[48 + i]),
            }
        }

        /// The 64 bytes of the part, with the reserved ones zero.
        pub fn to_bytes(self) -> [u8; 64] {
            let mut bytes = [0; 64];
            bytes[0] = self.palette;
            bytes[1] = self.start_row;
            for (i, colsb) in self.colsb.iter().enumerate() {
                bytes[16 + 2 * i..18 + 2 * i].copy_from_slice(&colsb.to_le_bytes());
            }
            bytes[48..].copy_from_slice(&self.rows);
            bytes
        }
    }

    /// The state `xsave` stores of a thread, as the kernel gives a tracer
    /// in the register set [`REGSET_X86_XSTATE`](super::super::REGSET_X86_XSTATE)
    /// (`NT_X86_XSTATE`): in a buffer the caller provides, which this
    /// names the parts of. [`xstate`] reads it, [`set_xstate`] writes it
    /// back.
    ///
    /// The kernel writes the standard form, not the compacted one: the
    /// area of `fxsave` (512 bytes: the x87 unit, `mxcsr`, the `xmm`
    /// registers), the header of 64 bytes, whose first 64 bits say which
    /// parts hold a state of their own (`XSTATE_BV`; a part that does
    /// not is written as its initial state, zeroes), and the parts that
    /// follow, each where leaf 0xD of `cpuid` says on this processor. The
    /// upper halves of the `ymm` registers are at 576 on every processor
    /// that has them. In the bytes `fxsave` leaves to software, the
    /// kernel says which parts it enabled (`XCR0`, at 464: not the
    /// `struct _fpx_sw_bytes` of a signal frame).
    ///
    /// A register of a part the processor does not have, or the kernel did
    /// not enable, is `None`. Writing a register marks its part as
    /// holding a state, in `XSTATE_BV`, for the kernel to take it.
    pub struct XState<'a> {
        data: &'a mut [u8],
        /// The parts the kernel enabled.
        enabled: u64,
        /// The offset and the size of each part, 0 for what is not there.
        parts: [(u32, u32); PARTS],
    }

    fn get<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
        data.get(at..at.checked_add(N)?)?.try_into().ok()
    }

    impl<'a> XState<'a> {
        /// A view of the state in `data`, the bytes [`get_regset`] read of
        /// the set (the whole of what it said it wrote, and no more).
        /// Where each part is comes from `cpuid`, of the processor this
        /// runs on, which is the tracee's.
        ///
        /// Fails with [`Other`](ErrorKind::Other) for fewer bytes than the
        /// area of `fxsave` and the header.
        ///
        /// [`get_regset`]: super::super::get_regset
        pub fn new(data: &'a mut [u8]) -> Result<Self> {
            let mut parts = [(0, 0); PARTS];
            for (index, part) in parts.iter_mut().enumerate().skip(2) {
                *part = cpuid_part(index as u32);
            }
            Self::with_parts(data, parts)
        }

        pub(super) fn with_parts(
            data: &'a mut [u8],
            mut parts: [(u32, u32); PARTS],
        ) -> Result<Self> {
            if data.len() < EXTENDED {
                return Err(ErrorKind::Other.into());
            }
            parts[0] = (0, 160);
            parts[1] = (160, 256);
            let enabled = u64::from_ne_bytes(get(data, XCR0).ok_or(ErrorKind::Other)?);
            Ok(Self {
                data,
                enabled,
                parts,
            })
        }

        /// Whether every part this names that the kernel enabled is in the
        /// buffer.
        pub(super) fn whole(&self) -> bool {
            (0..PARTS as u32).all(|index| {
                let (offset, size) = self.parts[index as usize];
                self.enabled & 1 << index == 0
                    || size == 0
                    || (offset as usize + size as usize) <= self.data.len()
            })
        }

        /// The bytes of the whole state, as they are to be written back.
        pub fn as_bytes(&self) -> &[u8] {
            self.data
        }

        /// The parts the kernel enabled for programs, one bit each:
        /// `XCR0`, as the kernel writes it at 464.
        pub fn enabled(&self) -> u64 {
            self.enabled
        }

        /// The parts that hold a state of their own (`XSTATE_BV`); the
        /// others are in their initial state.
        pub fn in_use(&self) -> u64 {
            u64::from_ne_bytes(get(self.data, HEADER).unwrap_or_default())
        }

        /// Where the part `index` ([`xfeature`]) is, if the kernel
        /// enabled it and the buffer holds it.
        fn place(&self, index: u32) -> Option<(usize, usize)> {
            let (offset, size) = *self.parts.get(index as usize)?;
            if size == 0 || self.enabled & 1 << index == 0 {
                return None;
            }
            let (offset, size) = (offset as usize, size as usize);
            (offset.checked_add(size)? <= self.data.len()).then_some((offset, size))
        }

        /// The bytes of the part `index` ([`xfeature`]): `None` for a part
        /// the kernel did not enable, or that this does not name (past
        /// [`xfeature::XTILE_DATA`]).
        pub fn part(&self, index: u32) -> Option<&[u8]> {
            let (offset, size) = self.place(index)?;
            Some(&self.data[offset..offset + size])
        }

        /// `bytes` at `at` of the part `index`, for writing, with the part
        /// marked as holding a state of its own.
        fn write(&mut self, index: u32, at: usize, bytes: &[u8]) -> Option<()> {
            let (offset, size) = self.place(index)?;
            if at.checked_add(bytes.len())? > size {
                return None;
            }
            let start = offset + at;
            self.data[start..start + bytes.len()].copy_from_slice(bytes);
            let in_use = self.in_use() | 1 << index;
            self.data[HEADER..HEADER + 8].copy_from_slice(&in_use.to_ne_bytes());
            Some(())
        }

        fn read<const N: usize>(&self, index: u32, at: usize) -> Option<[u8; N]> {
            get(self.part(index)?, at)
        }

        /// `xmm<n>`, of 16 (8 for a 32-bit program, which leaves the
        /// others zero).
        pub fn xmm(&self, n: usize) -> Option<[u8; 16]> {
            if n >= 16 {
                return None;
            }
            self.read(xfeature::SSE, 16 * n)
        }

        /// The upper half of `ymm<n>`, of 16: `None` without AVX.
        pub fn ymm_upper(&self, n: usize) -> Option<[u8; 16]> {
            if n >= 16 {
                return None;
            }
            self.read(xfeature::AVX, 16 * n)
        }

        /// `ymm<n>`, of 16, whole: its `xmm` half and the upper half.
        /// `None` without AVX.
        pub fn ymm(&self, n: usize) -> Option<[u8; 32]> {
            let mut ymm = [0; 32];
            ymm[..16].copy_from_slice(&self.xmm(n)?);
            ymm[16..].copy_from_slice(&self.ymm_upper(n)?);
            Some(ymm)
        }

        /// Writes `ymm<n>` whole. `None` (and nothing written) without
        /// AVX or past 15.
        pub fn set_ymm(&mut self, n: usize, value: &[u8; 32]) -> Option<()> {
            if n >= 16 || self.place(xfeature::AVX).is_none() {
                return None;
            }
            self.write(xfeature::SSE, 16 * n, &value[..16])?;
            self.write(xfeature::AVX, 16 * n, &value[16..])
        }

        /// The mask register `k<n>`, of 8: `None` without AVX-512.
        pub fn opmask(&self, n: usize) -> Option<u64> {
            if n >= 8 {
                return None;
            }
            self.read(xfeature::OPMASK, 8 * n).map(u64::from_ne_bytes)
        }

        /// Writes `k<n>`. `None` (and nothing written) without AVX-512.
        pub fn set_opmask(&mut self, n: usize, value: u64) -> Option<()> {
            if n >= 8 {
                return None;
            }
            self.write(xfeature::OPMASK, 8 * n, &value.to_ne_bytes())
        }

        /// `zmm<n>`, of 32, whole: `None` without AVX-512. The first 16
        /// are their `ymm` register and an upper part; the others are a
        /// part of their own.
        pub fn zmm(&self, n: usize) -> Option<[u8; 64]> {
            let mut zmm = [0; 64];
            match n {
                0..16 => {
                    zmm[..32].copy_from_slice(&self.ymm(n)?);
                    let upper: [u8; 32] = self.read(xfeature::ZMM_HI256, 32 * n)?;
                    zmm[32..].copy_from_slice(&upper);
                }
                16..32 => zmm = self.read(xfeature::HI16_ZMM, 64 * (n - 16))?,
                _ => return None,
            }
            Some(zmm)
        }

        /// Writes `zmm<n>` whole. `None` (and nothing written) without
        /// AVX-512 or past 31.
        pub fn set_zmm(&mut self, n: usize, value: &[u8; 64]) -> Option<()> {
            match n {
                0..16 => {
                    self.place(xfeature::ZMM_HI256)?;
                    self.set_ymm(n, value[..32].try_into().ok()?)?;
                    self.write(xfeature::ZMM_HI256, 32 * n, &value[32..])
                }
                16..32 => self.write(xfeature::HI16_ZMM, 64 * (n - 16), value),
                _ => None,
            }
        }

        /// The protection keys register of the thread, `PKRU`: `None` on
        /// a processor or a kernel without protection keys.
        pub fn pkru(&self) -> Option<u32> {
            self.read(xfeature::PKRU, 0).map(u32::from_ne_bytes)
        }

        /// How the tiles of AMX are shaped: `None` on a processor or a
        /// kernel without AMX.
        pub fn tile_config(&self) -> Option<TileConfig> {
            self.read(xfeature::XTILE_CFG, 0)
                .map(|bytes| TileConfig::from_bytes(&bytes))
        }

        /// Writes the configuration of the tiles. `None` (and nothing
        /// written) without AMX.
        pub fn set_tile_config(&mut self, config: &TileConfig) -> Option<()> {
            self.write(xfeature::XTILE_CFG, 0, &config.to_bytes())
        }

        /// The tile `tmm<n>`, of 8, as `xsave` stores it: 16 rows of 64
        /// bytes, of which the configuration says how much is used.
        /// `None` without AMX. A thread that has not asked for the tiles
        /// (`arch_prctl(ARCH_REQ_XCOMP_PERM)`) has them as zeroes.
        pub fn tile(&self, n: usize) -> Option<&[u8; TILE_SIZE]> {
            if n >= 8 {
                return None;
            }
            self.part(xfeature::XTILE_DATA)?
                .get(TILE_SIZE * n..TILE_SIZE * (n + 1))?
                .try_into()
                .ok()
        }

        /// Writes `tmm<n>`. `None` (and nothing written) without AMX or
        /// past 7. The kernel refuses the state
        /// ([`InvalidInput`](ErrorKind::InvalidInput)) for a thread that
        /// has not asked for the tiles.
        pub fn set_tile(&mut self, n: usize, value: &[u8; TILE_SIZE]) -> Option<()> {
            if n >= 8 {
                return None;
            }
            self.write(xfeature::XTILE_DATA, TILE_SIZE * n, value)
        }
    }

    impl core::fmt::Debug for XState<'_> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("XState")
                .field("len", &self.data.len())
                .field("enabled", &format_args!("{:#x}", self.enabled))
                .field("in_use", &format_args!("{:#x}", self.in_use()))
                .finish_non_exhaustive()
        }
    }

    /// Where the part `index` of the standard form of `xsave` is, and its
    /// size: leaf 0xD of `cpuid`, sub-leaf `index`, `ebx` and `eax`.
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    fn cpuid_part(index: u32) -> (u32, u32) {
        #[cfg(target_arch = "x86")]
        use core::arch::x86::__cpuid_count;
        #[cfg(target_arch = "x86_64")]
        use core::arch::x86_64::__cpuid_count;
        // Leaf 0xD exists where the processor has `xsave`, which the
        // kernel needs to give the set at all; leaf 0 says how many leaves
        // there are.
        // SAFETY: `cpuid` is on every processor these targets run on.
        #[allow(unused_unsafe)]
        let max = unsafe { __cpuid_count(0, 0) }.eax;
        if max < 0xd {
            return (0, 0);
        }
        // SAFETY: as above.
        #[allow(unused_unsafe)]
        let leaf = unsafe { __cpuid_count(0xd, index) };
        (leaf.ebx, leaf.eax)
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
    fn cpuid_part(_index: u32) -> (u32, u32) {
        (0, 0)
    }

    /// Reads the state `xsave` stores of the stopped tracee `pid` into
    /// `buf`, and returns a view of it: `ptrace(PTRACE_GETREGSET)` with
    /// `NT_X86_XSTATE`. `buf` holds the whole state with 4096 bytes on
    /// most processors (2696 with AVX-512), and with 12 KiB with AMX
    /// (11008 on Intel's, of which the tiles take 8 KiB); more is cut,
    /// and refused here ([`Other`](ErrorKind::Other)) if a part this
    /// names and the kernel enabled does not fit.
    ///
    /// # Errors
    ///
    /// [`InvalidInput`](ErrorKind::InvalidInput) for a processor without
    /// `xsave`.
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    pub fn xstate(pid: u32, buf: &mut [u8]) -> Result<XState<'_>> {
        let len =
            crate::sys::process::ptrace::get_regset(pid, super::super::REGSET_X86_XSTATE, buf)?;
        let state = XState::new(&mut buf[..len])?;
        if !state.whole() {
            return Err(ErrorKind::Other.into());
        }
        Ok(state)
    }

    /// Writes the state of the view back to the stopped tracee `pid`:
    /// `ptrace(PTRACE_SETREGSET)` with `NT_X86_XSTATE`. The kernel takes
    /// the parts `XSTATE_BV` marks and resets the others; it refuses
    /// ([`InvalidInput`](ErrorKind::InvalidInput)) a header with bits it
    /// does not know, and an `mxcsr` with reserved bits.
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    pub fn set_xstate(pid: u32, state: &XState<'_>) -> Result<()> {
        crate::sys::process::ptrace::set_regset(pid, super::super::REGSET_X86_XSTATE, state.data)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The parts of a processor with AVX-512, protection keys and AMX,
        /// as leaf 0xD says on Intel's (Sapphire Rapids): the parts of the
        /// kernel alone (8, 10 to 16) have no place in the standard form.
        const PARTS: [(u32, u32); super::PARTS] = [
            (0, 0),
            (0, 0),
            (576, 256),
            (960, 64),
            (1024, 64),
            (1088, 64),
            (1152, 512),
            (1664, 1024),
            (0, 0),
            (2688, 8),
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
            (0, 0),
            (2752, 64),
            (2816, 8192),
        ];

        #[test]
        fn xstate() {
            let mut buf = [0u8; 2696];
            let avx512 = 0b10_1110_0111u64;
            buf[XCR0..XCR0 + 8].copy_from_slice(&avx512.to_ne_bytes());
            buf[160 + 16 * 3] = 0x33;
            buf[576 + 16 * 3] = 0x34;
            buf[1088 + 8 * 2] = 0x22;
            buf[1664 + 64 * 4] = 0x44;
            buf[2688] = 0x55;
            let mut state = XState::with_parts(&mut buf, PARTS).unwrap();
            assert!(state.whole());
            assert_eq!(state.enabled(), avx512);
            assert_eq!(state.in_use(), 0);
            assert_eq!(state.xmm(3).unwrap()[0], 0x33);
            let ymm = state.ymm(3).unwrap();
            assert_eq!((ymm[0], ymm[16]), (0x33, 0x34));
            assert_eq!(state.opmask(2), Some(0x22));
            assert_eq!(state.zmm(20).unwrap()[0], 0x44);
            assert_eq!(state.zmm(3).unwrap()[..32], ymm);
            assert_eq!(state.pkru(), Some(0x55));
            assert_eq!(state.part(xfeature::BNDREGS), None);
            assert_eq!(
                (state.ymm(16), state.zmm(32), state.opmask(8)),
                (None, None, None)
            );

            let mut zmm = [0u8; 64];
            zmm[0] = 1;
            zmm[16] = 2;
            zmm[32] = 3;
            state.set_zmm(5, &zmm).unwrap();
            assert_eq!(state.zmm(5), Some(zmm));
            assert_eq!(state.in_use(), 0b100_0110);
            state.set_zmm(31, &zmm).unwrap();
            assert_eq!(state.as_bytes()[1664 + 64 * 15 + 32], 3);
            state.set_opmask(7, u64::MAX).unwrap();
            assert_eq!(state.in_use(), 0b1110_0110);

            // Without AVX-512, only AVX.
            buf[XCR0..XCR0 + 8].copy_from_slice(&0b111u64.to_ne_bytes());
            let mut state = XState::with_parts(&mut buf, PARTS).unwrap();
            assert!(state.ymm(3).is_some());
            assert_eq!(
                (state.zmm(3), state.opmask(0), state.pkru()),
                (None, None, None)
            );
            assert_eq!(state.set_zmm(3, &zmm), None);
            // A buffer cut short has fewer parts.
            let mut short = [0u8; 600];
            short[XCR0] = 0b111;
            let state = XState::with_parts(&mut short, PARTS).unwrap();
            assert_eq!(state.ymm(0), None);
            assert!(!state.whole());
            assert!(XState::with_parts(&mut [0u8; 575], PARTS).is_err());
        }

        #[test]
        fn amx() {
            let mut buf = [0u8; 11008];
            let amx = 0x6_02e7u64;
            buf[XCR0..XCR0 + 8].copy_from_slice(&amx.to_ne_bytes());
            // Palette 1, 8 tiles of 16 rows of 64 bytes: the bytes of a
            // row at 16, the rows at 48.
            buf[2752] = 1;
            buf[2752 + 16] = 64;
            buf[2752 + 16 + 2 * 7] = 64;
            buf[2752 + 48] = 16;
            buf[2752 + 48 + 7] = 16;
            buf[2816 + 1024 * 7 + 1023] = 0x77;
            let mut state = XState::with_parts(&mut buf, PARTS).unwrap();
            assert!(state.whole());
            let config = state.tile_config().unwrap();
            assert_eq!((config.palette, config.start_row), (1, 0));
            assert_eq!(
                (config.colsb[0], config.colsb[7], config.colsb[8]),
                (64, 64, 0)
            );
            assert_eq!(
                (config.rows[0], config.rows[7], config.rows[8]),
                (16, 16, 0)
            );
            assert_eq!(config.to_bytes(), state.part(xfeature::XTILE_CFG).unwrap());
            assert_eq!(state.tile(7).unwrap()[1023], 0x77);
            assert_eq!(state.tile(8), None);
            assert_eq!(state.pkru(), Some(0));

            let shaped = TileConfig {
                palette: 1,
                start_row: 3,
                colsb: [0x40; 16],
                rows: [8; 16],
            };
            state.set_tile_config(&shaped).unwrap();
            assert_eq!(state.tile_config(), Some(shaped));
            assert_eq!(state.in_use(), 1 << 17);
            state.set_tile(2, &[0x22; TILE_SIZE]).unwrap();
            assert_eq!(state.tile(2), Some(&[0x22; TILE_SIZE]));
            assert_eq!(state.in_use(), 0b11 << 17);
            assert_eq!(state.as_bytes()[2816 + 2048], 0x22);
            assert_eq!(state.as_bytes()[2752 + 1], 3);
            assert_eq!(state.as_bytes()[2752 + 17], 0);
            assert_eq!(state.set_tile(8, &[0; TILE_SIZE]), None);

            // A kernel that did not enable AMX, or a buffer that stops
            // before the tiles.
            buf[XCR0..XCR0 + 8].copy_from_slice(&0x2e7u64.to_ne_bytes());
            let mut state = XState::with_parts(&mut buf, PARTS).unwrap();
            assert_eq!((state.tile_config(), state.tile(0)), (None, None));
            assert_eq!(state.set_tile_config(&shaped), None);
            buf[XCR0..XCR0 + 8].copy_from_slice(&amx.to_ne_bytes());
            let state = XState::with_parts(&mut buf[..4096], PARTS).unwrap();
            assert!(state.tile_config().is_some());
            assert_eq!(state.tile(0), None);
            assert!(!state.whole());
        }
    }
}

#[cfg(target_arch = "aarch64")]
pub use sve::*;
#[cfg(any(test, target_arch = "aarch64"))]
#[cfg_attr(not(target_arch = "aarch64"), allow(dead_code))]
mod sve {
    use crate::{ErrorKind, Result};

    /// The size of `struct user_sve_header`, and where the registers start
    /// (`SVE_PT_REGS_OFFSET`).
    const HEADER: usize = 16;
    /// `SVE_PT_REGS_SVE`, in the flags.
    const REGS_SVE: u16 = 1;
    /// The size of `struct user_fpsimd_state`.
    const FPSIMD: usize = 528;

    /// The register set of the scalable vectors (`NT_ARM_SVE`, Linux
    /// 4.15): [`sve_registers`].
    pub const REGSET_ARM_SVE: u32 = 0x405;
    /// The register set of the scalable vectors in streaming mode, SME's
    /// (`NT_ARM_SSVE`, Linux 5.19): [`sve_registers`] with `streaming`.
    pub const REGSET_ARM_SSVE: u32 = 0x40b;
    /// The register set of the array of SME (`NT_ARM_ZA`, Linux 5.19):
    /// [`za_registers`].
    pub const REGSET_ARM_ZA: u32 = 0x40c;
    /// The register set of `ZT0`, SME2's (`NT_ARM_ZT`, Linux 6.3):
    /// [`zt0`].
    pub const REGSET_ARM_ZT: u32 = 0x40d;
    /// The size of `ZT0`, 512 bits (`ZT_SIG_REG_BYTES`).
    pub const ZT0_SIZE: usize = 64;

    /// Where the array starts in `NT_ARM_ZA`: `ZA_PT_ZA_OFFSET`, the size
    /// of `struct user_za_header` (16) rounded up to `__SVE_VQ_BYTES`
    /// (16), in the kernel's `arch/arm64/include/uapi/asm/ptrace.h`.
    const ZA_OFFSET: usize = HEADER.next_multiple_of(16);

    /// Where the row `n` of the array is, for `vq` quadwords:
    /// `ZA_PT_ZAV_OFFSET(vq, n)`, `ZA_PT_ZA_OFFSET + (vq *
    /// __SVE_VQ_BYTES) * n`.
    const fn za_row_offset(vq: usize, n: usize) -> usize {
        ZA_OFFSET + vq * 16 * n
    }

    /// The size of the whole set, header and array, for `vq` quadwords:
    /// `ZA_PT_SIZE(vq)`, `ZA_PT_ZA_OFFSET + ZA_PT_ZA_SIZE(vq)`, where the
    /// array is `(vq * __SVE_VQ_BYTES) * (vq * __SVE_VQ_BYTES)` bytes: as
    /// many rows as a row has bytes.
    const fn za_size(vq: usize) -> usize {
        ZA_OFFSET + (vq * 16) * (vq * 16)
    }

    /// The scalable vectors of a thread of an aarch64 processor, as the
    /// kernel gives a tracer in the set `NT_ARM_SVE` (or `NT_ARM_SSVE`,
    /// for the streaming mode of SME): in a buffer the caller provides,
    /// which this names the parts of. [`sve_registers`] reads it,
    /// [`set_sve_registers`] writes it back.
    ///
    /// The set is `struct user_sve_header` (16 bytes), then the registers,
    /// in one of two forms, as the header says: the 128-bit registers of
    /// FP/SIMD alone (`struct user_fpsimd_state`), for a thread that has
    /// not used SVE since its last system call, or the whole of SVE, of
    /// the vector length of the thread: 32 `z` registers of that length,
    /// 16 predicates `p` and `ffr` of an eighth of it, then `fpsr` and
    /// `fpcr` at the next 16 bytes (`SVE_PT_SVE_*_OFFSET`).
    pub struct SveRegisters<'a> {
        data: &'a mut [u8],
    }

    fn get<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
        data.get(at..at.checked_add(N)?)?.try_into().ok()
    }

    impl<'a> SveRegisters<'a> {
        /// A view of the set in `data`, the bytes [`get_regset`] read of
        /// it. Fails with [`Other`](ErrorKind::Other) for a header that
        /// says more than `data` holds, or a vector length that is not a
        /// multiple of 16 bytes.
        ///
        /// [`get_regset`]: super::super::get_regset
        pub fn new(data: &'a mut [u8]) -> Result<Self> {
            let header: [u8; HEADER] = get(data, 0).ok_or(ErrorKind::Other)?;
            let size = u32::from_ne_bytes(header[..4].try_into().unwrap_or_default()) as usize;
            let vl = usize::from(u16::from_ne_bytes([header[8], header[9]]));
            if size < HEADER || size > data.len() || vl == 0 || vl % 16 != 0 {
                return Err(ErrorKind::Other.into());
            }
            let view = Self { data };
            let needed = if view.is_sve() {
                view.fpcr_offset() + 4
            } else {
                HEADER + FPSIMD
            };
            if needed > size {
                return Err(ErrorKind::Other.into());
            }
            Ok(view)
        }

        /// The bytes of the set the header counts (`size`), as they are to
        /// be written back.
        pub fn as_bytes(&self) -> &[u8] {
            &self.data[..self.size()]
        }

        fn size(&self) -> usize {
            u32::from_ne_bytes(get(self.data, 0).unwrap_or_default()) as usize
        }

        fn flags(&self) -> u16 {
            u16::from_ne_bytes(get(self.data, 12).unwrap_or_default())
        }

        /// The largest the set may be for the thread (`max_size`).
        pub fn max_size(&self) -> usize {
            u32::from_ne_bytes(get(self.data, 4).unwrap_or_default()) as usize
        }

        /// The vector length of the thread, in bytes (`vl`): of a `z`
        /// register.
        pub fn vector_length(&self) -> usize {
            usize::from(u16::from_ne_bytes(get(self.data, 8).unwrap_or_default()))
        }

        /// The longest vector length the processor allows, in bytes
        /// (`max_vl`).
        pub fn max_vector_length(&self) -> usize {
            usize::from(u16::from_ne_bytes(get(self.data, 10).unwrap_or_default()))
        }

        /// Whether the set holds the whole of SVE (`SVE_PT_REGS_SVE`), and
        /// not the registers of FP/SIMD alone.
        pub fn is_sve(&self) -> bool {
            self.flags() & REGS_SVE != 0
        }

        /// Whether the vector length is kept across `execve`
        /// (`SVE_PT_VL_INHERIT`).
        pub fn inherits(&self) -> bool {
            self.flags() & 2 != 0
        }

        fn vq(&self) -> usize {
            self.vector_length() / 16
        }

        fn preg_offset(&self, n: usize) -> usize {
            HEADER + 32 * 16 * self.vq() + 2 * self.vq() * n
        }

        fn fpsr_offset(&self) -> usize {
            // After `ffr`, the predicate 16, rounded up to 16 bytes.
            self.preg_offset(17).next_multiple_of(16)
        }

        fn fpcr_offset(&self) -> usize {
            self.fpsr_offset() + 4
        }

        /// The bytes of the 128-bit registers of FP/SIMD, as `struct
        /// user_fpsimd_state` (528 bytes), for a set that is not
        /// [`is_sve`](Self::is_sve).
        pub fn fpsimd(&self) -> Option<&[u8]> {
            if self.is_sve() {
                return None;
            }
            self.data.get(HEADER..HEADER + FPSIMD)
        }

        /// The same, to change.
        pub fn fpsimd_mut(&mut self) -> Option<&mut [u8]> {
            if self.is_sve() {
                return None;
            }
            self.data.get_mut(HEADER..HEADER + FPSIMD)
        }

        fn sve_range(&self, start: usize, len: usize) -> Option<core::ops::Range<usize>> {
            if !self.is_sve() {
                return None;
            }
            let end = start.checked_add(len)?;
            (end <= self.size()).then_some(start..end)
        }

        fn z_range(&self, n: usize) -> Option<core::ops::Range<usize>> {
            if n >= 32 {
                return None;
            }
            let len = self.vector_length();
            self.sve_range(HEADER + len * n, len)
        }

        fn p_range(&self, n: usize) -> Option<core::ops::Range<usize>> {
            // `ffr` is the predicate after the 16.
            if n > 16 {
                return None;
            }
            self.sve_range(self.preg_offset(n), 2 * self.vq())
        }

        /// `z<n>`, of 32, of the vector length: `None` for a set that is
        /// not [`is_sve`](Self::is_sve). Its first 16 bytes are `v<n>`.
        pub fn z(&self, n: usize) -> Option<&[u8]> {
            self.data.get(self.z_range(n)?)
        }

        /// `z<n>`, to change.
        pub fn z_mut(&mut self, n: usize) -> Option<&mut [u8]> {
            let range = self.z_range(n)?;
            self.data.get_mut(range)
        }

        /// The predicate `p<n>`, of 16, an eighth of the vector length.
        pub fn p(&self, n: usize) -> Option<&[u8]> {
            if n >= 16 {
                return None;
            }
            self.data.get(self.p_range(n)?)
        }

        /// `p<n>`, to change.
        pub fn p_mut(&mut self, n: usize) -> Option<&mut [u8]> {
            if n >= 16 {
                return None;
            }
            let range = self.p_range(n)?;
            self.data.get_mut(range)
        }

        /// The first-fault register, `ffr`.
        pub fn ffr(&self) -> Option<&[u8]> {
            self.data.get(self.p_range(16)?)
        }

        /// The floating-point status register, of the whole of SVE.
        pub fn fpsr(&self) -> Option<u32> {
            self.sve_range(self.fpsr_offset(), 4)?;
            get(self.data, self.fpsr_offset()).map(u32::from_ne_bytes)
        }

        /// The floating-point control register, of the whole of SVE.
        pub fn fpcr(&self) -> Option<u32> {
            self.sve_range(self.fpcr_offset(), 4)?;
            get(self.data, self.fpcr_offset()).map(u32::from_ne_bytes)
        }
    }

    impl core::fmt::Debug for SveRegisters<'_> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("SveRegisters")
                .field("size", &self.size())
                .field("vector_length", &self.vector_length())
                .field("is_sve", &self.is_sve())
                .finish_non_exhaustive()
        }
    }

    /// Reads the scalable vectors of the stopped tracee `pid` into `buf`,
    /// and returns a view of them: `ptrace(PTRACE_GETREGSET)` with
    /// `NT_ARM_SVE`, or with `streaming` `NT_ARM_SSVE`. The set is at most
    /// [`max_size`](SveRegisters::max_size) bytes; with the longest vector
    /// length (256 bytes) 8752, and with 16 bytes 576.
    ///
    /// # Errors
    ///
    /// [`InvalidInput`](ErrorKind::InvalidInput) for a processor without
    /// SVE (or SME, with `streaming`); [`Other`](ErrorKind::Other) for a
    /// set cut by a buffer too short.
    #[cfg(target_arch = "aarch64")]
    pub fn sve_registers(pid: u32, streaming: bool, buf: &mut [u8]) -> Result<SveRegisters<'_>> {
        let kind = if streaming {
            REGSET_ARM_SSVE
        } else {
            REGSET_ARM_SVE
        };
        let len = crate::sys::process::ptrace::get_regset(pid, kind, buf)?;
        SveRegisters::new(&mut buf[..len])
    }

    /// Writes the set of the view back to the stopped tracee `pid`:
    /// `ptrace(PTRACE_SETREGSET)` with `NT_ARM_SVE` (or `NT_ARM_SSVE`),
    /// [`as_bytes`](SveRegisters::as_bytes). A header with another vector
    /// length changes the thread's, as `prctl(PR_SVE_SET_VL)` would.
    #[cfg(target_arch = "aarch64")]
    pub fn set_sve_registers(
        pid: u32,
        streaming: bool,
        registers: &SveRegisters<'_>,
    ) -> Result<()> {
        let kind = if streaming {
            REGSET_ARM_SSVE
        } else {
            REGSET_ARM_SVE
        };
        crate::sys::process::ptrace::set_regset(pid, kind, registers.as_bytes())
    }

    /// The array of SME of a thread of an aarch64 processor, `ZA`, as the
    /// kernel gives a tracer in the set `NT_ARM_ZA`: in a buffer the
    /// caller provides, which this names the parts of. [`za_registers`]
    /// reads it, [`set_za_registers`] writes it back.
    ///
    /// The set is `struct user_za_header` (16 bytes, the same fields as
    /// SVE's, with the streaming vector length), then, if the thread has
    /// the array enabled (`PSTATE.ZA`), the array: as many rows as the
    /// streaming vector length has bytes, each of that length, row 0
    /// first (`ZA_PT_ZAV_OFFSET`), in the same order of bytes whatever
    /// the order of the processor. Of a thread that has it disabled the
    /// set is the header alone; written so, it disables it.
    pub struct ZaRegisters<'a> {
        data: &'a mut [u8],
    }

    impl<'a> ZaRegisters<'a> {
        /// A view of the set in `data`, which begins with the bytes
        /// [`get_regset`] read of it and may hold more, for
        /// [`set_active`](Self::set_active). Fails with
        /// [`Other`](ErrorKind::Other) for a header that says more than
        /// `data` holds, a vector length that is not a multiple of 16
        /// bytes, or a size that is neither the header alone nor the
        /// whole array.
        ///
        /// [`get_regset`]: super::super::get_regset
        pub fn new(data: &'a mut [u8]) -> Result<Self> {
            let header: [u8; HEADER] = get(data, 0).ok_or(ErrorKind::Other)?;
            let size = u32::from_ne_bytes(header[..4].try_into().unwrap_or_default()) as usize;
            let vl = usize::from(u16::from_ne_bytes([header[8], header[9]]));
            if size > data.len() || vl == 0 || vl % 16 != 0 {
                return Err(ErrorKind::Other.into());
            }
            if size != ZA_OFFSET && size < za_size(vl / 16) {
                return Err(ErrorKind::Other.into());
            }
            Ok(Self { data })
        }

        /// The bytes of the set the header counts (`size`), as they are to
        /// be written back.
        pub fn as_bytes(&self) -> &[u8] {
            &self.data[..self.size()]
        }

        fn size(&self) -> usize {
            u32::from_ne_bytes(get(self.data, 0).unwrap_or_default()) as usize
        }

        /// The size of the set with the array, for the vector length of
        /// the thread (`max_size`).
        pub fn max_size(&self) -> usize {
            u32::from_ne_bytes(get(self.data, 4).unwrap_or_default()) as usize
        }

        /// The streaming vector length of the thread, in bytes (`vl`): of
        /// a row of the array.
        pub fn vector_length(&self) -> usize {
            usize::from(u16::from_ne_bytes(get(self.data, 8).unwrap_or_default()))
        }

        /// The longest streaming vector length the processor allows, in
        /// bytes (`max_vl`).
        pub fn max_vector_length(&self) -> usize {
            usize::from(u16::from_ne_bytes(get(self.data, 10).unwrap_or_default()))
        }

        /// Whether the vector length is kept across `execve`
        /// (`ZA_PT_VL_INHERIT`).
        pub fn inherits(&self) -> bool {
            u16::from_ne_bytes(get(self.data, 12).unwrap_or_default()) & 2 != 0
        }

        /// Whether the set holds the array: whether the thread has it
        /// enabled (`PSTATE.ZA`), or will once the set is written.
        pub fn is_active(&self) -> bool {
            self.size() > ZA_OFFSET
        }

        /// Makes the set hold the array, zeroes, or the header alone,
        /// which disables it once written. `None` (and nothing changed)
        /// for a buffer too short for the array.
        pub fn set_active(&mut self, active: bool) -> Option<()> {
            let size = if active {
                if self.is_active() {
                    return Some(());
                }
                let size = za_size(self.vector_length() / 16);
                self.data.get_mut(ZA_OFFSET..size)?.fill(0);
                size
            } else {
                ZA_OFFSET
            };
            self.data[..4].copy_from_slice(&(size as u32).to_ne_bytes());
            Some(())
        }

        fn za_range(&self) -> Option<core::ops::Range<usize>> {
            if !self.is_active() {
                return None;
            }
            Some(ZA_OFFSET..za_size(self.vector_length() / 16))
        }

        /// The whole array, row after row: `None` where it is not
        /// [`is_active`](Self::is_active).
        pub fn za(&self) -> Option<&[u8]> {
            self.data.get(self.za_range()?)
        }

        /// The array, to change.
        pub fn za_mut(&mut self) -> Option<&mut [u8]> {
            let range = self.za_range()?;
            self.data.get_mut(range)
        }

        fn row_range(&self, n: usize) -> Option<core::ops::Range<usize>> {
            let vl = self.vector_length();
            if n >= vl || !self.is_active() {
                return None;
            }
            let start = za_row_offset(vl / 16, n);
            Some(start..start + vl)
        }

        /// The row `n` of the array (`ZA[n]`, a horizontal vector of the
        /// vector length), of as many as it has bytes.
        pub fn row(&self, n: usize) -> Option<&[u8]> {
            self.data.get(self.row_range(n)?)
        }

        /// The row `n`, to change.
        pub fn row_mut(&mut self, n: usize) -> Option<&mut [u8]> {
            let range = self.row_range(n)?;
            self.data.get_mut(range)
        }
    }

    impl core::fmt::Debug for ZaRegisters<'_> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("ZaRegisters")
                .field("size", &self.size())
                .field("vector_length", &self.vector_length())
                .field("is_active", &self.is_active())
                .finish_non_exhaustive()
        }
    }

    /// Reads the array of SME of the stopped tracee `pid` into `buf`, and
    /// returns a view of it: `ptrace(PTRACE_GETREGSET)` with `NT_ARM_ZA`.
    /// The set is at most [`max_size`](ZaRegisters::max_size) bytes: 16
    /// and the square of the streaming vector length, 272 with 16 bytes,
    /// 65552 with the longest (256). The view keeps the whole of `buf`,
    /// for [`set_active`](ZaRegisters::set_active).
    ///
    /// # Errors
    ///
    /// [`InvalidInput`](ErrorKind::InvalidInput) for a processor or a
    /// kernel without SME; [`Other`](ErrorKind::Other) for a set cut by a
    /// buffer too short.
    #[cfg(target_arch = "aarch64")]
    pub fn za_registers(pid: u32, buf: &mut [u8]) -> Result<ZaRegisters<'_>> {
        crate::sys::process::ptrace::get_regset(pid, REGSET_ARM_ZA, buf)?;
        ZaRegisters::new(buf)
    }

    /// Writes the set of the view back to the stopped tracee `pid`:
    /// `ptrace(PTRACE_SETREGSET)` with `NT_ARM_ZA`,
    /// [`as_bytes`](ZaRegisters::as_bytes). The header alone disables the
    /// array; with it, the array is enabled. A header with another vector
    /// length changes the thread's, as `prctl(PR_SME_SET_VL)` would, and
    /// with the array the kernel refuses it
    /// ([`Other`](ErrorKind::Other), `EIO`) if the length it set is not
    /// that one.
    #[cfg(target_arch = "aarch64")]
    pub fn set_za_registers(pid: u32, registers: &ZaRegisters<'_>) -> Result<()> {
        crate::sys::process::ptrace::set_regset(pid, REGSET_ARM_ZA, registers.as_bytes())
    }

    /// `ZT0`, the table register of SME2, of the stopped tracee `pid`:
    /// `ptrace(PTRACE_GETREGSET)` with `NT_ARM_ZT`. Zeroes for a thread
    /// that has the array of SME disabled, as it would be once enabled.
    ///
    /// # Errors
    ///
    /// [`InvalidInput`](ErrorKind::InvalidInput) for a processor or a
    /// kernel without SME2.
    #[cfg(target_arch = "aarch64")]
    pub fn zt0(pid: u32) -> Result<[u8; ZT0_SIZE]> {
        let mut zt0 = [0; ZT0_SIZE];
        let len = crate::sys::process::ptrace::get_regset(pid, REGSET_ARM_ZT, &mut zt0)?;
        if len != ZT0_SIZE {
            return Err(ErrorKind::Other.into());
        }
        Ok(zt0)
    }

    /// Writes `ZT0` of the stopped tracee `pid`: `ptrace(PTRACE_SETREGSET)`
    /// with `NT_ARM_ZT`. The kernel enables the array of SME with it
    /// (zeroes, if it was disabled).
    #[cfg(target_arch = "aarch64")]
    pub fn set_zt0(pid: u32, value: &[u8; ZT0_SIZE]) -> Result<()> {
        crate::sys::process::ptrace::set_regset(pid, REGSET_ARM_ZT, value)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn header(buf: &mut [u8], size: usize, vl: u16, flags: u16) {
            buf[..4].copy_from_slice(&(size as u32).to_ne_bytes());
            let max = buf.len() as u32;
            buf[4..8].copy_from_slice(&max.to_ne_bytes());
            buf[8..10].copy_from_slice(&vl.to_ne_bytes());
            buf[10..12].copy_from_slice(&256u16.to_ne_bytes());
            buf[12..14].copy_from_slice(&flags.to_ne_bytes());
        }

        #[test]
        fn sve() {
            // The size of the macros of the kernel for a vector length of
            // 32 bytes (vq 2): 16 + 32 * 32 + 17 * 4, rounded up to 16,
            // and `fpsr` and `fpcr`, rounded up to 16.
            let vl: usize = 32;
            let fpsr = (16 + 32 * vl + 17 * 4).next_multiple_of(16);
            assert_eq!(fpsr, 1120);
            let size = fpsr + 16;
            let mut buf = [0u8; 2048];
            header(&mut buf, size, vl as u16, 1);
            buf[16 + vl * 31] = 0x31;
            buf[16 + 32 * vl + 4 * 15] = 0x15;
            buf[16 + 32 * vl + 4 * 16] = 0xff;
            buf[fpsr] = 0x10;
            buf[fpsr + 4] = 0x20;
            let mut sve = SveRegisters::new(&mut buf).unwrap();
            assert!(sve.is_sve() && !sve.inherits());
            assert_eq!((sve.vector_length(), sve.max_vector_length()), (32, 256));
            assert_eq!(sve.as_bytes().len(), size);
            assert_eq!(sve.z(31).unwrap()[0], 0x31);
            assert_eq!(sve.z(31).unwrap().len(), 32);
            assert_eq!(sve.p(15).unwrap(), [0x15, 0, 0, 0]);
            assert_eq!(sve.ffr().unwrap()[0], 0xff);
            assert_eq!((sve.fpsr(), sve.fpcr()), (Some(0x10), Some(0x20)));
            assert_eq!((sve.z(32), sve.p(16), sve.fpsimd()), (None, None, None));
            sve.z_mut(0).unwrap().fill(7);
            assert_eq!(buf[16..16 + 32], [7; 32]);

            // The registers of FP/SIMD alone.
            let mut buf = [0u8; 600];
            header(&mut buf, 16 + 528, 16, 0);
            buf[16 + 512] = 0x99;
            let sve = SveRegisters::new(&mut buf).unwrap();
            assert!(!sve.is_sve());
            assert_eq!(sve.fpsimd().unwrap()[512], 0x99);
            assert_eq!((sve.z(0), sve.fpsr()), (None, None));

            // What is refused.
            header(&mut buf, 601, 16, 0);
            assert!(SveRegisters::new(&mut buf).is_err());
            header(&mut buf, 16 + 528, 24, 0);
            assert!(SveRegisters::new(&mut buf).is_err());
            header(&mut buf, 100, 16, 1);
            assert!(SveRegisters::new(&mut buf).is_err());
        }

        #[test]
        fn za_layout() {
            // `ZA_PT_SIZE(vq)` and `ZA_PT_ZAV_OFFSET(vq, n)` of the
            // kernel, worked out: 16 + (16 vq)^2, and 16 + 16 vq n.
            assert_eq!(ZA_OFFSET, 16);
            for (vq, size) in [(1, 272), (2, 1040), (4, 4112), (8, 16400), (16, 65552)] {
                assert_eq!(za_size(vq), size);
                // The last row ends where the set does.
                assert_eq!(za_row_offset(vq, vq * 16 - 1) + vq * 16, size);
            }
            assert_eq!(za_row_offset(1, 1), 32);
            assert_eq!(za_row_offset(2, 5), 176);
            assert_eq!(za_row_offset(4, 63), 4048);
        }

        #[test]
        fn za() {
            // A vector length of 32 bytes: 32 rows of 32 bytes.
            let vl: usize = 32;
            let mut buf = [0u8; 1100];
            header(&mut buf, 1040, vl as u16, 2);
            buf[16 + 32 * 5] = 0x05;
            buf[16 + 32 * 31 + 31] = 0x1f;
            let mut za = ZaRegisters::new(&mut buf).unwrap();
            assert!(za.is_active() && za.inherits());
            assert_eq!((za.vector_length(), za.max_vector_length()), (32, 256));
            assert_eq!(za.as_bytes().len(), 1040);
            assert_eq!(za.za().unwrap().len(), vl * vl);
            assert_eq!(za.row(5).unwrap()[0], 0x05);
            assert_eq!(za.row(31).unwrap()[31], 0x1f);
            assert_eq!(za.row(32), None);
            za.row_mut(1).unwrap().fill(1);
            za.set_active(false).unwrap();
            assert!(!za.is_active());
            assert_eq!(za.as_bytes().len(), 16);
            assert_eq!((za.za(), za.row(0)), (None, None));
            // Enabled again, zeroes.
            za.set_active(true).unwrap();
            assert_eq!(za.as_bytes().len(), 1040);
            assert!(za.za().unwrap().iter().all(|&b| b == 0));
            assert_eq!(buf[..4], 1040u32.to_ne_bytes());

            // The header alone, in a buffer too short for the array.
            let mut short = [0u8; 16];
            header(&mut short, 16, vl as u16, 0);
            let mut za = ZaRegisters::new(&mut short).unwrap();
            assert!(!za.is_active());
            assert_eq!(za.set_active(true), None);
            assert_eq!(za.as_bytes().len(), 16);

            // What is refused.
            header(&mut buf, 1101, 32, 0);
            assert!(ZaRegisters::new(&mut buf).is_err());
            header(&mut buf, 100, 32, 0);
            assert!(ZaRegisters::new(&mut buf).is_err());
            header(&mut buf, 16, 24, 0);
            assert!(ZaRegisters::new(&mut buf).is_err());
            assert!(ZaRegisters::new(&mut [0u8; 15]).is_err());
        }
    }
}

#[cfg(any(target_arch = "riscv64", target_arch = "riscv32"))]
pub use riscv::*;
#[cfg(any(test, target_arch = "riscv64", target_arch = "riscv32"))]
#[cfg_attr(
    not(any(target_arch = "riscv64", target_arch = "riscv32")),
    allow(dead_code)
)]
mod riscv {
    use crate::{ErrorKind, Result};

    /// The register set of the vector extension (`NT_RISCV_VECTOR`, Linux
    /// 6.5): [`vector_registers`].
    pub const REGSET_RISCV_VECTOR: u32 = 0x901;

    /// The vector registers of a thread of a RISC-V processor, as the
    /// kernel gives a tracer in the set `NT_RISCV_VECTOR`: in a buffer the
    /// caller provides, which this names the parts of.
    /// [`vector_registers`] reads it, [`set_vector_registers`] writes it
    /// back.
    ///
    /// The set is `struct __riscv_v_regset_state`: five words of the
    /// architecture (`vstart`, `vl`, `vtype`, `vcsr`, `vlenb`: 40 bytes on
    /// riscv64, 20 on riscv32), then the 32 registers `v0` to `v31`,
    /// `vlenb` bytes each, with no padding.
    pub struct VectorRegisters<'a> {
        data: &'a mut [u8],
        /// The size of a word of the architecture.
        word: usize,
    }

    impl<'a> VectorRegisters<'a> {
        /// A view of the set in `data`, the bytes [`get_regset`] read of
        /// it. Fails with [`Other`](ErrorKind::Other) if `data` does not
        /// hold the 32 registers `vlenb` says.
        ///
        /// [`get_regset`]: super::super::get_regset
        pub fn new(data: &'a mut [u8]) -> Result<Self> {
            Self::with_word(data, size_of::<usize>())
        }

        pub(super) fn with_word(data: &'a mut [u8], word: usize) -> Result<Self> {
            let view = Self { data, word };
            let header = 5 * word;
            let vlenb = view.word_at(4).ok_or(ErrorKind::Other)?;
            let len = usize::try_from(vlenb)
                .ok()
                .and_then(|vlenb| vlenb.checked_mul(32)?.checked_add(header))
                .ok_or(ErrorKind::Other)?;
            if vlenb == 0 || len > view.data.len() {
                return Err(ErrorKind::Other.into());
            }
            Ok(view)
        }

        fn word_at(&self, index: usize) -> Option<u64> {
            let at = index * self.word;
            let bytes = self.data.get(at..at + self.word)?;
            Some(match self.word {
                4 => u64::from(u32::from_ne_bytes(bytes.try_into().ok()?)),
                _ => u64::from_ne_bytes(bytes.try_into().ok()?),
            })
        }

        fn set_word(&mut self, index: usize, value: u64) {
            let at = index * self.word;
            match self.word {
                4 => self.data[at..at + 4].copy_from_slice(&(value as u32).to_ne_bytes()),
                _ => self.data[at..at + 8].copy_from_slice(&value.to_ne_bytes()),
            }
        }

        /// The bytes of the set, as they are to be written back.
        pub fn as_bytes(&self) -> &[u8] {
            &self.data[..5 * self.word + 32 * self.vlenb()]
        }

        /// The element where a vector instruction is to start, `vstart`.
        pub fn vstart(&self) -> u64 {
            self.word_at(0).unwrap_or(0)
        }

        /// The vector length, in elements: `vl`.
        pub fn vl(&self) -> u64 {
            self.word_at(1).unwrap_or(0)
        }

        /// The vector type, `vtype`: the size of the elements and how
        /// registers are grouped.
        pub fn vtype(&self) -> u64 {
            self.word_at(2).unwrap_or(0)
        }

        /// The vector control and status register, `vcsr`.
        pub fn vcsr(&self) -> u64 {
            self.word_at(3).unwrap_or(0)
        }

        /// The length of a vector register in bytes, `vlenb`, which the
        /// processor decides and a tracer cannot change.
        pub fn vlenb(&self) -> usize {
            self.word_at(4).unwrap_or(0) as usize
        }

        /// Changes `vstart`, `vl`, `vtype` and `vcsr`.
        pub fn set_control(&mut self, vstart: u64, vl: u64, vtype: u64, vcsr: u64) {
            for (index, value) in [vstart, vl, vtype, vcsr].into_iter().enumerate() {
                self.set_word(index, value);
            }
        }

        fn range(&self, n: usize) -> Option<core::ops::Range<usize>> {
            if n >= 32 {
                return None;
            }
            let start = 5 * self.word + self.vlenb() * n;
            Some(start..start + self.vlenb())
        }

        /// `v<n>`, of 32, `vlenb` bytes.
        pub fn v(&self, n: usize) -> Option<&[u8]> {
            self.data.get(self.range(n)?)
        }

        /// `v<n>`, to change.
        pub fn v_mut(&mut self, n: usize) -> Option<&mut [u8]> {
            let range = self.range(n)?;
            self.data.get_mut(range)
        }
    }

    impl core::fmt::Debug for VectorRegisters<'_> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.debug_struct("VectorRegisters")
                .field("vstart", &self.vstart())
                .field("vl", &self.vl())
                .field("vtype", &self.vtype())
                .field("vcsr", &self.vcsr())
                .field("vlenb", &self.vlenb())
                .finish_non_exhaustive()
        }
    }

    /// Reads the vector registers of the stopped tracee `pid` into `buf`,
    /// and returns a view of them: `ptrace(PTRACE_GETREGSET)` with
    /// `NT_RISCV_VECTOR`. `buf` takes the header and 32 times `vlenb`
    /// bytes: 4136 with vectors of 128 bytes.
    ///
    /// # Errors
    ///
    /// [`InvalidInput`](ErrorKind::InvalidInput) for a processor without
    /// the vector extension, and for a thread that has not used it (the
    /// kernel keeps no vector state for it); [`Other`](ErrorKind::Other)
    /// for a set cut by a buffer too short.
    #[cfg(any(target_arch = "riscv64", target_arch = "riscv32"))]
    pub fn vector_registers(pid: u32, buf: &mut [u8]) -> Result<VectorRegisters<'_>> {
        let len = crate::sys::process::ptrace::get_regset(pid, REGSET_RISCV_VECTOR, buf)?;
        VectorRegisters::new(&mut buf[..len])
    }

    /// Writes the set of the view back to the stopped tracee `pid`:
    /// `ptrace(PTRACE_SETREGSET)` with `NT_RISCV_VECTOR`. The kernel
    /// refuses ([`InvalidInput`](ErrorKind::InvalidInput)) another
    /// `vlenb` than the processor's.
    #[cfg(any(target_arch = "riscv64", target_arch = "riscv32"))]
    pub fn set_vector_registers(pid: u32, registers: &VectorRegisters<'_>) -> Result<()> {
        crate::sys::process::ptrace::set_regset(pid, REGSET_RISCV_VECTOR, registers.as_bytes())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn vectors() {
            for word in [4, 8] {
                let vlenb = 16;
                let mut buf = [0u8; 40 + 32 * 16 + 8];
                let mut header = [0u8; 40];
                for (index, value) in [1u64, 4, 0xd0, 2, vlenb as u64].into_iter().enumerate() {
                    let at = index * word;
                    if word == 4 {
                        header[at..at + 4].copy_from_slice(&(value as u32).to_ne_bytes());
                    } else {
                        header[at..at + 8].copy_from_slice(&value.to_ne_bytes());
                    }
                }
                buf[..5 * word].copy_from_slice(&header[..5 * word]);
                buf[5 * word + 31 * vlenb] = 0x31;
                let mut view = VectorRegisters::with_word(&mut buf, word).unwrap();
                assert_eq!(
                    (
                        view.vstart(),
                        view.vl(),
                        view.vtype(),
                        view.vcsr(),
                        view.vlenb()
                    ),
                    (1, 4, 0xd0, 2, 16)
                );
                assert_eq!(view.v(31).unwrap()[0], 0x31);
                assert_eq!(view.v(32), None);
                assert_eq!(view.as_bytes().len(), 5 * word + 32 * vlenb);
                view.v_mut(0).unwrap().fill(9);
                view.set_control(0, 8, 0xd1, 0);
                assert_eq!((view.vl(), view.vtype()), (8, 0xd1));
                assert_eq!(buf[5 * word], 9);
                // Too short for the registers `vlenb` says.
                assert!(
                    VectorRegisters::with_word(&mut buf[..5 * word + 32 * vlenb - 1], word)
                        .is_err()
                );
            }
        }
    }
}
