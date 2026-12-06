//! Rings of buffers the kernel picks from: [`BufRing`], whose buffers are
//! handed out whole, one a completion or several ([`Bundle`]),
//! [`IncBufRing`], whose buffers are handed out in pieces, and
//! [`SendBufRing`], whose buffers the program fills for the kernel to
//! send.

use core::fmt;
use core::mem::ManuallyDrop;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU16, Ordering};

use super::{Cqe, Features, Map, Opcode, Ring};
use crate::sys::uring as sys;
use crate::{AsHandle, ErrorKind, OwnedHandle, Result};

/// The memory and the bookkeeping of a group, whichever way its buffers
/// are handed out.
///
/// One mapping holds, in this order: the ring the kernel reads (`count`
/// entries, the tail among them), and for each buffer, the position it
/// was last added at, the next buffer of its bundle, how much of it the
/// kernel has used (incremental groups), how many pieces of it the program
/// holds, and its state; then the buffers.
struct Group {
    /// A handle of the ring's own, to take the group back with.
    fd: OwnedHandle,
    group: u16,
    count: u16,
    buf_len: u32,
    /// The next position of the ring to write.
    tail: u16,
    /// How many buffers the program holds.
    held: u16,
    entries: NonNull<sys::Buf>,
    /// For each buffer: how many bytes of it the kernel has filled
    /// (incremental groups).
    used: NonNull<u32>,
    /// For each buffer: the position of the ring it was last added at.
    position: NonNull<u16>,
    /// For each place of the ring: the buffer last added there.
    slot: NonNull<u16>,
    /// For each buffer held as part of a bundle: the next one.
    next: NonNull<u16>,
    /// For each buffer: how many pieces of it the program holds
    /// (incremental groups).
    pieces: NonNull<u16>,
    /// A byte a buffer: 1 while the program holds it (or, in an
    /// incremental group, once the kernel is done with it).
    state: NonNull<u8>,
    /// `count` buffers of `buf_len` bytes.
    bufs: NonNull<u8>,
    map: ManuallyDrop<Map>,
}

// SAFETY: the pointers are into a mapping the group owns, shared with the
// kernel alone; it is changed through `&mut self`.
unsafe impl Send for Group {}
// SAFETY: what `&self` gives is reads of buffers, or of parts of them,
// that the kernel does not write.
unsafe impl Sync for Group {}

/// `IOU_PBUF_RING_INC`.
const IOU_PBUF_RING_INC: u16 = 2;

impl Group {
    /// A group of `count` buffers of `buf_len` bytes; with `fill`, all of
    /// them the kernel's to pick.
    fn new(
        ring: &Ring,
        group: u16,
        count: u16,
        buf_len: u32,
        flags: u16,
        fill: bool,
    ) -> Result<Self> {
        if !count.is_power_of_two() || count > 1 << 15 || buf_len == 0 {
            return Err(ErrorKind::InvalidInput.into());
        }
        let page = crate::sys::mem::page_size();
        let entries = usize::from(count);
        // The ring starts a page, and so do the buffers. In between, the
        // arrays, the widest first: each is then aligned.
        let ring_bytes = entries * size_of::<sys::Buf>();
        let books = entries * (size_of::<u32>() + 4 * size_of::<u16>() + 1);
        let ring_len = (ring_bytes + books).next_multiple_of(page);
        let len = entries
            .checked_mul(buf_len as usize)
            .and_then(|bufs| bufs.checked_add(ring_len))
            .filter(|len| *len <= isize::MAX as usize)
            .ok_or(ErrorKind::InvalidInput)?;
        let fd = crate::sys::io::duplicate(ring.as_handle())?;
        let map = Map::anonymous(len)?;
        let ring_entries: NonNull<sys::Buf> = map.at(0, entries)?;
        let mut offset = ring_bytes;
        let mut next_array = |size: usize| {
            let at = offset;
            offset += entries * size;
            at
        };
        let used = map.at(next_array(size_of::<u32>()), entries)?;
        let position = map.at(next_array(size_of::<u16>()), entries)?;
        let slot = map.at(next_array(size_of::<u16>()), entries)?;
        let next = map.at(next_array(size_of::<u16>()), entries)?;
        let pieces = map.at(next_array(size_of::<u16>()), entries)?;
        let state = map.at(next_array(1), entries)?;
        let bufs = map.at(ring_len, len - ring_len)?;
        let registration = sys::BufReg {
            ring_addr: ring_entries.addr().get() as u64,
            ring_entries: u32::from(count),
            bgid: group,
            flags,
            resv: [0; 3],
        };
        // SAFETY: the operation reads one structure; the ring it names is
        // the mapping, which lives until the group is taken back. (If it
        // fails the kernel knows nothing of the memory, which goes.)
        unsafe {
            ring.register(
                sys::IORING_REGISTER_PBUF_RING,
                (&raw const registration).cast(),
                1,
            )
        }
        .map_err(|error| {
            if flags & IOU_PBUF_RING_INC != 0 {
                // A flag of Linux 6.12, which brought no operation.
                if error.raw_os_error() == crate::sys::errno::EINVAL
                    && !ring.features.contains(Features::MIN_TIMEOUT)
                {
                    return ErrorKind::Unsupported.into();
                }
            }
            ring.or_unsupported(error, Opcode::Socket)
        })?;
        let mut this = Self {
            fd,
            group,
            count,
            buf_len,
            tail: 0,
            held: 0,
            entries: ring_entries,
            used,
            position,
            slot,
            next,
            pieces,
            state,
            bufs,
            map: ManuallyDrop::new(map),
        };
        if fill {
            for id in 0..count {
                this.add(id);
            }
        }
        Ok(this)
    }

    fn ring_tail(&self) -> &AtomicU16 {
        // SAFETY: the tail is two bytes of the first entry of the ring,
        // aligned for it, which the program and the kernel only access as
        // an atomic.
        unsafe {
            self.entries
                .cast::<u8>()
                .add(sys::BUF_RING_TAIL)
                .cast::<AtomicU16>()
                .as_ref()
        }
    }

    /// The `T` of buffer or place `index` in the array at `array`, if
    /// there is one.
    fn at<T>(&self, array: NonNull<T>, index: u16) -> Option<NonNull<T>> {
        // SAFETY: each array has an element for each buffer.
        (index < self.count).then(|| unsafe { array.add(usize::from(index)) })
    }

    /// Reads the `T` of buffer or place `index`.
    fn get<T: Copy>(&self, array: NonNull<T>, index: u16) -> Option<T> {
        // SAFETY: an element of the program's own bookkeeping, which the
        // kernel never touches and which is only written through
        // `&mut self`.
        self.at(array, index).map(|at| unsafe { at.read() })
    }

    /// Writes the `T` of buffer or place `index`.
    fn set<T>(&mut self, array: NonNull<T>, index: u16, value: T) {
        if let Some(at) = self.at(array, index) {
            // SAFETY: as in `get`.
            unsafe { at.write(value) };
        }
    }

    /// Makes the buffer `id`, which the kernel does not have, the next it
    /// will pick, whole.
    fn add(&mut self, id: u16) {
        self.add_len(id, self.buf_len);
    }

    /// Makes the first `len` bytes of the buffer `id`, which the kernel
    /// does not have, the next it will pick.
    fn add_len(&mut self, id: u16, len: u32) {
        let place = self.tail & (self.count - 1);
        let addr = self.bufs.addr().get() + usize::from(id) * self.buf_len as usize;
        // SAFETY: the place is within the ring. The kernel reads the
        // places between its head and the tail: a buffer is there once at
        // most, so they are fewer than the ring has, and this one is not
        // among them. The members are written one by one because the last
        // two bytes of the first entry are the tail.
        unsafe {
            let entry = self.entries.add(usize::from(place)).as_ptr();
            (&raw mut (*entry).addr).write(addr as u64);
            (&raw mut (*entry).len).write(len);
            (&raw mut (*entry).bid).write(id);
        }
        self.set(self.position, id, self.tail);
        self.set(self.slot, place, id);
        self.set(self.used, id, 0);
        self.tail = self.tail.wrapping_add(1);
        // `Release`: the kernel's load of the tail sees the entry.
        self.ring_tail().store(self.tail, Ordering::Release);
    }

    /// The `len` bytes of buffer `id` from `offset`.
    ///
    /// # Safety
    ///
    /// The kernel must not be writing them, and they must not be given
    /// back while the slice is used.
    unsafe fn bytes(&self, id: u16, offset: u32, len: u32) -> &[u8] {
        let start = usize::from(id) * self.buf_len as usize + offset as usize;
        // SAFETY: the caller's contract; the range is within the buffer.
        unsafe { core::slice::from_raw_parts(self.bufs.add(start).as_ptr(), len as usize) }
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        let registration = sys::BufReg {
            ring_addr: 0,
            ring_entries: 0,
            bgid: self.group,
            flags: 0,
            resv: [0; 3],
        };
        // SAFETY: the operation reads one structure.
        let gone = unsafe {
            sys::register(
                self.fd.as_raw(),
                sys::IORING_UNREGISTER_PBUF_RING,
                (&raw const registration).cast(),
                1,
            )
        };
        match gone {
            Ok(_) => {}
            // The ring has no such group: it never knew the memory, or
            // forgot it.
            Err(error) if error.raw_os_error() == crate::sys::errno::ENOENT => {}
            // The kernel still has the group, and may write to its
            // buffers: the memory stays.
            Err(_) => return,
        }
        // SAFETY: dropped once, here; the kernel has no group that names
        // the memory, and the entries that picked from it are over by the
        // promise of `Sqe::buffer_select`.
        unsafe { ManuallyDrop::drop(&mut self.map) };
    }
}

// ---------------------------------------------------------------------------
// Whole buffers
// ---------------------------------------------------------------------------

/// A buffer the kernel picked from a [`BufRing`] and filled:
/// [`BufRing::take`] makes it, [`BufRing::bytes`] reads it and
/// [`BufRing::give_back`] ends it.
#[derive(Debug)]
pub struct Buf {
    id: u16,
    len: u32,
}

impl Buf {
    /// The number of the buffer in its group.
    #[inline]
    pub const fn id(&self) -> u16 {
        self.id
    }

    /// How many bytes the kernel put there.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Whether the kernel put nothing there.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Buffers the kernel picked from a [`BufRing`] for one completion of a
/// [bundle](super::Sqe::recv_bundle), and filled one after the other:
/// [`BufRing::take_bundle`] makes it, [`BufRing::bundle_bytes`] reads it
/// and [`BufRing::give_back_bundle`] ends it.
#[derive(Debug)]
pub struct Bundle {
    first: u16,
    count: u16,
    len: u32,
}

impl Bundle {
    /// How many buffers it has.
    #[inline]
    pub const fn count(&self) -> u16 {
        self.count
    }

    /// How many bytes the kernel put in them, all told.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Whether the kernel put nothing there.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// What a [`Bundle`] holds, buffer by buffer: [`BufRing::bundle_bytes`].
pub struct BundleBytes<'a> {
    ring: &'a BufRing,
    id: u16,
    left: u16,
    len: u32,
}

impl<'a> Iterator for BundleBytes<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        if self.left == 0 {
            return None;
        }
        let group = &self.ring.0;
        if group.get(group.state, self.id) != Some(1) {
            // Not one the program holds: the bundle is not of this group.
            self.left = 0;
            return None;
        }
        let len = self.len.min(group.buf_len);
        // SAFETY: the program holds the buffer, so the kernel does not
        // write it; it is not given back while the ring is borrowed.
        let bytes = unsafe { group.bytes(self.id, 0, len) };
        self.len -= len;
        self.left -= 1;
        self.id = group.get(group.next, self.id).unwrap_or(0);
        Some(bytes)
    }
}

impl fmt::Debug for BundleBytes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BundleBytes")
            .field("left", &self.left)
            .finish_non_exhaustive()
    }
}

/// A group of buffers the kernel picks from, which owns their memory: a
/// *ring of buffers* shared with the kernel
/// (`IORING_REGISTER_PBUF_RING`, Linux 5.19). See
/// [the module documentation](super#buffers-the-kernel-picks).
///
/// Every buffer is the kernel's to pick from the start. An entry made
/// with [`Sqe::buffer_select`](super::Sqe::buffer_select) (or
/// [`Sqe::recv_multishot`](super::Sqe::recv_multishot)) for
/// [`group`](Self::group) picks one when it has data; its completion says
/// which, [`take`](Self::take) makes the buffer the program's,
/// [`bytes`](Self::bytes) reads it, and [`give_back`](Self::give_back)
/// makes it the kernel's again, with no system call. A
/// [bundle](super::Sqe::recv_bundle) picks several, which
/// [`take_bundle`](Self::take_bundle) makes the program's.
///
/// Dropping it takes the group from the ring and frees the memory. The
/// entries that select from the group are what must not outlive it: that
/// is the promise of [`Sqe::buffer_select`](super::Sqe::buffer_select).
/// (If the kernel refuses to forget the group, as it does to a thread
/// that is not the one a ring of [one thread](super::Setup::single_issuer)
/// belongs to, the memory is kept mapped for the life of the process
/// rather than freed under it.)
pub struct BufRing(Group);

impl BufRing {
    /// Makes the group `group` of `ring`: `count` buffers of `buf_len`
    /// bytes each, all of them the kernel's to pick. `count` must be a
    /// power of two, at most 32768.
    ///
    /// One anonymous mapping holds the ring and the buffers; the
    /// registration is `io_uring_register` with
    /// `IORING_REGISTER_PBUF_RING`. Fails with
    /// [`Unsupported`](ErrorKind::Unsupported) on a kernel older than
    /// 5.19, with [`InvalidInput`](ErrorKind::InvalidInput) for sizes
    /// that cannot be, and with
    /// [`AlreadyExists`](ErrorKind::AlreadyExists) if the ring has a
    /// group of that number.
    pub fn new(ring: &Ring, group: u16, count: u16, buf_len: u32) -> Result<Self> {
        Group::new(ring, group, count, buf_len, 0, true).map(Self)
    }

    /// The number of the group, for
    /// [`Sqe::buffer_select`](super::Sqe::buffer_select).
    #[inline]
    pub fn group(&self) -> u16 {
        self.0.group
    }

    /// How many buffers the group has.
    #[inline]
    pub fn count(&self) -> u16 {
        self.0.count
    }

    /// The size of each buffer.
    #[inline]
    pub fn buf_len(&self) -> u32 {
        self.0.buf_len
    }

    /// How many buffers the program holds: taken, and not given back.
    /// When it is all of them the kernel has none to pick.
    #[inline]
    pub fn held(&self) -> u16 {
        self.0.held
    }

    /// Makes the buffer a completion names the program's. `None` if the
    /// completion names none (it failed, or the stream ended), or one
    /// the program holds already.
    ///
    /// # Safety
    ///
    /// `cqe` must be a completion of an entry that selected from this
    /// group, on the ring the group was made for, and must be given here
    /// once: the kernel is taken at its word that the buffer is not its
    /// own any more.
    pub unsafe fn take(&mut self, cqe: &Cqe) -> Option<Buf> {
        let group = &mut self.0;
        let id = cqe.buffer_id()?;
        if group.get(group.state, id)? != 0 {
            return None;
        }
        group.set(group.state, id, 1);
        group.held += 1;
        Some(Buf {
            id,
            len: (cqe.raw_result().max(0) as u32).min(group.buf_len),
        })
    }

    /// What the kernel put in a buffer. Empty for a buffer that is not
    /// one this group has given out.
    pub fn bytes(&self, buf: &Buf) -> &[u8] {
        let group = &self.0;
        match group.get(group.state, buf.id) {
            // SAFETY: the program holds the buffer, so the kernel does
            // not write it; it is not given back while `self` is borrowed.
            Some(1) => unsafe { group.bytes(buf.id, 0, buf.len.min(group.buf_len)) },
            _ => &[],
        }
    }

    /// Makes a buffer the kernel's to pick again, after the others it
    /// has: a write to shared memory, and no system call.
    pub fn give_back(&mut self, buf: Buf) {
        self.give_back_id(buf.id);
    }

    fn give_back_id(&mut self, id: u16) {
        let group = &mut self.0;
        if group.get(group.state, id) != Some(1) {
            // Not one the program holds: of another group.
            return;
        }
        group.set(group.state, id, 0);
        group.held -= 1;
        group.add(id);
    }

    /// Makes the buffers a completion of a
    /// [bundle](super::Sqe::recv_bundle) names the program's: the one the
    /// completion has the number of, and as many after it in the order the
    /// kernel picks them as the count of bytes fills. (The kernel fills
    /// each before the next, and says nothing else.) `None` if the
    /// completion names no buffer, or names buffers the kernel still has
    /// or the program holds already. A completion of an ordinary entry is
    /// a bundle of one.
    ///
    /// # Safety
    ///
    /// As [`take`](Self::take).
    pub unsafe fn take_bundle(&mut self, cqe: &Cqe) -> Option<Bundle> {
        let group = &mut self.0;
        let first = cqe.buffer_id()?;
        let len = cqe.raw_result().max(0) as u32;
        let count = len.div_ceil(group.buf_len).max(1);
        let count = u16::try_from(count)
            .ok()
            .filter(|count| *count <= group.count)?;
        // Where the first was put in the ring, which the kernel reads in
        // order: the others are the places after it.
        let start = group.get(group.position, first)?;
        for i in 0..count {
            let place = start.wrapping_add(i);
            let id = group.get(group.slot, place & (group.count - 1))?;
            // The buffer must still be the one put there, and the
            // kernel's.
            if group.get(group.position, id)? != place || group.get(group.state, id)? != 0 {
                return None;
            }
        }
        let mut previous = None;
        for i in 0..count {
            let place = start.wrapping_add(i);
            let id = group.get(group.slot, place & (group.count - 1))?;
            group.set(group.state, id, 1);
            if let Some(previous) = previous {
                group.set(group.next, previous, id);
            }
            previous = Some(id);
        }
        group.held += count;
        Some(Bundle { first, count, len })
    }

    /// What the kernel put in the buffers of a bundle, buffer by buffer,
    /// in order: all of each but the last, which has the rest. Nothing for
    /// a bundle that is not one this group has given out.
    pub fn bundle_bytes<'a>(&'a self, bundle: &Bundle) -> BundleBytes<'a> {
        BundleBytes {
            ring: self,
            id: bundle.first,
            left: bundle.count,
            len: bundle.len,
        }
    }

    /// Makes the buffers of a bundle the kernel's to pick again, as
    /// [`give_back`](Self::give_back) does each.
    pub fn give_back_bundle(&mut self, bundle: Bundle) {
        let mut id = bundle.first;
        for _ in 0..bundle.count {
            let group = &self.0;
            if group.get(group.state, id) != Some(1) {
                return;
            }
            let next = group.get(group.next, id).unwrap_or(0);
            self.give_back_id(id);
            id = next;
        }
    }
}

impl fmt::Debug for BufRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BufRing")
            .field("group", &self.0.group)
            .field("count", &self.0.count)
            .field("buf_len", &self.0.buf_len)
            .field("held", &self.0.held)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Buffers in pieces
// ---------------------------------------------------------------------------

/// A piece of a buffer of an [`IncBufRing`] that the kernel filled:
/// [`IncBufRing::take`] makes it, [`IncBufRing::bytes`] reads it and
/// [`IncBufRing::give_back`] ends it.
#[derive(Debug)]
pub struct Piece {
    id: u16,
    offset: u32,
    len: u32,
}

impl Piece {
    /// The number of the buffer in its group.
    #[inline]
    pub const fn id(&self) -> u16 {
        self.id
    }

    /// Where in the buffer the piece starts.
    #[inline]
    pub const fn offset(&self) -> usize {
        self.offset as usize
    }

    /// How many bytes the kernel put there.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Whether the kernel put nothing there.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// A group of buffers the kernel uses *in pieces*: each completion fills
/// the next part of a buffer, and the kernel keeps the buffer for the next
/// one until it is full (`IOU_PBUF_RING_INC`, Linux 6.12). Large buffers
/// then serve many small receives, where a [`BufRing`] spends one on each.
///
/// The completion names the buffer and says, with [`Cqe::buffer_more`],
/// whether the kernel keeps it; it does not say where in the buffer the
/// data is. That is counted here, piece after piece, which is why the
/// completions must be [taken](Self::take) in the order they come, and
/// why one entry at a time may select from the group: see the contract of
/// `take`.
///
/// [`take`](Self::take) makes a piece the program's, [`bytes`](Self::bytes)
/// reads it, and [`give_back`](Self::give_back) ends it; a buffer is the
/// kernel's to pick again, whole, once the kernel is done with it and
/// every piece of it is given back.
pub struct IncBufRing(Group);

impl IncBufRing {
    /// Makes the group `group` of `ring`, as [`BufRing::new`] does, for
    /// buffers used in pieces. Fails with
    /// [`Unsupported`](ErrorKind::Unsupported) on a kernel older than
    /// 6.12.
    pub fn new(ring: &Ring, group: u16, count: u16, buf_len: u32) -> Result<Self> {
        Group::new(ring, group, count, buf_len, IOU_PBUF_RING_INC, true).map(Self)
    }

    /// The number of the group, for
    /// [`Sqe::buffer_select`](super::Sqe::buffer_select).
    #[inline]
    pub fn group(&self) -> u16 {
        self.0.group
    }

    /// How many buffers the group has.
    #[inline]
    pub fn count(&self) -> u16 {
        self.0.count
    }

    /// The size of each buffer.
    #[inline]
    pub fn buf_len(&self) -> u32 {
        self.0.buf_len
    }

    /// How many buffers the kernel will not pick until pieces of them are
    /// given back.
    #[inline]
    pub fn held(&self) -> u16 {
        self.0.held
    }

    /// Makes the piece of a buffer a completion names the program's.
    /// `None` if the completion names no buffer, or one the kernel was
    /// done with already, or more than the buffer has room for.
    ///
    /// # Safety
    ///
    /// `cqe` must be a completion of an entry that selected from this
    /// group, on the ring the group was made for, given here once, and
    /// **after every completion of the group that came before it**. One
    /// entry at a time may select from the group (a multishot receive,
    /// typically), and it must have been made with a length of 0, which
    /// lets the kernel use as much of a buffer as it has: the place of
    /// each piece is counted from the lengths of those before, which
    /// another order, or a length the kernel is told to keep to but does
    /// not fill, would make wrong.
    pub unsafe fn take(&mut self, cqe: &Cqe) -> Option<Piece> {
        let group = &mut self.0;
        let id = cqe.buffer_id()?;
        if group.get(group.state, id)? != 0 {
            return None;
        }
        let offset = group.get(group.used, id)?;
        let len = cqe.raw_result().max(0) as u32;
        let used = offset
            .checked_add(len)
            .filter(|used| *used <= group.buf_len)?;
        group.set(group.used, id, used);
        let pieces = group.get(group.pieces, id)?;
        if pieces == 0 {
            group.held += 1;
        }
        group.set(group.pieces, id, pieces + 1);
        if !cqe.buffer_more() {
            // The kernel is done with it.
            group.set(group.state, id, 1);
        }
        Some(Piece { id, offset, len })
    }

    /// What the kernel put in a piece of a buffer. Empty for a piece that
    /// is not one this group has given out.
    pub fn bytes(&self, piece: &Piece) -> &[u8] {
        let group = &self.0;
        let held = group.get(group.pieces, piece.id).unwrap_or(0) != 0;
        let used = group.get(group.used, piece.id).unwrap_or(0);
        match piece.offset.checked_add(piece.len) {
            // SAFETY: the kernel has filled the buffer up to `used`, and
            // writes beyond it only; the buffer is not given back to it
            // while a piece is held, nor while `self` is borrowed.
            Some(end) if held && end <= used => unsafe {
                group.bytes(piece.id, piece.offset, piece.len)
            },
            _ => &[],
        }
    }

    /// Ends a piece. The buffer is the kernel's to pick again, whole,
    /// once the kernel is done with it and no piece of it is held: a
    /// write to shared memory, and no system call.
    pub fn give_back(&mut self, piece: Piece) {
        let group = &mut self.0;
        let Some(pieces) = group.get(group.pieces, piece.id).filter(|n| *n != 0) else {
            return;
        };
        group.set(group.pieces, piece.id, pieces - 1);
        if pieces > 1 {
            return;
        }
        group.held -= 1;
        if group.get(group.state, piece.id) == Some(1) {
            group.set(group.state, piece.id, 0);
            group.add(piece.id);
        }
    }
}

impl fmt::Debug for IncBufRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncBufRing")
            .field("group", &self.0.group)
            .field("count", &self.0.count)
            .field("buf_len", &self.0.buf_len)
            .field("held", &self.0.held)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Buffers to send from
// ---------------------------------------------------------------------------

/// A buffer of a [`SendBufRing`] the program fills: [`SendBufRing::get`]
/// makes it, [`SendBufRing::buf_mut`] writes it and
/// [`SendBufRing::queue`] hands it to the kernel.
#[derive(Debug)]
pub struct SendBuf {
    id: u16,
}

impl SendBuf {
    /// The number of the buffer in its group.
    #[inline]
    pub const fn id(&self) -> u16 {
        self.id
    }
}

/// The states of a buffer of a [`SendBufRing`].
const FREE: u8 = 0;
const HELD: u8 = 1;
const QUEUED: u8 = 2;
/// The end of the list of free buffers.
const NONE: u16 = u16::MAX;

/// A group of buffers the kernel *sends from*, which owns their memory:
/// the reverse of a [`BufRing`]. The program fills a buffer and queues it,
/// and an entry that sends from the group
/// ([`Sqe::send`](super::Sqe::send) with
/// [`buffer_select`](super::Sqe::buffer_select), or
/// [`Sqe::send_bundle`](super::Sqe::send_bundle); Linux 6.10) sends what
/// was queued, in the order it was, when it runs. A ring of buffers
/// shared with the kernel, as `BufRing` is (`IORING_REGISTER_PBUF_RING`).
///
/// The point is order: data queued while a send is in flight goes after
/// it, with no second entry racing the first, and a
/// [bundle](super::Sqe::send_bundle) sends all that is queued at once.
///
/// [`get`](Self::get) gives a buffer that is the program's,
/// [`buf_mut`](Self::buf_mut) writes it, [`queue`](Self::queue) makes it
/// the kernel's to send (a write to shared memory, no system call), and
/// [`complete`](Self::complete) makes the buffers a completion says were
/// sent the program's again. ([`queue_bytes`](Self::queue_bytes) does the
/// first three with a copy.)
///
/// What the kernel says is how many bytes it sent and which buffer it
/// started with; it takes the buffers it picks from the ring when it picks
/// them. So a buffer is the program's again once a completion counts it
/// among the bytes sent, or a completion names a buffer queued after it:
/// what a send that failed or stopped short had picked and not sent comes
/// back with the next completion, or with [`reclaim`](Self::reclaim). The
/// data of those buffers is not sent: on a stream, that is a stream the
/// kernel has given up on (a send ends short on an error only).
///
/// Dropping it takes the group from the ring and frees the memory, as a
/// `BufRing` does; the entries that send from the group are what must not
/// outlive it.
pub struct SendBufRing {
    group: Group,
    /// The oldest position of the ring whose buffer is not the program's.
    done: u16,
    /// The first free buffer, and how many there are.
    free: u16,
    available: u16,
}

impl SendBufRing {
    /// Makes the group `group` of `ring`: `count` buffers of `buf_len`
    /// bytes each, all of them the program's to fill. `count` must be a
    /// power of two, at most 32768. Fails as [`BufRing::new`] does.
    pub fn new(ring: &Ring, group: u16, count: u16, buf_len: u32) -> Result<Self> {
        let mut group = Group::new(ring, group, count, buf_len, 0, false)?;
        // Every buffer free, each linked to the next.
        for id in 0..count {
            group.set(group.next, id, if id + 1 < count { id + 1 } else { NONE });
        }
        Ok(Self {
            group,
            done: 0,
            free: 0,
            available: count,
        })
    }

    /// The number of the group, for
    /// [`Sqe::buffer_select`](super::Sqe::buffer_select) and
    /// [`Sqe::send_bundle`](super::Sqe::send_bundle).
    #[inline]
    pub fn group(&self) -> u16 {
        self.group.group
    }

    /// How many buffers the group has.
    #[inline]
    pub fn count(&self) -> u16 {
        self.group.count
    }

    /// The size of each buffer.
    #[inline]
    pub fn buf_len(&self) -> u32 {
        self.group.buf_len
    }

    /// How many buffers [`get`](Self::get) can give.
    #[inline]
    pub fn available(&self) -> u16 {
        self.available
    }

    /// How many buffers are queued and not yet counted as sent.
    #[inline]
    pub fn queued(&self) -> u16 {
        self.group.tail.wrapping_sub(self.done)
    }

    /// A buffer to fill, if one is free.
    pub fn get(&mut self) -> Option<SendBuf> {
        let group = &mut self.group;
        let id = self.free;
        if group.get(group.state, id)? != FREE {
            return None;
        }
        self.free = group.get(group.next, id)?;
        self.available -= 1;
        group.set(group.state, id, HELD);
        Some(SendBuf { id })
    }

    /// The memory of a buffer [`get`](Self::get) gave: [`buf_len`](Self::buf_len)
    /// bytes, as the program last left them. Empty for a buffer that is
    /// not one this group has given out.
    pub fn buf_mut(&mut self, buf: &mut SendBuf) -> &mut [u8] {
        let group = &mut self.group;
        if group.get(group.state, buf.id) != Some(HELD) {
            return &mut [];
        }
        let start = usize::from(buf.id) * group.buf_len as usize;
        // SAFETY: the buffer is the program's: the kernel has not been
        // given it, or is done with it. It is borrowed with `self`.
        unsafe {
            core::slice::from_raw_parts_mut(group.bufs.add(start).as_ptr(), group.buf_len as usize)
        }
    }

    /// Queues the first `len` bytes of a buffer, after what is queued
    /// already: the next send from the group sends them. A write to shared
    /// memory, and no system call. With `len` 0 the buffer is free again,
    /// and nothing is queued; a `len` beyond the buffer is the buffer.
    pub fn queue(&mut self, buf: SendBuf, len: u32) {
        let group = &mut self.group;
        if group.get(group.state, buf.id) != Some(HELD) {
            // Not one this group has given out.
            return;
        }
        if len == 0 {
            self.release(buf.id);
            return;
        }
        let len = len.min(group.buf_len);
        group.set(group.state, buf.id, QUEUED);
        group.add_len(buf.id, len);
        group.set(group.used, buf.id, len);
    }

    /// Copies as much of `data` as free buffers take into them, and
    /// queues them: returns how many bytes it took.
    pub fn queue_bytes(&mut self, data: &[u8]) -> usize {
        let mut taken = 0;
        while taken < data.len() {
            let Some(mut buf) = self.get() else { break };
            let room = self.buf_mut(&mut buf);
            let len = room.len().min(data.len() - taken);
            room[..len].copy_from_slice(&data[taken..taken + len]);
            taken += len;
            self.queue(buf, len as u32);
        }
        taken
    }

    /// Makes the buffer `id` free.
    fn release(&mut self, id: u16) {
        let group = &mut self.group;
        group.set(group.state, id, FREE);
        group.set(group.next, id, self.free);
        self.free = id;
        self.available += 1;
    }

    /// Makes the buffers from the oldest queued to the position `to` (not
    /// included) free: the kernel is done with them.
    fn release_to(&mut self, to: u16) -> u16 {
        let mut released = 0;
        while self.done != to {
            let group = &self.group;
            let place = self.done & (group.count - 1);
            if let Some(id) = group.get(group.slot, place)
                && group.get(group.state, id) == Some(QUEUED)
            {
                self.release(id);
                released += 1;
            }
            self.done = self.done.wrapping_add(1);
        }
        released
    }

    /// Makes the buffers a completion of a send from this group says the
    /// kernel is done with the program's again, and returns how many
    /// there were: those it sent the bytes of (the last perhaps in part),
    /// and those queued before the buffer the completion names, which an
    /// earlier send picked and did not send. `None` if the completion
    /// names no buffer queued here (a send that found none, `ENOBUFS`).
    ///
    /// # Safety
    ///
    /// `cqe` must be a completion of an entry that sent from this group,
    /// on the ring the group was made for, given here once, and in the
    /// order they came. **One entry at a time may send from the group**:
    /// the buffers before the one a completion names are counted as done
    /// with, which those another entry still sends from are not.
    pub unsafe fn complete(&mut self, cqe: &Cqe) -> Option<u16> {
        let group = &self.group;
        let first = cqe.buffer_id()?;
        if group.get(group.state, first)? != QUEUED {
            return None;
        }
        let start = group.get(group.position, first)?;
        let queued = group.tail.wrapping_sub(self.done);
        if start.wrapping_sub(self.done) >= queued {
            return None;
        }
        let mut released = self.release_to(start);
        // The buffers whose bytes were sent, from the first.
        let mut left = cqe.raw_result().max(0) as u32;
        while left > 0 && self.done != self.group.tail {
            let group = &self.group;
            let id = group.get(group.slot, self.done & (group.count - 1))?;
            left = left.saturating_sub(group.get(group.used, id)?);
            released += self.release_to(self.done.wrapping_add(1));
        }
        Some(released)
    }

    /// Asks the kernel how far it has taken buffers from the ring, and
    /// makes those it took the program's again: what a send that failed
    /// or stopped short picked and did not send. Returns how many
    /// (`IORING_REGISTER_PBUF_STATUS`, Linux 6.8; every kernel that sends
    /// from a group has it).
    ///
    /// # Safety
    ///
    /// No entry that sends from the group may be in flight: the kernel
    /// takes a buffer when it picks it, not when it is done with it.
    pub unsafe fn reclaim(&mut self) -> Result<u16> {
        let mut status = sys::BufStatus {
            buf_group: u32::from(self.group.group),
            head: 0,
            resv: [0; 8],
        };
        // SAFETY: the operation reads one structure and writes the head to
        // it.
        unsafe {
            sys::register(
                self.group.fd.as_raw(),
                sys::IORING_REGISTER_PBUF_STATUS,
                (&raw mut status).cast(),
                1,
            )
        }?;
        // The kernel's head is the 16 bits of a position.
        let head = status.head as u16;
        if head.wrapping_sub(self.done) > self.queued() {
            return Err(ErrorKind::Other.into());
        }
        Ok(self.release_to(head))
    }
}

impl fmt::Debug for SendBufRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendBufRing")
            .field("group", &self.group.group)
            .field("count", &self.group.count)
            .field("buf_len", &self.group.buf_len)
            .field("available", &self.available)
            .field("queued", &self.queued())
            .finish_non_exhaustive()
    }
}
