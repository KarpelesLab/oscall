//! Registered I/O (RIO): receives and sends on a socket into memory
//! registered with the system once, whose requests and completions go
//! through queues of the process rather than through a call each.
//!
//! The system's interface is a set of functions the socket's provider
//! hands out (`SIO_GET_MULTIPLE_EXTENSION_FUNCTION_POINTER`) over three
//! objects: a *registered buffer*, which the system writes to and reads
//! from while requests that name a part of it are in flight; a *request
//! queue*, which belongs to one socket and is freed with it; and a
//! *completion queue*, which the completions of requests are taken from.
//! Nothing in it is checked: a buffer deregistered or freed under a
//! request, a request queue used after its socket was closed, a
//! completion queue closed with requests in flight or one with more
//! requests than it has room for, and two threads that use the same queue
//! at once, are all undefined behaviour by Microsoft's documentation.
//!
//! [`RegisteredSocket`] makes it sound by owning all of it at once: the
//! socket, its request queue, a completion queue of its own and one
//! registered buffer, divided into *slots* of the same size. A slot is the
//! program's ([`slot_mut`](RegisteredSocket::slot_mut)) or the system's,
//! from the request that names it ([`recv`](RegisteredSocket::recv),
//! [`send`](RegisteredSocket::send)) to the completion of that request
//! ([`complete`](RegisteredSocket::complete)), and never both: one
//! request at a time per slot, which is also what makes the queues large
//! enough. Everything takes `&mut self`, so that one thread at a time uses
//! the queues; and dropped with requests in flight, it closes the socket,
//! which ends them, and takes their completions before it frees anything,
//! or leaks the memory if they do not come.
//!
//! # Memory of the program's
//!
//! The registered memory may also be the program's (memory of large
//! pages, a mapping, a part of something larger):
//! [`RegisteredSocket::with_memory`] and [`Group::register_memory`]
//! register what they are given, and the program reaches it as it reaches
//! any slot, while the slot is its own. Those are `unsafe`, as the forms
//! of [`Operation`](super::Operation) on memory the caller keeps are: the
//! program answers for the memory being there, and used by nothing else,
//! until it is given back. Dropped, the object that has such memory waits
//! for the requests that name it for as long as it takes, as a
//! [`PinnedOperation`](super::PinnedOperation) does, rather than leak
//! what is not its own; but an object that is forgotten never gives the
//! memory back.
//!
//! # Groups
//!
//! A [`Group`] is the rest of it: several sockets whose request queues
//! complete to one completion queue, several registered buffers
//! (*pools*), the forms with addresses (`RIOReceiveEx`, `RIOSendEx`),
//! several parts of data to a request, deferred requests and those that
//! do not notify, completions told to an I/O completion port, and queues
//! that are resized. What a looser interface would leave to the program,
//! a group tracks:
//!
//! - **Every part of a buffer a request names is lent, slot by slot**:
//!   the data, and the slots of the addresses, the control data and the
//!   flags of the forms with addresses, which the system writes or reads
//!   too. A slot lent is not the program's ([`Group::slot`] is `None`)
//!   and is lent to no other request, until the completion of the
//!   request is taken; a pool with a slot lent is not deregistered.
//! - **The completion queue has room for every request that may
//!   complete to it**: a socket is taken in only if the sums of the
//!   receives and sends of every request queue fit
//!   ([`Group::reserved`]), and neither queue is resized under what
//!   that, or what is in flight, needs. A socket closed with requests in
//!   flight keeps its room until their completions are taken.
//! - **A request queue is used while its socket is open**, and the
//!   group owns its sockets: closing one ([`Group::close_socket`]) is the
//!   group's to do.
//! - One thread at a time: everything that touches a queue takes
//!   `&mut self`.
//! - **The `OVERLAPPED` of the notifications to a port lives as long as
//!   a packet that names it may be queued**: a group that ever asked for
//!   a notification leaks it (32 bytes). Being told that the program took
//!   the packet ([`Group::notified`]) is not enough, as any code that has
//!   the port can queue one with the same number
//!   ([`CompletionPort::post`](super::CompletionPort::post)) while the
//!   system's is still to come.
//!
//! Dropped, a group starts what was deferred, closes its sockets, which
//! ends their requests, and takes their completions before it frees
//! anything; or leaks it all if they do not come, but for the pools of
//! the program's, whose requests it waits for as long as it takes.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt;
use core::mem::ManuallyDrop;
use core::ptr::{self, NonNull};
use core::time::Duration;

use super::{ControlMessages, MessageFlags};
use crate::macros::flags;
use crate::net::{Address, AsSocket, BorrowedSocket, Family, OwnedSocket, Protocol, RawAddr, Type};
use crate::sys::io::Overlapped;
use crate::sys::net::rio::{
    self as rio_sys, Rio, RioBuf, RioExtra, RioResult, WSA_FLAG_REGISTERED_IO,
};
use crate::sys::net::{AF_INET, AF_INET6};
use crate::sys::overlapped as sys;
use crate::{Error, ErrorKind, OwnedHandle, Result};

/// How long a dropped [`RegisteredSocket`] waits for the completions of
/// the requests its closed socket ended, before it leaks its memory.
const DROP_PATIENCE: Duration = Duration::from_secs(5);

/// Creates a socket as [`net::socket`](crate::net::socket) does, that
/// registered I/O can be done on (`WSA_FLAG_REGISTERED_IO`), which a socket
/// must be from its creation: to be bound, connected or accepted on as any
/// other, then given to [`RegisteredSocket::new`].
pub fn socket(family: Family, ty: Type, protocol: Protocol) -> Result<OwnedSocket> {
    let socket = crate::sys::net::socket_with_flags(family, ty, protocol, WSA_FLAG_REGISTERED_IO)?;
    // SAFETY: the socket was just created, and nothing else owns it.
    Ok(unsafe { OwnedSocket::from_raw(socket) })
}

/// What a request was: see [`Completion`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CompletionKind {
    /// A receive into the slot ([`RegisteredSocket::recv`]).
    Receive,
    /// A send from the slot ([`RegisteredSocket::send`]).
    Send,
}

/// A request that completed: see [`RegisteredSocket::complete`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Completion {
    slot: u32,
    kind: CompletionKind,
    /// A Winsock error code, 0 for success.
    status: i32,
    bytes: u32,
}

impl Completion {
    /// A completion that says nothing, to make the buffer
    /// [`RegisteredSocket::complete`] fills.
    pub const EMPTY: Self = Self {
        slot: 0,
        kind: CompletionKind::Receive,
        status: 0,
        bytes: 0,
    };

    /// The slot the request named, which is the program's again.
    #[inline]
    pub fn slot(&self) -> u32 {
        self.slot
    }

    /// Whether it was a receive or a send.
    #[inline]
    pub fn kind(&self) -> CompletionKind {
        self.kind
    }

    /// The count of bytes received into the slot or sent from it, 0 at
    /// the end of a stream; or the error.
    pub fn result(&self) -> Result<usize> {
        if self.status == 0 {
            Ok(self.bytes as usize)
        } else {
            Err(Error::from_raw_os_error(self.status))
        }
    }
}

impl Default for Completion {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// Whose a slot is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Owner {
    Program,
    Receiving,
    Sending,
}

/// A socket, its queues and a registered buffer divided into slots, owned
/// together: see the [module documentation](self).
///
/// ```no_run
/// # fn main() -> oscall::Result<()> {
/// use oscall::io::windows::rio::{self, Completion, RegisteredSocket};
/// use oscall::net::{self, Family, Protocol, Type};
///
/// let socket = rio::socket(Family::Ipv4, Type::Stream, Protocol::Default)?;
/// net::connect(&socket, &"127.0.0.1:8080".parse::<std::net::SocketAddr>().unwrap().into())?;
/// let mut rio = RegisteredSocket::new(socket, 8, 4096)?;
/// rio.slot_mut(0).unwrap()[..5].copy_from_slice(b"hello");
/// rio.send(0, 5)?;
/// rio.recv(1)?;
/// let mut done = [Completion::EMPTY; 8];
/// let mut left = 2;
/// while left > 0 {
///     let count = rio.complete(&mut done, None)?;
///     for completion in &done[..count] {
///         let bytes = completion.result()?;
///         println!("slot {}: {bytes} bytes", completion.slot());
///     }
///     left -= count;
/// }
/// # Ok(())
/// # }
/// ```
pub struct RegisteredSocket {
    rio: Rio,
    /// Closed first when this is dropped: the request queue goes with it.
    socket: ManuallyDrop<OwnedSocket>,
    requests: *mut c_void,
    completions: *mut c_void,
    /// Set by the completion queue when it was told to notify and has a
    /// completion.
    event: ManuallyDrop<OwnedHandle>,
    /// The registered memory: `slots * slot_size` bytes, allocated by
    /// `Box` if `owned`, the program's otherwise; never moved and never
    /// referred to whole.
    memory: NonNull<u8>,
    owned: bool,
    buffer: *mut c_void,
    slot_size: u32,
    slots: Vec<Owner>,
    in_flight: usize,
}

// SAFETY: the system does not care which thread uses the queues, and
// `&mut self` lets one at a time.
unsafe impl Send for RegisteredSocket {}

impl RegisteredSocket {
    /// Takes `socket`, made by [`socket`] and connected (or, for
    /// datagrams, connected to the one peer it sends to), and gives it
    /// `slots` slots of `slot_size` bytes each, all the program's to
    /// begin with: one registered buffer, zeroed, a request queue with
    /// room for `slots` requests each way, and a completion queue of
    /// twice `slots` entries, which is what the system asks of it for
    /// such a request queue.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for no slot,
    /// slots of no byte, or more than `u32::MAX` bytes in all; and with
    /// what the system says, for a socket that was not made for
    /// registered I/O among others. On a failure the socket is closed.
    ///
    /// `RIORegisterBuffer`, `RIOCreateCompletionQueue` (with an event)
    /// and `RIOCreateRequestQueue`.
    pub fn new(socket: OwnedSocket, slots: u32, slot_size: u32) -> Result<Self> {
        let len = slots
            .checked_mul(slot_size)
            .filter(|&len| len != 0)
            .ok_or(ErrorKind::InvalidInput)?;
        let mut memory = Vec::new();
        memory
            .try_reserve_exact(len as usize)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        memory.resize(len as usize, 0u8);
        let memory = Box::into_raw(memory.into_boxed_slice()).cast::<u8>();
        // SAFETY: from a `Box`, which is never null.
        let memory = unsafe { NonNull::new_unchecked(memory) };
        // SAFETY: the memory is this object's until it deregisters it.
        let made = unsafe { Self::with(socket, memory, true, slots, slot_size) };
        if made.is_err() {
            // SAFETY: the memory came from a boxed slice of `len` bytes,
            // which nothing uses any more.
            drop(unsafe {
                Box::from_raw(ptr::slice_from_raw_parts_mut(memory.as_ptr(), len as usize))
            });
        }
        made
    }

    /// [`new`](Self::new), on memory the program brings rather than
    /// memory of this object's: the `slots * slot_size` bytes at
    /// `memory` (of large pages, of a mapping...), registered as they
    /// are, not zeroed. The program reaches them as it reaches the slots
    /// of [`new`](Self::new): those that are its own, through
    /// [`slot`](Self::slot) and [`slot_mut`](Self::slot_mut).
    ///
    /// Fails as [`new`](Self::new) does, and with
    /// [`InvalidInput`](ErrorKind::InvalidInput) for a null address. On a
    /// failure the socket is closed, and the memory is the program's
    /// again.
    ///
    /// `RIORegisterBuffer`, `RIOCreateCompletionQueue` (with an event)
    /// and `RIOCreateRequestQueue`.
    ///
    /// # Safety
    ///
    /// The `slots * slot_size` bytes at `memory` must be readable and
    /// writable, and nothing but this object may read or write them, from
    /// this call until it is dropped, and for ever if it never is
    /// (forgotten, leaked): the system writes and reads them while the
    /// requests that name them are in flight, and Microsoft's
    /// documentation makes undefined a buffer freed or deregistered under
    /// a request. Dropping this waits for that, for as long as it takes:
    /// it closes the socket, which ends the requests, and gives the
    /// memory back once their completions came.
    pub unsafe fn with_memory(
        socket: OwnedSocket,
        memory: *mut u8,
        slots: u32,
        slot_size: u32,
    ) -> Result<Self> {
        let memory = NonNull::new(memory).ok_or(ErrorKind::InvalidInput)?;
        // SAFETY: the caller's contract.
        unsafe { Self::with(socket, memory, false, slots, slot_size) }
    }

    /// Registers `memory` and makes the queues.
    ///
    /// # Safety
    ///
    /// As [`with_memory`](Self::with_memory) for memory of the program's
    /// (`owned` false). Memory of this object's is freed by its drop, or
    /// by the caller if this fails.
    unsafe fn with(
        socket: OwnedSocket,
        memory: NonNull<u8>,
        owned: bool,
        slots: u32,
        slot_size: u32,
    ) -> Result<Self> {
        let len = slots
            .checked_mul(slot_size)
            .filter(|&len| len != 0)
            .ok_or(ErrorKind::InvalidInput)?;
        let rio = Rio::of(socket.as_raw())?;
        let event = sys::event_new()?;
        let mut states = Vec::new();
        states
            .try_reserve_exact(slots as usize)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        states.resize(slots as usize, Owner::Program);
        // SAFETY: the memory is this object's until it deregisters it, by
        // the caller's contract.
        let buffer = unsafe { rio.register(memory.as_ptr(), len) }?;
        // The system counts the receives and the sends of the request
        // queue apart, and wants room for both in the completion queue
        // (`WSAENOBUFS` otherwise), though no more than `slots` requests
        // are ever in flight.
        let entries = slots.saturating_mul(2);
        let completions = match rio.create_completion_queue(entries, event.as_raw()) {
            Ok(queue) => queue,
            Err(error) => {
                // SAFETY: no request was made.
                unsafe { rio.deregister(buffer) };
                return Err(error);
            }
        };
        let requests = match rio.create_request_queue(socket.as_raw(), slots, completions) {
            Ok(queue) => queue,
            Err(error) => {
                // SAFETY: no request was made.
                unsafe {
                    rio.close_completion_queue(completions);
                    rio.deregister(buffer);
                }
                return Err(error);
            }
        };
        Ok(Self {
            rio,
            socket: ManuallyDrop::new(socket),
            requests,
            completions,
            event: ManuallyDrop::new(event),
            memory,
            owned,
            buffer,
            slot_size,
            slots: states,
            in_flight: 0,
        })
    }

    /// The socket, to set options on or to shut down. It stays this
    /// object's: its requests are made through this object.
    pub fn socket(&self) -> BorrowedSocket<'_> {
        self.socket.as_socket()
    }

    /// How many slots there are.
    #[inline]
    pub fn slots(&self) -> u32 {
        self.slots.len() as u32
    }

    /// How many bytes a slot has.
    #[inline]
    pub fn slot_size(&self) -> u32 {
        self.slot_size
    }

    /// How many requests are in flight.
    #[inline]
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Whether the slot is the program's: not out of range, and named by
    /// no request in flight.
    #[inline]
    pub fn is_free(&self, slot: u32) -> bool {
        self.slots.get(slot as usize) == Some(&Owner::Program)
    }

    fn slot_ptr(&self, slot: u32) -> *mut u8 {
        // SAFETY: within the memory, whose length is the slots times their
        // size.
        unsafe {
            self.memory
                .as_ptr()
                .add(slot as usize * self.slot_size as usize)
        }
    }

    /// The bytes of the slot: `None` if it is out of range or the
    /// system's (named by a request in flight).
    pub fn slot(&self, slot: u32) -> Option<&[u8]> {
        if !self.is_free(slot) {
            return None;
        }
        // SAFETY: the slot is the program's: the system does not touch
        // it, and nothing writes it while `self` is borrowed.
        Some(unsafe { core::slice::from_raw_parts(self.slot_ptr(slot), self.slot_size as usize) })
    }

    /// [`slot`](Self::slot), to write: what a send is to send.
    pub fn slot_mut(&mut self, slot: u32) -> Option<&mut [u8]> {
        if !self.is_free(slot) {
            return None;
        }
        // SAFETY: as in `slot`, and `self` is borrowed mutably.
        Some(unsafe {
            core::slice::from_raw_parts_mut(self.slot_ptr(slot), self.slot_size as usize)
        })
    }

    fn post(&mut self, slot: u32, len: u32, send: bool) -> Result<()> {
        match self.slots.get(slot as usize) {
            None => return Err(ErrorKind::InvalidInput.into()),
            Some(Owner::Program) => {}
            Some(_) => return Err(ErrorKind::ResourceBusy.into()),
        }
        if len > self.slot_size {
            return Err(ErrorKind::InvalidInput.into());
        }
        let buf = RioBuf {
            id: self.buffer,
            offset: slot * self.slot_size,
            len,
        };
        // SAFETY: the request queue lives with the socket, which this
        // object owns; the part is of the registered buffer, in a slot
        // that is the system's from now until its completion is taken,
        // and there is room for the request: one per slot.
        unsafe { self.rio.post(self.requests, &buf, send, slot as usize) }?;
        self.slots[slot as usize] = if send {
            Owner::Sending
        } else {
            Owner::Receiving
        };
        self.in_flight += 1;
        Ok(())
    }

    /// Asks for a receive into the whole of `slot`, which is the
    /// system's until the request completes.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for a slot out
    /// of range, with [`ResourceBusy`](ErrorKind::ResourceBusy) for one a
    /// request in flight names, and with what the system says.
    ///
    /// `RIOReceive`.
    pub fn recv(&mut self, slot: u32) -> Result<()> {
        self.post(slot, self.slot_size, false)
    }

    /// Asks for the first `len` bytes of `slot` to be sent: as
    /// [`recv`](Self::recv), and `InvalidInput` for more than a slot.
    ///
    /// `RIOSend`.
    pub fn send(&mut self, slot: u32, len: u32) -> Result<()> {
        self.post(slot, len, true)
    }

    /// Takes completions into `completions`, without waiting.
    fn take(&mut self, completions: &mut [Completion]) -> Result<usize> {
        let mut results = [RioResult::EMPTY; 16];
        let mut taken = 0;
        while taken < completions.len() {
            let room = (completions.len() - taken).min(results.len());
            // SAFETY: the completion queue is this object's.
            let count = unsafe { self.rio.dequeue(self.completions, &mut results[..room]) }?;
            for result in &results[..count] {
                let slot = result.request_context as usize;
                let kind = match self.slots.get(slot) {
                    Some(Owner::Receiving) => CompletionKind::Receive,
                    Some(Owner::Sending) => CompletionKind::Send,
                    // Not a request of this object: the queue is its own,
                    // so this does not happen.
                    _ => continue,
                };
                self.slots[slot] = Owner::Program;
                self.in_flight -= 1;
                completions[taken] = Completion {
                    slot: slot as u32,
                    kind,
                    status: result.status,
                    bytes: result.bytes,
                };
                taken += 1;
            }
            if count < room {
                break;
            }
        }
        Ok(taken)
    }

    /// Takes the completions of requests, waiting until there is one or
    /// `timeout` passes: their count, written at the start of
    /// `completions`, zero when the timeout passed (or no request is in
    /// flight). `None` waits for as long as it takes, zero only takes
    /// what is there. Each completion gives its slot back to the program.
    ///
    /// An empty buffer fails with [`InvalidInput`](ErrorKind::InvalidInput).
    ///
    /// `RIODequeueCompletion`, and to wait `RIONotify` and the event of
    /// the completion queue. `timeout` is measured on the clock
    /// [`Clock::Monotonic`](crate::time::Clock::Monotonic) reads.
    pub fn complete(
        &mut self,
        completions: &mut [Completion],
        timeout: Option<Duration>,
    ) -> Result<usize> {
        if completions.is_empty() {
            return Err(ErrorKind::InvalidInput.into());
        }
        let deadline = timeout.map(|timeout| {
            crate::sys::time::unbiased().saturating_add(crate::sys::time::to_units(timeout))
        });
        loop {
            let taken = self.take(completions)?;
            if taken > 0 || self.in_flight == 0 {
                return Ok(taken);
            }
            let left = match deadline {
                None => None,
                Some(deadline) => {
                    let left = deadline.saturating_sub(crate::sys::time::unbiased());
                    if left == 0 {
                        return Ok(0);
                    }
                    // Units of 100 ns.
                    Some(Duration::from_nanos(left.saturating_mul(100)))
                }
            };
            // SAFETY: the completion queue is this object's.
            unsafe { self.rio.notify(self.completions) }?;
            // A completion that came before the notification was asked
            // for sets the event at once.
            sys::wait_event(self.event.as_raw(), left);
        }
    }
}

impl Drop for RegisteredSocket {
    fn drop(&mut self) {
        // Closing the socket ends its requests and frees its request
        // queue.
        // SAFETY: the socket is dropped once, here, and not used again.
        unsafe { ManuallyDrop::drop(&mut self.socket) };
        if self.in_flight > 0 {
            let mut completions = [Completion::EMPTY; 16];
            // Memory of the program's is waited for as long as it takes:
            // it is not this object's to leak.
            let deadline = self.owned.then(|| {
                crate::sys::time::unbiased()
                    .saturating_add(crate::sys::time::to_units(DROP_PATIENCE))
            });
            while self.in_flight > 0 {
                let wait = match deadline {
                    None => None,
                    Some(deadline) => {
                        let left = deadline.saturating_sub(crate::sys::time::unbiased());
                        if left == 0 {
                            break;
                        }
                        Some(Duration::from_nanos(left.saturating_mul(100)))
                    }
                };
                if self.complete(&mut completions, wait).is_err() {
                    if self.owned {
                        break;
                    }
                    // SAFETY: no memory is involved.
                    unsafe { crate::sys::io::Sleep(1) };
                }
            }
            if self.in_flight > 0 {
                // The system may still write the memory, complete to the
                // queue and set its event: all of it is its own from now
                // on, the handle of the event too, whose number is not to
                // be given to another.
                return;
            }
        }
        let len = self.slots.len() * self.slot_size as usize;
        // SAFETY: no request is in flight: the buffer, the completion
        // queue and its event are used by nothing, and memory of this
        // object's came from a boxed slice of `len` bytes.
        unsafe {
            self.rio.deregister(self.buffer);
            self.rio.close_completion_queue(self.completions);
            ManuallyDrop::drop(&mut self.event);
            if self.owned {
                drop(Box::from_raw(ptr::slice_from_raw_parts_mut(
                    self.memory.as_ptr(),
                    len,
                )));
            }
        }
    }
}

impl AsSocket for RegisteredSocket {
    #[inline]
    fn as_socket(&self) -> BorrowedSocket<'_> {
        self.socket()
    }
}

impl fmt::Debug for RegisteredSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredSocket")
            .field("socket", &*self.socket)
            .field("slots", &self.slots.len())
            .field("slot_size", &self.slot_size)
            .field("in_flight", &self.in_flight)
            .finish_non_exhaustive()
    }
}

/// A part of a pool of a [`Group`]: the slot `index` of the pool `pool`
/// (the number [`Group::register`] returned).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Slot {
    /// The pool.
    pub pool: u32,
    /// The slot within it.
    pub index: u32,
}

impl Slot {
    /// The slot `index` of the pool `pool`.
    #[inline]
    pub const fn new(pool: u32, index: u32) -> Self {
        Self { pool, index }
    }
}

/// The bytes of a slot a request receives into or sends from: `len`
/// bytes from `offset` in the slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Part {
    slot: Slot,
    offset: u32,
    len: u32,
}

impl Part {
    /// The first `len` bytes of `slot`.
    #[inline]
    pub const fn new(slot: Slot, len: u32) -> Self {
        Self {
            slot,
            offset: 0,
            len,
        }
    }

    /// `len` bytes of `slot` from `offset`.
    #[inline]
    pub const fn at(slot: Slot, offset: u32, len: u32) -> Self {
        Self { slot, offset, len }
    }
}

/// What a request of a [`Group`] names besides its data, for the forms
/// with addresses (`RIOReceiveEx`, `RIOSendEx`): slots where the local and
/// the remote address of a datagram are read or written
/// (`SOCKADDR_INET`, 28 bytes, at an offset that is a multiple of four),
/// its control data (at a multiple of eight) and its flags (a `DWORD`).
/// Each is lent with the request, as its data is.
///
/// A receive writes them: [`Group::address`], [`Group::control_messages`]
/// and [`Group::message_flags`] read them once it is complete. A send
/// reads the remote address, which [`Group::set_address`] writes, the
/// local one, and control data a
/// [`ControlBuilder`](super::ControlBuilder) wrote into the slot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MessageSlots {
    local: Option<Slot>,
    remote: Option<Slot>,
    control: Option<(Slot, u32)>,
    flags: Option<Slot>,
}

impl MessageSlots {
    /// Nothing besides the data: the plain forms (`RIOReceive`,
    /// `RIOSend`).
    pub const fn new() -> Self {
        Self {
            local: None,
            remote: None,
            control: None,
            flags: None,
        }
    }

    /// The local address of the datagram (`pLocalAddress`).
    pub const fn local(mut self, slot: Slot) -> Self {
        self.local = Some(slot);
        self
    }

    /// The remote address of the datagram (`pRemoteAddress`): where a
    /// receive writes the address of the sender, where a send finds the
    /// address it sends to.
    pub const fn remote(mut self, slot: Slot) -> Self {
        self.remote = Some(slot);
        self
    }

    /// `len` bytes of control data at the start of `slot`
    /// (`pControlContext`): room for what a receive tells, or what a
    /// send sends.
    pub const fn control(mut self, slot: Slot, len: u32) -> Self {
        self.control = Some((slot, len));
        self
    }

    /// The flags of a received datagram (`pFlags`).
    pub const fn flags(mut self, slot: Slot) -> Self {
        self.flags = Some(slot);
        self
    }
}

flags! {
    /// How a request of a [`Group`] is made (`RIO_MSG_*`).
    pub struct RequestFlags: u32 {
        /// Its completion does not set off a notification
        /// (`RIO_MSG_DONT_NOTIFY`): [`Group::complete`] finds it by
        /// looking, every millisecond, while such a request is in flight.
        const DONT_NOTIFY = rio_sys::RIO_MSG_DONT_NOTIFY;
        /// It is queued and not started, until a later request without
        /// the flag or [`Group::commit`] (`RIO_MSG_DEFER`).
        const DEFER = rio_sys::RIO_MSG_DEFER;
        /// A receive completes when its parts are full, the connection
        /// ends or fails (`RIO_MSG_WAITALL`). For receives on streams
        /// alone.
        const WAITALL = rio_sys::RIO_MSG_WAITALL;
    }
}

/// A request of a [`Group`] that completed: see [`Group::take`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestCompletion {
    request: u64,
    socket: u32,
    kind: CompletionKind,
    status: i32,
    bytes: u32,
}

impl RequestCompletion {
    /// A completion that says nothing, to make the buffer
    /// [`Group::take`] fills.
    pub const EMPTY: Self = Self {
        request: 0,
        socket: 0,
        kind: CompletionKind::Receive,
        status: 0,
        bytes: 0,
    };

    /// The number [`Group::recv`] or [`Group::send`] returned for the
    /// request; its slots are the program's again.
    #[inline]
    pub fn request(&self) -> u64 {
        self.request
    }

    /// The socket of the request.
    #[inline]
    pub fn socket(&self) -> u32 {
        self.socket
    }

    /// Whether it was a receive or a send.
    #[inline]
    pub fn kind(&self) -> CompletionKind {
        self.kind
    }

    /// The count of bytes received or sent, 0 at the end of a stream; or
    /// the error.
    pub fn result(&self) -> Result<usize> {
        if self.status == 0 {
            Ok(self.bytes as usize)
        } else {
            Err(Error::from_raw_os_error(self.status))
        }
    }
}

impl Default for RequestCompletion {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// A registered buffer of a [`Group`], cut into slots.
struct Pool {
    /// `words` `u64`s from a boxed slice if `owned`, the program's
    /// otherwise: never moved and never referred to whole.
    memory: NonNull<u8>,
    words: usize,
    owned: bool,
    id: *mut c_void,
    slot_size: u32,
    /// Whether each slot is lent to a request in flight.
    lent: Vec<bool>,
    lent_count: usize,
}

impl Pool {
    fn slot_ptr(&self, index: u32) -> *mut u8 {
        // SAFETY: within the memory, which holds every slot.
        unsafe {
            self.memory
                .as_ptr()
                .add(index as usize * self.slot_size as usize)
        }
    }

    /// Frees the memory if it is the pool's; the program's is the
    /// program's again.
    ///
    /// # Safety
    ///
    /// Nothing uses it any more.
    unsafe fn free(&self) {
        if !self.owned {
            return;
        }
        // SAFETY: the memory came from a boxed slice of `words` `u64`s.
        drop(unsafe {
            Box::from_raw(ptr::slice_from_raw_parts_mut(
                self.memory.as_ptr().cast::<u64>(),
                self.words,
            ))
        });
    }
}

/// A socket of a [`Group`] and its request queue.
struct Member {
    /// `None` once closed, while requests it had are still to complete.
    socket: Option<OwnedSocket>,
    requests: *mut c_void,
    receives: u32,
    sends: u32,
    buffers: u32,
    receiving: u32,
    sending: u32,
}

/// A request in flight, and what it was lent.
struct Request {
    id: u64,
    socket: u32,
    kind: CompletionKind,
    quiet: bool,
    slots: Vec<Slot>,
}

/// How a completion queue tells that it has completions.
enum Notice {
    /// It sets an event of its own, which the group waits on.
    Event(ManuallyDrop<OwnedHandle>),
    /// It queues a packet to a port of the program's, with an
    /// `OVERLAPPED` that lives as long as such a packet may be queued:
    /// for good once a notification was asked for (`asked`).
    Port {
        port: ManuallyDrop<OwnedHandle>,
        overlapped: NonNull<Overlapped>,
        asked: bool,
    },
}

/// Registered I/O on several sockets that share one completion queue and
/// several registered buffers, each of which is lent part by part to the
/// requests that name it: the forms with addresses, several parts to a
/// request, deferred requests, completions to a port and queues that
/// grow. See the [module documentation](self#groups).
///
/// ```no_run
/// # fn main() -> oscall::Result<()> {
/// use oscall::io::windows::rio::{
///     self, Group, MessageSlots, Part, RequestCompletion, RequestFlags, Slot,
/// };
/// use oscall::net::{self, Family, Protocol, Type};
///
/// let socket = rio::socket(Family::Ipv4, Type::Datagram, Protocol::Default)?;
/// net::bind(&socket, &"127.0.0.1:5353".parse::<std::net::SocketAddr>().unwrap().into())?;
/// let mut group = Group::new(64)?;
/// let data = group.register(16, 1500)?;
/// let addresses = group.register(16, 32)?;
/// let socket = group.add_socket(socket, 8, 8, 1)?;
/// // A datagram in, and where it came from.
/// let request = group.recv(
///     socket,
///     &[Part::new(Slot::new(data, 0), 1500)],
///     &MessageSlots::new().remote(Slot::new(addresses, 0)),
///     RequestFlags::empty(),
/// )?;
/// let mut done = [RequestCompletion::EMPTY; 8];
/// let count = group.complete(&mut done, None)?;
/// for completion in &done[..count] {
///     if completion.request() == request {
///         let len = completion.result()?;
///         let from = group.address(Slot::new(addresses, 0));
///         println!("{len} bytes from {from:?}");
///     }
/// }
/// # Ok(())
/// # }
/// ```
pub struct Group {
    rio: Rio,
    completions: *mut c_void,
    capacity: u32,
    /// The entries the request queues of the sockets may fill: never
    /// more than `capacity`.
    reserved: u64,
    notice: Notice,
    pools: Vec<Option<Pool>>,
    members: Vec<Option<Member>>,
    /// Indexed by the context of a request.
    requests: Vec<Option<Request>>,
    /// The indexes of `requests` that are free.
    free: Vec<usize>,
    next_id: u64,
    in_flight: usize,
    /// The requests in flight that do not notify.
    quiet: usize,
}

// SAFETY: the system does not care which thread uses the queues, and
// `&mut self` lets one at a time; `&self` reads slots that are the
// program's.
unsafe impl Send for Group {}
// SAFETY: as above.
unsafe impl Sync for Group {}

/// A socket made for registered I/O, to ask the provider for its table.
fn table() -> Result<Rio> {
    let socket = socket(Family::Ipv4, Type::Datagram, Protocol::Default)
        .or_else(|_| socket(Family::Ipv6, Type::Datagram, Protocol::Default))?;
    Rio::of(socket.as_raw())
}

impl Group {
    /// Makes a group with a completion queue of `capacity` entries, which
    /// sets an event of its own when it is told to notify: what
    /// [`complete`](Self::complete) waits on. No pool, no socket.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for no entry.
    ///
    /// `RIOCreateCompletionQueue`, with `RIO_EVENT_COMPLETION`.
    pub fn new(capacity: u32) -> Result<Self> {
        if capacity == 0 {
            return Err(ErrorKind::InvalidInput.into());
        }
        let rio = table()?;
        let event = sys::event_new()?;
        let completions = rio.create_completion_queue(capacity, event.as_raw())?;
        Ok(Self::with(
            rio,
            completions,
            capacity,
            Notice::Event(ManuallyDrop::new(event)),
        ))
    }

    /// Makes a group whose completion queue queues a packet to `port`
    /// when it is told to notify ([`notify`](Self::notify)) and has
    /// completions, with the key `key`; the packet's
    /// [`id`](super::Completion::id) is
    /// [`notification_id`](Self::notification_id). The program waits on
    /// its port, and [`take`](Self::take)s the completions when the packet
    /// comes; [`complete`](Self::complete), which would wait otherwise,
    /// is refused. The group keeps a handle of the port of its own.
    ///
    /// `RIOCreateCompletionQueue`, with `RIO_IOCP_COMPLETION`.
    pub fn with_port(capacity: u32, port: &super::CompletionPort, key: usize) -> Result<Self> {
        if capacity == 0 {
            return Err(ErrorKind::InvalidInput.into());
        }
        let rio = table()?;
        let port = crate::io::duplicate(port)?;
        let overlapped = Box::new(Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            event: ptr::null_mut(),
        });
        let overlapped = NonNull::from(Box::leak(overlapped));
        // SAFETY: the structure lives with the group, and longer if a
        // packet that names it may still be queued.
        let completions = unsafe {
            rio.create_completion_queue_port(
                capacity,
                port.as_raw(),
                key,
                overlapped.as_ptr().cast(),
            )
        };
        let completions = match completions {
            Ok(completions) => completions,
            Err(error) => {
                // SAFETY: from `Box::leak`, and no packet names it.
                drop(unsafe { Box::from_raw(overlapped.as_ptr()) });
                return Err(error);
            }
        };
        let notice = Notice::Port {
            port: ManuallyDrop::new(port),
            overlapped,
            asked: false,
        };
        Ok(Self::with(rio, completions, capacity, notice))
    }

    fn with(rio: Rio, completions: *mut c_void, capacity: u32, notice: Notice) -> Self {
        Self {
            rio,
            completions,
            capacity,
            reserved: 0,
            notice,
            pools: Vec::new(),
            members: Vec::new(),
            requests: Vec::new(),
            free: Vec::new(),
            next_id: 1,
            in_flight: 0,
            quiet: 0,
        }
    }

    /// How many entries the completion queue has.
    #[inline]
    pub fn capacity(&self) -> u32 {
        self.capacity
    }

    /// How many entries the sockets may fill: the sums of their receives
    /// and sends, of the sockets closed with requests still in flight
    /// too.
    #[inline]
    pub fn reserved(&self) -> u64 {
        self.reserved
    }

    /// How many requests are in flight.
    #[inline]
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Registers a pool of `slots` slots of `slot_size` bytes each,
    /// zeroed, all the program's to begin with, and returns its number.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for no slot,
    /// slots of no byte or more than `u32::MAX` bytes in all.
    ///
    /// `RIORegisterBuffer`.
    pub fn register(&mut self, slots: u32, slot_size: u32) -> Result<u32> {
        let len = slots
            .checked_mul(slot_size)
            .filter(|&len| len != 0)
            .ok_or(ErrorKind::InvalidInput)?;
        let words = (len as usize).div_ceil(8);
        let mut memory = Vec::new();
        memory
            .try_reserve_exact(words)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        memory.resize(words, 0u64);
        let memory = Box::into_raw(memory.into_boxed_slice()).cast::<u8>();
        // SAFETY: from a `Box`, which is never null.
        let memory = unsafe { NonNull::new_unchecked(memory) };
        // SAFETY: the memory is the pool's until it is deregistered.
        unsafe { self.add_pool(memory, words, true, slots, slot_size) }
    }

    /// [`register`](Self::register), on memory the program brings rather
    /// than memory of the group's: the `slots * slot_size` bytes at
    /// `memory` (of large pages, of a mapping...), at an address that is
    /// a multiple of eight, registered as they are, not zeroed. The
    /// program reaches them as it reaches the slots of any pool: those
    /// that are its own, through [`slot`](Self::slot) and
    /// [`slot_mut`](Self::slot_mut).
    ///
    /// Fails as [`register`](Self::register) does, and with
    /// [`InvalidInput`](ErrorKind::InvalidInput) for a null address or
    /// one that is not a multiple of eight (the slots of addresses,
    /// control data and flags are aligned within the memory, as the
    /// system wants them). On a failure the memory is the program's
    /// again.
    ///
    /// `RIORegisterBuffer`.
    ///
    /// # Safety
    ///
    /// The `slots * slot_size` bytes at `memory` must be readable and
    /// writable, and nothing but the group may read or write them, from
    /// this call until the pool is deregistered
    /// ([`deregister`](Self::deregister), when it succeeds) or the group
    /// dropped, and for ever if neither happens (the group forgotten,
    /// leaked): the system writes and reads them while the requests that
    /// name them are in flight, and Microsoft's documentation makes
    /// undefined a buffer freed or deregistered under a request. A pool
    /// with a slot lent is not deregistered, and dropping the group waits
    /// for the requests that name memory of the program's for as long as
    /// it takes.
    pub unsafe fn register_memory(
        &mut self,
        memory: *mut u8,
        slots: u32,
        slot_size: u32,
    ) -> Result<u32> {
        let memory = NonNull::new(memory)
            .filter(|memory| memory.as_ptr().addr().is_multiple_of(8))
            .ok_or(ErrorKind::InvalidInput)?;
        // SAFETY: the caller's contract.
        unsafe { self.add_pool(memory, 0, false, slots, slot_size) }
    }

    /// Registers `memory` as a pool, and returns its number.
    ///
    /// # Safety
    ///
    /// As [`register_memory`](Self::register_memory) for memory of the
    /// program's (`owned` false). Memory of the group's, `words` `u64`s
    /// from a boxed slice, is the pool's: freed with it, and here if this
    /// fails.
    unsafe fn add_pool(
        &mut self,
        memory: NonNull<u8>,
        words: usize,
        owned: bool,
        slots: u32,
        slot_size: u32,
    ) -> Result<u32> {
        let mut pool = Pool {
            memory,
            words,
            owned,
            id: ptr::null_mut(),
            slot_size,
            lent: Vec::new(),
            lent_count: 0,
        };
        let len = slots
            .checked_mul(slot_size)
            .filter(|&len| len != 0)
            .ok_or(ErrorKind::InvalidInput);
        let reserved = len.and_then(|len| {
            pool.lent
                .try_reserve_exact(slots as usize)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            self.pools
                .try_reserve(1)
                .map_err(|_| ErrorKind::OutOfMemory)?;
            Ok(len)
        });
        let len = match reserved {
            Ok(len) => len,
            Err(kind) => {
                // SAFETY: nothing uses it.
                unsafe { pool.free() };
                return Err(kind.into());
            }
        };
        pool.lent.resize(slots as usize, false);
        // SAFETY: the memory is the pool's until it is deregistered, by
        // the caller's contract.
        match unsafe { self.rio.register(memory.as_ptr(), len) } {
            Ok(id) => pool.id = id,
            Err(error) => {
                // SAFETY: nothing uses it.
                unsafe { pool.free() };
                return Err(error);
            }
        }
        let index = match self.pools.iter().position(Option::is_none) {
            Some(index) => {
                self.pools[index] = Some(pool);
                index
            }
            None => {
                self.pools.push(Some(pool));
                self.pools.len() - 1
            }
        };
        Ok(index as u32)
    }

    /// Deregisters the pool `pool` and frees its memory; its number may
    /// be given to another.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for no such
    /// pool, and with [`ResourceBusy`](ErrorKind::ResourceBusy) while a
    /// request in flight names one of its slots.
    ///
    /// `RIODeregisterBuffer`.
    pub fn deregister(&mut self, pool: u32) -> Result<()> {
        let entry = self
            .pools
            .get_mut(pool as usize)
            .ok_or(ErrorKind::InvalidInput)?;
        match entry {
            None => return Err(ErrorKind::InvalidInput.into()),
            Some(pool) if pool.lent_count > 0 => return Err(ErrorKind::ResourceBusy.into()),
            Some(_) => {}
        }
        let pool = entry.take().ok_or(ErrorKind::InvalidInput)?;
        // SAFETY: no request in flight names the buffer, and none will.
        unsafe {
            self.rio.deregister(pool.id);
            pool.free();
        }
        Ok(())
    }

    fn pool(&self, slot: Slot) -> Option<&Pool> {
        self.pools.get(slot.pool as usize)?.as_ref()
    }

    /// Whether `slot` is the program's: of a pool, in range, and named
    /// by no request in flight.
    pub fn is_free(&self, slot: Slot) -> bool {
        self.pool(slot)
            .and_then(|pool| pool.lent.get(slot.index as usize))
            == Some(&false)
    }

    /// The bytes of `slot`: `None` if it is not
    /// [the program's](Self::is_free).
    pub fn slot(&self, slot: Slot) -> Option<&[u8]> {
        if !self.is_free(slot) {
            return None;
        }
        let pool = self.pool(slot)?;
        // SAFETY: the slot is the program's: the system does not touch
        // it, and nothing writes it while `self` is borrowed.
        Some(unsafe {
            core::slice::from_raw_parts(pool.slot_ptr(slot.index), pool.slot_size as usize)
        })
    }

    /// [`slot`](Self::slot), to write.
    pub fn slot_mut(&mut self, slot: Slot) -> Option<&mut [u8]> {
        if !self.is_free(slot) {
            return None;
        }
        let pool = self.pool(slot)?;
        // SAFETY: as in `slot`, and `self` is borrowed mutably.
        Some(unsafe {
            core::slice::from_raw_parts_mut(pool.slot_ptr(slot.index), pool.slot_size as usize)
        })
    }

    /// Writes `addr`, an Internet address, into `slot` as a
    /// `SOCKADDR_INET`: what a send to that address names
    /// ([`MessageSlots::remote`]).
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for a slot
    /// that is not the program's or has no room, and for another kind of
    /// address.
    pub fn set_address(&mut self, slot: Slot, addr: &Address) -> Result<()> {
        if addr.as_ip().is_none() {
            return Err(ErrorKind::InvalidInput.into());
        }
        let raw = RawAddr::encode(addr)?;
        let bytes = self.slot_mut(slot).ok_or(ErrorKind::InvalidInput)?;
        let room = bytes
            .get_mut(..rio_sys::SOCKADDR_INET_LEN as usize)
            .ok_or(ErrorKind::InvalidInput)?;
        room.fill(0);
        room[..raw.bytes().len()].copy_from_slice(raw.bytes());
        Ok(())
    }

    /// The Internet address in `slot`, as a receive wrote it
    /// (`SOCKADDR_INET`): `None` if the slot is not the program's, or
    /// holds no such address.
    pub fn address(&self, slot: Slot) -> Option<Address> {
        let bytes = self
            .slot(slot)?
            .get(..rio_sys::SOCKADDR_INET_LEN as usize)?;
        let mut raw = RawAddr::new();
        // SAFETY: the address has room for more than 28 bytes, and the
        // two do not overlap.
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), raw.as_mut_ptr(), bytes.len()) };
        // `family` reads nothing of an address of no length: the whole
        // slot is one, until the family says how long it is.
        raw.set_len(bytes.len());
        let len = match raw.family() {
            AF_INET => 16,
            AF_INET6 => 28,
            _ => return None,
        };
        raw.set_len(len);
        raw.decode()
    }

    /// The control messages in `slot`, as a receive wrote them: up to a
    /// length that cannot be one (the slot is zeroed when it is lent to
    /// a receive). `None` if the slot is not the program's.
    ///
    /// A receive writes a `RIO_CMSG_BUFFER` there: a length (a `ULONG`),
    /// then the messages, from the first offset aligned as a `WSACMSGHDR`
    /// is (`RIO_CMSG_BASE_SIZE`: 8 in 64-bit code, 4 in 32-bit; measured
    /// on the CI runners, where the messages read from the start of the
    /// slot were 8 bytes off). The length is not relied on: the messages
    /// end where the zeroes start.
    pub fn control_messages(&self, slot: Slot) -> Option<ControlMessages<'_>> {
        // `WSA_CMSGHDR_ALIGN(sizeof(RIO_CMSG_BUFFER))`: a `WSACMSGHDR`
        // starts with a `SIZE_T`.
        const BASE: usize = 4usize.next_multiple_of(core::mem::align_of::<usize>());
        let bytes = self.slot(slot)?;
        Some(ControlMessages::new(bytes.get(BASE..).unwrap_or(&[])))
    }

    /// The flags in `slot`, as a receive wrote them: `None` if the slot is
    /// not the program's or has no room for them.
    pub fn message_flags(&self, slot: Slot) -> Option<MessageFlags> {
        let bytes = self.slot(slot)?.get(..4)?;
        let raw = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        Some(super::message_flags(raw))
    }

    /// Takes `socket`, made by [`socket`] (and bound, connected or
    /// accepted on as the program needs), into the group, with a request
    /// queue of `receives` receives and `sends` sends in flight at most,
    /// of up to `buffers` parts of data each; and returns its number.
    ///
    /// The completion queue must have room for every request of every
    /// socket: fails with [`InvalidInput`](ErrorKind::InvalidInput) if
    /// [`reserved`](Self::reserved) and these would be more than its
    /// [`capacity`](Self::capacity) ([`resize`](Self::resize) first), or
    /// for no buffer, and with what the system says (Microsoft's
    /// documentation has one buffer to a request on Windows 8, and does
    /// not say what later versions take). On a failure the socket is
    /// closed.
    ///
    /// `RIOCreateRequestQueue`.
    pub fn add_socket(
        &mut self,
        socket: OwnedSocket,
        receives: u32,
        sends: u32,
        buffers: u32,
    ) -> Result<u32> {
        let entries = u64::from(receives) + u64::from(sends);
        if buffers == 0 || self.reserved + entries > u64::from(self.capacity) {
            return Err(ErrorKind::InvalidInput.into());
        }
        self.members
            .try_reserve(1)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        let index = self
            .members
            .iter()
            .position(Option::is_none)
            .unwrap_or(self.members.len());
        let requests = self.rio.create_request_queue_with(
            socket.as_raw(),
            receives,
            sends,
            buffers,
            self.completions,
            index,
        )?;
        let member = Member {
            socket: Some(socket),
            requests,
            receives,
            sends,
            buffers,
            receiving: 0,
            sending: 0,
        };
        if index == self.members.len() {
            self.members.push(Some(member));
        } else {
            self.members[index] = Some(member);
        }
        self.reserved += entries;
        Ok(index as u32)
    }

    fn member(&self, socket: u32) -> Option<&Member> {
        self.members.get(socket as usize)?.as_ref()
    }

    /// The socket `socket`, to set options on or shut down: `None` for
    /// no such socket, and once closed.
    pub fn socket(&self, socket: u32) -> Option<BorrowedSocket<'_>> {
        Some(self.member(socket)?.socket.as_ref()?.as_socket())
    }

    /// Closes the socket `socket`, and with it its request queue: its
    /// requests in flight end (with `WSA_OPERATION_ABORTED`, by
    /// Microsoft's documentation of `RIOReceive`), and their completions
    /// still come, give their slots back and free the room the socket
    /// had in the completion queue. Its number is then free.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for no such
    /// socket, or one closed already.
    pub fn close_socket(&mut self, socket: u32) -> Result<()> {
        let member = self
            .members
            .get_mut(socket as usize)
            .and_then(Option::as_mut)
            .ok_or(ErrorKind::InvalidInput)?;
        // Closing it frees the request queue, which is not used again.
        drop(member.socket.take().ok_or(ErrorKind::InvalidInput)?);
        self.release(socket);
        Ok(())
    }

    /// Forgets a closed socket once it has no request in flight, and the
    /// room it had.
    fn release(&mut self, socket: u32) {
        let Some(slot) = self.members.get_mut(socket as usize) else {
            return;
        };
        if let Some(member) = slot
            && member.socket.is_none()
            && member.receiving == 0
            && member.sending == 0
        {
            self.reserved -= u64::from(member.receives) + u64::from(member.sends);
            *slot = None;
        }
    }

    /// Gives the completion queue `capacity` entries.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for fewer than
    /// [`reserved`](Self::reserved), which keeps the queue from ever being
    /// too small, and with what the system says.
    ///
    /// `RIOResizeCompletionQueue`.
    pub fn resize(&mut self, capacity: u32) -> Result<()> {
        if capacity == 0 || u64::from(capacity) < self.reserved {
            return Err(ErrorKind::InvalidInput.into());
        }
        // SAFETY: the queue is this object's, and the new size has room
        // for every request that may complete to it.
        unsafe { self.rio.resize_completion_queue(self.completions, capacity) }?;
        self.capacity = capacity;
        Ok(())
    }

    /// Gives the request queue of `socket` room for `receives` receives
    /// and `sends` sends in flight.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for no such
    /// socket (or one closed), for fewer than are in flight either way,
    /// or for more than the completion queue has room for.
    ///
    /// `RIOResizeRequestQueue`.
    pub fn resize_socket(&mut self, socket: u32, receives: u32, sends: u32) -> Result<()> {
        let capacity = u64::from(self.capacity);
        let reserved = self.reserved;
        let member = self
            .members
            .get_mut(socket as usize)
            .and_then(Option::as_mut)
            .filter(|member| member.socket.is_some())
            .ok_or(ErrorKind::InvalidInput)?;
        let old = u64::from(member.receives) + u64::from(member.sends);
        let new = u64::from(receives) + u64::from(sends);
        if receives < member.receiving || sends < member.sending || reserved - old + new > capacity
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        // SAFETY: the queue lives with its socket, which is open; the
        // completion queue has room, and the new counts are no fewer than
        // the requests in flight.
        unsafe {
            self.rio
                .resize_request_queue(member.requests, receives, sends)
        }?;
        member.receives = receives;
        member.sends = sends;
        self.reserved = reserved - old + new;
        Ok(())
    }

    /// The part `part` as the system takes it, if its slot can be lent:
    /// the program's, and the part within it at a multiple of `align`.
    fn rio_buf(&self, slot: Slot, offset: u32, len: u32, align: u32) -> Result<RioBuf> {
        let pool = self.pool(slot).ok_or(ErrorKind::InvalidInput)?;
        match pool.lent.get(slot.index as usize) {
            None => return Err(ErrorKind::InvalidInput.into()),
            Some(true) => return Err(ErrorKind::ResourceBusy.into()),
            Some(false) => {}
        }
        let end = offset.checked_add(len).ok_or(ErrorKind::InvalidInput)?;
        let start = slot.index * pool.slot_size + offset;
        if end > pool.slot_size || !start.is_multiple_of(align) {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(RioBuf {
            id: pool.id,
            offset: start,
            len,
        })
    }

    fn post(
        &mut self,
        socket: u32,
        data: &[Part],
        slots: &MessageSlots,
        flags: RequestFlags,
        kind: CompletionKind,
    ) -> Result<u64> {
        const MAX_PARTS: usize = 16;
        let member = self.member(socket).ok_or(ErrorKind::InvalidInput)?;
        if member.socket.is_none() || data.len() > member.buffers as usize || data.len() > MAX_PARTS
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        let full = match kind {
            CompletionKind::Receive => member.receiving >= member.receives,
            CompletionKind::Send => member.sending >= member.sends,
        };
        if full {
            return Err(ErrorKind::ResourceBusy.into());
        }
        if flags.contains(RequestFlags::WAITALL) && kind == CompletionKind::Send {
            return Err(ErrorKind::InvalidInput.into());
        }
        // What the request is lent, which must be lent once.
        let mut lent = Vec::new();
        lent.try_reserve_exact(data.len() + 4)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        let mut bufs = [RioBuf {
            id: ptr::null_mut(),
            offset: 0,
            len: 0,
        }; MAX_PARTS];
        for (buf, part) in bufs.iter_mut().zip(data) {
            *buf = self.rio_buf(part.slot, part.offset, part.len, 1)?;
            lent.push(part.slot);
        }
        let address = rio_sys::SOCKADDR_INET_LEN;
        let mut extra = RioExtra::default();
        if let Some(slot) = slots.local {
            extra.local = Some(self.rio_buf(slot, 0, address, 4)?);
            lent.push(slot);
        }
        if let Some(slot) = slots.remote {
            extra.remote = Some(self.rio_buf(slot, 0, address, 4)?);
            lent.push(slot);
        }
        if let Some((slot, len)) = slots.control {
            extra.control = Some(self.rio_buf(slot, 0, len, 8)?);
            lent.push(slot);
        }
        if let Some(slot) = slots.flags {
            extra.flags = Some(self.rio_buf(slot, 0, 4, 4)?);
            lent.push(slot);
        }
        for (i, slot) in lent.iter().enumerate() {
            if lent[..i].contains(slot) {
                return Err(ErrorKind::InvalidInput.into());
            }
        }
        // A receive finds its control data and its flags zeroed.
        if kind == CompletionKind::Receive {
            for slot in [slots.control.map(|(slot, _)| slot), slots.flags]
                .into_iter()
                .flatten()
            {
                if let Some(bytes) = self.slot_mut(slot) {
                    bytes.fill(0);
                }
            }
        }
        self.requests
            .try_reserve(1)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        self.free
            .try_reserve(1)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        let index = self.free.pop().unwrap_or(self.requests.len());
        let member = self.member(socket).ok_or(ErrorKind::InvalidInput)?;
        // SAFETY: the request queue lives with the socket, which is open;
        // every part is of a registered buffer, in a slot that is the
        // system's from now until the completion is taken; there is room
        // in the request queue (counted above) and in the completion
        // queue (which has room for every request of every socket).
        let posted = unsafe {
            self.rio.post_with(
                member.requests,
                &bufs[..data.len()],
                &extra,
                kind == CompletionKind::Send,
                flags.bits(),
                index,
            )
        };
        if let Err(error) = posted {
            if index < self.requests.len() {
                self.free.push(index);
            }
            return Err(error);
        }
        for slot in &lent {
            if let Some(Some(pool)) = self.pools.get_mut(slot.pool as usize) {
                pool.lent[slot.index as usize] = true;
                pool.lent_count += 1;
            }
        }
        if let Some(Some(member)) = self.members.get_mut(socket as usize) {
            match kind {
                CompletionKind::Receive => member.receiving += 1,
                CompletionKind::Send => member.sending += 1,
            }
        }
        let quiet = flags.contains(RequestFlags::DONT_NOTIFY);
        let id = self.next_id;
        self.next_id += 1;
        let request = Request {
            id,
            socket,
            kind,
            quiet,
            slots: lent,
        };
        if index == self.requests.len() {
            self.requests.push(Some(request));
        } else {
            self.requests[index] = Some(request);
        }
        self.in_flight += 1;
        self.quiet += usize::from(quiet);
        Ok(id)
    }

    /// Asks for a receive on `socket` into `data`, the parts filled one
    /// after the other, with what `slots` names for the forms with
    /// addresses; returns the number of the request, which its
    /// [completion](RequestCompletion::request) has. Every slot named is
    /// the system's until then.
    ///
    /// Fails with [`InvalidInput`](ErrorKind::InvalidInput) for a socket
    /// or a slot that does not exist, a part beyond its slot, more parts
    /// than the socket was given (16 at most), a slot named twice, or one
    /// for an address, control data or flags that is too small or
    /// misaligned; with [`ResourceBusy`](ErrorKind::ResourceBusy) for a
    /// slot a request in flight names, or a socket that has as many
    /// receives in flight as its queue holds; with
    /// [`Unsupported`](ErrorKind::Unsupported) for the forms with
    /// addresses where the provider has none; and with what the system
    /// says, which then started nothing.
    ///
    /// `RIOReceive`, or `RIOReceiveEx`.
    pub fn recv(
        &mut self,
        socket: u32,
        data: &[Part],
        slots: &MessageSlots,
        flags: RequestFlags,
    ) -> Result<u64> {
        self.post(socket, data, slots, flags, CompletionKind::Receive)
    }

    /// Asks for `data` to be sent on `socket`, the parts one after the
    /// other, with what `slots` names: as [`recv`](Self::recv), and
    /// [`InvalidInput`](ErrorKind::InvalidInput) for
    /// [`WAITALL`](RequestFlags::WAITALL).
    ///
    /// `RIOSend`, or `RIOSendEx`.
    pub fn send(
        &mut self,
        socket: u32,
        data: &[Part],
        slots: &MessageSlots,
        flags: RequestFlags,
    ) -> Result<u64> {
        self.post(socket, data, slots, flags, CompletionKind::Send)
    }

    /// Starts the requests of `socket` that were
    /// [deferred](RequestFlags::DEFER), both ways.
    ///
    /// `RIOReceive` and `RIOSend` with `RIO_MSG_COMMIT_ONLY`.
    pub fn commit(&mut self, socket: u32) -> Result<()> {
        let member = self
            .member(socket)
            .filter(|member| member.socket.is_some())
            .ok_or(ErrorKind::InvalidInput)?;
        let nothing = RioExtra::default();
        for send in [false, true] {
            // SAFETY: the request queue lives with the socket, which is
            // open; nothing is lent.
            unsafe {
                self.rio.post_with(
                    member.requests,
                    &[],
                    &nothing,
                    send,
                    rio_sys::RIO_MSG_COMMIT_ONLY,
                    0,
                )
            }?;
        }
        Ok(())
    }

    /// Takes the completions that are there, without waiting, into
    /// `completions`: their count. Each gives its slots back to the
    /// program.
    ///
    /// `RIODequeueCompletion`.
    pub fn take(&mut self, completions: &mut [RequestCompletion]) -> Result<usize> {
        let mut results = [RioResult::EMPTY; 16];
        let mut taken = 0;
        while taken < completions.len() {
            let room = (completions.len() - taken).min(results.len());
            // SAFETY: the completion queue is this object's.
            let count = unsafe { self.rio.dequeue(self.completions, &mut results[..room]) }?;
            for result in &results[..count] {
                let index = result.request_context as usize;
                // Not a request of this object: the queue is its own, so
                // this does not happen.
                let Some(request) = self.requests.get_mut(index).and_then(Option::take) else {
                    continue;
                };
                let _ = self.free.try_reserve(1);
                self.free.push(index);
                for slot in &request.slots {
                    if let Some(Some(pool)) = self.pools.get_mut(slot.pool as usize) {
                        pool.lent[slot.index as usize] = false;
                        pool.lent_count -= 1;
                    }
                }
                if let Some(Some(member)) = self.members.get_mut(request.socket as usize) {
                    match request.kind {
                        CompletionKind::Receive => member.receiving -= 1,
                        CompletionKind::Send => member.sending -= 1,
                    }
                }
                self.release(request.socket);
                self.in_flight -= 1;
                self.quiet -= usize::from(request.quiet);
                completions[taken] = RequestCompletion {
                    request: request.id,
                    socket: request.socket,
                    kind: request.kind,
                    status: result.status,
                    bytes: result.bytes,
                };
                taken += 1;
            }
            if count < room {
                break;
            }
        }
        Ok(taken)
    }

    /// Takes completions, waiting until there is one or `timeout` passes:
    /// as [`RegisteredSocket::complete`]. A group whose completions go to
    /// a port does not wait here
    /// ([`InvalidInput`](ErrorKind::InvalidInput)): its program waits on
    /// the port, and [`take`](Self::take)s.
    ///
    /// `RIODequeueCompletion`, and to wait `RIONotify` and the event of
    /// the completion queue; while a request that does not notify is in
    /// flight, a look every millisecond.
    pub fn complete(
        &mut self,
        completions: &mut [RequestCompletion],
        timeout: Option<Duration>,
    ) -> Result<usize> {
        let event = match &self.notice {
            Notice::Event(event) => event.as_raw(),
            Notice::Port { .. } => return Err(ErrorKind::InvalidInput.into()),
        };
        if completions.is_empty() {
            return Err(ErrorKind::InvalidInput.into());
        }
        let deadline = timeout.map(|timeout| {
            crate::sys::time::unbiased().saturating_add(crate::sys::time::to_units(timeout))
        });
        loop {
            let taken = self.take(completions)?;
            if taken > 0 || self.in_flight == 0 {
                return Ok(taken);
            }
            let mut left = match deadline {
                None => None,
                Some(deadline) => {
                    let left = deadline.saturating_sub(crate::sys::time::unbiased());
                    if left == 0 {
                        return Ok(0);
                    }
                    // Units of 100 ns.
                    Some(Duration::from_nanos(left.saturating_mul(100)))
                }
            };
            if self.quiet > 0 {
                let tick = Duration::from_millis(1);
                left = Some(left.map_or(tick, |left| left.min(tick)));
            }
            // SAFETY: the completion queue is this object's.
            unsafe { self.rio.notify(self.completions) }?;
            // A completion that came before the notification was asked
            // for sets the event at once.
            sys::wait_event(event, left);
        }
    }

    /// Asks the completion queue to notify once it has a completion: to
    /// set its event, or to queue its packet to the port of
    /// [`with_port`](Self::with_port). One notification at a time:
    /// asking again before it came does nothing more.
    ///
    /// `RIONotify`.
    pub fn notify(&mut self) -> Result<()> {
        // SAFETY: the completion queue is this object's.
        unsafe { self.rio.notify(self.completions) }?;
        if let Notice::Port { asked, .. } = &mut self.notice {
            *asked = true;
        }
        Ok(())
    }

    /// The [`id`](super::Completion::id) of the packets the completion
    /// queue of [`with_port`](Self::with_port) queues: the address of an
    /// `OVERLAPPED` of the group's. `None` for a group that has no port.
    pub fn notification_id(&self) -> Option<usize> {
        match &self.notice {
            Notice::Port { overlapped, .. } => Some(overlapped.as_ptr().addr()),
            Notice::Event(_) => None,
        }
    }

    /// Whether `completion`, taken from the port, is the notification
    /// of the group: its [`id`](super::Completion::id) is
    /// [`notification_id`](Self::notification_id).
    ///
    /// What this cannot tell is whether the system queued it: any code
    /// that has the port can queue a packet with that number
    /// ([`CompletionPort::post`](super::CompletionPort::post)). So it
    /// frees nothing, and a group that ever asked for a notification
    /// ([`notify`](Self::notify)) leaks the `OVERLAPPED` of its
    /// notifications when dropped (32 bytes), as a packet of the system's
    /// may still name it.
    pub fn notified(&mut self, completion: &super::Completion) -> bool {
        Some(completion.id()) == self.notification_id()
    }
}

impl Drop for Group {
    fn drop(&mut self) {
        // Deferred requests are started, so that closing their sockets
        // ends them; then the sockets are closed, which ends every
        // request.
        for socket in 0..self.members.len() as u32 {
            if self.socket(socket).is_some() {
                let _ = self.commit(socket);
                let _ = self.close_socket(socket);
            }
        }
        let deadline =
            crate::sys::time::unbiased().saturating_add(crate::sys::time::to_units(DROP_PATIENCE));
        let mut completions = [RequestCompletion::EMPTY; 16];
        while self.in_flight > 0 {
            // Memory of the program's is waited for as long as it takes:
            // it is not the group's to leak.
            let program = self
                .pools
                .iter()
                .flatten()
                .any(|pool| !pool.owned && pool.lent_count > 0);
            if !program && crate::sys::time::unbiased() >= deadline {
                break;
            }
            match self.take(&mut completions) {
                Ok(0) => match &self.notice {
                    Notice::Event(event) => {
                        // SAFETY: the completion queue is this object's.
                        let _ = unsafe { self.rio.notify(self.completions) };
                        sys::wait_event(event.as_raw(), Some(Duration::from_millis(1)));
                    }
                    // Nothing to wait on but time: the packets are the
                    // program's.
                    // SAFETY: no memory is involved.
                    Notice::Port { .. } => unsafe { crate::sys::io::Sleep(1) },
                },
                Ok(_) => {}
                // SAFETY: no memory is involved.
                Err(_) if program => unsafe { crate::sys::io::Sleep(1) },
                Err(_) => break,
            }
        }
        if self.in_flight > 0 {
            // The pools of the program's have no slot lent: they are
            // deregistered, and theirs again.
            for pool in self.pools.iter().flatten().filter(|pool| !pool.owned) {
                // SAFETY: no request in flight names the buffer.
                unsafe { self.rio.deregister(pool.id) };
            }
            // The system may still write the rest of the memory, complete
            // to the queue and set its event or queue a packet: all of it
            // is its own from now on.
            return;
        }
        // SAFETY: no request is in flight: the buffers and the completion
        // queue are used by nothing, and no request queue remains (every
        // socket is closed).
        unsafe {
            for pool in self.pools.iter().flatten() {
                self.rio.deregister(pool.id);
                pool.free();
            }
            self.rio.close_completion_queue(self.completions);
        }
        match &mut self.notice {
            // SAFETY: the queue that set it is closed.
            Notice::Event(event) => unsafe { ManuallyDrop::drop(event) },
            Notice::Port {
                port,
                overlapped,
                asked,
            } => {
                // SAFETY: the queue that named them is closed; with a
                // notification ever asked for, a packet that may still be
                // queued names the structure, which is then left to it.
                unsafe {
                    ManuallyDrop::drop(port);
                    if !*asked {
                        drop(Box::from_raw(overlapped.as_ptr()));
                    }
                }
            }
        }
    }
}

impl fmt::Debug for Group {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Group")
            .field("capacity", &self.capacity)
            .field("reserved", &self.reserved)
            .field("pools", &self.pools.iter().flatten().count())
            .field(
                "sockets",
                &self
                    .members
                    .iter()
                    .flatten()
                    .filter(|m| m.socket.is_some())
                    .count(),
            )
            .field("in_flight", &self.in_flight)
            .finish_non_exhaustive()
    }
}
