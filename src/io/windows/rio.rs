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
//! What is left out: the forms with addresses (`RIOReceiveEx`,
//! `RIOSendEx`, whose addresses are parts of registered buffers too),
//! several buffers to a request, the flags that defer and batch requests
//! (`RIO_MSG_DEFER`, `RIO_MSG_COMMIT_ONLY`) or keep a completion from
//! notifying, completions to an I/O completion port, queues shared by
//! several sockets, and resizing them. Each would make the program
//! answer for what the type now checks.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::fmt;
use core::mem::ManuallyDrop;
use core::ptr::{self, NonNull};
use core::time::Duration;

use crate::net::{AsSocket, BorrowedSocket, Family, OwnedSocket, Protocol, Type};
use crate::sys::net::rio::{Rio, RioBuf, RioResult, WSA_FLAG_REGISTERED_IO};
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
enum Slot {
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
    event: OwnedHandle,
    /// The registered memory: `slots * slot_size` bytes, allocated by
    /// `Box`, never moved and never referred to whole.
    memory: NonNull<u8>,
    buffer: *mut c_void,
    slot_size: u32,
    slots: Vec<Slot>,
    in_flight: usize,
}

// SAFETY: the system does not care which thread uses the queues, and
// `&mut self` lets one at a time.
unsafe impl Send for RegisteredSocket {}

impl RegisteredSocket {
    /// Takes `socket`, made by [`socket`] and connected (or, for
    /// datagrams, connected to the one peer it sends to), and gives it
    /// `slots` slots of `slot_size` bytes each, all the program's to
    /// begin with: one registered buffer, zeroed, a completion queue of
    /// `slots` entries and a request queue with room for `slots`
    /// requests each way.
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
        let rio = Rio::of(socket.as_raw())?;
        let event = sys::event_new()?;
        let mut memory = Vec::new();
        memory
            .try_reserve_exact(len as usize)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        memory.resize(len as usize, 0u8);
        let mut states = Vec::new();
        states
            .try_reserve_exact(slots as usize)
            .map_err(|_| ErrorKind::OutOfMemory)?;
        states.resize(slots as usize, Slot::Program);
        let memory = Box::into_raw(memory.into_boxed_slice()).cast::<u8>();
        // SAFETY: from a `Box`, which is never null.
        let memory = unsafe { NonNull::new_unchecked(memory) };
        let free_memory = || {
            // SAFETY: the memory came from a boxed slice of `len` bytes,
            // which nothing uses any more.
            drop(unsafe {
                Box::from_raw(ptr::slice_from_raw_parts_mut(memory.as_ptr(), len as usize))
            });
        };
        // SAFETY: the memory is this object's until it deregisters it.
        let buffer = match unsafe { rio.register(memory.as_ptr(), len) } {
            Ok(buffer) => buffer,
            Err(error) => {
                free_memory();
                return Err(error);
            }
        };
        let completions = match rio.create_completion_queue(slots, event.as_raw()) {
            Ok(queue) => queue,
            Err(error) => {
                // SAFETY: no request was made.
                unsafe { rio.deregister(buffer) };
                free_memory();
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
                free_memory();
                return Err(error);
            }
        };
        Ok(Self {
            rio,
            socket: ManuallyDrop::new(socket),
            requests,
            completions,
            event,
            memory,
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
        self.slots.get(slot as usize) == Some(&Slot::Program)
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
            Some(Slot::Program) => {}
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
        self.slots[slot as usize] = if send { Slot::Sending } else { Slot::Receiving };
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
                    Some(Slot::Receiving) => CompletionKind::Receive,
                    Some(Slot::Sending) => CompletionKind::Send,
                    // Not a request of this object: the queue is its own,
                    // so this does not happen.
                    _ => continue,
                };
                self.slots[slot] = Slot::Program;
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
            let deadline = crate::sys::time::unbiased()
                .saturating_add(crate::sys::time::to_units(DROP_PATIENCE));
            while self.in_flight > 0 {
                let left = deadline.saturating_sub(crate::sys::time::unbiased());
                if left == 0 {
                    break;
                }
                let wait = Some(Duration::from_nanos(left.saturating_mul(100)));
                if self.complete(&mut completions, wait).is_err() {
                    break;
                }
            }
            if self.in_flight > 0 {
                // The system may still write the memory, and complete to
                // the queue: both are its own from now on.
                return;
            }
        }
        let len = self.slots.len() * self.slot_size as usize;
        // SAFETY: no request is in flight: the buffer and the completion
        // queue are used by nothing, and the memory came from a boxed
        // slice of `len` bytes.
        unsafe {
            self.rio.deregister(self.buffer);
            self.rio.close_completion_queue(self.completions);
            drop(Box::from_raw(ptr::slice_from_raw_parts_mut(
                self.memory.as_ptr(),
                len,
            )));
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
