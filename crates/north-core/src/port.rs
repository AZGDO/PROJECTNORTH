// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fixed-capacity LPC/ALPC port foundation.
//!
//! This implements the behavior-first connection and message state required
//! by the narrow NT-LPC specifications. Sections, completion-list integration,
//! impersonation, cancellation, asynchronous continuations, and exact type
//! object layout remain outside this foundation.

use crate::object::{HandleTable, ObjectError, ObjectTable, ObjectTypeTag};
use crate::object_namespace::{NamespaceError, ObjectDirectory};
use crate::scheduler::{Scheduler, ThreadState};
use crate::NtStatus;

pub const PORT_MAX_MESSAGE_LENGTH: usize = 0x288;
pub const PORT_MESSAGE_HEADER_LENGTH: usize = 0x28;
pub const PORT_ALL_ACCESS: u32 = 0x001f_0001;
pub const ALPC_SEND_VALID_FLAGS: u32 = 0x0000_000f;
pub const PORT_MESSAGE_TYPE_NEW_MESSAGE: u16 = 0x0000;
pub const PORT_MESSAGE_TYPE_REQUEST: u16 = 0x0001;
pub const PORT_MESSAGE_TYPE_REPLY: u16 = 0x0002;
pub const PORT_MESSAGE_TYPE_DATAGRAM: u16 = 0x0003;
pub const PORT_MESSAGE_TYPE_CONNECTION_REQUEST: u16 = 0x000a;
// Local behavioral name for the type-five endpoint-close lifecycle message
// observed by NT-LPC-0011; exact Microsoft-internal naming is unknown.
pub const PORT_MESSAGE_TYPE_CLOSE_NOTIFICATION: u16 = 0x0005;
pub const PORT_CLOSE_NOTIFICATION_TOTAL_LENGTH: usize = 0x30;
pub const PORT_CLOSE_NOTIFICATION_DATA_LENGTH: usize = 8;
pub const PORT_MESSAGE_ID_OFFSET: usize = 0x18;
pub const PORT_MESSAGE_REPLY_CONTEXT_OFFSET: usize = 0x20;
// NT-LPC-0013 observes a nonzero process-wide invariant payload in type-five
// close notifications. The exact NT meaning is unknown and the fixed kernel
// has no process object yet, so this surrogate encodes only the externally
// observed nonzero/process-wide structural invariant; it is not a claim of
// exact object or cookie identity.
pub const FIXED_MODEL_CLOSE_NOTIFICATION_PROCESS_PAYLOAD: u64 = 0x0000_0100_4e4f_5254;

/// Sender execution identity copied into kernel-visible `PORT_MESSAGE`
/// client identity fields. NT-LPC-0014 proves these fields are directional
/// sender process/thread identifiers rather than caller-controlled bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortSenderIdentity {
    pub process_id: u64,
    pub thread_id: u64,
}

impl PortSenderIdentity {
    #[must_use]
    pub const fn zero() -> Self {
        Self {
            process_id: 0,
            thread_id: 0,
        }
    }
}

// The fixed proof kernel has one process and scheduler indexes rather than NT
// process/thread objects. These nonzero, four-byte-aligned synthetic IDs model
// the direction-sensitive identity contract until process-manager identity is
// integrated; they are not claims of exact Windows numeric allocation.
pub const FIXED_MODEL_PROCESS_ID: u64 = 0x1000;
pub const FIXED_MODEL_THREAD_ID_BASE: u64 = 0x2000;

#[must_use]
pub const fn fixed_model_sender_identity(thread: usize) -> PortSenderIdentity {
    PortSenderIdentity {
        process_id: FIXED_MODEL_PROCESS_ID,
        thread_id: FIXED_MODEL_THREAD_ID_BASE + (thread as u64) * 4,
    }
}

fn write_sender_identity(storage: &mut [u8], identity: PortSenderIdentity) {
    storage[8..16].copy_from_slice(&identity.process_id.to_le_bytes());
    storage[16..24].copy_from_slice(&identity.thread_id.to_le_bytes());
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortKind {
    Connection,
    ClientCommunication,
    ServerCommunication,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortSnapshot {
    pub kind: PortKind,
    pub max_message_length: usize,
    pub accepted: bool,
    pub completed: bool,
    pub connected: bool,
    pub partner: Option<usize>,
    pub pending_connections: usize,
    pub queued_messages: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct PortMessage {
    len: usize,
    bytes: [u8; PORT_MAX_MESSAGE_LENGTH],
}

impl PortMessage {
    pub const fn empty() -> Self {
        Self {
            len: 0,
            bytes: [0; PORT_MAX_MESSAGE_LENGTH],
        }
    }

    pub fn copy_from(bytes: &[u8]) -> Result<Self, NtStatus> {
        if bytes.len() > PORT_MAX_MESSAGE_LENGTH {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let mut message = Self::empty();
        message.bytes[..bytes.len()].copy_from_slice(bytes);
        message.len = bytes.len();
        Ok(message)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Default for PortMessage {
    fn default() -> Self {
        Self::empty()
    }
}

/// Validate the narrow x64 message envelope: two little-endian length words,
/// a minimum header-sized total length, coherent data/total lengths, a total
/// length within the receiving port maximum, and enough supplied bytes.
pub fn validate_port_message(bytes: &[u8], maximum_length: usize) -> Result<usize, NtStatus> {
    if bytes.len() < 4 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let data_length = usize::from(u16::from_le_bytes([bytes[0], bytes[1]]));
    let total_length = usize::from(u16::from_le_bytes([bytes[2], bytes[3]]));
    if total_length < PORT_MESSAGE_HEADER_LENGTH
        || total_length > maximum_length
        || total_length > bytes.len()
        || data_length
            .checked_add(PORT_MESSAGE_HEADER_LENGTH)
            .is_none_or(|needed| needed > total_length)
    {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    Ok(total_length)
}

fn message_type(bytes: &[u8]) -> Option<u16> {
    (bytes.len() >= PORT_MESSAGE_HEADER_LENGTH).then(|| u16::from_le_bytes([bytes[4], bytes[5]]))
}

fn message_context(bytes: &[u8]) -> Option<PortMessageContext> {
    (bytes.len() >= PORT_MESSAGE_HEADER_LENGTH).then(|| PortMessageContext {
        message_id: u32::from_le_bytes([
            bytes[PORT_MESSAGE_ID_OFFSET],
            bytes[PORT_MESSAGE_ID_OFFSET + 1],
            bytes[PORT_MESSAGE_ID_OFFSET + 2],
            bytes[PORT_MESSAGE_ID_OFFSET + 3],
        ]),
        reply_context: u64::from_le_bytes([
            bytes[PORT_MESSAGE_REPLY_CONTEXT_OFFSET],
            bytes[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 1],
            bytes[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 2],
            bytes[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 3],
            bytes[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 4],
            bytes[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 5],
            bytes[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 6],
            bytes[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 7],
        ]),
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PortMessageContext {
    message_id: u32,
    reply_context: u64,
}

impl PortMessageContext {
    fn matches_reply(self, reply: Self) -> bool {
        // NT-LPC-0006 probes accept a zero offset-0x20 reply context while
        // rejecting a nonzero context that differs from the received request.
        // Whether zero is a wildcard or a distinct non-callback mode remains
        // specification uncertainty; this fixed foundation preserves the
        // externally observed acceptance behavior without claiming the cause.
        self.message_id == reply.message_id
            && (reply.reply_context == 0 || reply.reply_context == self.reply_context)
    }
}

/// Address-space-qualified user output destination retained while a
/// synchronous port waiter is blocked. The core table stores opaque machine
/// values; the syscall layer remains responsible for probing and copying user
/// memory in the waiting thread's original process context.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortWaitContinuation {
    pub output_address: u64,
    pub address_space_root: u64,
}

#[derive(Clone, Copy, Debug)]
struct PortWaiter {
    thread: usize,
    context: PortMessageContext,
    continuation: PortWaitContinuation,
    reply: Option<PortMessage>,
}

/// Snapshot of a registered synchronous request waiter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortWaiterSnapshot {
    pub thread: usize,
    pub output_address: u64,
    pub address_space_root: u64,
    pub completed: bool,
}

/// Fixed-capacity registry of synchronous LPC request waiters. Reply delivery
/// is staged in waiter-owned storage so the server syscall does not depend on
/// the client's user output memory. The resumed client continuation performs
/// the final user-memory copy.
#[derive(Clone, Copy, Debug)]
pub struct PortWaiterTable<const N: usize> {
    entries: [Option<PortWaiter>; N],
}

impl<const N: usize> PortWaiterTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self { entries: [None; N] }
    }

    #[must_use]
    pub fn snapshot(&self, thread: usize) -> Option<PortWaiterSnapshot> {
        self.entries.iter().flatten().find_map(|waiter| {
            (waiter.thread == thread).then_some(PortWaiterSnapshot {
                thread: waiter.thread,
                output_address: waiter.continuation.output_address,
                address_space_root: waiter.continuation.address_space_root,
                completed: waiter.reply.is_some(),
            })
        })
    }

    #[must_use]
    pub fn contains_thread(&self, thread: usize) -> bool {
        self.entries
            .iter()
            .flatten()
            .any(|waiter| waiter.thread == thread)
    }

    #[must_use]
    pub fn has_capacity_for(&self, thread: usize) -> bool {
        self.contains_thread(thread) || self.entries.iter().any(Option::is_none)
    }

    fn insert(
        &mut self,
        thread: usize,
        context: PortMessageContext,
        continuation: PortWaitContinuation,
    ) -> Result<(), NtStatus> {
        if self.contains_thread(thread) {
            return Err(NtStatus::UNSUCCESSFUL);
        }
        let Some(slot) = self.entries.iter_mut().find(|slot| slot.is_none()) else {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        };
        *slot = Some(PortWaiter {
            thread,
            context,
            continuation,
            reply: None,
        });
        Ok(())
    }

    pub fn remove(&mut self, thread: usize) -> bool {
        let Some(slot) = self
            .entries
            .iter_mut()
            .find(|slot| slot.is_some_and(|waiter| waiter.thread == thread))
        else {
            return false;
        };
        *slot = None;
        true
    }

    fn complete_reply<const THREADS: usize>(
        &mut self,
        reply_context: PortMessageContext,
        message: PortMessage,
        scheduler: &mut Scheduler<THREADS>,
    ) -> bool {
        let Some(index) = self.entries.iter().position(|slot| {
            slot.is_some_and(|waiter| waiter.context.matches_reply(reply_context))
        }) else {
            return false;
        };
        let Some(waiter) = self.entries[index] else {
            return false;
        };
        let waiting = scheduler
            .thread(waiter.thread)
            .is_ok_and(|thread| thread.state == ThreadState::Waiting);
        if !waiting {
            return false;
        }
        if scheduler.wake(waiter.thread).is_err() {
            return false;
        }
        if let Some(slot) = self.entries[index].as_mut() {
            slot.reply = Some(message);
        }
        true
    }

    /// Take a completed staged reply for `thread`, consuming the waiter. An
    /// incomplete waiter remains registered and returns `None`.
    pub fn take_completed(&mut self, thread: usize) -> Option<PortMessage> {
        let index = self.entries.iter().position(|slot| {
            slot.is_some_and(|waiter| waiter.thread == thread && waiter.reply.is_some())
        })?;
        let waiter = self.entries[index].take()?;
        waiter.reply
    }
}

impl<const N: usize> Default for PortWaiterTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug)]
struct PortReceiveWaiter {
    thread: usize,
    receiver: usize,
    continuation: PortWaitContinuation,
    close_wakeup: bool,
    terminal_status: Option<NtStatus>,
}

/// Snapshot of a registered blocking receive waiter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortReceiveWaiterSnapshot {
    pub thread: usize,
    pub receiver: usize,
    pub output_address: u64,
    pub address_space_root: u64,
}

/// Fixed-capacity registry of threads blocked in NtReplyWaitReceivePort. The
/// port queue remains the completion storage: senders enqueue first, then the
/// waiter is made schedulable and its resumed syscall continuation performs
/// the ordinary receive/dequeue/copy path. This preserves FIFO ordering and
/// reply-context tracking without letting the sender depend on user memory.
#[derive(Clone, Copy, Debug)]
pub struct PortReceiveWaiterTable<const N: usize> {
    entries: [Option<PortReceiveWaiter>; N],
}

impl<const N: usize> PortReceiveWaiterTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self { entries: [None; N] }
    }

    #[must_use]
    pub fn snapshot(&self, thread: usize) -> Option<PortReceiveWaiterSnapshot> {
        self.entries.iter().flatten().find_map(|waiter| {
            (waiter.thread == thread).then_some(PortReceiveWaiterSnapshot {
                thread: waiter.thread,
                receiver: waiter.receiver,
                output_address: waiter.continuation.output_address,
                address_space_root: waiter.continuation.address_space_root,
            })
        })
    }

    #[must_use]
    pub fn contains_thread(&self, thread: usize) -> bool {
        self.entries
            .iter()
            .flatten()
            .any(|waiter| waiter.thread == thread)
    }

    #[must_use]
    pub fn has_capacity_for(&self, thread: usize) -> bool {
        self.contains_thread(thread) || self.entries.iter().any(Option::is_none)
    }

    pub fn insert(
        &mut self,
        thread: usize,
        receiver: usize,
        continuation: PortWaitContinuation,
        close_wakeup: bool,
    ) -> Result<(), NtStatus> {
        if self.contains_thread(thread) {
            return Err(NtStatus::UNSUCCESSFUL);
        }
        let Some(slot) = self.entries.iter_mut().find(|slot| slot.is_none()) else {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        };
        *slot = Some(PortReceiveWaiter {
            thread,
            receiver,
            continuation,
            close_wakeup,
            terminal_status: None,
        });
        Ok(())
    }

    /// Terminal close status staged for a waiter, if object destruction rather
    /// than message delivery caused the wakeup.
    #[must_use]
    pub fn terminal_status(&self, thread: usize) -> Option<NtStatus> {
        self.entries
            .iter()
            .flatten()
            .find(|waiter| waiter.thread == thread)
            .and_then(|waiter| waiter.terminal_status)
    }

    pub fn remove(&mut self, thread: usize) -> bool {
        let Some(index) = self
            .entries
            .iter()
            .position(|slot| slot.is_some_and(|waiter| waiter.thread == thread))
        else {
            return false;
        };
        self.entries[index] = None;
        true
    }

    /// Take the waiter registration for a thread that has been selected to
    /// resume. The registration is single-use even though the queued message
    /// remains stored in the port until the resumed continuation receives it.
    pub fn take(&mut self, thread: usize) -> Option<PortWaitContinuation> {
        let index = self
            .entries
            .iter()
            .position(|slot| slot.is_some_and(|waiter| waiter.thread == thread))?;
        self.entries[index].take().map(|waiter| waiter.continuation)
    }

    /// Wake one waiting receiver for `receiver` after the sender has enqueued
    /// a message. Returns false when no matching waiter is currently waiting.
    pub fn wake_receiver<const THREADS: usize>(
        &mut self,
        receiver: usize,
        scheduler: &mut Scheduler<THREADS>,
    ) -> bool {
        let Some(waiter) = self.entries.iter().flatten().find(|waiter| {
            waiter.receiver == receiver
                && scheduler
                    .thread(waiter.thread)
                    .is_ok_and(|thread| thread.state == ThreadState::Waiting)
        }) else {
            return false;
        };
        scheduler.wake(waiter.thread).is_ok()
    }

    /// Wake listeners whose connection object was destroyed. NT-LPC-0011
    /// observed this close wakeup for NtListenPort but not for an ordinary
    /// reply-wait receive on the same connection object, so registrations
    /// carry an explicit close-wakeup kind.
    pub fn wake_closed_listeners<const THREADS: usize>(
        &mut self,
        receiver: usize,
        status: NtStatus,
        scheduler: &mut Scheduler<THREADS>,
    ) -> bool {
        let mut woke = false;
        for waiter in self.entries.iter_mut().flatten() {
            if waiter.receiver == receiver
                && waiter.close_wakeup
                && scheduler
                    .thread(waiter.thread)
                    .is_ok_and(|thread| thread.state == ThreadState::Waiting)
            {
                waiter.terminal_status = Some(status);
                woke |= scheduler.wake(waiter.thread).is_ok();
            }
        }
        woke
    }
}

impl<const N: usize> Default for PortReceiveWaiterTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// User-memory continuation state for NtConnectPort connection information.
/// The input length is also the output capacity after server-maximum clamping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortConnectInfoContinuation {
    pub output_address: u64,
    pub length_address: u64,
    pub capacity: usize,
}

/// Syscall-layer continuation state for a client-offered PORT_VIEW. Bases are
/// fixed-model virtual addresses; user-memory writes remain the syscall
/// layer's responsibility after the connect completes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortClientViewContinuation {
    pub output_address: u64,
    pub base: u64,
    pub remote_base: u64,
    pub size: u64,
}

#[derive(Clone, Copy, Debug)]
struct PortConnectWaiter {
    thread: usize,
    client_object: usize,
    server_object: usize,
    client_handle: u32,
    max_message_length: usize,
    continuation: PortWaitContinuation,
    connection_info: Option<PortConnectInfoContinuation>,
    client_view: Option<PortClientViewContinuation>,
    server_view_output: u64,
    server_view_offered: bool,
    server_view_base: u64,
    server_view_size: u64,
    accepted: bool,
    terminal_status: Option<NtStatus>,
}

/// Snapshot consumed by the syscall continuation after a synchronous connect
/// waiter resumes. Output memory remains caller-owned; the core records only
/// the opaque continuation addresses needed by the syscall layer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortConnectWaiterSnapshot {
    pub thread: usize,
    pub client_object: usize,
    pub server_object: usize,
    pub client_handle: u32,
    pub max_message_length: usize,
    pub output_address: u64,
    pub address_space_root: u64,
    pub connection_info: Option<PortConnectInfoContinuation>,
    pub client_view: Option<PortClientViewContinuation>,
    pub server_view_output: u64,
    pub server_view_offered: bool,
    pub server_view_base: u64,
    pub server_view_size: u64,
    pub accepted: bool,
    pub terminal_status: Option<NtStatus>,
}

/// Fixed-capacity registry of threads blocked in NtConnectPort. Acceptance,
/// rejection, and server-port destruction stage completion in kernel-owned
/// waiter storage; the resumed client continuation performs user-memory writes.
#[derive(Clone, Copy, Debug)]
pub struct PortConnectWaiterTable<const N: usize> {
    entries: [Option<PortConnectWaiter>; N],
}

impl<const N: usize> PortConnectWaiterTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self { entries: [None; N] }
    }

    #[must_use]
    pub fn contains_thread(&self, thread: usize) -> bool {
        self.entries
            .iter()
            .flatten()
            .any(|waiter| waiter.thread == thread)
    }

    #[must_use]
    pub fn has_capacity_for(&self, thread: usize) -> bool {
        self.contains_thread(thread) || self.entries.iter().any(Option::is_none)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert(
        &mut self,
        thread: usize,
        client_object: usize,
        server_object: usize,
        client_handle: u32,
        max_message_length: usize,
        continuation: PortWaitContinuation,
        connection_info: Option<PortConnectInfoContinuation>,
        client_view: Option<PortClientViewContinuation>,
        server_view_output: u64,
    ) -> Result<(), NtStatus> {
        if self.contains_thread(thread) {
            return Err(NtStatus::UNSUCCESSFUL);
        }
        let Some(slot) = self.entries.iter_mut().find(|slot| slot.is_none()) else {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        };
        *slot = Some(PortConnectWaiter {
            thread,
            client_object,
            server_object,
            client_handle,
            max_message_length,
            continuation,
            connection_info,
            client_view,
            server_view_output,
            server_view_offered: false,
            server_view_base: 0,
            server_view_size: 0,
            accepted: false,
            terminal_status: None,
        });
        Ok(())
    }

    pub fn remove(&mut self, thread: usize) -> bool {
        let Some(index) = self
            .entries
            .iter()
            .position(|slot| slot.is_some_and(|waiter| waiter.thread == thread))
        else {
            return false;
        };
        self.entries[index] = None;
        true
    }

    fn snapshot_waiter(waiter: &PortConnectWaiter) -> PortConnectWaiterSnapshot {
        PortConnectWaiterSnapshot {
            thread: waiter.thread,
            client_object: waiter.client_object,
            server_object: waiter.server_object,
            client_handle: waiter.client_handle,
            max_message_length: waiter.max_message_length,
            output_address: waiter.continuation.output_address,
            address_space_root: waiter.continuation.address_space_root,
            connection_info: waiter.connection_info,
            client_view: waiter.client_view,
            server_view_output: waiter.server_view_output,
            server_view_offered: waiter.server_view_offered,
            server_view_base: waiter.server_view_base,
            server_view_size: waiter.server_view_size,
            accepted: waiter.accepted,
            terminal_status: waiter.terminal_status,
        }
    }

    /// Consume a completed waiter for a resumed thread. Incomplete waiters stay
    /// registered so a spurious scheduler resume cannot fabricate a connection.
    pub fn take_completed(&mut self, thread: usize) -> Option<PortConnectWaiterSnapshot> {
        let index = self.entries.iter().position(|slot| {
            slot.is_some_and(|waiter| {
                waiter.thread == thread && (waiter.accepted || waiter.terminal_status.is_some())
            })
        })?;
        let waiter = self.entries[index].take()?;
        Some(Self::snapshot_waiter(&waiter))
    }

    #[must_use]
    pub fn client_view_for_object(
        &self,
        client_object: usize,
    ) -> Option<PortClientViewContinuation> {
        self.entries
            .iter()
            .flatten()
            .find(|waiter| waiter.client_object == client_object)
            .and_then(|waiter| waiter.client_view)
    }

    /// Stage successful acceptance for the client object and wake its thread
    /// when it is already waiting. Staging before the wake preserves the
    /// completion even on implementations where acceptance can race blocking.
    pub fn complete_client<const THREADS: usize>(
        &mut self,
        client_object: usize,
        server_view_offered: bool,
        server_view_base: u64,
        server_view_size: u64,
        scheduler: &mut Scheduler<THREADS>,
    ) -> bool {
        let Some(waiter) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|waiter| waiter.client_object == client_object)
        else {
            return false;
        };
        waiter.server_view_offered = server_view_offered;
        waiter.server_view_base = server_view_base;
        waiter.server_view_size = server_view_size;
        waiter.accepted = true;
        if scheduler
            .thread(waiter.thread)
            .is_ok_and(|thread| thread.state == ThreadState::Waiting)
        {
            let _ = scheduler.wake(waiter.thread);
        }
        true
    }

    /// Stage terminal connection failure for one client object.
    pub fn fail_client<const THREADS: usize>(
        &mut self,
        client_object: usize,
        status: NtStatus,
        scheduler: &mut Scheduler<THREADS>,
    ) -> bool {
        let Some(waiter) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|waiter| waiter.client_object == client_object)
        else {
            return false;
        };
        waiter.terminal_status = Some(status);
        if scheduler
            .thread(waiter.thread)
            .is_ok_and(|thread| thread.state == ThreadState::Waiting)
        {
            let _ = scheduler.wake(waiter.thread);
        }
        true
    }

    /// Stage terminal connection failure for every client still pending on a
    /// destroyed server connection port. Returns the number of affected waiters.
    pub fn fail_server<const THREADS: usize>(
        &mut self,
        server_object: usize,
        status: NtStatus,
        scheduler: &mut Scheduler<THREADS>,
    ) -> usize {
        let mut completed = 0usize;
        for waiter in self.entries.iter_mut().flatten() {
            if waiter.server_object != server_object || waiter.accepted {
                continue;
            }
            waiter.terminal_status = Some(status);
            completed += 1;
            if scheduler
                .thread(waiter.thread)
                .is_ok_and(|thread| thread.state == ThreadState::Waiting)
            {
                let _ = scheduler.wake(waiter.thread);
            }
        }
        completed
    }
}

impl<const N: usize> Default for PortConnectWaiterTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Construct the narrow x64 connection-request envelope shape observed in
/// NT-LPC-0005: a 0x28-byte header, type 0xa, a nonzero message-id slot, and
/// raw connection payload bytes after the header. Client identity is copied
/// from the sender context; exact NT numeric identity allocation remains
/// process-manager scope.
pub fn connection_request_envelope(
    payload: &[u8],
    message_id: u32,
    sender_identity: PortSenderIdentity,
    client_view_size: u64,
) -> Result<PortMessage, NtStatus> {
    let total_length = PORT_MESSAGE_HEADER_LENGTH
        .checked_add(payload.len())
        .filter(|total| *total <= PORT_MAX_MESSAGE_LENGTH)
        .ok_or(NtStatus::INVALID_PARAMETER)?;
    let mut storage = [0u8; PORT_MAX_MESSAGE_LENGTH];
    storage[0..2].copy_from_slice(&(payload.len() as u16).to_le_bytes());
    storage[2..4].copy_from_slice(&(total_length as u16).to_le_bytes());
    storage[4..6].copy_from_slice(&PORT_MESSAGE_TYPE_CONNECTION_REQUEST.to_le_bytes());
    write_sender_identity(&mut storage, sender_identity);
    storage[PORT_MESSAGE_ID_OFFSET..PORT_MESSAGE_ID_OFFSET + 4]
        .copy_from_slice(&message_id.to_le_bytes());
    storage[0x20..0x28].copy_from_slice(&client_view_size.to_le_bytes());
    storage[PORT_MESSAGE_HEADER_LENGTH..total_length].copy_from_slice(payload);
    PortMessage::copy_from(&storage[..total_length])
}

fn datagram_envelope(
    bytes: &[u8],
    context: PortMessageContext,
    sender_identity: PortSenderIdentity,
) -> Result<PortMessage, NtStatus> {
    let total_length = validate_port_message(bytes, PORT_MAX_MESSAGE_LENGTH)?;
    if message_type(bytes) != Some(PORT_MESSAGE_TYPE_NEW_MESSAGE) {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let mut storage = [0u8; PORT_MAX_MESSAGE_LENGTH];
    storage[..total_length].copy_from_slice(&bytes[..total_length]);
    storage[4..6].copy_from_slice(&PORT_MESSAGE_TYPE_DATAGRAM.to_le_bytes());
    // Client identity is kernel-owned and direction-sensitive. Caller input
    // is overwritten from the sending execution context.
    write_sender_identity(&mut storage, sender_identity);
    storage[PORT_MESSAGE_ID_OFFSET..PORT_MESSAGE_ID_OFFSET + 4]
        .copy_from_slice(&context.message_id.to_le_bytes());
    storage[PORT_MESSAGE_ID_OFFSET + 4..PORT_MESSAGE_REPLY_CONTEXT_OFFSET].fill(0);
    storage[PORT_MESSAGE_REPLY_CONTEXT_OFFSET..PORT_MESSAGE_HEADER_LENGTH]
        .copy_from_slice(&context.reply_context.to_le_bytes());
    PortMessage::copy_from(&storage[..total_length])
}

fn request_envelope(
    bytes: &[u8],
    context: PortMessageContext,
    sender_identity: PortSenderIdentity,
) -> Result<PortMessage, NtStatus> {
    let total_length = validate_port_message(bytes, PORT_MAX_MESSAGE_LENGTH)?;
    if u32::from_le_bytes([
        bytes[PORT_MESSAGE_ID_OFFSET],
        bytes[PORT_MESSAGE_ID_OFFSET + 1],
        bytes[PORT_MESSAGE_ID_OFFSET + 2],
        bytes[PORT_MESSAGE_ID_OFFSET + 3],
    ]) != 0
    {
        return Err(NtStatus::PORT_REPLY_MESSAGE_MISMATCH);
    }
    let mut storage = [0u8; PORT_MAX_MESSAGE_LENGTH];
    storage[..total_length].copy_from_slice(&bytes[..total_length]);
    // NT-LPC-0008/NT-LPC-0014 probes overwrite the input type and caller-
    // supplied identity unconditionally. Correlation fields are likewise
    // kernel-owned; exact NT numeric identity allocation remains process-manager scope.
    storage[4..6].copy_from_slice(&PORT_MESSAGE_TYPE_REQUEST.to_le_bytes());
    write_sender_identity(&mut storage, sender_identity);
    storage[PORT_MESSAGE_ID_OFFSET..PORT_MESSAGE_ID_OFFSET + 4]
        .copy_from_slice(&context.message_id.to_le_bytes());
    storage[PORT_MESSAGE_ID_OFFSET + 4..PORT_MESSAGE_REPLY_CONTEXT_OFFSET].fill(0);
    storage[PORT_MESSAGE_REPLY_CONTEXT_OFFSET..PORT_MESSAGE_HEADER_LENGTH]
        .copy_from_slice(&context.reply_context.to_le_bytes());
    PortMessage::copy_from(&storage[..total_length])
}

fn reply_envelope(
    bytes: &[u8],
    maximum_length: usize,
    sender_identity: PortSenderIdentity,
) -> Result<PortMessage, NtStatus> {
    let total_length = validate_port_message(bytes, maximum_length)?;
    let mut storage = [0u8; PORT_MAX_MESSAGE_LENGTH];
    storage[..total_length].copy_from_slice(&bytes[..total_length]);
    // NT-LPC-0011 probes show that the reply type word supplied to a reply
    // syscall is not trusted: even zero/one/three/ten inputs are delivered
    // to the synchronous client as LPC_REPLY type two. Correlation fields
    // remain input-keyed in this fixed foundation; NT-LPC-0014 sender
    // identity is rewritten to the replying execution context.
    storage[4..6].copy_from_slice(&PORT_MESSAGE_TYPE_REPLY.to_le_bytes());
    write_sender_identity(&mut storage, sender_identity);
    PortMessage::copy_from(&storage[..total_length])
}

#[derive(Clone, Copy, Debug)]
struct PortEntry<const MESSAGES: usize, const PENDING: usize> {
    object_index: usize,
    kind: PortKind,
    max_message_length: usize,
    accepted: bool,
    completed: bool,
    connected: bool,
    partner: Option<usize>,
    pending_head: usize,
    pending_count: usize,
    pending_clients: [usize; PENDING],
    message_head: usize,
    message_count: usize,
    messages: [Option<PortMessage>; MESSAGES],
    reply_contexts: [Option<PortMessageContext>; MESSAGES],
    connection_message: Option<PortMessage>,
    connection_offered: bool,
    impersonation_level: u8,
}

impl<const MESSAGES: usize, const PENDING: usize> PortEntry<MESSAGES, PENDING> {
    fn new(object_index: usize, kind: PortKind, max_message_length: usize) -> Self {
        Self {
            object_index,
            kind,
            max_message_length,
            accepted: false,
            completed: false,
            connected: false,
            partner: None,
            pending_head: 0,
            pending_count: 0,
            pending_clients: [usize::MAX; PENDING],
            message_head: 0,
            message_count: 0,
            messages: [None; MESSAGES],
            reply_contexts: [None; MESSAGES],
            connection_message: None,
            connection_offered: false,
            impersonation_level: 0,
        }
    }

    fn push_pending(&mut self, client: usize) -> Result<(), NtStatus> {
        if PENDING == 0 || self.pending_count == PENDING {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
        let slot = (self.pending_head + self.pending_count) % PENDING;
        self.pending_clients[slot] = client;
        self.pending_count += 1;
        Ok(())
    }

    fn pending_position(&self, client: usize) -> Option<usize> {
        (0..self.pending_count).find(|position| {
            self.pending_clients[(self.pending_head + position) % PENDING] == client
        })
    }

    fn remove_pending(&mut self, client: usize) -> bool {
        let Some(position) = self.pending_position(client) else {
            return false;
        };
        for offset in position..self.pending_count.saturating_sub(1) {
            let current = (self.pending_head + offset) % PENDING;
            let next = (self.pending_head + offset + 1) % PENDING;
            self.pending_clients[current] = self.pending_clients[next];
        }
        let last = (self.pending_head + self.pending_count - 1) % PENDING;
        self.pending_clients[last] = usize::MAX;
        self.pending_count -= 1;
        true
    }

    fn enqueue(&mut self, message: PortMessage) -> Result<(), NtStatus> {
        if MESSAGES == 0 || self.message_count == MESSAGES {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
        let slot = (self.message_head + self.message_count) % MESSAGES;
        self.messages[slot] = Some(message);
        self.message_count += 1;
        Ok(())
    }

    fn peek_message(&self) -> Option<&PortMessage> {
        if self.message_count == 0 {
            return None;
        }
        self.messages[self.message_head].as_ref()
    }

    fn dequeue(&mut self) -> Option<PortMessage> {
        if self.message_count == 0 {
            return None;
        }
        let message = self.messages[self.message_head].take();
        self.message_head = (self.message_head + 1) % MESSAGES;
        self.message_count -= 1;
        message
    }

    fn remove_message_at(&mut self, position: usize) -> Option<PortMessage> {
        if position >= self.message_count {
            return None;
        }
        let index = (self.message_head + position) % MESSAGES;
        let message = self.messages[index].take();
        for offset in position..self.message_count.saturating_sub(1) {
            let current = (self.message_head + offset) % MESSAGES;
            let next = (self.message_head + offset + 1) % MESSAGES;
            self.messages[current] = self.messages[next];
        }
        let last = (self.message_head + self.message_count - 1) % MESSAGES;
        self.messages[last] = None;
        self.message_count -= 1;
        message
    }

    fn matching_reply_position(&self, context: PortMessageContext) -> Option<usize> {
        (0..self.message_count).find(|position| {
            self.messages[(self.message_head + *position) % MESSAGES]
                .as_ref()
                .is_some_and(|message| {
                    message_type(message.bytes()) == Some(PORT_MESSAGE_TYPE_REPLY)
                        && message_context(message.bytes())
                            .is_some_and(|reply| context.matches_reply(reply))
                })
        })
    }

    fn can_track_reply_context(&self) -> bool {
        self.reply_contexts.iter().any(Option::is_none)
    }

    fn track_reply_context(&mut self, context: PortMessageContext) -> bool {
        let Some(slot) = self.reply_contexts.iter_mut().find(|slot| slot.is_none()) else {
            return false;
        };
        *slot = Some(context);
        true
    }

    fn has_reply_context(&self, reply: PortMessageContext) -> bool {
        self.reply_contexts
            .iter()
            .flatten()
            .any(|context| context.matches_reply(reply))
    }

    fn consume_reply_context(&mut self, reply: PortMessageContext) -> bool {
        let Some(slot) = self
            .reply_contexts
            .iter_mut()
            .find(|slot| slot.is_some_and(|context| context.matches_reply(reply)))
        else {
            return false;
        };
        *slot = None;
        true
    }

    fn snapshot(&self) -> PortSnapshot {
        PortSnapshot {
            kind: self.kind,
            max_message_length: self.max_message_length,
            accepted: self.accepted,
            completed: self.completed,
            connected: self.connected,
            partner: self.partner,
            pending_connections: self.pending_count,
            queued_messages: self.message_count,
        }
    }
}

/// Fixed-capacity association between port object indexes and connection /
/// message state. `MESSAGES` is per-port queued-message capacity and
/// `PENDING` is per-connection-port pending-client capacity.
#[derive(Clone, Copy, Debug)]
pub struct PortObjectTable<const PORTS: usize, const MESSAGES: usize, const PENDING: usize> {
    entries: [Option<PortEntry<MESSAGES, PENDING>>; PORTS],
    next_message_id: u32,
    next_callback_id: u32,
}

impl<const PORTS: usize, const MESSAGES: usize, const PENDING: usize>
    PortObjectTable<PORTS, MESSAGES, PENDING>
{
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; PORTS],
            next_message_id: 1,
            next_callback_id: 1,
        }
    }

    pub fn insert(
        &mut self,
        object_index: usize,
        kind: PortKind,
        max_message_length: usize,
    ) -> Result<(), NtStatus> {
        if max_message_length > PORT_MAX_MESSAGE_LENGTH {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        if self
            .entries
            .iter()
            .flatten()
            .any(|entry| entry.object_index == object_index)
        {
            return Err(NtStatus::UNSUCCESSFUL);
        }
        let Some(index) = self.entries.iter().position(Option::is_none) else {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        };
        self.entries[index] = Some(PortEntry::new(object_index, kind, max_message_length));
        Ok(())
    }

    #[must_use]
    pub fn snapshot(&self, object_index: usize) -> Option<PortSnapshot> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| entry.object_index == object_index)
            .map(PortEntry::snapshot)
    }

    #[must_use]
    pub fn kind(&self, object_index: usize) -> Option<PortKind> {
        self.snapshot(object_index).map(|snapshot| snapshot.kind)
    }

    fn entry_mut(&mut self, object_index: usize) -> Option<&mut PortEntry<MESSAGES, PENDING>> {
        self.entries
            .iter_mut()
            .flatten()
            .find(|entry| entry.object_index == object_index)
    }

    fn entry(&self, object_index: usize) -> Option<&PortEntry<MESSAGES, PENDING>> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| entry.object_index == object_index)
    }

    fn allocate_message_context(&mut self) -> PortMessageContext {
        let context = PortMessageContext {
            message_id: self.next_message_id,
            reply_context: u64::from(self.next_callback_id),
        };
        self.next_message_id = self.next_message_id.wrapping_add(1);
        if self.next_message_id == 0 {
            self.next_message_id = 1;
        }
        self.next_callback_id = self.next_callback_id.wrapping_add(1);
        if self.next_callback_id == 0 {
            self.next_callback_id = 1;
        }
        context
    }

    fn close_notification_message(&mut self) -> PortMessage {
        let mut storage = [0u8; PORT_MAX_MESSAGE_LENGTH];
        storage[..2].copy_from_slice(&(PORT_CLOSE_NOTIFICATION_DATA_LENGTH as u16).to_le_bytes());
        storage[2..4].copy_from_slice(&(PORT_CLOSE_NOTIFICATION_TOTAL_LENGTH as u16).to_le_bytes());
        storage[4..6].copy_from_slice(&PORT_MESSAGE_TYPE_CLOSE_NOTIFICATION.to_le_bytes());
        // NT-LPC-0013 observes zero client identity words, nonzero generated
        // 0x18/0x20 values, and a nonzero process-wide payload. Exact NT
        // provenance remains unknown; the fixed model uses the same narrow
        // nonzero generator as other messages plus an explicitly named
        // process-payload surrogate until real process identity exists.
        let context = self.allocate_message_context();
        storage[PORT_MESSAGE_ID_OFFSET..PORT_MESSAGE_ID_OFFSET + 4]
            .copy_from_slice(&context.message_id.to_le_bytes());
        storage[PORT_MESSAGE_REPLY_CONTEXT_OFFSET..PORT_MESSAGE_HEADER_LENGTH]
            .copy_from_slice(&context.reply_context.to_le_bytes());
        storage[PORT_MESSAGE_HEADER_LENGTH..PORT_CLOSE_NOTIFICATION_TOTAL_LENGTH]
            .copy_from_slice(&FIXED_MODEL_CLOSE_NOTIFICATION_PROCESS_PAYLOAD.to_le_bytes());
        PortMessage::copy_from(&storage[..PORT_CLOSE_NOTIFICATION_TOTAL_LENGTH])
            .unwrap_or_else(|_| PortMessage::empty())
    }

    pub fn remove_for_object(&mut self, object_index: usize) -> bool {
        let partner = self.entry(object_index).and_then(|entry| entry.partner);
        if let Some(partner) = partner {
            if let Some(entry) = self.entry_mut(partner) {
                entry.partner = None;
                entry.connected = false;
            }
        }
        let Some(index) = self
            .entries
            .iter()
            .position(|entry| entry.is_some_and(|entry| entry.object_index == object_index))
        else {
            return false;
        };
        self.entries[index] = None;
        true
    }

    fn queue_connection(&mut self, server: usize, client: usize) -> Result<(), NtStatus> {
        let Some(entry) = self.entry_mut(server) else {
            return Err(NtStatus::INVALID_HANDLE);
        };
        if entry.kind != PortKind::Connection {
            return Err(NtStatus::OBJECT_TYPE_MISMATCH);
        }
        let result = entry.push_pending(client);
        if result.is_ok() {
            if let Some(client_entry) = self.entry_mut(client) {
                client_entry.connection_offered = false;
            }
        }
        result
    }

    fn peek_connection_offer(&self, server: usize) -> Option<usize> {
        let entry = self.entry(server)?;
        if entry.kind != PortKind::Connection {
            return None;
        }
        (0..entry.pending_count)
            .map(|position| entry.pending_clients[(entry.pending_head + position) % PENDING])
            .find(|client| {
                self.entry(*client).is_some_and(|client_entry| {
                    client_entry.connection_message.is_some() && !client_entry.connection_offered
                })
            })
    }

    fn mark_connection_offer(&mut self, client: usize) {
        if let Some(client_entry) = self.entry_mut(client) {
            client_entry.connection_offered = true;
        }
    }

    fn take_connection_offer(&mut self, server: usize) -> Option<usize> {
        let pending = self.peek_connection_offer(server)?;
        self.mark_connection_offer(pending);
        Some(pending)
    }

    fn has_pending_connection(&self, server: usize, client: usize) -> bool {
        self.entry(server)
            .is_some_and(|entry| entry.pending_position(client).is_some())
    }

    fn pending_connection_matching_any(&self, request_bytes: &[u8]) -> Option<(usize, usize)> {
        self.entries.iter().flatten().find_map(|entry| {
            (entry.kind == PortKind::Connection).then_some(entry)?;
            (0..entry.pending_count).find_map(|position| {
                let client = entry.pending_clients[(entry.pending_head + position) % PENDING];
                self.connection_message(client)
                    .filter(|message| {
                        connection_request_identity_matches(message.bytes(), request_bytes)
                    })
                    .map(|_| (entry.object_index, client))
            })
        })
    }

    fn remove_pending_connection(&mut self, server: usize, client: usize) -> bool {
        self.entry_mut(server)
            .is_some_and(|entry| entry.remove_pending(client))
    }

    pub fn connection_message(&self, client: usize) -> Option<PortMessage> {
        self.entry(client)
            .and_then(|entry| entry.connection_message)
    }

    #[must_use]
    pub fn impersonation_level_for_server(&self, server: usize) -> Option<u8> {
        let entry = self.entry(server)?;
        if entry.kind != PortKind::ServerCommunication {
            return None;
        }
        let client = entry.partner?;
        self.entry(client)
            .map(|client_entry| client_entry.impersonation_level)
    }

    fn set_connection_message(&mut self, client: usize, message: Option<PortMessage>) {
        if let Some(entry) = self.entry_mut(client) {
            entry.connection_message = message;
        }
    }

    fn link_connected(&mut self, client: usize, server_communication: usize) {
        if let Some(entry) = self.entry_mut(client) {
            entry.accepted = true;
            entry.connected = true;
            entry.partner = Some(server_communication);
        }
        if let Some(entry) = self.entry_mut(server_communication) {
            entry.connected = true;
            entry.partner = Some(client);
        }
    }

    fn complete(&mut self, object_index: usize) {
        if let Some(entry) = self.entry_mut(object_index) {
            entry.completed = true;
        }
    }

    fn disconnect(&mut self, object_index: usize) {
        let partner = self.entry(object_index).and_then(|entry| entry.partner);
        if let Some(entry) = self.entry_mut(object_index) {
            entry.connected = false;
            entry.partner = None;
        }
        if let Some(partner) = partner {
            if let Some(entry) = self.entry_mut(partner) {
                entry.connected = false;
                entry.partner = None;
            }
        }
    }

    fn enqueue_message(&mut self, receiver: usize, message: PortMessage) -> Result<(), NtStatus> {
        let Some(entry) = self.entry_mut(receiver) else {
            return Err(NtStatus::INVALID_HANDLE);
        };
        entry.enqueue(message)
    }

    fn has_reply_context(&self, sender: usize, reply: PortMessageContext) -> bool {
        self.entry(sender)
            .is_some_and(|entry| entry.has_reply_context(reply))
    }

    #[must_use]
    pub fn has_reply_message_id(&self, sender: usize, message_id: u32) -> bool {
        self.entry(sender).is_some_and(|entry| {
            entry
                .reply_contexts
                .iter()
                .flatten()
                .any(|context| context.message_id == message_id)
        })
    }

    #[must_use]
    pub fn has_reply_context_parts(
        &self,
        sender: usize,
        message_id: u32,
        reply_context: u64,
    ) -> bool {
        self.has_reply_context(
            sender,
            PortMessageContext {
                message_id,
                reply_context,
            },
        )
    }

    fn consume_reply_context(&mut self, sender: usize, reply: PortMessageContext) -> bool {
        self.entry_mut(sender)
            .is_some_and(|entry| entry.consume_reply_context(reply))
    }

    fn receive_matching_reply(
        &mut self,
        receiver: usize,
        context: PortMessageContext,
        output: &mut [u8],
    ) -> Result<Option<usize>, NtStatus> {
        let Some(entry) = self.entry(receiver) else {
            return Err(NtStatus::INVALID_HANDLE);
        };
        let Some(position) = entry.matching_reply_position(context) else {
            return Ok(None);
        };
        let index = (entry.message_head + position) % MESSAGES;
        let Some(message) = entry.messages[index].as_ref() else {
            return Ok(None);
        };
        if output.len() < message.len() {
            return Err(NtStatus::BUFFER_TOO_SMALL);
        }
        let len = message.len();
        output[..len].copy_from_slice(message.bytes());
        let Some(entry) = self.entry_mut(receiver) else {
            return Err(NtStatus::INVALID_HANDLE);
        };
        let removed = entry.remove_message_at(position);
        debug_assert!(removed.is_some());
        Ok(Some(len))
    }

    fn receive_message(&mut self, receiver: usize, output: &mut [u8]) -> Result<usize, NtStatus> {
        let Some(entry) = self.entry(receiver) else {
            return Err(NtStatus::INVALID_HANDLE);
        };
        if entry.peek_message().is_none() && entry.kind == PortKind::Connection {
            let Some(client) = self.peek_connection_offer(receiver) else {
                return Err(NtStatus::TIMEOUT);
            };
            let Some(message) = self.connection_message(client) else {
                return Err(NtStatus::TIMEOUT);
            };
            if output.len() < message.len() {
                return Err(NtStatus::BUFFER_TOO_SMALL);
            }
            let len = message.len();
            output[..len].copy_from_slice(message.bytes());
            self.mark_connection_offer(client);
            return Ok(len);
        }
        let Some(entry) = self.entry(receiver) else {
            return Err(NtStatus::INVALID_HANDLE);
        };
        let Some(message) = entry.peek_message() else {
            return Err(NtStatus::TIMEOUT);
        };
        if output.len() < message.len() {
            return Err(NtStatus::BUFFER_TOO_SMALL);
        }
        let len = message.len();
        let request_context = if message_type(message.bytes()) == Some(PORT_MESSAGE_TYPE_REQUEST) {
            message_context(message.bytes())
        } else {
            None
        };
        if request_context.is_some() && !entry.can_track_reply_context() {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
        output[..len].copy_from_slice(message.bytes());
        let Some(entry) = self.entry_mut(receiver) else {
            return Err(NtStatus::INVALID_HANDLE);
        };
        let _ = entry.dequeue();
        if let Some(context) = request_context {
            let tracked = entry.track_reply_context(context);
            debug_assert!(tracked);
        }
        Ok(len)
    }
}

impl<const PORTS: usize, const MESSAGES: usize, const PENDING: usize> Default
    for PortObjectTable<PORTS, MESSAGES, PENDING>
{
    fn default() -> Self {
        Self::new()
    }
}

fn open_status(error: ObjectError) -> NtStatus {
    match error {
        ObjectError::HandleTableFull | ObjectError::TableFull => NtStatus::INSUFFICIENT_RESOURCES,
        ObjectError::AccessDenied => NtStatus::ACCESS_DENIED,
        _ => NtStatus::UNSUCCESSFUL,
    }
}

fn namespace_status(error: NamespaceError) -> NtStatus {
    match error {
        NamespaceError::InvalidName | NamespaceError::NameTooLong => NtStatus::OBJECT_NAME_INVALID,
        NamespaceError::DuplicateName => NtStatus::OBJECT_NAME_COLLISION,
        NamespaceError::TypeMismatch => NtStatus::OBJECT_TYPE_MISMATCH,
        NamespaceError::DirectoryFull | NamespaceError::InvalidObject => {
            NtStatus::INSUFFICIENT_RESOURCES
        }
        NamespaceError::NotFound => NtStatus::OBJECT_NAME_NOT_FOUND,
    }
}

fn resolve_port_handle<const H: usize>(
    handles: &HandleTable<H>,
    handle: u32,
) -> Result<usize, NtStatus> {
    let (object, type_tag, _) = handles
        .inspect(handle)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if type_tag != ObjectTypeTag::Port {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    Ok(object)
}

/// Create an unnamed connection port with the probed maximum-message-length
/// validation boundary. The object and association are transactional.
pub fn nt_create_port<
    const OBJS: usize,
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    objects: &mut ObjectTable<OBJS>,
    handles: &mut HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    desired_access: u32,
    max_message_length: usize,
) -> Result<u32, NtStatus> {
    if max_message_length > PORT_MAX_MESSAGE_LENGTH {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let object = objects
        .create(ObjectTypeTag::Port)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    if let Err(status) = ports.insert(object, PortKind::Connection, max_message_length) {
        let _ = objects.dereference(object, ObjectTypeTag::Port);
        return Err(status);
    }
    match handles.open(objects, object, ObjectTypeTag::Port, desired_access) {
        Ok(handle) => {
            let _ = objects.dereference(object, ObjectTypeTag::Port);
            Ok(handle)
        }
        Err(error) => {
            ports.remove_for_object(object);
            let _ = objects.dereference(object, ObjectTypeTag::Port);
            Err(open_status(error))
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortCreateDisposition {
    Created,
    OpenedExisting,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NamedPortCreate {
    pub handle: u32,
    pub object: usize,
    pub disposition: PortCreateDisposition,
}

/// Create or open a named connection port in the fixed object namespace.
#[allow(clippy::too_many_arguments)]
pub fn nt_create_named_port<
    const OBJS: usize,
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
    const ENTRIES: usize,
>(
    objects: &mut ObjectTable<OBJS>,
    handles: &mut HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    directory: &mut ObjectDirectory<ENTRIES>,
    name: &str,
    desired_access: u32,
    max_message_length: usize,
    open_if: bool,
    case_insensitive: bool,
) -> Result<NamedPortCreate, NtStatus> {
    match directory.lookup_with_mode(name, case_insensitive) {
        Ok((existing, ObjectTypeTag::Port)) => {
            if !open_if {
                return Err(NtStatus::OBJECT_NAME_COLLISION);
            }
            let handle = handles
                .open(objects, existing, ObjectTypeTag::Port, desired_access)
                .map_err(open_status)?;
            return Ok(NamedPortCreate {
                handle,
                object: existing,
                disposition: PortCreateDisposition::OpenedExisting,
            });
        }
        Ok(_) => return Err(NtStatus::OBJECT_TYPE_MISMATCH),
        Err(NamespaceError::NotFound) => {}
        Err(error) => return Err(namespace_status(error)),
    }

    let handle = nt_create_port(objects, handles, ports, desired_access, max_message_length)?;
    let object = handles
        .inspect(handle)
        .map(|(object, _, _)| object)
        .map_err(|_| NtStatus::INVALID_HANDLE)?;
    if let Err(error) =
        directory.insert_with_mode(objects, name, object, ObjectTypeTag::Port, case_insensitive)
    {
        let _ = handles.close(objects, handle);
        ports.remove_for_object(object);
        return Err(namespace_status(error));
    }
    Ok(NamedPortCreate {
        handle,
        object,
        disposition: PortCreateDisposition::Created,
    })
}

/// Open a named port object through the fixed object namespace.
pub fn nt_open_named_port<const OBJS: usize, const H: usize, const ENTRIES: usize>(
    objects: &mut ObjectTable<OBJS>,
    handles: &mut HandleTable<H>,
    directory: &ObjectDirectory<ENTRIES>,
    name: &str,
    desired_access: u32,
    case_insensitive: bool,
) -> Result<u32, NtStatus> {
    let (object, type_tag) = match directory.lookup_with_mode(name, case_insensitive) {
        Ok(found) => found,
        Err(error) => return Err(namespace_status(error)),
    };
    if type_tag != ObjectTypeTag::Port {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    handles
        .open(objects, object, ObjectTypeTag::Port, desired_access)
        .map_err(open_status)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PortConnectResult {
    pub client_handle: u32,
    pub client_object: usize,
    pub server_object: usize,
    pub status: NtStatus,
}

/// Queue a connection attempt to a named server connection port. NT blocks
/// an unaccepted connection; this deterministic foundation reports that
/// observable state as `status = STATUS_PENDING` while preserving the client
/// endpoint in the server pending queue for accept/complete progression.
#[allow(clippy::too_many_arguments)]
fn nt_connect_port_impl<
    const OBJS: usize,
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
    const ENTRIES: usize,
>(
    objects: &mut ObjectTable<OBJS>,
    handles: &mut HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    directory: &ObjectDirectory<ENTRIES>,
    server_name: &str,
    desired_access: u32,
    connect_message: Option<&[u8]>,
    case_insensitive: bool,
    sender_identity: PortSenderIdentity,
    connection_payload: Option<&[u8]>,
    client_view_size: u64,
    impersonation_level: u8,
) -> Result<PortConnectResult, NtStatus> {
    if server_name.is_empty() {
        return Err(NtStatus::OBJECT_NAME_INVALID);
    }
    let (server_object, type_tag) = match directory.lookup_with_mode(server_name, case_insensitive)
    {
        Ok(found) => found,
        Err(error) => return Err(namespace_status(error)),
    };
    if type_tag != ObjectTypeTag::Port {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    let Some(server_snapshot) = ports.snapshot(server_object) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    if server_snapshot.kind != PortKind::Connection {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    let supplied_message = if let Some(bytes) = connect_message {
        validate_port_message(bytes, server_snapshot.max_message_length)?;
        Some(PortMessage::copy_from(bytes)?)
    } else {
        None
    };

    let client_object = objects
        .create(ObjectTypeTag::Port)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    let message = match supplied_message {
        Some(message) => Some(message),
        None => {
            let max_payload = server_snapshot
                .max_message_length
                .saturating_sub(PORT_MESSAGE_HEADER_LENGTH);
            let payload_len = connection_payload.map_or(0, <[u8]>::len).min(max_payload);
            let payload = connection_payload.map_or(&[][..], |bytes| &bytes[..payload_len]);
            let request = match connection_request_envelope(
                payload,
                client_object as u32,
                sender_identity,
                client_view_size,
            ) {
                Ok(request) => request,
                Err(status) => {
                    let _ = objects.dereference(client_object, ObjectTypeTag::Port);
                    return Err(status);
                }
            };
            if validate_port_message(request.bytes(), server_snapshot.max_message_length).is_err() {
                let _ = objects.dereference(client_object, ObjectTypeTag::Port);
                return Err(NtStatus::INVALID_PARAMETER);
            }
            Some(request)
        }
    };
    if let Err(status) = ports.insert(
        client_object,
        PortKind::ClientCommunication,
        server_snapshot.max_message_length,
    ) {
        let _ = objects.dereference(client_object, ObjectTypeTag::Port);
        return Err(status);
    }
    if let Some(entry) = ports.entry_mut(client_object) {
        entry.impersonation_level = impersonation_level;
    }
    ports.set_connection_message(client_object, message);
    let client_handle =
        match handles.open(objects, client_object, ObjectTypeTag::Port, desired_access) {
            Ok(handle) => handle,
            Err(error) => {
                ports.remove_for_object(client_object);
                let _ = objects.dereference(client_object, ObjectTypeTag::Port);
                return Err(open_status(error));
            }
        };
    let _ = objects.dereference(client_object, ObjectTypeTag::Port);
    if let Err(status) = ports.queue_connection(server_object, client_object) {
        let _ = handles.close(objects, client_handle);
        ports.remove_for_object(client_object);
        return Err(status);
    }
    Ok(PortConnectResult {
        client_handle,
        client_object,
        server_object,
        status: NtStatus::PENDING,
    })
}

/// Queue a connection attempt without separate connection-information input.
/// This preserves the internal test-facing narrow form; syscall marshalling
/// uses the payload-aware implementation through the blocking variant.
#[allow(clippy::too_many_arguments)]
pub fn nt_connect_port<
    const OBJS: usize,
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
    const ENTRIES: usize,
>(
    objects: &mut ObjectTable<OBJS>,
    handles: &mut HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    directory: &ObjectDirectory<ENTRIES>,
    server_name: &str,
    desired_access: u32,
    connect_message: Option<&[u8]>,
    case_insensitive: bool,
    sender_identity: PortSenderIdentity,
) -> Result<PortConnectResult, NtStatus> {
    nt_connect_port_impl(
        objects,
        handles,
        ports,
        directory,
        server_name,
        desired_access,
        connect_message,
        case_insensitive,
        sender_identity,
        None,
        0,
        0,
    )
}

/// NtConnectPort variant that wakes a listener or reply-wait receiver blocked
/// on the server connection object after the pending connection has been
/// queued. Queue insertion remains ordered before wakeup.
#[allow(clippy::too_many_arguments)]
pub fn nt_connect_port_with_receive_waiters<
    const OBJS: usize,
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
    const ENTRIES: usize,
    const THREADS: usize,
    const RECEIVE_WAITERS: usize,
>(
    objects: &mut ObjectTable<OBJS>,
    handles: &mut HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    directory: &ObjectDirectory<ENTRIES>,
    receive_waiters: &mut PortReceiveWaiterTable<RECEIVE_WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    server_name: &str,
    desired_access: u32,
    connect_message: Option<&[u8]>,
    case_insensitive: bool,
) -> Result<PortConnectResult, NtStatus> {
    let sender_identity = scheduler
        .current_thread()
        .map(fixed_model_sender_identity)
        .unwrap_or_else(PortSenderIdentity::zero);
    let result = nt_connect_port(
        objects,
        handles,
        ports,
        directory,
        server_name,
        desired_access,
        connect_message,
        case_insensitive,
        sender_identity,
    )?;
    let _ = receive_waiters.wake_receiver(result.server_object, scheduler);
    Ok(result)
}

fn rollback_queued_connect<
    const OBJS: usize,
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    objects: &mut ObjectTable<OBJS>,
    handles: &mut HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    result: PortConnectResult,
) {
    let _ = ports.remove_pending_connection(result.server_object, result.client_object);
    let _ = handles.close(objects, result.client_handle);
    ports.remove_for_object(result.client_object);
}

/// Scheduler-integrated synchronous NtConnectPort foundation. The client
/// endpoint and offer are created first, the waiter is registered before any
/// listener wakeup, and the current thread blocks until accept, reject, or
/// server-port destruction stages completion. STATUS_PENDING is internal:
/// the syscall layer performs the cooperative switch and resumes through
/// PortConnectWaiterTable::take_completed.
#[allow(clippy::too_many_arguments)]
pub fn nt_connect_port_blocking<
    const OBJS: usize,
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
    const ENTRIES: usize,
    const THREADS: usize,
    const RECEIVE_WAITERS: usize,
    const CONNECT_WAITERS: usize,
>(
    objects: &mut ObjectTable<OBJS>,
    handles: &mut HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    directory: &ObjectDirectory<ENTRIES>,
    receive_waiters: &mut PortReceiveWaiterTable<RECEIVE_WAITERS>,
    connect_waiters: &mut PortConnectWaiterTable<CONNECT_WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    server_name: &str,
    desired_access: u32,
    connect_message: Option<&[u8]>,
    case_insensitive: bool,
    continuation: PortWaitContinuation,
    connection_payload: Option<&[u8]>,
    connection_info: Option<PortConnectInfoContinuation>,
    client_view_size: u64,
    client_view: Option<PortClientViewContinuation>,
    server_view_output: u64,
    impersonation_level: u8,
) -> Result<PortConnectResult, NtStatus> {
    let Some(thread) = scheduler.current_thread() else {
        return Err(NtStatus::UNSUCCESSFUL);
    };
    let running = scheduler
        .thread(thread)
        .is_ok_and(|thread| thread.state == ThreadState::Running);
    if !running {
        return Err(NtStatus::UNSUCCESSFUL);
    }
    if !connect_waiters.has_capacity_for(thread) {
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    let result = nt_connect_port_impl(
        objects,
        handles,
        ports,
        directory,
        server_name,
        desired_access,
        connect_message,
        case_insensitive,
        fixed_model_sender_identity(thread),
        connection_payload,
        client_view_size,
        impersonation_level,
    )?;
    let max_message_length = ports
        .snapshot(result.server_object)
        .map(|snapshot| snapshot.max_message_length)
        .unwrap_or(PORT_MAX_MESSAGE_LENGTH);
    if let Err(status) = connect_waiters.insert(
        thread,
        result.client_object,
        result.server_object,
        result.client_handle,
        max_message_length,
        continuation,
        connection_info,
        client_view,
        server_view_output,
    ) {
        rollback_queued_connect(objects, handles, ports, result);
        return Err(status);
    }
    let _ = receive_waiters.wake_receiver(result.server_object, scheduler);
    match scheduler.block_current() {
        Ok(_) => Err(NtStatus::PENDING),
        Err(_) => {
            connect_waiters.remove(thread);
            rollback_queued_connect(objects, handles, ports, result);
            Err(NtStatus::UNSUCCESSFUL)
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PortConnectionRequest {
    pub client_object: usize,
    pub message: Option<PortMessage>,
}

/// Nonblocking deterministic listen foundation: return the first pending
/// connection offer and hide it from subsequent listeners until accept or
/// reject consumes the pending connection. STATUS_TIMEOUT means no unoffered
/// request is presently queued. Production blocking/wake integration is
/// layered on the same state transition.
pub fn nt_listen_port<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    handles: &HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    server_handle: u32,
) -> Result<PortConnectionRequest, NtStatus> {
    let server_object = resolve_port_handle(handles, server_handle)?;
    if ports.kind(server_object) != Some(PortKind::Connection) {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    let Some(client) = ports.take_connection_offer(server_object) else {
        return Err(NtStatus::TIMEOUT);
    };
    Ok(PortConnectionRequest {
        client_object: client,
        message: ports.connection_message(client),
    })
}

/// Scheduler-integrated blocking NtListenPort foundation. The offered
/// connection remains pending for accept/reject, but the act of listening
/// hides it from subsequent listeners. STATUS_PENDING is internal and means
/// the scheduler transition was made; the syscall continuation performs the
/// ordinary listen again after a connection queues and wakes this thread.
pub fn nt_listen_port_blocking<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
    const THREADS: usize,
    const RECEIVE_WAITERS: usize,
>(
    handles: &HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    receive_waiters: &mut PortReceiveWaiterTable<RECEIVE_WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    server_handle: u32,
    continuation: PortWaitContinuation,
) -> Result<PortConnectionRequest, NtStatus> {
    let server_object = resolve_port_handle(handles, server_handle)?;
    if ports.kind(server_object) != Some(PortKind::Connection) {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    let Some(thread) = scheduler.current_thread() else {
        return Err(NtStatus::UNSUCCESSFUL);
    };
    let running = scheduler
        .thread(thread)
        .is_ok_and(|thread| thread.state == ThreadState::Running);
    if !running {
        return Err(NtStatus::UNSUCCESSFUL);
    }
    if !receive_waiters.has_capacity_for(thread) {
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    receive_waiters.insert(thread, server_object, continuation, true)?;
    match nt_listen_port(handles, ports, server_handle) {
        Ok(request) => {
            receive_waiters.remove(thread);
            return Ok(request);
        }
        Err(NtStatus::TIMEOUT) => {}
        Err(status) => {
            receive_waiters.remove(thread);
            return Err(status);
        }
    }
    match scheduler.block_current() {
        Ok(_) => Err(NtStatus::PENDING),
        Err(_) => {
            receive_waiters.remove(thread);
            Err(NtStatus::UNSUCCESSFUL)
        }
    }
}

/// Match the invariant connection-request header while ignoring the mutable
/// length words and payload. Black-box NT-LPC-0017 evidence shows a server may
/// edit those bytes before NtAcceptConnectPort; the edited payload is the data
/// copied back to the client. Other header corruption remains invalid.
fn connection_request_identity_matches(stored: &[u8], candidate: &[u8]) -> bool {
    stored.len() >= PORT_MESSAGE_HEADER_LENGTH
        && candidate.len() >= PORT_MESSAGE_HEADER_LENGTH
        && stored[4..PORT_MESSAGE_HEADER_LENGTH] == candidate[4..PORT_MESSAGE_HEADER_LENGTH]
}

/// Accept a pending connection request and create the server communication
/// endpoint. The pending queue is consumed only after all object/table/handle
/// allocation has succeeded.
pub fn nt_accept_connect_port<
    const OBJS: usize,
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    objects: &mut ObjectTable<OBJS>,
    handles: &mut HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    server_handle: u32,
    client_object: usize,
    desired_access: u32,
) -> Result<(u32, usize), NtStatus> {
    let server_object = resolve_port_handle(handles, server_handle)?;
    if ports.kind(server_object) != Some(PortKind::Connection) {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    if ports.kind(client_object) != Some(PortKind::ClientCommunication)
        || !ports.has_pending_connection(server_object, client_object)
    {
        return Err(NtStatus::INVALID_PARAMETER);
    }

    let server_communication = objects
        .create(ObjectTypeTag::Port)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    let max_message_length = ports
        .snapshot(server_object)
        .map(|snapshot| snapshot.max_message_length)
        .unwrap_or(PORT_MAX_MESSAGE_LENGTH);
    if let Err(status) = ports.insert(
        server_communication,
        PortKind::ServerCommunication,
        max_message_length,
    ) {
        let _ = objects.dereference(server_communication, ObjectTypeTag::Port);
        return Err(status);
    }
    let handle = match handles.open(
        objects,
        server_communication,
        ObjectTypeTag::Port,
        desired_access,
    ) {
        Ok(handle) => handle,
        Err(error) => {
            ports.remove_for_object(server_communication);
            let _ = objects.dereference(server_communication, ObjectTypeTag::Port);
            return Err(open_status(error));
        }
    };
    let _ = objects.dereference(server_communication, ObjectTypeTag::Port);
    let _ = ports.remove_pending_connection(server_object, client_object);
    ports.link_connected(client_object, server_communication);
    Ok((handle, server_communication))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortAcceptOutcome {
    Accepted {
        server_handle: u32,
        server_object: usize,
        client_object: usize,
    },
    Rejected {
        client_object: usize,
    },
}

/// Accept or reject a pending connection identified by the opaque connection
/// request envelope returned from listen. NtAcceptConnectPort has no input
/// server-handle argument: the request itself identifies the pending connection.
/// This syscall-facing narrow form matches the complete deterministic request
/// bytes. Exact kernel treatment of corrupted requests remains unprobed and
/// mismatches are invalid parameters.
#[allow(clippy::too_many_arguments)]
pub fn nt_accept_connect_port_request<
    const OBJS: usize,
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    objects: &mut ObjectTable<OBJS>,
    handles: &mut HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    connection_request: &[u8],
    accept_connection: bool,
    desired_access: u32,
) -> Result<PortAcceptOutcome, NtStatus> {
    let Some((server_object, client_object)) =
        ports.pending_connection_matching_any(connection_request)
    else {
        return Err(NtStatus::INVALID_PARAMETER);
    };
    if !accept_connection {
        let _ = ports.remove_pending_connection(server_object, client_object);
        ports.disconnect(client_object);
        return Ok(PortAcceptOutcome::Rejected { client_object });
    }
    let response_message = PortMessage::copy_from(connection_request)?;

    let server_communication = objects
        .create(ObjectTypeTag::Port)
        .map_err(|_| NtStatus::INSUFFICIENT_RESOURCES)?;
    let max_message_length = ports
        .snapshot(server_object)
        .map(|snapshot| snapshot.max_message_length)
        .unwrap_or(PORT_MAX_MESSAGE_LENGTH);
    if let Err(status) = ports.insert(
        server_communication,
        PortKind::ServerCommunication,
        max_message_length,
    ) {
        let _ = objects.dereference(server_communication, ObjectTypeTag::Port);
        return Err(status);
    }
    let handle = match handles.open(
        objects,
        server_communication,
        ObjectTypeTag::Port,
        desired_access,
    ) {
        Ok(handle) => handle,
        Err(error) => {
            ports.remove_for_object(server_communication);
            let _ = objects.dereference(server_communication, ObjectTypeTag::Port);
            return Err(open_status(error));
        }
    };
    let _ = objects.dereference(server_communication, ObjectTypeTag::Port);
    ports.set_connection_message(client_object, Some(response_message));
    let _ = ports.remove_pending_connection(server_object, client_object);
    ports.link_connected(client_object, server_communication);
    Ok(PortAcceptOutcome::Accepted {
        server_handle: handle,
        server_object: server_communication,
        client_object,
    })
}

/// Accept/reject variant that completes the synchronous client waiter after
/// the deterministic port-state transition. Successful acceptance is the
/// NT-LPC-0016 release point; rejection completes with connection-refused.
#[allow(clippy::too_many_arguments)]
pub fn nt_accept_connect_port_request_with_connect_waiters<
    const OBJS: usize,
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
    const THREADS: usize,
    const CONNECT_WAITERS: usize,
>(
    objects: &mut ObjectTable<OBJS>,
    handles: &mut HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    connect_waiters: &mut PortConnectWaiterTable<CONNECT_WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    connection_request: &[u8],
    accept_connection: bool,
    desired_access: u32,
    server_view_offered: bool,
    server_view_base: u64,
    server_view_size: u64,
) -> Result<PortAcceptOutcome, NtStatus> {
    let outcome = nt_accept_connect_port_request(
        objects,
        handles,
        ports,
        connection_request,
        accept_connection,
        desired_access,
    )?;
    match outcome {
        PortAcceptOutcome::Accepted { client_object, .. } => {
            let _ = connect_waiters.complete_client(
                client_object,
                server_view_offered,
                server_view_base,
                server_view_size,
                scheduler,
            );
        }
        PortAcceptOutcome::Rejected { client_object } => {
            let _ = connect_waiters.fail_client(
                client_object,
                NtStatus::PORT_CONNECTION_REFUSED,
                scheduler,
            );
        }
    }
    Ok(outcome)
}

/// Complete a client connection. NT-LPC-0003 records that completing an idle
/// port succeeds, so this validates the port handle then reports success even
/// when no accepted connection is present.
pub fn nt_complete_connect_port<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    handles: &HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    port_handle: u32,
) -> NtStatus {
    let Ok(object) = resolve_port_handle(handles, port_handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    if ports.kind(object).is_none() {
        return NtStatus::INVALID_HANDLE;
    }
    ports.complete(object);
    NtStatus::SUCCESS
}

fn prepare_message_to_partner<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    handles: &HandleTable<H>,
    ports: &PortObjectTable<PORTS, MESSAGES, PENDING>,
    port_handle: u32,
    message_bytes: &[u8],
    flags: u32,
) -> Result<(usize, usize, PortMessage, Option<PortMessageContext>), NtStatus> {
    if flags & !ALPC_SEND_VALID_FLAGS != 0 {
        return Err(NtStatus::INVALID_PARAMETER_2);
    }
    let object = resolve_port_handle(handles, port_handle)?;
    let Some(snapshot) = ports.snapshot(object) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    if validate_port_message(message_bytes, snapshot.max_message_length).is_err() {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let Some(partner) = snapshot.partner else {
        return Err(NtStatus::PORT_DISCONNECTED);
    };
    let message = PortMessage::copy_from(message_bytes)?;
    let reply_context = if message_type(message.bytes()) == Some(PORT_MESSAGE_TYPE_REPLY) {
        message_context(message.bytes())
    } else {
        None
    };
    Ok((object, partner, message, reply_context))
}

fn deliver_message_to_partner<
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
    const THREADS: usize,
    const WAITERS: usize,
>(
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    object: usize,
    partner: usize,
    message: PortMessage,
    reply_context: Option<PortMessageContext>,
    waiters: Option<&mut PortWaiterTable<WAITERS>>,
    scheduler: Option<&mut Scheduler<THREADS>>,
) -> NtStatus {
    if let Some(context) = reply_context {
        if !ports.has_reply_context(object, context) {
            return NtStatus::PORT_REPLY_MESSAGE_MISMATCH;
        }
        if let (Some(waiters), Some(scheduler)) = (waiters, scheduler) {
            if waiters.complete_reply(context, message, scheduler) {
                let consumed = ports.consume_reply_context(object, context);
                debug_assert!(consumed);
                return NtStatus::SUCCESS;
            }
        }
    }
    match ports.enqueue_message(partner, message) {
        Ok(()) => {
            if let Some(context) = reply_context {
                let consumed = ports.consume_reply_context(object, context);
                debug_assert!(consumed);
            }
            NtStatus::SUCCESS
        }
        Err(status) => status,
    }
}

fn send_message_to_partner<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    handles: &HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    port_handle: u32,
    message_bytes: &[u8],
    flags: u32,
) -> NtStatus {
    match prepare_message_to_partner(handles, ports, port_handle, message_bytes, flags) {
        Ok((object, partner, message, reply_context)) => {
            deliver_message_to_partner::<PORTS, MESSAGES, PENDING, 0, 0>(
                ports,
                object,
                partner,
                message,
                reply_context,
                None,
                None,
            )
        }
        Err(status) => status,
    }
}

/// Narrow ALPC send foundation. The send is queued synchronously to the
/// connected partner endpoint; asynchronous wait completion is separate.
pub fn nt_alpc_send_wait<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    handles: &HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    port_handle: u32,
    message_bytes: &[u8],
    flags: u32,
) -> NtStatus {
    send_message_to_partner(handles, ports, port_handle, message_bytes, flags)
}

/// Narrow NtRequestPort datagram foundation. NT-LPC-0007 records that the
/// caller supplies LPC_NEW_MESSAGE type zero; the kernel-visible queued
/// message becomes LPC_DATAGRAM type three and caller-supplied identity or
/// correlation fields are not trusted. Blocking queue-full behavior and exact
/// kernel message-id allocation remain outside this fixed-capacity model.
pub fn nt_request_port<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    handles: &HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    port_handle: u32,
    message_bytes: &[u8],
    sender_identity: PortSenderIdentity,
) -> NtStatus {
    let object = match resolve_port_handle(handles, port_handle) {
        Ok(object) => object,
        Err(status) => return status,
    };
    let Some(snapshot) = ports.snapshot(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    if validate_port_message(message_bytes, snapshot.max_message_length).is_err()
        || message_type(message_bytes) != Some(PORT_MESSAGE_TYPE_NEW_MESSAGE)
    {
        return NtStatus::INVALID_PARAMETER;
    }
    let Some(partner) = snapshot.partner else {
        return NtStatus::PORT_DISCONNECTED;
    };
    let context = ports.allocate_message_context();
    let Ok(message) = datagram_envelope(message_bytes, context, sender_identity) else {
        return NtStatus::INVALID_PARAMETER;
    };
    match ports.enqueue_message(partner, message) {
        Ok(()) => NtStatus::SUCCESS,
        Err(status) => status,
    }
}

/// NtRequestPort variant that wakes a registered blocking receiver after the
/// datagram has been enqueued. Queue insertion remains first so the resumed
/// receiver observes the same FIFO storage as a synchronous nonblocking receive.
#[allow(clippy::too_many_arguments)]
pub fn nt_request_port_with_receive_waiters<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
    const THREADS: usize,
    const RECEIVE_WAITERS: usize,
>(
    handles: &HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    receive_waiters: &mut PortReceiveWaiterTable<RECEIVE_WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    port_handle: u32,
    message_bytes: &[u8],
) -> NtStatus {
    let object = match resolve_port_handle(handles, port_handle) {
        Ok(object) => object,
        Err(status) => return status,
    };
    let Some(snapshot) = ports.snapshot(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    if validate_port_message(message_bytes, snapshot.max_message_length).is_err()
        || message_type(message_bytes) != Some(PORT_MESSAGE_TYPE_NEW_MESSAGE)
    {
        return NtStatus::INVALID_PARAMETER;
    }
    let Some(partner) = snapshot.partner else {
        return NtStatus::PORT_DISCONNECTED;
    };
    let sender_identity = scheduler
        .current_thread()
        .map(fixed_model_sender_identity)
        .unwrap_or_else(PortSenderIdentity::zero);
    let context = ports.allocate_message_context();
    let Ok(message) = datagram_envelope(message_bytes, context, sender_identity) else {
        return NtStatus::INVALID_PARAMETER;
    };
    match ports.enqueue_message(partner, message) {
        Ok(()) => {
            let _ = receive_waiters.wake_receiver(partner, scheduler);
            NtStatus::SUCCESS
        }
        Err(status) => status,
    }
}

/// Narrow NtRequestWaitReplyPort marshalling foundation. NT-LPC-0008 records
/// unconditional type-one rewriting, rejection of a nonzero low input message
/// id, and kernel-owned correlation fields. True timeoutless thread blocking
/// and continuation output delivery are not representable in this fixed
/// nonblocking model: when no correlated reply is already queued this function
/// returns STATUS_PENDING as an internal model sentinel after queueing the
/// request, rather than claiming the production syscall returned.
pub fn nt_request_wait_reply_port<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    handles: &HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    port_handle: u32,
    message_bytes: &[u8],
    output: &mut [u8],
    sender_identity: PortSenderIdentity,
) -> Result<usize, NtStatus> {
    let object = resolve_port_handle(handles, port_handle)?;
    let Some(snapshot) = ports.snapshot(object) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    if validate_port_message(message_bytes, snapshot.max_message_length).is_err() {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    if message_bytes.len() >= PORT_MESSAGE_HEADER_LENGTH
        && u32::from_le_bytes([
            message_bytes[PORT_MESSAGE_ID_OFFSET],
            message_bytes[PORT_MESSAGE_ID_OFFSET + 1],
            message_bytes[PORT_MESSAGE_ID_OFFSET + 2],
            message_bytes[PORT_MESSAGE_ID_OFFSET + 3],
        ]) != 0
    {
        return Err(NtStatus::PORT_REPLY_MESSAGE_MISMATCH);
    }
    let Some(partner) = snapshot.partner else {
        return Err(NtStatus::PORT_DISCONNECTED);
    };
    let context = ports.allocate_message_context();
    let message = request_envelope(message_bytes, context, sender_identity)?;
    ports.enqueue_message(partner, message)?;
    match ports.receive_matching_reply(object, context, output) {
        Ok(Some(len)) => Ok(len),
        Ok(None) => Err(NtStatus::PENDING),
        Err(status) => Err(status),
    }
}

/// Scheduler-integrated synchronous request foundation. This still reports
/// STATUS_PENDING as an internal model result after blocking because only the
/// boot syscall continuation can convert wakeup into the final user-visible
/// status. Unlike the nonblocking fixed model, it registers waiter-owned
/// completion storage and blocks the current scheduler thread transactionally.
#[allow(clippy::too_many_arguments)]
pub fn nt_request_wait_reply_port_blocking<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
    const THREADS: usize,
    const WAITERS: usize,
    const RECEIVE_WAITERS: usize,
>(
    handles: &HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    waiters: &mut PortWaiterTable<WAITERS>,
    receive_waiters: &mut PortReceiveWaiterTable<RECEIVE_WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    port_handle: u32,
    message_bytes: &[u8],
    output: &mut [u8],
    continuation: PortWaitContinuation,
) -> Result<usize, NtStatus> {
    let object = resolve_port_handle(handles, port_handle)?;
    let Some(snapshot) = ports.snapshot(object) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    if validate_port_message(message_bytes, snapshot.max_message_length).is_err() {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    if message_bytes.len() >= PORT_MESSAGE_HEADER_LENGTH
        && u32::from_le_bytes([
            message_bytes[PORT_MESSAGE_ID_OFFSET],
            message_bytes[PORT_MESSAGE_ID_OFFSET + 1],
            message_bytes[PORT_MESSAGE_ID_OFFSET + 2],
            message_bytes[PORT_MESSAGE_ID_OFFSET + 3],
        ]) != 0
    {
        return Err(NtStatus::PORT_REPLY_MESSAGE_MISMATCH);
    }
    let Some(partner) = snapshot.partner else {
        return Err(NtStatus::PORT_DISCONNECTED);
    };
    let Some(thread) = scheduler.current_thread() else {
        return Err(NtStatus::UNSUCCESSFUL);
    };
    let running = scheduler
        .thread(thread)
        .is_ok_and(|thread| thread.state == ThreadState::Running);
    if !running {
        return Err(NtStatus::UNSUCCESSFUL);
    }
    if !waiters.has_capacity_for(thread) {
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    let context = ports.allocate_message_context();
    let message = request_envelope(message_bytes, context, fixed_model_sender_identity(thread))?;
    waiters.insert(thread, context, continuation)?;
    if let Err(status) = ports.enqueue_message(partner, message) {
        waiters.remove(thread);
        return Err(status);
    }
    let _ = receive_waiters.wake_receiver(partner, scheduler);
    match ports.receive_matching_reply(object, context, output) {
        Ok(Some(len)) => {
            waiters.remove(thread);
            return Ok(len);
        }
        Ok(None) => {}
        Err(status) => {
            waiters.remove(thread);
            return Err(status);
        }
    }
    match scheduler.block_current() {
        Ok(_) => Err(NtStatus::PENDING),
        Err(_) => {
            waiters.remove(thread);
            Err(NtStatus::UNSUCCESSFUL)
        }
    }
}

fn prepare_reply_to_partner<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    handles: &HandleTable<H>,
    ports: &PortObjectTable<PORTS, MESSAGES, PENDING>,
    port_handle: u32,
    message_bytes: &[u8],
    sender_identity: PortSenderIdentity,
) -> Result<(usize, usize, PortMessage, PortMessageContext), NtStatus> {
    let object = resolve_port_handle(handles, port_handle)?;
    let Some(snapshot) = ports.snapshot(object) else {
        return Err(NtStatus::INVALID_HANDLE);
    };
    if validate_port_message(message_bytes, snapshot.max_message_length).is_err() {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let Some(partner) = snapshot.partner else {
        return Err(NtStatus::PORT_DISCONNECTED);
    };
    let Some(context) = message_context(message_bytes) else {
        return Err(NtStatus::INVALID_PARAMETER);
    };
    if !ports.has_reply_context(object, context) {
        return Err(NtStatus::PORT_REPLY_MESSAGE_MISMATCH);
    }
    let message = reply_envelope(message_bytes, snapshot.max_message_length, sender_identity)?;
    Ok((object, partner, message, context))
}

/// Narrow NtReplyPort foundation over a connected endpoint pair. The input
/// type word is ignored and the kernel-visible message is type two; a reply
/// requires an outstanding tracked request context.
pub fn nt_reply_port<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    handles: &HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    port_handle: u32,
    message_bytes: &[u8],
    sender_identity: PortSenderIdentity,
) -> NtStatus {
    match prepare_reply_to_partner(handles, ports, port_handle, message_bytes, sender_identity) {
        Ok((object, partner, message, reply_context)) => {
            deliver_message_to_partner::<PORTS, MESSAGES, PENDING, 0, 0>(
                ports,
                object,
                partner,
                message,
                Some(reply_context),
                None,
                None,
            )
        }
        Err(status) => status,
    }
}

/// NtReplyPort variant that first satisfies a registered synchronous waiter.
/// If no waiter matches, delivery falls back to the connected partner queue.
pub fn nt_reply_port_with_waiters<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
    const THREADS: usize,
    const WAITERS: usize,
>(
    handles: &HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    waiters: &mut PortWaiterTable<WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    port_handle: u32,
    message_bytes: &[u8],
) -> NtStatus {
    let sender_identity = scheduler
        .current_thread()
        .map(fixed_model_sender_identity)
        .unwrap_or_else(PortSenderIdentity::zero);
    match prepare_reply_to_partner(handles, ports, port_handle, message_bytes, sender_identity) {
        Ok((object, partner, message, reply_context)) => deliver_message_to_partner(
            ports,
            object,
            partner,
            message,
            Some(reply_context),
            Some(waiters),
            Some(scheduler),
        ),
        Err(status) => status,
    }
}

/// Receive the oldest queued message for a port without blocking. Empty
/// queues report STATUS_TIMEOUT in this deterministic foundation.
pub fn nt_port_receive_message<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    handles: &HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    port_handle: u32,
    output: &mut [u8],
) -> Result<usize, NtStatus> {
    let object = resolve_port_handle(handles, port_handle)?;
    ports.receive_message(object, output)
}

/// Reply and then receive using the fixed queues. A reply failure preserves
/// validation ordering by preventing the receive half.
pub fn nt_reply_wait_receive_port<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    handles: &HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    port_handle: u32,
    reply: Option<&[u8]>,
    output: &mut [u8],
    sender_identity: PortSenderIdentity,
) -> Result<usize, NtStatus> {
    if let Some(reply) = reply {
        let status = nt_reply_port(handles, ports, port_handle, reply, sender_identity);
        if status != NtStatus::SUCCESS {
            return Err(status);
        }
    }
    nt_port_receive_message(handles, ports, port_handle, output)
}

/// Scheduler-integrated blocking NtReplyWaitReceivePort foundation. Output
/// pointer probing is necessarily performed by the syscall layer before this
/// core state transition. Waiter capacity is preflighted before delivering an
/// optional reply so failure cannot leave a half-completed reply-plus-wait.
/// The internal STATUS_PENDING result means the scheduler transition was made;
/// the syscall continuation must resume, consume the registration, perform the
/// ordinary receive, and produce the final user-visible result.
#[allow(clippy::too_many_arguments)]
pub fn nt_reply_wait_receive_port_blocking<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
    const THREADS: usize,
    const WAITERS: usize,
    const RECEIVE_WAITERS: usize,
>(
    handles: &HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    waiters: &mut PortWaiterTable<WAITERS>,
    receive_waiters: &mut PortReceiveWaiterTable<RECEIVE_WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    port_handle: u32,
    reply: Option<&[u8]>,
    output: &mut [u8],
    continuation: PortWaitContinuation,
) -> Result<usize, NtStatus> {
    let object = resolve_port_handle(handles, port_handle)?;
    if ports.kind(object).is_none() {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let Some(thread) = scheduler.current_thread() else {
        return Err(NtStatus::UNSUCCESSFUL);
    };
    let running = scheduler
        .thread(thread)
        .is_ok_and(|thread| thread.state == ThreadState::Running);
    if !running {
        return Err(NtStatus::UNSUCCESSFUL);
    }
    if !receive_waiters.has_capacity_for(thread) {
        return Err(NtStatus::INSUFFICIENT_RESOURCES);
    }
    receive_waiters.insert(thread, object, continuation, false)?;
    if let Some(reply) = reply {
        let status =
            nt_reply_port_with_waiters(handles, ports, waiters, scheduler, port_handle, reply);
        if status != NtStatus::SUCCESS {
            receive_waiters.remove(thread);
            return Err(status);
        }
    }
    match ports.receive_message(object, output) {
        Ok(len) => {
            receive_waiters.remove(thread);
            return Ok(len);
        }
        Err(NtStatus::TIMEOUT) => {}
        Err(status) => {
            receive_waiters.remove(thread);
            return Err(status);
        }
    }
    match scheduler.block_current() {
        Ok(_) => Err(NtStatus::PENDING),
        Err(_) => {
            receive_waiters.remove(thread);
            Err(NtStatus::UNSUCCESSFUL)
        }
    }
}

/// Disconnect both endpoints of a connected pair. Disconnecting an already
/// disconnected but otherwise valid port succeeds in this narrow foundation.
pub fn nt_alpc_disconnect_port<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    handles: &HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    port_handle: u32,
) -> NtStatus {
    let Ok(object) = resolve_port_handle(handles, port_handle) else {
        return NtStatus::INVALID_HANDLE;
    };
    if ports.kind(object).is_none() {
        return NtStatus::INVALID_HANDLE;
    }
    ports.disconnect(object);
    NtStatus::SUCCESS
}

/// Close a port handle and remove port state if this close destroys the
/// backing object. Pending clients owned by a destroyed listener remain
/// client objects but can no longer be accepted in this fixed model.
pub fn nt_close_port<
    const OBJS: usize,
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    objects: &mut ObjectTable<OBJS>,
    handles: &mut HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    handle: u32,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Port, 0) {
        Ok(object) => object,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    match handles.close(objects, handle) {
        Ok(true) => {
            ports.remove_for_object(object);
            NtStatus::SUCCESS
        }
        Ok(false) => NtStatus::SUCCESS,
        Err(_) => NtStatus::INVALID_HANDLE,
    }
}

fn remove_port_namespace_name<const OBJS: usize, const ENTRIES: usize>(
    objects: &mut ObjectTable<OBJS>,
    directory: &mut ObjectDirectory<ENTRIES>,
    object: usize,
) {
    let Some((storage, len)) = directory.name_for_object(object, ObjectTypeTag::Port) else {
        return;
    };
    let Ok(name) = core::str::from_utf8(&storage[..usize::from(len)]) else {
        return;
    };
    let _ = directory.remove(objects, name);
}

/// Close a port handle without namespace integration. This compatibility
/// wrapper is for unnamed fixed-model tests; syscall paths handling named
/// objects use `nt_close_port_with_waiters_and_namespace`.
pub fn nt_close_port_with_waiters<
    const OBJS: usize,
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
    const THREADS: usize,
    const RECEIVE_WAITERS: usize,
>(
    objects: &mut ObjectTable<OBJS>,
    handles: &mut HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    receive_waiters: &mut PortReceiveWaiterTable<RECEIVE_WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    handle: u32,
) -> NtStatus {
    let mut no_namespace = ObjectDirectory::<0>::new(true);
    nt_close_port_with_waiters_and_namespace(
        objects,
        handles,
        ports,
        receive_waiters,
        scheduler,
        &mut no_namespace,
        handle,
    )
}

/// Close a port handle and wake the fixed-model waiters affected by object
/// destruction. A destroyed connection port completes blocked listeners with
/// STATUS_PORT_CLOSED. Destroying a client communication endpoint queues the
/// probed type-five close notification to its partner before unlinking the
/// pair, then wakes one partner receiver. Destroying the server endpoint does
/// not complete its own already-blocked receiver in the probed configuration.
pub fn nt_close_port_with_waiters_and_namespace<
    const OBJS: usize,
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
    const THREADS: usize,
    const RECEIVE_WAITERS: usize,
    const ENTRIES: usize,
>(
    objects: &mut ObjectTable<OBJS>,
    handles: &mut HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    receive_waiters: &mut PortReceiveWaiterTable<RECEIVE_WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    directory: &mut ObjectDirectory<ENTRIES>,
    handle: u32,
) -> NtStatus {
    let object = match handles.resolve(handle, ObjectTypeTag::Port, 0) {
        Ok(object) => object,
        Err(_) => return NtStatus::INVALID_HANDLE,
    };
    let Some(snapshot) = ports.snapshot(object) else {
        return NtStatus::INVALID_HANDLE;
    };
    // The namespace layer holds an object reference for named objects.
    // NT-LPC-0015 shows that the externally visible name nevertheless dies
    // with the final handle close, so close behavior keys off the final
    // handle and then removes any fixed-namespace entry transactionally.
    let final_handle = handles.handle_count_for_object(object, ObjectTypeTag::Port) == 1;
    match handles.close(objects, handle) {
        Ok(destroyed) if destroyed || final_handle => {
            let mut notification_partner = None;
            if snapshot.kind == PortKind::ClientCommunication {
                if let Some(partner) = snapshot.partner {
                    let message = ports.close_notification_message();
                    if ports.enqueue_message(partner, message).is_ok() {
                        notification_partner = Some(partner);
                    }
                }
            }
            let _ = ports.remove_for_object(object);
            remove_port_namespace_name(objects, directory, object);
            if let Some(partner) = notification_partner {
                let _ = receive_waiters.wake_receiver(partner, scheduler);
            }
            if snapshot.kind == PortKind::Connection {
                let _ =
                    receive_waiters.wake_closed_listeners(object, NtStatus::PORT_CLOSED, scheduler);
            }
            NtStatus::SUCCESS
        }
        Ok(false) => NtStatus::SUCCESS,
        Ok(true) => NtStatus::SUCCESS,
        Err(_) => NtStatus::INVALID_HANDLE,
    }
}

/// Close variant that also completes clients still blocked in synchronous
/// NtConnectPort when the server connection port reaches final handle close.
/// Listener close wakeup remains STATUS_PORT_CLOSED; pending clients observe
/// the probed connection-refused status instead.
#[allow(clippy::too_many_arguments)]
pub fn nt_close_port_with_connect_waiters_and_namespace<
    const OBJS: usize,
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
    const THREADS: usize,
    const RECEIVE_WAITERS: usize,
    const CONNECT_WAITERS: usize,
    const ENTRIES: usize,
>(
    objects: &mut ObjectTable<OBJS>,
    handles: &mut HandleTable<H>,
    ports: &mut PortObjectTable<PORTS, MESSAGES, PENDING>,
    receive_waiters: &mut PortReceiveWaiterTable<RECEIVE_WAITERS>,
    connect_waiters: &mut PortConnectWaiterTable<CONNECT_WAITERS>,
    scheduler: &mut Scheduler<THREADS>,
    directory: &mut ObjectDirectory<ENTRIES>,
    handle: u32,
) -> NtStatus {
    let object = handles.resolve(handle, ObjectTypeTag::Port, 0).ok();
    let final_handle = object
        .is_some_and(|object| handles.handle_count_for_object(object, ObjectTypeTag::Port) == 1);
    let connection_port = object
        .and_then(|object| ports.snapshot(object))
        .is_some_and(|snapshot| snapshot.kind == PortKind::Connection);
    let status = nt_close_port_with_waiters_and_namespace(
        objects,
        handles,
        ports,
        receive_waiters,
        scheduler,
        directory,
        handle,
    );
    if status == NtStatus::SUCCESS && final_handle && connection_port {
        if let Some(object) = object {
            let _ =
                connect_waiters.fail_server(object, NtStatus::PORT_CONNECTION_REFUSED, scheduler);
        }
    }
    status
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::vec::Vec;

    fn port_message(payload: &[u8]) -> Vec<u8> {
        typed_port_message(payload, 0, 0, 0)
    }

    fn typed_port_message(
        payload: &[u8],
        message_type: u16,
        message_id: u32,
        reply_context: u64,
    ) -> Vec<u8> {
        let total = PORT_MESSAGE_HEADER_LENGTH + payload.len();
        let mut bytes = std::vec![0u8; total];
        bytes[..2].copy_from_slice(&(payload.len() as u16).to_le_bytes());
        bytes[2..4].copy_from_slice(&(total as u16).to_le_bytes());
        bytes[4..6].copy_from_slice(&message_type.to_le_bytes());
        bytes[PORT_MESSAGE_ID_OFFSET..PORT_MESSAGE_ID_OFFSET + 4]
            .copy_from_slice(&message_id.to_le_bytes());
        bytes[PORT_MESSAGE_REPLY_CONTEXT_OFFSET..PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 8]
            .copy_from_slice(&reply_context.to_le_bytes());
        bytes[PORT_MESSAGE_HEADER_LENGTH..].copy_from_slice(payload);
        bytes
    }

    fn accepted_pair() -> (
        ObjectTable<16>,
        HandleTable<16>,
        PortObjectTable<4, 2, 2>,
        u32,
        u32,
    ) {
        let (mut objects, mut handles, mut ports, directory, listener_handle) = listener();
        let connect = nt_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            "northport",
            PORT_ALL_ACCESS,
            None,
            true,
            PortSenderIdentity::zero(),
        )
        .unwrap();
        let request = nt_listen_port(&handles, &mut ports, listener_handle).unwrap();
        let bytes = request.message.unwrap().bytes().to_vec();
        let outcome = nt_accept_connect_port_request(
            &mut objects,
            &mut handles,
            &mut ports,
            &bytes,
            true,
            PORT_ALL_ACCESS,
        )
        .unwrap();
        let PortAcceptOutcome::Accepted { server_handle, .. } = outcome else {
            panic!("accept must succeed");
        };
        assert_eq!(
            nt_complete_connect_port(&handles, &mut ports, server_handle),
            NtStatus::SUCCESS
        );
        (
            objects,
            handles,
            ports,
            connect.client_handle,
            server_handle,
        )
    }

    fn listener() -> (
        ObjectTable<16>,
        HandleTable<16>,
        PortObjectTable<4, 2, 2>,
        ObjectDirectory<4>,
        u32,
    ) {
        let mut objects = ObjectTable::new();
        let mut handles = HandleTable::new();
        let mut ports = PortObjectTable::new();
        let mut directory = ObjectDirectory::new(true);
        let created = nt_create_named_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &mut directory,
            "NorthPort",
            PORT_ALL_ACCESS,
            PORT_MAX_MESSAGE_LENGTH,
            false,
            true,
        )
        .unwrap();
        assert_eq!(created.disposition, PortCreateDisposition::Created);
        (objects, handles, ports, directory, created.handle)
    }

    #[test]
    fn create_port_validates_message_length_bound() {
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<4>::new();
        let mut ports = PortObjectTable::<2, 1, 1>::new();
        assert_eq!(
            nt_create_port(
                &mut objects,
                &mut handles,
                &mut ports,
                PORT_ALL_ACCESS,
                PORT_MAX_MESSAGE_LENGTH + 1,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert!(nt_create_port(
            &mut objects,
            &mut handles,
            &mut ports,
            PORT_ALL_ACCESS,
            PORT_MAX_MESSAGE_LENGTH,
        )
        .is_ok());
    }

    #[test]
    fn message_validation_rejects_malformed_envelopes() {
        assert_eq!(
            validate_port_message(&[], PORT_MAX_MESSAGE_LENGTH),
            Err(NtStatus::INVALID_PARAMETER)
        );
        let mut short_total = [0u8; 4];
        short_total[2..4].copy_from_slice(&4u16.to_le_bytes());
        assert_eq!(
            validate_port_message(&short_total, PORT_MAX_MESSAGE_LENGTH),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert!(validate_port_message(&port_message(b"x"), PORT_MAX_MESSAGE_LENGTH).is_ok());
    }

    #[test]
    fn connect_listen_accept_complete_and_message_round_trip() {
        let (mut objects, mut handles, mut ports, directory, listener_handle) = listener();
        let connect = nt_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            "northport",
            PORT_ALL_ACCESS,
            Some(&port_message(b"connect")),
            true,
            PortSenderIdentity::zero(),
        )
        .unwrap();
        assert_eq!(connect.status, NtStatus::PENDING);
        assert_eq!(
            ports
                .snapshot(connect.server_object)
                .unwrap()
                .pending_connections,
            1
        );

        let request = nt_listen_port(&handles, &mut ports, listener_handle).unwrap();
        assert_eq!(request.client_object, connect.client_object);
        assert_eq!(request.message.unwrap().bytes(), port_message(b"connect"));
        let (server_handle, server_object) = nt_accept_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            listener_handle,
            connect.client_object,
            PORT_ALL_ACCESS,
        )
        .unwrap();
        assert_eq!(
            ports.snapshot(connect.client_object).unwrap().partner,
            Some(server_object)
        );
        assert_eq!(
            nt_complete_connect_port(&handles, &mut ports, connect.client_handle),
            NtStatus::SUCCESS
        );
        assert!(ports.snapshot(connect.client_object).unwrap().completed);

        let mut client_output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        assert_eq!(
            nt_request_wait_reply_port(
                &handles,
                &mut ports,
                connect.client_handle,
                &port_message(b"request"),
                &mut client_output,
                PortSenderIdentity::zero(),
            ),
            Err(NtStatus::PENDING)
        );
        let mut received = [0u8; PORT_MAX_MESSAGE_LENGTH];
        let len =
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut received).unwrap();
        assert_eq!(
            u16::from_le_bytes([received[4], received[5]]),
            PORT_MESSAGE_TYPE_REQUEST
        );
        assert_eq!(&received[PORT_MESSAGE_HEADER_LENGTH..len], b"request");
        let context = message_context(&received[..len]).unwrap();

        let reply_input = typed_port_message(
            b"reply",
            PORT_MESSAGE_TYPE_NEW_MESSAGE,
            context.message_id,
            context.reply_context,
        );
        assert_eq!(
            nt_reply_port(
                &handles,
                &mut ports,
                server_handle,
                &reply_input,
                PortSenderIdentity::zero()
            ),
            NtStatus::SUCCESS
        );
        let len =
            nt_port_receive_message(&handles, &mut ports, connect.client_handle, &mut received)
                .unwrap();
        assert_eq!(
            u16::from_le_bytes([received[4], received[5]]),
            PORT_MESSAGE_TYPE_REPLY
        );
        assert_eq!(&received[PORT_MESSAGE_HEADER_LENGTH..len], b"reply");
    }

    #[test]
    fn connect_validation_missing_empty() {
        let (mut objects, mut handles, mut ports, directory, _) = listener();
        assert_eq!(
            nt_connect_port(
                &mut objects,
                &mut handles,
                &mut ports,
                &directory,
                "",
                PORT_ALL_ACCESS,
                None,
                true,
                PortSenderIdentity::zero(),
            ),
            Err(NtStatus::OBJECT_NAME_INVALID)
        );
        assert_eq!(
            nt_connect_port(
                &mut objects,
                &mut handles,
                &mut ports,
                &directory,
                "missing",
                PORT_ALL_ACCESS,
                None,
                true,
                PortSenderIdentity::zero(),
            ),
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
    }

    #[test]
    fn send_validation_disconnect_and_idle_completion() {
        let (mut objects, mut handles, mut ports, directory, listener_handle) = listener();
        assert_eq!(
            nt_complete_connect_port(&handles, &mut ports, listener_handle),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_alpc_disconnect_port(&handles, &mut ports, 0xdead),
            NtStatus::INVALID_HANDLE
        );

        let connect = nt_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            "NorthPort",
            PORT_ALL_ACCESS,
            None,
            true,
            PortSenderIdentity::zero(),
        )
        .unwrap();
        let (_server_handle, _) = nt_accept_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            listener_handle,
            connect.client_object,
            PORT_ALL_ACCESS,
        )
        .unwrap();
        assert_eq!(
            nt_alpc_send_wait(
                &handles,
                &mut ports,
                connect.client_handle,
                &port_message(b"x"),
                0xffff_ffff,
            ),
            NtStatus::INVALID_PARAMETER_2
        );
        assert_eq!(
            nt_alpc_send_wait(&handles, &mut ports, connect.client_handle, &[0], 0),
            NtStatus::INVALID_PARAMETER
        );
        assert_eq!(
            nt_alpc_disconnect_port(&handles, &mut ports, connect.client_handle),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_alpc_send_wait(
                &handles,
                &mut ports,
                connect.client_handle,
                &port_message(b"x"),
                0,
            ),
            NtStatus::PORT_DISCONNECTED
        );
    }
    #[test]
    fn reply_validation_keys_message_id_and_nonzero_opaque_context() {
        let (_objects, handles, mut ports, client_handle, server_handle) = accepted_pair();
        let request = typed_port_message(b"ping", PORT_MESSAGE_TYPE_REQUEST, 0x1234, 0x5678);
        assert_eq!(
            nt_alpc_send_wait(&handles, &mut ports, client_handle, &request, 0),
            NtStatus::SUCCESS
        );
        let mut received = [0u8; PORT_MAX_MESSAGE_LENGTH];
        let len =
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut received).unwrap();
        assert_eq!(&received[..len], request.as_slice());

        let wrong_id = typed_port_message(b"pong", PORT_MESSAGE_TYPE_REPLY, 0x1235, 0x5678);
        assert_eq!(
            nt_reply_port(
                &handles,
                &mut ports,
                server_handle,
                &wrong_id,
                PortSenderIdentity::zero()
            ),
            NtStatus::PORT_REPLY_MESSAGE_MISMATCH
        );
        let wrong_context = typed_port_message(b"pong", PORT_MESSAGE_TYPE_REPLY, 0x1234, 0x5679);
        assert_eq!(
            nt_reply_port(
                &handles,
                &mut ports,
                server_handle,
                &wrong_context,
                PortSenderIdentity::zero()
            ),
            NtStatus::PORT_REPLY_MESSAGE_MISMATCH
        );
        let correct = typed_port_message(b"pong", PORT_MESSAGE_TYPE_REPLY, 0x1234, 0x5678);
        assert_eq!(
            nt_reply_port(
                &handles,
                &mut ports,
                server_handle,
                &correct,
                PortSenderIdentity::zero()
            ),
            NtStatus::SUCCESS
        );
        let mut reply = [0u8; PORT_MAX_MESSAGE_LENGTH];
        let len = nt_port_receive_message(&handles, &mut ports, client_handle, &mut reply).unwrap();
        assert_eq!(&reply[..len], correct.as_slice());
    }

    #[test]
    fn zero_reply_opaque_context_is_accepted_for_matching_message_id() {
        let (_objects, handles, mut ports, client_handle, server_handle) = accepted_pair();
        let request = typed_port_message(b"ping", PORT_MESSAGE_TYPE_REQUEST, 0xabcd, 0xef01);
        assert_eq!(
            nt_alpc_send_wait(&handles, &mut ports, client_handle, &request, 0),
            NtStatus::SUCCESS
        );
        let mut received = [0u8; PORT_MAX_MESSAGE_LENGTH];
        let _ =
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut received).unwrap();
        let (server_object, _, _) = handles.inspect(server_handle).unwrap();
        assert!(ports.has_reply_message_id(server_object, 0xabcd));
        assert!(!ports.has_reply_message_id(server_object, 0xdead));
        assert!(ports.has_reply_context_parts(server_object, 0xabcd, 0xef01));
        assert!(ports.has_reply_context_parts(server_object, 0xabcd, 0));
        assert!(!ports.has_reply_context_parts(server_object, 0xabcd, 0xef02));
        let zero_context_reply = typed_port_message(b"pong", PORT_MESSAGE_TYPE_REPLY, 0xabcd, 0);
        assert_eq!(
            nt_reply_port(
                &handles,
                &mut ports,
                server_handle,
                &zero_context_reply,
                PortSenderIdentity::zero()
            ),
            NtStatus::SUCCESS
        );
    }

    #[test]
    fn request_port_datagrams_transform_type_context_and_preserve_fifo() {
        let (_objects, handles, mut ports, client_handle, server_handle) = accepted_pair();
        let mut first = typed_port_message(
            b"one!",
            PORT_MESSAGE_TYPE_NEW_MESSAGE,
            0x1111_1111,
            0x2222_2222,
        );
        first[8..24].fill(0xaa);
        let second = typed_port_message(
            b"two!",
            PORT_MESSAGE_TYPE_NEW_MESSAGE,
            0x3333_3333,
            0x4444_4444,
        );
        assert_eq!(
            nt_request_port(
                &handles,
                &mut ports,
                client_handle,
                &first,
                PortSenderIdentity::zero()
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            nt_request_port(
                &handles,
                &mut ports,
                client_handle,
                &second,
                PortSenderIdentity::zero()
            ),
            NtStatus::SUCCESS
        );

        let mut output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        let len =
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut output).unwrap();
        assert_eq!(
            u16::from_le_bytes([output[4], output[5]]),
            PORT_MESSAGE_TYPE_DATAGRAM
        );
        assert_eq!(&output[PORT_MESSAGE_HEADER_LENGTH..len], b"one!");
        assert_ne!(
            u32::from_le_bytes([
                output[PORT_MESSAGE_ID_OFFSET],
                output[PORT_MESSAGE_ID_OFFSET + 1],
                output[PORT_MESSAGE_ID_OFFSET + 2],
                output[PORT_MESSAGE_ID_OFFSET + 3],
            ]),
            0x1111_1111
        );
        assert!(output[8..24].iter().all(|byte| *byte == 0));
        let len =
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut output).unwrap();
        assert_eq!(
            u16::from_le_bytes([output[4], output[5]]),
            PORT_MESSAGE_TYPE_DATAGRAM
        );
        assert_eq!(&output[PORT_MESSAGE_HEADER_LENGTH..len], b"two!");
    }

    #[test]
    fn connection_request_populates_sender_identity() {
        let (mut objects, mut handles, mut ports, directory, listener_handle) = listener();
        let identity = PortSenderIdentity {
            process_id: 0x1111,
            thread_id: 0x2222,
        };
        let connect = nt_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            "northport",
            PORT_ALL_ACCESS,
            None,
            true,
            identity,
        )
        .unwrap();
        let request = nt_listen_port(&handles, &mut ports, listener_handle).unwrap();
        let bytes = request.message.unwrap().bytes().to_vec();
        assert_eq!(
            u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            identity.process_id
        );
        assert_eq!(
            u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
            identity.thread_id
        );
        assert_eq!(
            u32::from_le_bytes(
                bytes[PORT_MESSAGE_ID_OFFSET..PORT_MESSAGE_ID_OFFSET + 4]
                    .try_into()
                    .unwrap()
            ),
            connect.client_object as u32
        );
    }

    #[test]
    fn datagram_populates_sender_identity_and_overwrites_input_identity() {
        let (_objects, handles, mut ports, client_handle, server_handle) = accepted_pair();
        let identity = PortSenderIdentity {
            process_id: 0x3333,
            thread_id: 0x4444,
        };
        let mut datagram = port_message(b"ping");
        datagram[8..16].copy_from_slice(&0xaaaa_aaaa_aaaa_aaaa_u64.to_le_bytes());
        datagram[16..24].copy_from_slice(&0xbbbb_bbbb_bbbb_bbbb_u64.to_le_bytes());
        assert_eq!(
            nt_request_port(&handles, &mut ports, client_handle, &datagram, identity,),
            NtStatus::SUCCESS
        );
        let mut output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        let len =
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut output).unwrap();
        assert_eq!(
            u64::from_le_bytes(output[8..16].try_into().unwrap()),
            identity.process_id
        );
        assert_eq!(
            u64::from_le_bytes(output[16..24].try_into().unwrap()),
            identity.thread_id
        );
        assert_eq!(&output[PORT_MESSAGE_HEADER_LENGTH..len], b"ping");
    }

    #[test]
    fn synchronous_request_and_reply_have_direction_sensitive_sender_identity() {
        let (_objects, handles, mut ports, client_handle, server_handle) = accepted_pair();
        let client_identity = PortSenderIdentity {
            process_id: 0x5555,
            thread_id: 0x6666,
        };
        let server_identity = PortSenderIdentity {
            process_id: 0x5555,
            thread_id: 0x7777,
        };
        let mut request = typed_port_message(b"ping", PORT_MESSAGE_TYPE_REQUEST, 0, 0);
        request[8..16].copy_from_slice(&0xaaaa_aaaa_aaaa_aaaa_u64.to_le_bytes());
        request[16..24].copy_from_slice(&0xbbbb_bbbb_bbbb_bbbb_u64.to_le_bytes());
        let mut client_output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        assert_eq!(
            nt_request_wait_reply_port(
                &handles,
                &mut ports,
                client_handle,
                &request,
                &mut client_output,
                client_identity,
            ),
            Err(NtStatus::PENDING)
        );
        let mut received = [0u8; PORT_MAX_MESSAGE_LENGTH];
        let len =
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut received).unwrap();
        assert_eq!(
            u64::from_le_bytes(received[8..16].try_into().unwrap()),
            client_identity.process_id
        );
        assert_eq!(
            u64::from_le_bytes(received[16..24].try_into().unwrap()),
            client_identity.thread_id
        );
        let context = message_context(&received[..len]).unwrap();
        let reply = typed_port_message(
            b"pong",
            PORT_MESSAGE_TYPE_REPLY,
            context.message_id,
            context.reply_context,
        );
        assert_eq!(
            nt_reply_port(&handles, &mut ports, server_handle, &reply, server_identity,),
            NtStatus::SUCCESS
        );
        let mut reply_output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        let reply_len =
            nt_port_receive_message(&handles, &mut ports, client_handle, &mut reply_output)
                .unwrap();
        assert_eq!(
            u64::from_le_bytes(reply_output[8..16].try_into().unwrap()),
            server_identity.process_id
        );
        assert_eq!(
            u64::from_le_bytes(reply_output[16..24].try_into().unwrap()),
            server_identity.thread_id
        );
        assert_eq!(
            &reply_output[PORT_MESSAGE_HEADER_LENGTH..reply_len],
            b"pong"
        );
    }

    #[test]
    fn scheduler_integrated_datagram_uses_current_thread_identity() {
        let (_objects, handles, mut ports, client_handle, server_handle) = accepted_pair();
        let mut scheduler = Scheduler::<2>::new();
        let server_thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), server_thread);
        let client_thread = scheduler.spawn(8, 1).unwrap();
        let mut waiters = PortWaiterTable::<1>::new();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        let continuation = PortWaitContinuation {
            output_address: 0x5656_1000,
            address_space_root: 0,
        };
        let mut output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        assert!(matches!(
            nt_reply_wait_receive_port_blocking(
                &handles,
                &mut ports,
                &mut waiters,
                &mut receive_waiters,
                &mut scheduler,
                server_handle,
                None,
                &mut output,
                continuation,
            ),
            Err(NtStatus::PENDING)
        ));
        let datagram = typed_port_message(b"ping", PORT_MESSAGE_TYPE_NEW_MESSAGE, 0, 0);
        assert_eq!(
            nt_request_port_with_receive_waiters(
                &handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                client_handle,
                &datagram,
            ),
            NtStatus::SUCCESS
        );
        let len =
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut output).unwrap();
        let expected = fixed_model_sender_identity(client_thread);
        assert_eq!(
            u64::from_le_bytes(output[8..16].try_into().unwrap()),
            expected.process_id
        );
        assert_eq!(
            u64::from_le_bytes(output[16..24].try_into().unwrap()),
            expected.thread_id
        );
        assert_eq!(&output[PORT_MESSAGE_HEADER_LENGTH..len], b"ping");
    }

    #[test]
    fn request_port_rejects_non_new_message_types_and_accepts_zero_length() {
        let (_objects, handles, mut ports, client_handle, server_handle) = accepted_pair();
        for message_type in [
            PORT_MESSAGE_TYPE_REQUEST,
            PORT_MESSAGE_TYPE_REPLY,
            PORT_MESSAGE_TYPE_DATAGRAM,
        ] {
            let invalid = typed_port_message(b"ping", message_type, 0, 0);
            assert_eq!(
                nt_request_port(
                    &handles,
                    &mut ports,
                    client_handle,
                    &invalid,
                    PortSenderIdentity::zero()
                ),
                NtStatus::INVALID_PARAMETER
            );
        }
        let mut output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        assert_eq!(
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut output),
            Err(NtStatus::TIMEOUT)
        );

        let empty = typed_port_message(b"", PORT_MESSAGE_TYPE_NEW_MESSAGE, 0, 0);
        assert_eq!(
            nt_request_port(
                &handles,
                &mut ports,
                client_handle,
                &empty,
                PortSenderIdentity::zero()
            ),
            NtStatus::SUCCESS
        );
        let len =
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut output).unwrap();
        assert_eq!(len, PORT_MESSAGE_HEADER_LENGTH);
        assert_eq!(
            u16::from_le_bytes([output[4], output[5]]),
            PORT_MESSAGE_TYPE_DATAGRAM
        );
    }

    #[test]
    fn request_wait_reply_rewrites_type_identity_and_correlation_noise() {
        let (_objects, handles, mut ports, client_handle, server_handle) = accepted_pair();
        let mut request = typed_port_message(b"ping", 0xffff, 0, 0x2222_2222);
        request[8..24].fill(0xaa);
        request[PORT_MESSAGE_ID_OFFSET + 4..PORT_MESSAGE_REPLY_CONTEXT_OFFSET].fill(0xbb);
        let mut output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        assert_eq!(
            nt_request_wait_reply_port(
                &handles,
                &mut ports,
                client_handle,
                &request,
                &mut output,
                PortSenderIdentity::zero()
            ),
            Err(NtStatus::PENDING)
        );

        let mut received = [0u8; PORT_MAX_MESSAGE_LENGTH];
        let len =
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut received).unwrap();
        assert_eq!(&received[PORT_MESSAGE_HEADER_LENGTH..len], b"ping");
        assert_eq!(
            u16::from_le_bytes([received[4], received[5]]),
            PORT_MESSAGE_TYPE_REQUEST
        );
        assert!(received[8..24].iter().all(|byte| *byte == 0));
        let message_id = u32::from_le_bytes([
            received[PORT_MESSAGE_ID_OFFSET],
            received[PORT_MESSAGE_ID_OFFSET + 1],
            received[PORT_MESSAGE_ID_OFFSET + 2],
            received[PORT_MESSAGE_ID_OFFSET + 3],
        ]);
        assert_ne!(message_id, 0);
        assert!(
            received[PORT_MESSAGE_ID_OFFSET + 4..PORT_MESSAGE_REPLY_CONTEXT_OFFSET]
                .iter()
                .all(|byte| *byte == 0)
        );
        let context = u64::from_le_bytes([
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 1],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 2],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 3],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 4],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 5],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 6],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 7],
        ]);
        assert_ne!(context, 0x2222_2222);

        let reply = typed_port_message(b"pong", PORT_MESSAGE_TYPE_REPLY, message_id, context);
        assert_eq!(
            nt_reply_port(
                &handles,
                &mut ports,
                server_handle,
                &reply,
                PortSenderIdentity::zero()
            ),
            NtStatus::SUCCESS
        );
        let len =
            nt_port_receive_message(&handles, &mut ports, client_handle, &mut output).unwrap();
        assert_eq!(
            u16::from_le_bytes([output[4], output[5]]),
            PORT_MESSAGE_TYPE_REPLY
        );
        assert_eq!(&output[PORT_MESSAGE_HEADER_LENGTH..len], b"pong");
    }

    #[test]
    fn request_wait_reply_rejects_nonzero_low_input_message_id_before_enqueue() {
        let (_objects, handles, mut ports, client_handle, server_handle) = accepted_pair();
        let request = typed_port_message(b"ping", PORT_MESSAGE_TYPE_REQUEST, 0x1111_1111, 0);
        let mut output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        assert_eq!(
            nt_request_wait_reply_port(
                &handles,
                &mut ports,
                client_handle,
                &request,
                &mut output,
                PortSenderIdentity::zero()
            ),
            Err(NtStatus::PORT_REPLY_MESSAGE_MISMATCH)
        );
        assert_eq!(
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut output),
            Err(NtStatus::TIMEOUT)
        );
    }

    #[test]
    fn request_wait_reply_accepts_zero_length_and_rejects_malformed_lengths() {
        let (_objects, handles, mut ports, client_handle, server_handle) = accepted_pair();
        let empty = typed_port_message(b"", 0xffff, 0, 0);
        let mut output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        assert_eq!(
            nt_request_wait_reply_port(
                &handles,
                &mut ports,
                client_handle,
                &empty,
                &mut output,
                PortSenderIdentity::zero()
            ),
            Err(NtStatus::PENDING)
        );
        let len =
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut output).unwrap();
        assert_eq!(len, PORT_MESSAGE_HEADER_LENGTH);
        assert_eq!(
            u16::from_le_bytes([output[4], output[5]]),
            PORT_MESSAGE_TYPE_REQUEST
        );

        let mut malformed = typed_port_message(b"ping", PORT_MESSAGE_TYPE_REQUEST, 0, 0);
        malformed[2..4].copy_from_slice(&(PORT_MESSAGE_HEADER_LENGTH as u16 - 1).to_le_bytes());
        assert_eq!(
            nt_request_wait_reply_port(
                &handles,
                &mut ports,
                client_handle,
                &malformed,
                &mut output,
                PortSenderIdentity::zero()
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
    }

    #[test]
    fn blocking_request_registers_waiter_and_reply_stages_completion() {
        let (_objects, handles, mut ports, client_handle, server_handle) = accepted_pair();
        let mut scheduler = Scheduler::<2>::new();
        let client_thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), client_thread);
        let server_thread = scheduler.spawn(8, 1).unwrap();
        let mut waiters = PortWaiterTable::<1>::new();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        let request = typed_port_message(b"ping", 0xffff, 0, 0xdead_beef);
        let continuation = PortWaitContinuation {
            output_address: 0x5555_1000,
            address_space_root: 0x2222,
        };
        let mut output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        assert_eq!(
            nt_request_wait_reply_port_blocking(
                &handles,
                &mut ports,
                &mut waiters,
                &mut receive_waiters,
                &mut scheduler,
                client_handle,
                &request,
                &mut output,
                continuation,
            ),
            Err(NtStatus::PENDING)
        );
        assert_eq!(
            scheduler.thread(client_thread).unwrap().state,
            ThreadState::Waiting
        );
        assert_eq!(scheduler.current_thread(), Some(server_thread));
        assert_eq!(
            waiters.snapshot(client_thread),
            Some(PortWaiterSnapshot {
                thread: client_thread,
                output_address: 0x5555_1000,
                address_space_root: 0x2222,
                completed: false,
            })
        );

        let mut received = [0u8; PORT_MAX_MESSAGE_LENGTH];
        let len =
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut received).unwrap();
        assert_eq!(&received[PORT_MESSAGE_HEADER_LENGTH..len], b"ping");
        let message_id = u32::from_le_bytes([
            received[PORT_MESSAGE_ID_OFFSET],
            received[PORT_MESSAGE_ID_OFFSET + 1],
            received[PORT_MESSAGE_ID_OFFSET + 2],
            received[PORT_MESSAGE_ID_OFFSET + 3],
        ]);
        let context = u64::from_le_bytes([
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 1],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 2],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 3],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 4],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 5],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 6],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 7],
        ]);
        let reply = typed_port_message(b"pong", PORT_MESSAGE_TYPE_REPLY, message_id, context);
        assert_eq!(
            nt_reply_port_with_waiters(
                &handles,
                &mut ports,
                &mut waiters,
                &mut scheduler,
                server_handle,
                &reply,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            scheduler.thread(client_thread).unwrap().state,
            ThreadState::Ready
        );
        assert_eq!(
            waiters
                .snapshot(client_thread)
                .map(|snapshot| snapshot.completed),
            Some(true)
        );
        assert_eq!(
            nt_port_receive_message(&handles, &mut ports, client_handle, &mut output),
            Err(NtStatus::TIMEOUT)
        );
        let staged = waiters.take_completed(client_thread).unwrap();
        assert_eq!(&staged.bytes()[PORT_MESSAGE_HEADER_LENGTH..], b"pong");
        assert!(waiters.snapshot(client_thread).is_none());
    }

    #[test]
    fn blocking_request_capacity_is_preflighted_before_enqueue() {
        let (_objects, handles, mut ports, client_handle, server_handle) = accepted_pair();
        let mut scheduler = Scheduler::<2>::new();
        let client_thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), client_thread);
        let _server_thread = scheduler.spawn(8, 1).unwrap();
        let mut waiters = PortWaiterTable::<1>::new();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        let request = typed_port_message(b"one", 0xffff, 0, 0);
        let continuation = PortWaitContinuation {
            output_address: 0x1000,
            address_space_root: 0,
        };
        let mut output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        assert_eq!(
            nt_request_wait_reply_port_blocking(
                &handles,
                &mut ports,
                &mut waiters,
                &mut receive_waiters,
                &mut scheduler,
                client_handle,
                &request,
                &mut output,
                continuation,
            ),
            Err(NtStatus::PENDING)
        );
        assert_eq!(
            nt_request_wait_reply_port_blocking(
                &handles,
                &mut ports,
                &mut waiters,
                &mut receive_waiters,
                &mut scheduler,
                server_handle,
                &request,
                &mut output,
                continuation,
            ),
            Err(NtStatus::INSUFFICIENT_RESOURCES)
        );
        let mut received = [0u8; PORT_MAX_MESSAGE_LENGTH];
        let len =
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut received).unwrap();
        assert_eq!(&received[PORT_MESSAGE_HEADER_LENGTH..len], b"one");
        assert_eq!(
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut received),
            Err(NtStatus::TIMEOUT)
        );
    }

    #[test]
    fn blocking_receive_registers_and_datagram_wakes_receiver() {
        let (_objects, handles, mut ports, client_handle, server_handle) = accepted_pair();
        let mut scheduler = Scheduler::<2>::new();
        let server_thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), server_thread);
        let client_thread = scheduler.spawn(8, 1).unwrap();
        let mut waiters = PortWaiterTable::<1>::new();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        let continuation = PortWaitContinuation {
            output_address: 0x7777_1000,
            address_space_root: 0x3333,
        };
        let mut output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        assert_eq!(
            nt_reply_wait_receive_port_blocking(
                &handles,
                &mut ports,
                &mut waiters,
                &mut receive_waiters,
                &mut scheduler,
                server_handle,
                None,
                &mut output,
                continuation,
            ),
            Err(NtStatus::PENDING)
        );
        assert_eq!(
            scheduler.thread(server_thread).unwrap().state,
            ThreadState::Waiting
        );
        assert_eq!(scheduler.current_thread(), Some(client_thread));
        assert_eq!(
            receive_waiters.snapshot(server_thread),
            Some(PortReceiveWaiterSnapshot {
                thread: server_thread,
                receiver: 2,
                output_address: 0x7777_1000,
                address_space_root: 0x3333,
            })
        );

        let datagram = typed_port_message(b"ping", PORT_MESSAGE_TYPE_NEW_MESSAGE, 0, 0);
        assert_eq!(
            nt_request_port_with_receive_waiters(
                &handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                client_handle,
                &datagram,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            scheduler.thread(server_thread).unwrap().state,
            ThreadState::Ready
        );
        assert_eq!(receive_waiters.take(server_thread), Some(continuation));
        let len =
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut output).unwrap();
        assert_eq!(
            u16::from_le_bytes([output[4], output[5]]),
            PORT_MESSAGE_TYPE_DATAGRAM
        );
        assert_eq!(&output[PORT_MESSAGE_HEADER_LENGTH..len], b"ping");
    }

    #[test]
    fn blocking_receive_rolls_back_registration_when_optional_reply_fails() {
        let (_objects, handles, mut ports, _client_handle, server_handle) = accepted_pair();
        let mut scheduler = Scheduler::<2>::new();
        let server_thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), server_thread);
        let _client_thread = scheduler.spawn(8, 1).unwrap();
        let mut waiters = PortWaiterTable::<1>::new();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        let continuation = PortWaitContinuation {
            output_address: 0x9999_1000,
            address_space_root: 0,
        };
        let mut malformed = typed_port_message(b"bad", PORT_MESSAGE_TYPE_REPLY, 1, 1);
        malformed[2..4].copy_from_slice(&(PORT_MESSAGE_HEADER_LENGTH as u16 - 1).to_le_bytes());
        let mut output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        assert_eq!(
            nt_reply_wait_receive_port_blocking(
                &handles,
                &mut ports,
                &mut waiters,
                &mut receive_waiters,
                &mut scheduler,
                server_handle,
                Some(&malformed),
                &mut output,
                continuation,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert!(receive_waiters.snapshot(server_thread).is_none());
        assert_eq!(
            scheduler.thread(server_thread).unwrap().state,
            ThreadState::Running
        );
    }

    #[test]
    fn synchronous_request_wakes_blocking_server_receiver() {
        let (_objects, handles, mut ports, client_handle, server_handle) = accepted_pair();
        let mut scheduler = Scheduler::<2>::new();
        let server_thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), server_thread);
        let client_thread = scheduler.spawn(8, 1).unwrap();
        let mut waiters = PortWaiterTable::<1>::new();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        let continuation = PortWaitContinuation {
            output_address: 0x8888_1000,
            address_space_root: 0,
        };
        let mut output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        assert_eq!(
            nt_reply_wait_receive_port_blocking(
                &handles,
                &mut ports,
                &mut waiters,
                &mut receive_waiters,
                &mut scheduler,
                server_handle,
                None,
                &mut output,
                continuation,
            ),
            Err(NtStatus::PENDING)
        );

        let request = typed_port_message(b"ping", 0xffff, 0, 0);
        assert_eq!(
            nt_request_wait_reply_port_blocking(
                &handles,
                &mut ports,
                &mut waiters,
                &mut receive_waiters,
                &mut scheduler,
                client_handle,
                &request,
                &mut output,
                continuation,
            ),
            Err(NtStatus::PENDING)
        );
        assert_eq!(
            scheduler.thread(server_thread).unwrap().state,
            ThreadState::Running
        );
        assert_eq!(
            scheduler.thread(client_thread).unwrap().state,
            ThreadState::Waiting
        );
        assert_eq!(scheduler.current_thread(), Some(server_thread));
        assert_eq!(receive_waiters.take(server_thread), Some(continuation));

        let mut received = [0u8; PORT_MAX_MESSAGE_LENGTH];
        let len =
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut received).unwrap();
        assert_eq!(&received[PORT_MESSAGE_HEADER_LENGTH..len], b"ping");
        let message_id = u32::from_le_bytes([
            received[PORT_MESSAGE_ID_OFFSET],
            received[PORT_MESSAGE_ID_OFFSET + 1],
            received[PORT_MESSAGE_ID_OFFSET + 2],
            received[PORT_MESSAGE_ID_OFFSET + 3],
        ]);
        let context = u64::from_le_bytes([
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 1],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 2],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 3],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 4],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 5],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 6],
            received[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 7],
        ]);
        let reply = typed_port_message(b"pong", PORT_MESSAGE_TYPE_REPLY, message_id, context);
        assert_eq!(
            nt_reply_port_with_waiters(
                &handles,
                &mut ports,
                &mut waiters,
                &mut scheduler,
                server_handle,
                &reply,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            scheduler.thread(client_thread).unwrap().state,
            ThreadState::Ready
        );
        let staged = waiters.take_completed(client_thread).unwrap();
        assert_eq!(&staged.bytes()[PORT_MESSAGE_HEADER_LENGTH..], b"pong");
    }

    #[test]
    fn connection_request_can_be_matched_and_accepted_without_internal_object() {
        let (mut objects, mut handles, mut ports, directory, listener_handle) = listener();
        let connect = nt_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            "northport",
            PORT_ALL_ACCESS,
            None,
            true,
            PortSenderIdentity::zero(),
        )
        .unwrap();
        let request = nt_listen_port(&handles, &mut ports, listener_handle).unwrap();
        let bytes = request.message.unwrap().bytes().to_vec();
        assert_eq!(bytes.len(), PORT_MESSAGE_HEADER_LENGTH);
        assert_eq!(
            u16::from_le_bytes([bytes[4], bytes[5]]),
            PORT_MESSAGE_TYPE_CONNECTION_REQUEST
        );
        assert_eq!(
            u32::from_le_bytes([
                bytes[PORT_MESSAGE_ID_OFFSET],
                bytes[PORT_MESSAGE_ID_OFFSET + 1],
                bytes[PORT_MESSAGE_ID_OFFSET + 2],
                bytes[PORT_MESSAGE_ID_OFFSET + 3],
            ]),
            connect.client_object as u32
        );

        assert_eq!(
            nt_accept_connect_port_request(
                &mut objects,
                &mut handles,
                &mut ports,
                &[0u8; PORT_MESSAGE_HEADER_LENGTH],
                true,
                PORT_ALL_ACCESS,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        let outcome = nt_accept_connect_port_request(
            &mut objects,
            &mut handles,
            &mut ports,
            &bytes,
            true,
            PORT_ALL_ACCESS,
        )
        .unwrap();
        assert!(matches!(
            outcome,
            PortAcceptOutcome::Accepted { client_object, .. } if client_object == connect.client_object
        ));
    }

    #[test]
    fn connection_receive_consumes_single_offer_until_accept() {
        let (mut objects, mut handles, mut ports, directory, listener_handle) = listener();
        let connect = nt_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            "northport",
            PORT_ALL_ACCESS,
            None,
            true,
            PortSenderIdentity::zero(),
        )
        .unwrap();
        let mut output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        let len =
            nt_port_receive_message(&handles, &mut ports, listener_handle, &mut output).unwrap();
        assert_eq!(len, PORT_MESSAGE_HEADER_LENGTH);
        assert_eq!(
            u16::from_le_bytes([output[4], output[5]]),
            PORT_MESSAGE_TYPE_CONNECTION_REQUEST
        );
        assert_eq!(
            nt_port_receive_message(&handles, &mut ports, listener_handle, &mut output),
            Err(NtStatus::TIMEOUT)
        );
        assert!(matches!(
            nt_listen_port(&handles, &mut ports, listener_handle),
            Err(NtStatus::TIMEOUT)
        ));
        let outcome = nt_accept_connect_port_request(
            &mut objects,
            &mut handles,
            &mut ports,
            &output[..len],
            true,
            PORT_ALL_ACCESS,
        )
        .unwrap();
        assert!(matches!(
            outcome,
            PortAcceptOutcome::Accepted { client_object, .. } if client_object == connect.client_object
        ));
    }

    #[test]
    fn blocking_connection_receive_wakes_when_connect_queues() {
        let (mut objects, mut handles, mut ports, directory, listener_handle) = listener();
        let mut scheduler = Scheduler::<2>::new();
        let server_thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), server_thread);
        let _client_thread = scheduler.spawn(8, 1).unwrap();
        let mut waiters = PortWaiterTable::<1>::new();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        let continuation = PortWaitContinuation {
            output_address: 0x5151_1000,
            address_space_root: 0x4444,
        };
        let mut output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        assert_eq!(
            nt_reply_wait_receive_port_blocking(
                &handles,
                &mut ports,
                &mut waiters,
                &mut receive_waiters,
                &mut scheduler,
                listener_handle,
                None,
                &mut output,
                continuation,
            ),
            Err(NtStatus::PENDING)
        );
        let connect = nt_connect_port_with_receive_waiters(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            &mut receive_waiters,
            &mut scheduler,
            "northport",
            PORT_ALL_ACCESS,
            None,
            true,
        )
        .unwrap();
        assert_eq!(
            scheduler.thread(server_thread).unwrap().state,
            ThreadState::Ready
        );
        assert_eq!(receive_waiters.take(server_thread), Some(continuation));
        let len =
            nt_port_receive_message(&handles, &mut ports, listener_handle, &mut output).unwrap();
        assert_eq!(len, PORT_MESSAGE_HEADER_LENGTH);
        assert_eq!(
            u16::from_le_bytes([output[4], output[5]]),
            PORT_MESSAGE_TYPE_CONNECTION_REQUEST
        );
        assert_eq!(
            u32::from_le_bytes([
                output[PORT_MESSAGE_ID_OFFSET],
                output[PORT_MESSAGE_ID_OFFSET + 1],
                output[PORT_MESSAGE_ID_OFFSET + 2],
                output[PORT_MESSAGE_ID_OFFSET + 3],
            ]),
            connect.client_object as u32
        );
    }

    #[test]
    fn blocking_listen_wakes_when_connect_queues() {
        let (mut objects, mut handles, mut ports, directory, listener_handle) = listener();
        let mut scheduler = Scheduler::<2>::new();
        let server_thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), server_thread);
        let _client_thread = scheduler.spawn(8, 1).unwrap();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        let continuation = PortWaitContinuation {
            output_address: 0x5252_1000,
            address_space_root: 0,
        };
        assert!(matches!(
            nt_listen_port_blocking(
                &handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                listener_handle,
                continuation,
            ),
            Err(NtStatus::PENDING)
        ));
        let _connect = nt_connect_port_with_receive_waiters(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            &mut receive_waiters,
            &mut scheduler,
            "northport",
            PORT_ALL_ACCESS,
            None,
            true,
        )
        .unwrap();
        assert_eq!(
            scheduler.thread(server_thread).unwrap().state,
            ThreadState::Ready
        );
        assert_eq!(receive_waiters.take(server_thread), Some(continuation));
        let request = nt_listen_port(&handles, &mut ports, listener_handle).unwrap();
        let message = request.message.unwrap();
        assert_eq!(
            u16::from_le_bytes([message.bytes()[4], message.bytes()[5]]),
            PORT_MESSAGE_TYPE_CONNECTION_REQUEST
        );
    }

    #[test]
    fn synchronous_connect_connection_information_payload_and_response() {
        let (mut objects, mut handles, mut ports, directory, listener_handle) = listener();
        let mut scheduler = Scheduler::<2>::new();
        let client_thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), client_thread);
        let _server_thread = scheduler.spawn(8, 1).unwrap();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        let mut connect_waiters = PortConnectWaiterTable::<1>::new();
        let continuation = PortWaitContinuation {
            output_address: 0x6363_1000,
            address_space_root: 0x4444,
        };
        let info = PortConnectInfoContinuation {
            output_address: 0x6363_2000,
            length_address: 0x6363_3000,
            capacity: 3,
        };
        assert_eq!(
            nt_connect_port_blocking(
                &mut objects,
                &mut handles,
                &mut ports,
                &directory,
                &mut receive_waiters,
                &mut connect_waiters,
                &mut scheduler,
                "northport",
                PORT_ALL_ACCESS,
                None,
                true,
                continuation,
                Some(b"abc"),
                Some(info),
                0x1234,
                Some(PortClientViewContinuation {
                    output_address: 0x5555,
                    base: 0x610000,
                    remote_base: 0x620000,
                    size: 0x1000,
                }),
                0x7777,
                2,
            ),
            Err(NtStatus::PENDING)
        );

        let request = nt_listen_port(&handles, &mut ports, listener_handle).unwrap();
        let mut request_bytes = request.message.unwrap().bytes().to_vec();
        assert_eq!(request_bytes.len(), PORT_MESSAGE_HEADER_LENGTH + 3);
        assert_eq!(u16::from_le_bytes([request_bytes[0], request_bytes[1]]), 3);
        assert_eq!(
            u16::from_le_bytes([request_bytes[2], request_bytes[3]]),
            (PORT_MESSAGE_HEADER_LENGTH + 3) as u16
        );
        assert_eq!(&request_bytes[PORT_MESSAGE_HEADER_LENGTH..], b"abc");
        assert_eq!(
            u64::from_le_bytes(request_bytes[0x20..0x28].try_into().unwrap()),
            0x1234
        );

        request_bytes[0..2].copy_from_slice(&1u16.to_le_bytes());
        request_bytes[2..4]
            .copy_from_slice(&((PORT_MESSAGE_HEADER_LENGTH + 1) as u16).to_le_bytes());
        request_bytes[PORT_MESSAGE_HEADER_LENGTH] = b'z';
        request_bytes.truncate(PORT_MESSAGE_HEADER_LENGTH + 1);
        let outcome = nt_accept_connect_port_request_with_connect_waiters(
            &mut objects,
            &mut handles,
            &mut ports,
            &mut connect_waiters,
            &mut scheduler,
            &request_bytes,
            true,
            PORT_ALL_ACCESS,
            true,
            0x9000,
            0x1000,
        )
        .unwrap();
        let PortAcceptOutcome::Accepted { server_object, .. } = outcome else {
            panic!("connection must be accepted");
        };
        assert_eq!(ports.impersonation_level_for_server(server_object), Some(2));
        let completed = connect_waiters.take_completed(client_thread).unwrap();
        assert_eq!(completed.connection_info, Some(info));
        assert_eq!(
            completed.client_view,
            Some(PortClientViewContinuation {
                output_address: 0x5555,
                base: 0x610000,
                remote_base: 0x620000,
                size: 0x1000,
            })
        );
        assert_eq!(completed.server_view_output, 0x7777);
        assert!(completed.server_view_offered);
        assert_eq!(completed.server_view_base, 0x9000);
        assert_eq!(completed.server_view_size, 0x1000);
        let response = ports.connection_message(completed.client_object).unwrap();
        assert_eq!(
            u16::from_le_bytes([response.bytes()[0], response.bytes()[1]]),
            1
        );
        assert_eq!(&response.bytes()[PORT_MESSAGE_HEADER_LENGTH..], b"z");
    }

    #[test]
    fn synchronous_connect_connection_information_truncates_to_server_message_capacity() {
        let (mut objects, mut handles, mut ports, directory, listener_handle) = listener();
        let mut scheduler = Scheduler::<2>::new();
        let client_thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), client_thread);
        let _server_thread = scheduler.spawn(8, 1).unwrap();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        let mut connect_waiters = PortConnectWaiterTable::<1>::new();
        let continuation = PortWaitContinuation {
            output_address: 0x6464_1000,
            address_space_root: 0,
        };
        let large = [0x5au8; PORT_MAX_MESSAGE_LENGTH];
        assert_eq!(
            nt_connect_port_blocking(
                &mut objects,
                &mut handles,
                &mut ports,
                &directory,
                &mut receive_waiters,
                &mut connect_waiters,
                &mut scheduler,
                "northport",
                PORT_ALL_ACCESS,
                None,
                true,
                continuation,
                Some(&large),
                None,
                0,
                None,
                0,
                0,
            ),
            Err(NtStatus::PENDING)
        );
        let request = nt_listen_port(&handles, &mut ports, listener_handle).unwrap();
        let bytes = request.message.unwrap().bytes().to_vec();
        assert_eq!(bytes.len(), PORT_MAX_MESSAGE_LENGTH);
        assert_eq!(
            u16::from_le_bytes([bytes[0], bytes[1]]),
            (PORT_MAX_MESSAGE_LENGTH - PORT_MESSAGE_HEADER_LENGTH) as u16
        );
    }

    #[test]
    fn synchronous_connect_releases_on_accept_not_listen_or_complete() {
        let (mut objects, mut handles, mut ports, directory, listener_handle) = listener();
        let mut scheduler = Scheduler::<2>::new();
        let client_thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), client_thread);
        let server_thread = scheduler.spawn(8, 1).unwrap();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        let mut connect_waiters = PortConnectWaiterTable::<1>::new();
        let continuation = PortWaitContinuation {
            output_address: 0x6161_1000,
            address_space_root: 0x4444,
        };
        assert_eq!(
            nt_connect_port_blocking(
                &mut objects,
                &mut handles,
                &mut ports,
                &directory,
                &mut receive_waiters,
                &mut connect_waiters,
                &mut scheduler,
                "northport",
                PORT_ALL_ACCESS,
                None,
                true,
                continuation,
                None,
                None,
                0,
                None,
                0,
                0,
            ),
            Err(NtStatus::PENDING)
        );
        assert_eq!(scheduler.current_thread(), Some(server_thread));
        assert_eq!(
            scheduler.thread(client_thread).unwrap().state,
            ThreadState::Waiting
        );

        let request = nt_listen_port(&handles, &mut ports, listener_handle).unwrap();
        assert_eq!(
            scheduler.thread(client_thread).unwrap().state,
            ThreadState::Waiting
        );
        assert_eq!(connect_waiters.take_completed(client_thread), None);
        let request_bytes = request.message.unwrap().bytes().to_vec();
        let outcome = nt_accept_connect_port_request_with_connect_waiters(
            &mut objects,
            &mut handles,
            &mut ports,
            &mut connect_waiters,
            &mut scheduler,
            &request_bytes,
            true,
            PORT_ALL_ACCESS,
            false,
            0,
            0,
        )
        .unwrap();
        let PortAcceptOutcome::Accepted {
            server_handle,
            client_object,
            ..
        } = outcome
        else {
            panic!("accept must succeed");
        };
        assert_eq!(
            scheduler.thread(client_thread).unwrap().state,
            ThreadState::Ready
        );
        let completed = connect_waiters.take_completed(client_thread).unwrap();
        assert!(completed.accepted);
        assert_eq!(completed.terminal_status, None);
        assert_eq!(completed.client_object, client_object);
        assert_eq!(completed.max_message_length, PORT_MAX_MESSAGE_LENGTH);
        assert_eq!(completed.output_address, continuation.output_address);
        assert_ne!(completed.client_handle, 0);
        assert_eq!(
            nt_complete_connect_port(&handles, &mut ports, server_handle),
            NtStatus::SUCCESS
        );
        assert_eq!(connect_waiters.take_completed(client_thread), None);
    }

    #[test]
    fn synchronous_connect_reject_and_server_close_complete_with_refusal() {
        for reject in [true, false] {
            let (mut objects, mut handles, mut ports, mut directory, listener_handle) = listener();
            let mut scheduler = Scheduler::<2>::new();
            let client_thread = scheduler.spawn(8, 1).unwrap();
            assert_eq!(scheduler.schedule_next().unwrap(), client_thread);
            let _server_thread = scheduler.spawn(8, 1).unwrap();
            let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
            let mut connect_waiters = PortConnectWaiterTable::<1>::new();
            let continuation = PortWaitContinuation {
                output_address: 0x6262_1000,
                address_space_root: 0,
            };
            assert_eq!(
                nt_connect_port_blocking(
                    &mut objects,
                    &mut handles,
                    &mut ports,
                    &directory,
                    &mut receive_waiters,
                    &mut connect_waiters,
                    &mut scheduler,
                    "northport",
                    PORT_ALL_ACCESS,
                    None,
                    true,
                    continuation,
                    None,
                    None,
                    0,
                    None,
                    0,
                    0,
                ),
                Err(NtStatus::PENDING)
            );
            if reject {
                let request = nt_listen_port(&handles, &mut ports, listener_handle).unwrap();
                let request_bytes = request.message.unwrap().bytes().to_vec();
                let outcome = nt_accept_connect_port_request_with_connect_waiters(
                    &mut objects,
                    &mut handles,
                    &mut ports,
                    &mut connect_waiters,
                    &mut scheduler,
                    &request_bytes,
                    false,
                    PORT_ALL_ACCESS,
                    false,
                    0,
                    0,
                )
                .unwrap();
                assert!(matches!(outcome, PortAcceptOutcome::Rejected { .. }));
                let completed = connect_waiters.take_completed(client_thread).unwrap();
                assert!(!completed.accepted);
                assert_eq!(
                    completed.terminal_status,
                    Some(NtStatus::PORT_CONNECTION_REFUSED)
                );
                assert_eq!(
                    scheduler.thread(client_thread).unwrap().state,
                    ThreadState::Ready
                );
                continue;
            }
            assert_eq!(
                nt_close_port_with_connect_waiters_and_namespace(
                    &mut objects,
                    &mut handles,
                    &mut ports,
                    &mut receive_waiters,
                    &mut connect_waiters,
                    &mut scheduler,
                    &mut directory,
                    listener_handle,
                ),
                NtStatus::SUCCESS
            );
            let completed = connect_waiters.take_completed(client_thread).unwrap();
            assert!(!completed.accepted);
            assert_eq!(
                completed.terminal_status,
                Some(NtStatus::PORT_CONNECTION_REFUSED)
            );
            assert_eq!(
                scheduler.thread(client_thread).unwrap().state,
                ThreadState::Ready
            );
        }
    }

    #[test]
    fn closing_connection_port_wakes_blocked_listener_with_port_closed() {
        let (mut objects, mut handles, mut ports, _directory, listener_handle) = listener();
        let mut scheduler = Scheduler::<2>::new();
        let server_thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), server_thread);
        let _client_thread = scheduler.spawn(8, 1).unwrap();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        let continuation = PortWaitContinuation {
            output_address: 0x5353_1000,
            address_space_root: 0,
        };
        assert!(matches!(
            nt_listen_port_blocking(
                &handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                listener_handle,
                continuation,
            ),
            Err(NtStatus::PENDING)
        ));
        assert_eq!(
            nt_close_port_with_waiters(
                &mut objects,
                &mut handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                listener_handle,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            scheduler.thread(server_thread).unwrap().state,
            ThreadState::Ready
        );
        assert_eq!(
            receive_waiters.terminal_status(server_thread),
            Some(NtStatus::PORT_CLOSED)
        );
        assert_eq!(receive_waiters.take(server_thread), Some(continuation));
    }

    #[test]
    fn duplicate_connection_handle_close_delays_listener_wakeup_until_final_close() {
        let (mut objects, mut handles, mut ports, _directory, listener_handle) = listener();
        let listener_object = resolve_port_handle(&handles, listener_handle).unwrap();
        let duplicate = handles
            .open(
                &mut objects,
                listener_object,
                ObjectTypeTag::Port,
                PORT_ALL_ACCESS,
            )
            .unwrap();
        let mut scheduler = Scheduler::<2>::new();
        let server_thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), server_thread);
        let _client_thread = scheduler.spawn(8, 1).unwrap();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        let continuation = PortWaitContinuation {
            output_address: 0x5656_1000,
            address_space_root: 0,
        };
        assert!(matches!(
            nt_listen_port_blocking(
                &handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                listener_handle,
                continuation,
            ),
            Err(NtStatus::PENDING)
        ));
        assert_eq!(
            nt_close_port_with_waiters(
                &mut objects,
                &mut handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                listener_handle,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            scheduler.thread(server_thread).unwrap().state,
            ThreadState::Waiting
        );
        assert_eq!(receive_waiters.terminal_status(server_thread), None);
        assert_eq!(
            nt_close_port_with_waiters(
                &mut objects,
                &mut handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                duplicate,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            scheduler.thread(server_thread).unwrap().state,
            ThreadState::Ready
        );
        assert_eq!(
            receive_waiters.terminal_status(server_thread),
            Some(NtStatus::PORT_CLOSED)
        );
    }

    #[test]
    fn closing_client_endpoint_queues_type_five_close_notification() {
        let (mut objects, mut handles, mut ports, client_handle, server_handle) = accepted_pair();
        let mut scheduler = Scheduler::<2>::new();
        let server_thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), server_thread);
        let _client_thread = scheduler.spawn(8, 1).unwrap();
        let mut waiters = PortWaiterTable::<1>::new();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        let continuation = PortWaitContinuation {
            output_address: 0x5454_1000,
            address_space_root: 0,
        };
        let mut output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        assert_eq!(
            nt_reply_wait_receive_port_blocking(
                &handles,
                &mut ports,
                &mut waiters,
                &mut receive_waiters,
                &mut scheduler,
                server_handle,
                None,
                &mut output,
                continuation,
            ),
            Err(NtStatus::PENDING)
        );
        assert_eq!(
            nt_close_port_with_waiters(
                &mut objects,
                &mut handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                client_handle,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            scheduler.thread(server_thread).unwrap().state,
            ThreadState::Ready
        );
        let len =
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut output).unwrap();
        assert_eq!(len, PORT_CLOSE_NOTIFICATION_TOTAL_LENGTH);
        assert_eq!(
            u16::from_le_bytes([output[0], output[1]]),
            PORT_CLOSE_NOTIFICATION_DATA_LENGTH as u16
        );
        assert_eq!(
            u16::from_le_bytes([output[2], output[3]]),
            PORT_CLOSE_NOTIFICATION_TOTAL_LENGTH as u16
        );
        assert_eq!(
            u16::from_le_bytes([output[4], output[5]]),
            PORT_MESSAGE_TYPE_CLOSE_NOTIFICATION
        );
        assert_ne!(
            u32::from_le_bytes([
                output[PORT_MESSAGE_ID_OFFSET],
                output[PORT_MESSAGE_ID_OFFSET + 1],
                output[PORT_MESSAGE_ID_OFFSET + 2],
                output[PORT_MESSAGE_ID_OFFSET + 3],
            ]),
            0
        );
        assert_eq!(u64::from_le_bytes(output[8..16].try_into().unwrap()), 0);
        assert_eq!(u64::from_le_bytes(output[16..24].try_into().unwrap()), 0);
        assert_ne!(
            u64::from_le_bytes([
                output[PORT_MESSAGE_REPLY_CONTEXT_OFFSET],
                output[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 1],
                output[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 2],
                output[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 3],
                output[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 4],
                output[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 5],
                output[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 6],
                output[PORT_MESSAGE_REPLY_CONTEXT_OFFSET + 7],
            ]),
            0
        );
        assert_eq!(
            u64::from_le_bytes(
                output[PORT_MESSAGE_HEADER_LENGTH..PORT_CLOSE_NOTIFICATION_TOTAL_LENGTH]
                    .try_into()
                    .unwrap()
            ),
            FIXED_MODEL_CLOSE_NOTIFICATION_PROCESS_PAYLOAD
        );
    }

    #[test]
    fn closing_server_endpoint_does_not_wake_its_own_receive_waiter() {
        let (mut objects, mut handles, mut ports, _client_handle, server_handle) = accepted_pair();
        let mut scheduler = Scheduler::<2>::new();
        let server_thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), server_thread);
        let _client_thread = scheduler.spawn(8, 1).unwrap();
        let mut waiters = PortWaiterTable::<1>::new();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        let continuation = PortWaitContinuation {
            output_address: 0x5555_1000,
            address_space_root: 0,
        };
        let mut output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        assert_eq!(
            nt_reply_wait_receive_port_blocking(
                &handles,
                &mut ports,
                &mut waiters,
                &mut receive_waiters,
                &mut scheduler,
                server_handle,
                None,
                &mut output,
                continuation,
            ),
            Err(NtStatus::PENDING)
        );
        assert_eq!(
            nt_close_port_with_waiters(
                &mut objects,
                &mut handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                server_handle,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            scheduler.thread(server_thread).unwrap().state,
            ThreadState::Waiting
        );
        assert_eq!(receive_waiters.terminal_status(server_thread), None);
    }

    #[test]
    fn multiple_pending_connections_are_offered_fifo() {
        let (mut objects, mut handles, mut ports, directory, listener_handle) = listener();
        let first = nt_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            "northport",
            PORT_ALL_ACCESS,
            None,
            true,
            PortSenderIdentity::zero(),
        )
        .unwrap();
        let second = nt_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            "northport",
            PORT_ALL_ACCESS,
            None,
            true,
            PortSenderIdentity::zero(),
        )
        .unwrap();
        let first_offer = nt_listen_port(&handles, &mut ports, listener_handle).unwrap();
        let second_offer = nt_listen_port(&handles, &mut ports, listener_handle).unwrap();
        assert_eq!(first_offer.client_object, first.client_object);
        assert_eq!(second_offer.client_object, second.client_object);
    }

    #[test]
    fn connect_before_listen_stays_pending_until_accept() {
        let (mut objects, mut handles, mut ports, directory, listener_handle) = listener();
        let connect = nt_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            "northport",
            PORT_ALL_ACCESS,
            None,
            true,
            PortSenderIdentity::zero(),
        )
        .unwrap();
        assert_eq!(connect.status, NtStatus::PENDING);
        let server_object = resolve_port_handle(&handles, listener_handle).unwrap();
        assert_eq!(
            ports.snapshot(server_object).unwrap().pending_connections,
            1
        );
        for object in [connect.client_object, server_object] {
            let snapshot = ports.snapshot(object).unwrap();
            assert!(!snapshot.accepted);
            assert!(!snapshot.completed);
            assert!(!snapshot.connected);
            assert_eq!(snapshot.partner, None);
        }

        let request = nt_listen_port(&handles, &mut ports, listener_handle).unwrap();
        assert_eq!(request.client_object, connect.client_object);
        assert!(!ports.snapshot(connect.client_object).unwrap().accepted);
        assert!(matches!(
            nt_listen_port(&handles, &mut ports, listener_handle),
            Err(NtStatus::TIMEOUT)
        ));

        let (_server_handle, server_communication) = nt_accept_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            listener_handle,
            connect.client_object,
            PORT_ALL_ACCESS,
        )
        .unwrap();
        let client = ports.snapshot(connect.client_object).unwrap();
        assert!(client.accepted);
        assert!(client.connected);
        assert_eq!(client.partner, Some(server_communication));
    }

    #[test]
    fn accept_completes_pending_connections_in_fifo_order() {
        let mut objects = ObjectTable::<16>::new();
        let mut handles = HandleTable::<16>::new();
        let mut ports = PortObjectTable::<8, 2, 2>::new();
        let mut directory = ObjectDirectory::<4>::new(true);
        let listener_handle = nt_create_named_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &mut directory,
            "NorthPort",
            PORT_ALL_ACCESS,
            PORT_MAX_MESSAGE_LENGTH,
            false,
            true,
        )
        .unwrap()
        .handle;
        let server_object = resolve_port_handle(&handles, listener_handle).unwrap();
        let mut clients = Vec::new();
        for _ in 0..2 {
            clients.push(
                nt_connect_port(
                    &mut objects,
                    &mut handles,
                    &mut ports,
                    &directory,
                    "northport",
                    PORT_ALL_ACCESS,
                    None,
                    true,
                    PortSenderIdentity::zero(),
                )
                .unwrap(),
            );
        }
        assert_eq!(
            ports.snapshot(server_object).unwrap().pending_connections,
            2
        );

        let remaining = [1, 0];
        for (position, client) in clients.iter().enumerate() {
            let request = nt_listen_port(&handles, &mut ports, listener_handle).unwrap();
            assert_eq!(request.client_object, client.client_object);
            let (server_handle, server_communication) = nt_accept_connect_port(
                &mut objects,
                &mut handles,
                &mut ports,
                listener_handle,
                request.client_object,
                PORT_ALL_ACCESS,
            )
            .unwrap();
            assert_eq!(
                nt_complete_connect_port(&handles, &mut ports, server_handle),
                NtStatus::SUCCESS
            );
            assert_eq!(
                ports.snapshot(server_object).unwrap().pending_connections,
                remaining[position]
            );
            let accepted = ports.snapshot(request.client_object).unwrap();
            assert!(accepted.accepted);
            assert_eq!(accepted.partner, Some(server_communication));
        }
    }

    #[test]
    fn reject_and_disconnect_roll_back_pending_and_connected_state() {
        let (mut objects, mut handles, mut ports, directory, listener_handle) = listener();
        let pending = nt_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            "northport",
            PORT_ALL_ACCESS,
            None,
            true,
            PortSenderIdentity::zero(),
        )
        .unwrap();
        let request = nt_listen_port(&handles, &mut ports, listener_handle).unwrap();
        let bytes = request.message.unwrap().bytes().to_vec();
        let outcome = nt_accept_connect_port_request(
            &mut objects,
            &mut handles,
            &mut ports,
            &bytes,
            false,
            PORT_ALL_ACCESS,
        )
        .unwrap();
        assert!(matches!(
            outcome,
            PortAcceptOutcome::Rejected { client_object } if client_object == pending.client_object
        ));
        let server_object = resolve_port_handle(&handles, listener_handle).unwrap();
        assert_eq!(
            ports.snapshot(server_object).unwrap().pending_connections,
            0
        );
        let rejected = ports.snapshot(pending.client_object).unwrap();
        assert!(!rejected.accepted);
        assert!(!rejected.connected);
        assert_eq!(rejected.partner, None);

        let connect = nt_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            "northport",
            PORT_ALL_ACCESS,
            None,
            true,
            PortSenderIdentity::zero(),
        )
        .unwrap();
        let request = nt_listen_port(&handles, &mut ports, listener_handle).unwrap();
        assert_eq!(request.client_object, connect.client_object);
        let (server_handle, server_communication) = nt_accept_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            listener_handle,
            connect.client_object,
            PORT_ALL_ACCESS,
        )
        .unwrap();
        assert_eq!(
            nt_alpc_disconnect_port(&handles, &mut ports, connect.client_handle),
            NtStatus::SUCCESS
        );
        for object in [connect.client_object, server_communication] {
            let snapshot = ports.snapshot(object).unwrap();
            assert!(!snapshot.connected);
            assert_eq!(snapshot.partner, None);
        }
        assert_eq!(
            nt_alpc_send_wait(
                &handles,
                &mut ports,
                connect.client_handle,
                &port_message(b"x"),
                0,
            ),
            NtStatus::PORT_DISCONNECTED
        );
        assert_eq!(
            nt_alpc_disconnect_port(&handles, &mut ports, server_handle),
            NtStatus::SUCCESS
        );
    }

    #[test]
    fn server_close_rejects_waiting_clients_with_connection_refused() {
        let (mut objects, mut handles, mut ports, mut directory, listener_handle) = listener();
        let mut scheduler = Scheduler::<3>::new();
        let first_client = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), first_client);
        let second_client = scheduler.spawn(8, 1).unwrap();
        let closer = scheduler.spawn(8, 1).unwrap();
        let mut receive_waiters = PortReceiveWaiterTable::<2>::new();
        let mut connect_waiters = PortConnectWaiterTable::<2>::new();
        for output in [0x7070_1000, 0x7171_1000] {
            assert_eq!(
                nt_connect_port_blocking(
                    &mut objects,
                    &mut handles,
                    &mut ports,
                    &directory,
                    &mut receive_waiters,
                    &mut connect_waiters,
                    &mut scheduler,
                    "northport",
                    PORT_ALL_ACCESS,
                    None,
                    true,
                    PortWaitContinuation {
                        output_address: output,
                        address_space_root: 0,
                    },
                    None,
                    None,
                    0,
                    None,
                    0,
                    0,
                ),
                Err(NtStatus::PENDING)
            );
        }
        assert_eq!(scheduler.current_thread(), Some(closer));
        assert_eq!(
            nt_close_port_with_connect_waiters_and_namespace(
                &mut objects,
                &mut handles,
                &mut ports,
                &mut receive_waiters,
                &mut connect_waiters,
                &mut scheduler,
                &mut directory,
                listener_handle,
            ),
            NtStatus::SUCCESS
        );
        for thread in [first_client, second_client] {
            assert_eq!(scheduler.thread(thread).unwrap().state, ThreadState::Ready);
            let completed = connect_waiters.take_completed(thread).unwrap();
            assert!(!completed.accepted);
            assert_eq!(
                completed.terminal_status,
                Some(NtStatus::PORT_CONNECTION_REFUSED)
            );
        }
    }

    #[test]
    fn client_close_during_pending_connect_stops_offering_dead_endpoint() {
        let (mut objects, mut handles, mut ports, mut directory, listener_handle) = listener();
        let connect = nt_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            "northport",
            PORT_ALL_ACCESS,
            None,
            true,
            PortSenderIdentity::zero(),
        )
        .unwrap();
        assert_eq!(connect.status, NtStatus::PENDING);
        let mut scheduler = Scheduler::<1>::new();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        assert_eq!(
            nt_close_port_with_waiters_and_namespace(
                &mut objects,
                &mut handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                &mut directory,
                connect.client_handle,
            ),
            NtStatus::SUCCESS
        );
        assert!(ports.snapshot(connect.client_object).is_none());
        assert!(matches!(
            nt_listen_port(&handles, &mut ports, listener_handle),
            Err(NtStatus::TIMEOUT)
        ));
        assert_eq!(
            nt_accept_connect_port(
                &mut objects,
                &mut handles,
                &mut ports,
                listener_handle,
                connect.client_object,
                PORT_ALL_ACCESS,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            nt_complete_connect_port(&handles, &mut ports, connect.client_handle),
            NtStatus::INVALID_HANDLE
        );
        assert_eq!(
            nt_close_port_with_waiters_and_namespace(
                &mut objects,
                &mut handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                &mut directory,
                connect.client_handle,
            ),
            NtStatus::INVALID_HANDLE
        );
    }

    #[test]
    fn repeated_accept_of_same_connection_fails() {
        let (mut objects, mut handles, mut ports, directory, listener_handle) = listener();
        let connect = nt_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            "northport",
            PORT_ALL_ACCESS,
            None,
            true,
            PortSenderIdentity::zero(),
        )
        .unwrap();
        let request = nt_listen_port(&handles, &mut ports, listener_handle).unwrap();
        let bytes = request.message.unwrap().bytes().to_vec();
        assert!(nt_accept_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            listener_handle,
            connect.client_object,
            PORT_ALL_ACCESS,
        )
        .is_ok());
        assert_eq!(
            nt_accept_connect_port(
                &mut objects,
                &mut handles,
                &mut ports,
                listener_handle,
                connect.client_object,
                PORT_ALL_ACCESS,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(
            nt_accept_connect_port_request(
                &mut objects,
                &mut handles,
                &mut ports,
                &bytes,
                true,
                PORT_ALL_ACCESS,
            ),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert!(matches!(
            nt_listen_port(&handles, &mut ports, listener_handle),
            Err(NtStatus::TIMEOUT)
        ));
    }

    #[test]
    fn handle_and_object_counts_return_to_baseline_after_teardown() {
        let mut objects = ObjectTable::<16>::new();
        let mut handles = HandleTable::<16>::new();
        let mut ports = PortObjectTable::<4, 2, 2>::new();
        let mut directory = ObjectDirectory::<4>::new(true);
        let baseline_objects = objects.live_object_count();
        let listener_handle = nt_create_named_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &mut directory,
            "NorthPort",
            PORT_ALL_ACCESS,
            PORT_MAX_MESSAGE_LENGTH,
            false,
            true,
        )
        .unwrap()
        .handle;
        let server_object = resolve_port_handle(&handles, listener_handle).unwrap();
        let connect = nt_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            "northport",
            PORT_ALL_ACCESS,
            None,
            true,
            PortSenderIdentity::zero(),
        )
        .unwrap();
        let request = nt_listen_port(&handles, &mut ports, listener_handle).unwrap();
        let (server_handle, server_communication) = nt_accept_connect_port(
            &mut objects,
            &mut handles,
            &mut ports,
            listener_handle,
            request.client_object,
            PORT_ALL_ACCESS,
        )
        .unwrap();
        assert_eq!(
            nt_complete_connect_port(&handles, &mut ports, server_handle),
            NtStatus::SUCCESS
        );
        let endpoints = [
            (connect.client_handle, connect.client_object),
            (server_handle, server_communication),
            (listener_handle, server_object),
        ];
        for (handle, object) in endpoints {
            assert_eq!(
                handles.handle_count_for_object(object, ObjectTypeTag::Port),
                1
            );
            assert!(handles.inspect(handle).is_ok());
        }
        assert_eq!(objects.live_object_count(), baseline_objects + 3);

        let mut scheduler = Scheduler::<1>::new();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        for (handle, _) in endpoints {
            assert_eq!(
                nt_close_port_with_waiters_and_namespace(
                    &mut objects,
                    &mut handles,
                    &mut ports,
                    &mut receive_waiters,
                    &mut scheduler,
                    &mut directory,
                    handle,
                ),
                NtStatus::SUCCESS
            );
        }
        for (handle, object) in endpoints {
            assert_eq!(
                handles.handle_count_for_object(object, ObjectTypeTag::Port),
                0
            );
            assert!(handles.inspect(handle).is_err());
            assert!(ports.snapshot(object).is_none());
            assert_eq!(
                objects.references(object, ObjectTypeTag::Port),
                Err(ObjectError::InvalidObject)
            );
        }
        assert_eq!(objects.live_object_count(), baseline_objects);
    }

    #[test]
    fn one_connect_wakes_one_listener_and_second_connect_wakes_remaining_listener() {
        let (mut objects, mut handles, mut ports, directory, listener_handle) = listener();
        let mut scheduler = Scheduler::<3>::new();
        let first_listener = scheduler.spawn(8, 1).unwrap();
        let second_listener = scheduler.spawn(8, 1).unwrap();
        let _client_thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), first_listener);
        let mut receive_waiters = PortReceiveWaiterTable::<2>::new();
        let first_continuation = PortWaitContinuation {
            output_address: 0x5757_1000,
            address_space_root: 0,
        };
        let second_continuation = PortWaitContinuation {
            output_address: 0x5858_1000,
            address_space_root: 0,
        };
        assert!(matches!(
            nt_listen_port_blocking(
                &handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                listener_handle,
                first_continuation,
            ),
            Err(NtStatus::PENDING)
        ));
        assert!(matches!(
            nt_listen_port_blocking(
                &handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                listener_handle,
                second_continuation,
            ),
            Err(NtStatus::PENDING)
        ));
        let _first_connect = nt_connect_port_with_receive_waiters(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            &mut receive_waiters,
            &mut scheduler,
            "northport",
            PORT_ALL_ACCESS,
            None,
            true,
        )
        .unwrap();
        assert_eq!(
            scheduler.thread(first_listener).unwrap().state,
            ThreadState::Ready
        );
        assert_eq!(
            scheduler.thread(second_listener).unwrap().state,
            ThreadState::Waiting
        );
        let _second_connect = nt_connect_port_with_receive_waiters(
            &mut objects,
            &mut handles,
            &mut ports,
            &directory,
            &mut receive_waiters,
            &mut scheduler,
            "northport",
            PORT_ALL_ACCESS,
            None,
            true,
        )
        .unwrap();
        assert_eq!(
            scheduler.thread(second_listener).unwrap().state,
            ThreadState::Ready
        );
        assert_eq!(
            receive_waiters.take(first_listener),
            Some(first_continuation)
        );
        assert_eq!(
            receive_waiters.take(second_listener),
            Some(second_continuation)
        );
    }

    #[test]
    fn final_named_connection_close_removes_namespace_and_allows_recreate() {
        let (mut objects, mut handles, mut ports, mut directory, listener_handle) = listener();
        let object = resolve_port_handle(&handles, listener_handle).unwrap();
        let mut scheduler = Scheduler::<1>::new();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        assert_eq!(
            nt_close_port_with_waiters_and_namespace(
                &mut objects,
                &mut handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                &mut directory,
                listener_handle,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(directory.lookup("NorthPort"), Err(NamespaceError::NotFound));
        assert!(objects.references(object, ObjectTypeTag::Port).is_err());
        let recreated = nt_create_named_port(
            &mut objects,
            &mut handles,
            &mut ports,
            &mut directory,
            "NorthPort",
            PORT_ALL_ACCESS,
            PORT_MAX_MESSAGE_LENGTH,
            false,
            true,
        )
        .unwrap();
        assert_eq!(recreated.disposition, PortCreateDisposition::Created);
    }

    #[test]
    fn nonfinal_duplicate_named_close_preserves_namespace_until_final_close() {
        let (mut objects, mut handles, mut ports, mut directory, listener_handle) = listener();
        let object = resolve_port_handle(&handles, listener_handle).unwrap();
        let duplicate = handles
            .open(&mut objects, object, ObjectTypeTag::Port, PORT_ALL_ACCESS)
            .unwrap();
        let mut scheduler = Scheduler::<1>::new();
        let mut receive_waiters = PortReceiveWaiterTable::<1>::new();
        assert_eq!(
            nt_close_port_with_waiters_and_namespace(
                &mut objects,
                &mut handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                &mut directory,
                listener_handle,
            ),
            NtStatus::SUCCESS
        );
        assert!(directory.lookup("NorthPort").is_ok());
        assert!(ports.snapshot(object).is_some());
        assert_eq!(
            nt_close_port_with_waiters_and_namespace(
                &mut objects,
                &mut handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                &mut directory,
                duplicate,
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(directory.lookup("NorthPort"), Err(NamespaceError::NotFound));
        assert!(ports.snapshot(object).is_none());
    }

    #[test]
    fn closing_connection_port_wakes_all_blocked_listeners() {
        let (mut objects, mut handles, mut ports, _directory, listener_handle) = listener();
        let mut scheduler = Scheduler::<3>::new();
        let first_listener = scheduler.spawn(8, 1).unwrap();
        let second_listener = scheduler.spawn(8, 1).unwrap();
        let _closer_thread = scheduler.spawn(8, 1).unwrap();
        assert_eq!(scheduler.schedule_next().unwrap(), first_listener);
        let mut receive_waiters = PortReceiveWaiterTable::<2>::new();
        for output in [0x5959_1000, 0x5a5a_1000] {
            assert!(matches!(
                nt_listen_port_blocking(
                    &handles,
                    &mut ports,
                    &mut receive_waiters,
                    &mut scheduler,
                    listener_handle,
                    PortWaitContinuation {
                        output_address: output,
                        address_space_root: 0,
                    },
                ),
                Err(NtStatus::PENDING)
            ));
        }
        assert_eq!(
            nt_close_port_with_waiters(
                &mut objects,
                &mut handles,
                &mut ports,
                &mut receive_waiters,
                &mut scheduler,
                listener_handle,
            ),
            NtStatus::SUCCESS
        );
        for thread in [first_listener, second_listener] {
            assert_eq!(scheduler.thread(thread).unwrap().state, ThreadState::Ready);
            assert_eq!(
                receive_waiters.terminal_status(thread),
                Some(NtStatus::PORT_CLOSED)
            );
        }
    }

    #[test]
    fn reply_requires_outstanding_request_and_rewrites_input_type() {
        let (_objects, handles, mut ports, client_handle, server_handle) = accepted_pair();
        let no_request = typed_port_message(b"free", PORT_MESSAGE_TYPE_REPLY, 0x1234, 0x5678);
        assert_eq!(
            nt_reply_port(
                &handles,
                &mut ports,
                server_handle,
                &no_request,
                PortSenderIdentity::zero()
            ),
            NtStatus::PORT_REPLY_MESSAGE_MISMATCH
        );

        let request = typed_port_message(b"ping", PORT_MESSAGE_TYPE_REQUEST, 0, 0);
        let mut client_output = [0u8; PORT_MAX_MESSAGE_LENGTH];
        assert_eq!(
            nt_request_wait_reply_port(
                &handles,
                &mut ports,
                client_handle,
                &request,
                &mut client_output,
                PortSenderIdentity::zero(),
            ),
            Err(NtStatus::PENDING)
        );
        let mut received = [0u8; PORT_MAX_MESSAGE_LENGTH];
        let len =
            nt_port_receive_message(&handles, &mut ports, server_handle, &mut received).unwrap();
        let context = message_context(&received[..len]).unwrap();
        let reply = typed_port_message(
            b"pong",
            PORT_MESSAGE_TYPE_DATAGRAM,
            context.message_id,
            context.reply_context,
        );
        assert_eq!(
            nt_reply_port(
                &handles,
                &mut ports,
                server_handle,
                &reply,
                PortSenderIdentity::zero()
            ),
            NtStatus::SUCCESS
        );
        let len = nt_port_receive_message(&handles, &mut ports, client_handle, &mut client_output)
            .unwrap();
        assert_eq!(
            u16::from_le_bytes([client_output[4], client_output[5]]),
            PORT_MESSAGE_TYPE_REPLY
        );
        assert_eq!(&client_output[PORT_MESSAGE_HEADER_LENGTH..len], b"pong");
    }
}
