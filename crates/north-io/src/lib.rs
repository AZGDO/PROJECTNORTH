// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fixed-capacity IRP and device-stack foundation.
//!
//! This is internal PROJECTNORTH I/O infrastructure. It does not yet implement
//! NT driver objects, file objects, buffering methods, completion ports,
//! cancellation, IRQL rules, or exact I/O manager semantics.
#![no_std]
#![forbid(unsafe_code)]

use north_core::scheduler::Scheduler;
use north_core::system_calls::EventObjectTable;
use north_core::NtStatus;

pub const IRP_MJ_CREATE: u8 = 0x00;
pub const IRP_MJ_CLOSE: u8 = 0x02;
pub const IRP_MJ_READ: u8 = 0x03;
pub const IRP_MJ_WRITE: u8 = 0x04;
pub const IRP_MJ_DEVICE_CONTROL: u8 = 0x0e;
pub const IRP_MJ_MAXIMUM: u8 = 0x1b;

pub type IoHandler = fn(&mut Irp, u32) -> IoDisposition;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IoDisposition {
    Complete { status: NtStatus, information: u64 },
    PassDown,
    Pending,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IoError {
    InvalidMajorFunction,
    StackFull,
    EmptyStack,
    InvalidDevice,
    QueueFull,
    InvalidPendingIrp,
    InvalidEventObject,
    EventSignalFailed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Irp {
    pub major_function: u8,
    pub minor_function: u8,
    pub status: NtStatus,
    pub information: u64,
    pub user_buffer: u64,
    pub user_length: u64,
    pub completed: bool,
    current_location: usize,
}

impl Irp {
    pub fn new(
        major_function: u8,
        minor_function: u8,
        user_buffer: u64,
        user_length: u64,
    ) -> Result<Self, IoError> {
        if major_function > IRP_MJ_MAXIMUM {
            return Err(IoError::InvalidMajorFunction);
        }
        Ok(Self {
            major_function,
            minor_function,
            status: NtStatus::PENDING,
            information: 0,
            user_buffer,
            user_length,
            completed: false,
            current_location: 0,
        })
    }

    #[must_use]
    pub fn current_location(&self) -> usize {
        self.current_location
    }
}

#[derive(Clone, Copy, Debug)]
pub struct DeviceNode {
    pub device_id: u32,
    pub handler: Option<IoHandler>,
}

#[derive(Clone, Copy, Debug)]
pub struct DeviceStack<const N: usize> {
    devices: [Option<DeviceNode>; N],
    count: usize,
}

impl<const N: usize> DeviceStack<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            devices: [None; N],
            count: 0,
        }
    }

    /// Attach a device above every existing device. Index zero is the bottom
    /// of the fixed proof stack; the highest occupied index receives new IRPs.
    pub fn attach_top(&mut self, device: DeviceNode) -> Result<usize, IoError> {
        if self.count >= N {
            return Err(IoError::StackFull);
        }
        let index = self.count;
        self.devices[index] = Some(device);
        self.count = index + 1;
        Ok(index)
    }

    pub fn dispatch(&self, irp: &mut Irp) -> Result<NtStatus, IoError> {
        if self.count == 0 {
            return Err(IoError::EmptyStack);
        }
        irp.current_location = self.count - 1;
        irp.completed = false;
        loop {
            let device = self.devices[irp.current_location].expect("occupied dispatch slot");
            let disposition = device.handler.map_or(IoDisposition::PassDown, |handler| {
                handler(irp, device.device_id)
            });
            match disposition {
                IoDisposition::Complete {
                    status,
                    information,
                } => {
                    irp.status = status;
                    irp.information = information;
                    irp.completed = true;
                    return Ok(status);
                }
                IoDisposition::Pending => {
                    irp.status = NtStatus::PENDING;
                    return Ok(NtStatus::PENDING);
                }
                IoDisposition::PassDown => {
                    if irp.current_location == 0 {
                        irp.status = NtStatus::NOT_IMPLEMENTED;
                        irp.information = 0;
                        irp.completed = true;
                        return Ok(NtStatus::NOT_IMPLEMENTED);
                    }
                    irp.current_location -= 1;
                }
            }
        }
    }

    pub fn device(&self, index: usize) -> Result<DeviceNode, IoError> {
        self.devices
            .get(index)
            .copied()
            .flatten()
            .ok_or(IoError::InvalidDevice)
    }

    #[must_use]
    #[inline]
    pub const fn device_count(&self) -> usize {
        self.count
    }
}

impl<const N: usize> Default for DeviceStack<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Fixed major-function dispatch table associated with one driver.
///
/// This models the architectural dispatch-table shape without claiming exact
/// NT DRIVER_OBJECT layout, FastIo, PNP/power relation, or lifetime semantics.
#[derive(Clone, Copy, Debug)]
pub struct DriverDispatchTable {
    handlers: [Option<IoHandler>; IRP_MJ_MAXIMUM as usize + 1],
}

impl DriverDispatchTable {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            handlers: [None; IRP_MJ_MAXIMUM as usize + 1],
        }
    }

    pub fn set_major_function(
        &mut self,
        major_function: u8,
        handler: IoHandler,
    ) -> Result<(), IoError> {
        if major_function > IRP_MJ_MAXIMUM {
            return Err(IoError::InvalidMajorFunction);
        }
        self.handlers[usize::from(major_function)] = Some(handler);
        Ok(())
    }

    pub fn clear_major_function(&mut self, major_function: u8) -> Result<(), IoError> {
        if major_function > IRP_MJ_MAXIMUM {
            return Err(IoError::InvalidMajorFunction);
        }
        self.handlers[usize::from(major_function)] = None;
        Ok(())
    }

    #[must_use]
    pub fn handler(&self, major_function: u8) -> Option<IoHandler> {
        self.handlers
            .get(usize::from(major_function))
            .copied()
            .flatten()
    }

    pub fn dispatch(&self, irp: &mut Irp, device_id: u32) -> IoDisposition {
        self.handler(irp.major_function).map_or(
            IoDisposition::Complete {
                status: NtStatus::NOT_IMPLEMENTED,
                information: 0,
            },
            |handler| handler(irp, device_id),
        )
    }
}

impl Default for DriverDispatchTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Fixed-capacity owner for IRPs whose dispatch returned pending.
///
/// This is synchronous proof infrastructure: queueing copies the IRP state,
/// while explicit completion updates final status/information and removes the
/// slot. It does not yet model NT completion routines, threading, priority
/// boosting, cancellation race semantics, or IRQL rules.
#[derive(Clone, Copy, Debug)]
pub struct PendingIoQueue<const N: usize> {
    pending: [Option<Irp>; N],
    len: usize,
    free_hint: usize,
}

impl<const N: usize> PendingIoQueue<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending: [None; N],
            len: 0,
            free_hint: 0,
        }
    }

    pub fn queue(&mut self, irp: Irp) -> Result<usize, IoError> {
        if irp.completed || irp.status != NtStatus::PENDING {
            return Err(IoError::InvalidPendingIrp);
        }
        let Some(rel) = self.pending[self.free_hint..]
            .iter()
            .position(Option::is_none)
        else {
            return Err(IoError::QueueFull);
        };
        let index = self.free_hint + rel;
        self.pending[index] = Some(irp);
        self.len += 1;
        self.free_hint = index + 1;
        Ok(index)
    }

    pub fn complete(
        &mut self,
        index: usize,
        status: NtStatus,
        information: u64,
    ) -> Result<Irp, IoError> {
        let Some(mut irp) = self.pending.get_mut(index).and_then(Option::take) else {
            return Err(IoError::InvalidPendingIrp);
        };
        self.len -= 1;
        if index < self.free_hint {
            self.free_hint = index;
        }
        irp.status = status;
        irp.information = information;
        irp.completed = true;
        Ok(irp)
    }

    /// Complete a queued IRP after signaling an internal dispatcher event
    /// object. The pending slot and event object are validated before either
    /// mutation; scheduler wakeup failures stop completion before the IRP is
    /// removed. This is narrow proof infrastructure rather than NT file-object
    /// or completion-routine semantics.
    pub fn complete_and_signal_event<
        const EVENTS: usize,
        const WAITERS: usize,
        const THREADS: usize,
    >(
        &mut self,
        index: usize,
        status: NtStatus,
        information: u64,
        event_objects: &mut EventObjectTable<EVENTS, WAITERS>,
        scheduler: &mut Scheduler<THREADS>,
        event_object: usize,
    ) -> Result<Irp, IoError> {
        if self.pending.get(index).and_then(Option::as_ref).is_none() {
            return Err(IoError::InvalidPendingIrp);
        }
        let Some(event) = event_objects.event_mut_for_object(event_object) else {
            return Err(IoError::InvalidEventObject);
        };
        event
            .set(scheduler)
            .map_err(|_| IoError::EventSignalFailed)?;
        self.complete(index, status, information)
    }

    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.iter().flatten().count()
    }
}

impl<const N: usize> Default for PendingIoQueue<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicUsize, Ordering};

    static STACK_LOWER_CALLS: AtomicUsize = AtomicUsize::new(0);
    static CLEAR_LOWER_CALLS: AtomicUsize = AtomicUsize::new(0);
    static TABLE_LOWER_CALLS: AtomicUsize = AtomicUsize::new(0);
    static UPPER_CALLS: AtomicUsize = AtomicUsize::new(0);

    fn lower_handler_body(irp: &mut Irp, device: u32, counter: &AtomicUsize) -> IoDisposition {
        assert_eq!(device, 1);
        counter.fetch_add(1, Ordering::Relaxed);
        IoDisposition::Complete {
            status: NtStatus::SUCCESS,
            information: irp.user_length,
        }
    }

    fn stack_lower_handler(irp: &mut Irp, device: u32) -> IoDisposition {
        lower_handler_body(irp, device, &STACK_LOWER_CALLS)
    }

    fn clear_lower_handler(irp: &mut Irp, device: u32) -> IoDisposition {
        lower_handler_body(irp, device, &CLEAR_LOWER_CALLS)
    }

    fn table_lower_handler(irp: &mut Irp, device: u32) -> IoDisposition {
        lower_handler_body(irp, device, &TABLE_LOWER_CALLS)
    }

    fn upper_pass_handler(_irp: &mut Irp, device: u32) -> IoDisposition {
        assert_eq!(device, 2);
        UPPER_CALLS.fetch_add(1, Ordering::Relaxed);
        IoDisposition::PassDown
    }

    fn pending_handler(_irp: &mut Irp, _device: u32) -> IoDisposition {
        IoDisposition::Pending
    }

    fn upper_complete_handler(_irp: &mut Irp, _device: u32) -> IoDisposition {
        UPPER_CALLS.fetch_add(1, Ordering::Relaxed);
        IoDisposition::Complete {
            status: NtStatus::ACCESS_DENIED,
            information: 0,
        }
    }

    #[test]
    fn irp_validation_and_major_constants_are_stable() {
        assert_eq!(IRP_MJ_DEVICE_CONTROL, 0x0e);
        assert!(Irp::new(IRP_MJ_READ, 0, 0x1000, 4).is_ok());
        assert_eq!(
            Irp::new(IRP_MJ_MAXIMUM + 1, 0, 0, 0),
            Err(IoError::InvalidMajorFunction)
        );
    }

    #[test]
    fn dispatch_flows_top_down_until_lower_completes() {
        STACK_LOWER_CALLS.store(0, Ordering::Relaxed);
        UPPER_CALLS.store(0, Ordering::Relaxed);
        let mut stack = DeviceStack::<4>::new();
        stack
            .attach_top(DeviceNode {
                device_id: 1,
                handler: Some(stack_lower_handler),
            })
            .unwrap();
        stack
            .attach_top(DeviceNode {
                device_id: 2,
                handler: Some(upper_pass_handler),
            })
            .unwrap();
        let mut irp = Irp::new(IRP_MJ_READ, 0, 0x1000, 32).unwrap();
        assert_eq!(stack.dispatch(&mut irp), Ok(NtStatus::SUCCESS));
        assert!(irp.completed);
        assert_eq!(irp.information, 32);
        assert_eq!(irp.current_location(), 0);
        assert_eq!(UPPER_CALLS.load(Ordering::Relaxed), 1);
        assert_eq!(STACK_LOWER_CALLS.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn upper_completion_prevents_lower_dispatch_and_empty_stacks_are_explicit() {
        CLEAR_LOWER_CALLS.store(0, Ordering::Relaxed);
        UPPER_CALLS.store(0, Ordering::Relaxed);
        let mut stack = DeviceStack::<2>::new();
        stack
            .attach_top(DeviceNode {
                device_id: 1,
                handler: Some(clear_lower_handler),
            })
            .unwrap();
        stack
            .attach_top(DeviceNode {
                device_id: 2,
                handler: Some(upper_complete_handler),
            })
            .unwrap();
        let mut irp = Irp::new(IRP_MJ_WRITE, 0, 0x1000, 8).unwrap();
        assert_eq!(stack.dispatch(&mut irp), Ok(NtStatus::ACCESS_DENIED));
        assert_eq!(CLEAR_LOWER_CALLS.load(Ordering::Relaxed), 0);
        assert_eq!(
            DeviceStack::<1>::new().dispatch(&mut irp),
            Err(IoError::EmptyStack)
        );
    }

    #[test]
    fn missing_handlers_fall_through_to_not_implemented_at_bottom() {
        let mut stack = DeviceStack::<2>::new();
        stack
            .attach_top(DeviceNode {
                device_id: 1,
                handler: None,
            })
            .unwrap();
        let mut irp = Irp::new(IRP_MJ_CLOSE, 0, 0, 0).unwrap();
        assert_eq!(stack.dispatch(&mut irp), Ok(NtStatus::NOT_IMPLEMENTED));
        assert!(irp.completed);
    }
    #[test]
    fn driver_dispatch_table_validates_slots_and_dispatches_by_major() {
        TABLE_LOWER_CALLS.store(0, Ordering::Relaxed);
        let mut table = DriverDispatchTable::new();
        assert!(table.handler(IRP_MJ_READ).is_none());
        assert_eq!(
            table.set_major_function(IRP_MJ_MAXIMUM + 1, table_lower_handler),
            Err(IoError::InvalidMajorFunction)
        );
        table
            .set_major_function(IRP_MJ_READ, table_lower_handler)
            .unwrap();
        let mut irp = Irp::new(IRP_MJ_READ, 0, 0x1000, 12).unwrap();
        assert_eq!(
            table.dispatch(&mut irp, 1),
            IoDisposition::Complete {
                status: NtStatus::SUCCESS,
                information: 12
            }
        );
        assert_eq!(TABLE_LOWER_CALLS.load(Ordering::Relaxed), 1);
        let mut close = Irp::new(IRP_MJ_CLOSE, 0, 0, 0).unwrap();
        assert_eq!(
            table.dispatch(&mut close, 1),
            IoDisposition::Complete {
                status: NtStatus::NOT_IMPLEMENTED,
                information: 0
            }
        );
        table.clear_major_function(IRP_MJ_READ).unwrap();
        assert!(table.handler(IRP_MJ_READ).is_none());
    }
    #[test]
    fn pending_irps_queue_and_complete_explicitly() {
        let mut stack = DeviceStack::<1>::new();
        stack
            .attach_top(DeviceNode {
                device_id: 1,
                handler: Some(pending_handler),
            })
            .unwrap();
        let mut irp = Irp::new(IRP_MJ_DEVICE_CONTROL, 0, 0x2000, 16).unwrap();
        assert_eq!(stack.dispatch(&mut irp), Ok(NtStatus::PENDING));
        assert!(!irp.completed);
        let mut queue = PendingIoQueue::<1>::new();
        let index = queue.queue(irp).unwrap();
        assert_eq!(queue.pending_count(), 1);
        assert_eq!(queue.queue(irp), Err(IoError::QueueFull));
        let completed = queue.complete(index, NtStatus::SUCCESS, 16).unwrap();
        assert!(completed.completed);
        assert_eq!(completed.status, NtStatus::SUCCESS);
        assert_eq!(completed.information, 16);
        assert_eq!(queue.pending_count(), 0);
        assert_eq!(
            queue.complete(index, NtStatus::SUCCESS, 0),
            Err(IoError::InvalidPendingIrp)
        );
    }

    #[test]
    fn pending_irp_completion_signals_event_and_wakes_waiter() {
        use north_core::object::{HandleTable, ObjectTable};
        use north_core::scheduler::{Scheduler, ThreadState};
        use north_core::system_calls::{
            nt_create_event, nt_wait_event, EventObjectTable, EVENT_ALL_ACCESS,
        };

        let mut objects = ObjectTable::<1>::new();
        let mut handles = HandleTable::<1>::new();
        let mut events = EventObjectTable::<1, 1>::new();
        let (_handle, event_object) = nt_create_event(
            &mut objects,
            &mut handles,
            &mut events,
            EVENT_ALL_ACCESS,
            1,
            false,
        )
        .unwrap();
        let mut scheduler = Scheduler::<1>::new();
        let thread = scheduler.spawn(8, 10).unwrap();
        assert_eq!(scheduler.schedule_next(), Ok(thread));
        assert_eq!(
            nt_wait_event(&mut objects, &handles, &mut events, &mut scheduler, _handle,),
            NtStatus::PENDING
        );
        assert_eq!(
            scheduler.thread(thread).unwrap().state,
            ThreadState::Waiting
        );

        let irp = Irp::new(IRP_MJ_READ, 0, 0x3000, 24).unwrap();
        let mut queue = PendingIoQueue::<1>::new();
        let index = queue.queue(irp).unwrap();
        assert_eq!(
            queue.complete_and_signal_event(
                99,
                NtStatus::SUCCESS,
                24,
                &mut events,
                &mut scheduler,
                event_object,
            ),
            Err(IoError::InvalidPendingIrp)
        );
        assert_eq!(queue.pending_count(), 1);
        assert_eq!(
            scheduler.thread(thread).unwrap().state,
            ThreadState::Waiting
        );
        let completed = queue
            .complete_and_signal_event(
                index,
                NtStatus::SUCCESS,
                24,
                &mut events,
                &mut scheduler,
                event_object,
            )
            .unwrap();
        assert!(completed.completed);
        assert_eq!(completed.status, NtStatus::SUCCESS);
        assert_eq!(completed.information, 24);
        assert_eq!(queue.pending_count(), 0);
        assert_eq!(scheduler.thread(thread).unwrap().state, ThreadState::Ready);
    }

    #[test]
    fn invalid_completion_event_does_not_remove_pending_irp() {
        use north_core::scheduler::Scheduler;
        use north_core::system_calls::EventObjectTable;

        let irp = Irp::new(IRP_MJ_READ, 0, 0x3000, 24).unwrap();
        let mut queue = PendingIoQueue::<1>::new();
        let index = queue.queue(irp).unwrap();
        let mut events = EventObjectTable::<1, 1>::new();
        let mut scheduler = Scheduler::<1>::new();
        assert_eq!(
            queue.complete_and_signal_event(
                index,
                NtStatus::SUCCESS,
                24,
                &mut events,
                &mut scheduler,
                99,
            ),
            Err(IoError::InvalidEventObject)
        );
        assert_eq!(queue.pending_count(), 1);
    }
}
