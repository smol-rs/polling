//! Bindings to epoll (Linux, Android).

#[cfg(not(target_os = "redox"))]
use std::cell::Cell;
use std::io;
use std::os::unix::io::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[cfg(not(target_os = "redox"))]
use rustix::event::{EventfdFlags, eventfd};
#[cfg(not(target_os = "redox"))]
use rustix::time::{
    Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, timerfd_create, timerfd_settime,
};

use rustix::buffer::spare_capacity;
use rustix::event::{Timespec, epoll};
use rustix::fd::OwnedFd;
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
#[cfg(not(target_os = "redox"))]
use rustix::io::Errno;
use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd, read, write};
use rustix::pipe::{PipeFlags, pipe, pipe_with};

use crate::{Event, PollMode};

/// Interface to epoll.
#[derive(Debug)]
pub struct Poller {
    /// File descriptor for the epoll instance.
    epoll_fd: OwnedFd,

    /// Notifier used to wake up epoll, shared with the wakers.
    notifier: Arc<Notifier>,

    /// File descriptor for the timerfd that produces timeouts.
    ///
    /// Redox does not support timerfd.
    #[cfg(not(target_os = "redox"))]
    timer_fd: Option<OwnedFd>,

    /// Deadline the timerfd is armed for, `None` if it is disarmed.
    ///
    /// The timer stays armed after a wait. It expires at or after the deadline,
    /// so a later wait for the same deadline keeps it.
    #[cfg(not(target_os = "redox"))]
    timer_deadline: Cell<Option<Instant>>,
}

/// Polling mode of the notifier.
///
/// An edge-triggered notifier stays armed, so a wait never re-arms it and only
/// drains a notification pipe after it fired. Redox keeps the oneshot
/// registration.
#[cfg(not(target_os = "redox"))]
const NOTIFIER_MODE: PollMode = PollMode::Edge;
#[cfg(target_os = "redox")]
const NOTIFIER_MODE: PollMode = PollMode::Oneshot;

impl Poller {
    /// Creates a new poller.
    pub fn new() -> io::Result<Poller> {
        // Create an epoll instance.
        //
        // Use `epoll_create1` with `EPOLL_CLOEXEC`.
        let epoll_fd = epoll::create(epoll::CreateFlags::CLOEXEC)?;

        // Set up notifier and timerfd.
        let notifier = Arc::new(Notifier::new()?);
        #[cfg(not(target_os = "redox"))]
        let timer_fd = timerfd_create(
            TimerfdClockId::Monotonic,
            TimerfdFlags::CLOEXEC | TimerfdFlags::NONBLOCK,
        )
        .ok();

        let poller = Poller {
            epoll_fd,
            notifier,
            #[cfg(not(target_os = "redox"))]
            timer_fd,
            #[cfg(not(target_os = "redox"))]
            timer_deadline: Cell::new(None),
        };

        unsafe {
            // The timer is edge-triggered, so arming it with `timerfd_settime`
            // is enough and it never needs to be re-registered.
            #[cfg(not(target_os = "redox"))]
            if let Some(ref timer_fd) = poller.timer_fd {
                poller.add(
                    timer_fd.as_raw_fd(),
                    Event::readable(crate::NOTIFY_KEY),
                    PollMode::Edge,
                )?;
            }

            poller.add(
                poller.notifier.as_fd().as_raw_fd(),
                Event::readable(crate::NOTIFY_KEY),
                NOTIFIER_MODE,
            )?;
        }

        Ok(poller)
    }

    /// Whether this poller supports level-triggered events.
    pub fn supports_level(&self) -> bool {
        true
    }

    /// Whether the poller supports edge-triggered events.
    pub fn supports_edge(&self) -> bool {
        true
    }

    /// Adds a new file descriptor.
    ///
    /// # Safety
    ///
    /// The `fd` must be a valid file descriptor. The usual condition of remaining registered in
    /// the `Poller` doesn't apply to `epoll`.
    pub unsafe fn add(&self, fd: RawFd, ev: Event, mode: PollMode) -> io::Result<()> {
        epoll::add(
            &self.epoll_fd,
            unsafe { rustix::fd::BorrowedFd::borrow_raw(fd) },
            epoll::EventData::new_u64(ev.key as u64),
            epoll_flags(&ev, mode) | ev.extra.flags,
        )?;

        Ok(())
    }

    /// Modifies an existing file descriptor.
    pub fn modify(&self, fd: BorrowedFd<'_>, ev: Event, mode: PollMode) -> io::Result<()> {
        epoll::modify(
            &self.epoll_fd,
            fd,
            epoll::EventData::new_u64(ev.key as u64),
            epoll_flags(&ev, mode) | ev.extra.flags,
        )?;

        Ok(())
    }

    /// Modifies an existing file descriptor, epoll applies it immediately.
    #[inline]
    pub fn modify_deferred(&self, fd: BorrowedFd<'_>, ev: Event, mode: PollMode) -> io::Result<()> {
        self.modify(fd, ev, mode)
    }

    /// Deletes a file descriptor that is closed before the next wait.
    ///
    /// The registration is deleted as usual, epoll keeps it while a duplicate of the
    /// descriptor is open.
    #[inline]
    pub fn delete_before_close(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        self.delete(fd)
    }

    /// Deletes a file descriptor.
    #[inline(always)]
    pub fn delete(&self, fd: BorrowedFd<'_>) -> io::Result<()> {
        epoll::delete(&self.epoll_fd, fd)?;

        Ok(())
    }

    /// Waits for I/O events with an optional deadline.
    pub fn wait_deadline(&self, events: &mut Events, deadline: Option<Instant>) -> io::Result<()> {
        let timeout = deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()));

        // Only a positive timeout needs the timer, a zero timeout is passed to
        // epoll directly. The timer is armed only for a new deadline: armed for
        // this one, it has not expired yet. A zero timeout keeps it, a timer
        // that expires meanwhile is reported with the notifier key. Waits
        // without a deadline disarm it.
        #[cfg(not(target_os = "redox"))]
        let timer_fd = match (&self.timer_fd, deadline, timeout) {
            (Some(timer_fd), Some(deadline), Some(t)) if !t.is_zero() => {
                if self.timer_deadline.get() != Some(deadline) {
                    let mut it_value = TS_ZERO;
                    it_value.tv_sec = t.as_secs() as _;
                    it_value.tv_nsec = t.subsec_nanos() as _;
                    set_timer(timer_fd, it_value)?;
                    self.timer_deadline.set(Some(deadline));
                }
                Some(timer_fd)
            }
            (Some(timer_fd), None, _) => {
                // A timer left armed by a previous wait would wake this one up.
                if self.timer_deadline.take().is_some() {
                    set_timer(timer_fd, TS_ZERO)?;
                }
                None
            }
            _ => None,
        };

        #[cfg(target_os = "redox")]
        let timer_fd: Option<core::convert::Infallible> = None;

        // Timeout for epoll. In case of overflow, use no timeout.
        let timeout = match (timer_fd, timeout) {
            (_, Some(t)) if t == Duration::from_secs(0) => Some(Timespec::default()),
            (None, Some(t)) => Timespec::try_from(t).ok(),
            _ => None,
        };

        // Wait for I/O events.
        events.reserve(0);
        epoll::wait(
            &self.epoll_fd,
            spare_capacity(&mut events.list),
            timeout.as_ref(),
        )?;

        // Drain the notification pipe, if notified. The notifier is
        // edge-triggered and stays armed. Each notification is a new edge, so
        // one arriving after it is drained is never lost. The eventfd is not
        // read, see `Notifier::notify`.
        #[cfg(not(target_os = "redox"))]
        if matches!(*self.notifier, Notifier::Pipe { .. })
            && events
                .list
                .iter()
                .any(|ev| ev.data.u64() == crate::NOTIFY_KEY as u64)
        {
            self.notifier.clear();
        }

        // Clear the notification (if received) and re-register interest in it.
        #[cfg(target_os = "redox")]
        {
            self.notifier.clear();
            self.modify(
                self.notifier.as_fd(),
                Event::readable(crate::NOTIFY_KEY),
                NOTIFIER_MODE,
            )?;
        }
        Ok(())
    }

    /// Returns a waker that wakes up the current or next `wait()` call.
    pub fn waker(&self) -> Waker {
        Waker(self.notifier.clone())
    }
}

/// Wakes up the poller, can be used from any thread.
#[derive(Debug, Clone)]
pub struct Waker(Arc<Notifier>);

impl Waker {
    /// Sends a notification to wake up the current or next `wait()` call.
    pub fn notify(&self) -> io::Result<()> {
        self.0.notify();
        Ok(())
    }
}

impl AsRawFd for Poller {
    fn as_raw_fd(&self) -> RawFd {
        self.epoll_fd.as_raw_fd()
    }
}

impl AsFd for Poller {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.epoll_fd.as_fd()
    }
}

impl Drop for Poller {
    fn drop(&mut self) {
        #[cfg(not(target_os = "redox"))]
        if let Some(timer_fd) = self.timer_fd.take() {
            let _ = self.delete(timer_fd.as_fd());
        }
        let _ = self.delete(self.notifier.as_fd());
    }
}

/// `timespec` value that equals zero.
#[cfg(not(target_os = "redox"))]
const TS_ZERO: Timespec = unsafe { std::mem::transmute([0u8; std::mem::size_of::<Timespec>()]) };

/// Arms the timer to expire once after `it_value`, or disarms it if zero.
#[cfg(not(target_os = "redox"))]
#[allow(clippy::needless_update)]
fn set_timer(timer_fd: &OwnedFd, it_value: Timespec) -> io::Result<()> {
    #[cfg(test)]
    tests::TIMER_SETS.with(|sets| sets.set(sets.get() + 1));

    let new_val = Itimerspec {
        it_interval: TS_ZERO,
        it_value,
        ..unsafe { std::mem::zeroed() }
    };
    timerfd_settime(timer_fd, TimerfdTimerFlags::empty(), &new_val)?;
    Ok(())
}

/// Get the EPOLL flags for the interest.
fn epoll_flags(interest: &Event, mode: PollMode) -> epoll::EventFlags {
    let mut flags = match mode {
        PollMode::Oneshot => epoll::EventFlags::ONESHOT,
        PollMode::Level => epoll::EventFlags::empty(),
        PollMode::Edge => epoll::EventFlags::ET,
        PollMode::EdgeOneshot => epoll::EventFlags::ET | epoll::EventFlags::ONESHOT,
    };
    if interest.readable {
        flags |= read_flags();
    }
    if interest.writable {
        flags |= write_flags();
    }
    flags
}

/// Epoll flags for all possible readability events.
fn read_flags() -> epoll::EventFlags {
    use epoll::EventFlags as Epoll;
    Epoll::IN | Epoll::HUP | Epoll::ERR | Epoll::PRI
}

/// Epoll flags for all possible writability events.
fn write_flags() -> epoll::EventFlags {
    use epoll::EventFlags as Epoll;
    Epoll::OUT | Epoll::HUP | Epoll::ERR
}

/// A list of reported I/O events.
pub struct Events {
    list: Vec<epoll::Event>,
    /// Number of new events a single wait can receive.
    batch: usize,
}

unsafe impl Send for Events {}

impl Events {
    /// Creates an empty list.
    pub fn with_capacity(cap: usize) -> Events {
        Events {
            list: Vec::with_capacity(cap),
            batch: cap,
        }
    }

    /// Makes room for at least `additional` new events, events are appended to the list.
    fn reserve(&mut self, additional: usize) {
        self.list.reserve(additional.max(self.batch));
    }

    /// Iterates over I/O events.
    pub fn iter(&self) -> impl Iterator<Item = Event> + '_ {
        self.list.iter().map(|ev| {
            let flags = ev.flags;
            Event {
                key: ev.data.u64() as usize,
                readable: flags.intersects(read_flags()),
                writable: flags.intersects(write_flags()),
                extra: EventExtra { flags },
            }
        })
    }

    /// Clear the list.
    pub fn clear(&mut self) {
        self.list.clear();
    }

    /// Get the capacity of the list.
    pub fn capacity(&self) -> usize {
        self.list.capacity()
    }
}

/// Extra information about this event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventExtra {
    flags: epoll::EventFlags,
}

impl EventExtra {
    /// Create an empty version of the data.
    #[inline]
    pub const fn empty() -> EventExtra {
        EventExtra {
            flags: epoll::EventFlags::empty(),
        }
    }

    /// Add the interrupt flag to this event.
    #[inline]
    pub fn set_hup(&mut self, active: bool) {
        self.flags.set(epoll::EventFlags::HUP, active);
    }

    /// Set the rd interrupt flag.
    #[inline]
    pub fn set_rd_hup(&mut self, active: bool) {
        self.flags.set(epoll::EventFlags::RDHUP, active);
    }

    /// Add the priority flag to this event.
    #[inline]
    pub fn set_pri(&mut self, active: bool) {
        self.flags.set(epoll::EventFlags::PRI, active);
    }

    /// Tell if the interrupt flag is set.
    #[inline]
    pub fn is_hup(&self) -> bool {
        self.flags.intersects(epoll::EventFlags::HUP)
    }

    /// Tell if the rd interrupt flag is set.
    #[inline]
    pub fn is_rd_hup(&self) -> bool {
        self.flags.intersects(epoll::EventFlags::RDHUP)
    }

    /// Tell if the priority flag is set.
    #[inline]
    pub fn is_pri(&self) -> bool {
        self.flags.contains(epoll::EventFlags::PRI)
    }

    #[inline]
    pub fn is_connect_failed(&self) -> Option<bool> {
        Some(
            self.flags.contains(epoll::EventFlags::ERR)
                && self.flags.contains(epoll::EventFlags::HUP),
        )
    }

    #[inline]
    pub fn is_err(&self) -> Option<bool> {
        Some(self.flags.contains(epoll::EventFlags::ERR))
    }
}

/// The notifier for Linux.
///
/// Certain container runtimes do not expose eventfd to the client, as it relies on the host and
/// can be used to "escape" the container under certain conditions. Gramine is the prime example,
/// see [here](gramine). In this case, fall back to using a pipe.
///
/// [gramine]: https://gramine.readthedocs.io/en/stable/manifest-syntax.html#allowing-eventfd
#[derive(Debug)]
enum Notifier {
    /// The primary notifier, using eventfd.
    #[cfg(not(target_os = "redox"))]
    EventFd(OwnedFd),

    /// The fallback notifier, using a pipe.
    Pipe {
        /// The read end of the pipe.
        read_pipe: OwnedFd,

        /// The write end of the pipe.
        write_pipe: OwnedFd,
    },
}

impl Notifier {
    /// Create a new notifier.
    fn new() -> io::Result<Self> {
        // Skip eventfd for testing if necessary.
        #[cfg(not(target_os = "redox"))]
        {
            if !cfg!(polling_test_epoll_pipe) {
                // Try to create an eventfd.
                if let Ok(fd) = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK) {
                    return Ok(Notifier::EventFd(fd));
                }
            }
        }

        let (read, write) = pipe_with(PipeFlags::CLOEXEC).or_else(|_| {
            let (read, write) = pipe()?;
            fcntl_setfd(&read, fcntl_getfd(&read)? | FdFlags::CLOEXEC)?;
            fcntl_setfd(&write, fcntl_getfd(&write)? | FdFlags::CLOEXEC)?;
            io::Result::Ok((read, write))
        })?;

        fcntl_setfl(&read, fcntl_getfl(&read)? | OFlags::NONBLOCK)?;
        Ok(Notifier::Pipe {
            read_pipe: read,
            write_pipe: write,
        })
    }

    /// The file descriptor to register in the poller.
    fn as_fd(&self) -> BorrowedFd<'_> {
        match self {
            #[cfg(not(target_os = "redox"))]
            Notifier::EventFd(fd) => fd.as_fd(),
            Notifier::Pipe {
                read_pipe: read, ..
            } => read.as_fd(),
        }
    }

    /// Notify the poller.
    fn notify(&self) {
        match self {
            // Every eventfd write wakes epoll, a new edge even if the counter is
            // not zero, so the poller never reads it. A write fails only when the
            // counter would overflow, then it is reset and written again.
            #[cfg(not(target_os = "redox"))]
            Self::EventFd(fd) => {
                let buf: [u8; 8] = 1u64.to_ne_bytes();
                if write(fd, &buf) == Err(Errno::AGAIN) {
                    self.clear();
                    let _ = write(fd, &buf);
                }
            }

            Self::Pipe { write_pipe, .. } => {
                write(write_pipe, &[0; 1]).ok();
            }
        }
    }

    /// Clear the notification, resets the eventfd counter.
    fn clear(&self) {
        match self {
            #[cfg(not(target_os = "redox"))]
            Self::EventFd(fd) => {
                let mut buf = [0u8; 8];
                let _ = read(fd, &mut buf);
            }

            Self::Pipe { read_pipe, .. } => while read(read_pipe, &mut [0u8; 1024]).is_ok() {},
        }
    }
}

#[cfg(all(test, not(target_os = "redox")))]
mod tests {
    use super::*;

    thread_local! {
        /// Number of `timerfd_settime` calls on this thread.
        pub(super) static TIMER_SETS: Cell<usize> = const { Cell::new(0) };
    }

    /// Waits for `deadline` after a notification, the wait arms the timer and
    /// returns at once.
    fn interrupted_wait(poller: &Poller, events: &mut Events, deadline: Instant) -> io::Result<()> {
        poller.waker().notify()?;
        poller.wait_deadline(events, Some(deadline))
    }

    /// STATEMENT: Waits for the deadline the timer is armed for, and zero timeout waits, keep
    /// the timer, and it still ends the wait at the deadline.
    ///
    /// HOW:
    /// - Arm the timer with a wait for a deadline 200 ms ahead, ended early by a notification.
    /// - Wait with a zero timeout, then wait for the same deadline without a notification.
    /// - Confirm the timer was set once and the last wait returned at the deadline, not before.
    #[test]
    fn wait_for_the_armed_deadline_keeps_the_timer() -> io::Result<()> {
        let poller = Poller::new()?;
        let mut events = Events::with_capacity(8);
        let sets = TIMER_SETS.with(Cell::get);
        let deadline = Instant::now() + Duration::from_millis(200);
        interrupted_wait(&poller, &mut events, deadline)?;
        poller.wait_deadline(&mut events, Some(Instant::now()))?;
        poller.wait_deadline(&mut events, Some(deadline))?;

        let now = Instant::now();
        assert!(now >= deadline);
        assert!(now < deadline + Duration::from_secs(5));
        assert_eq!(TIMER_SETS.with(Cell::get) - sets, 1);
        Ok(())
    }

    /// STATEMENT: A wait without a deadline disarms a timer armed by an earlier wait, also
    /// after a zero timeout wait kept it.
    ///
    /// HOW:
    /// - Arm the timer for 50 ms with a wait ended early by a notification, then wait with a
    ///   zero timeout.
    /// - Wait without a deadline while another thread notifies after 300 ms.
    /// - Confirm the wait returned after the notification, not when the timer would expire.
    #[test]
    fn wait_without_deadline_disarms_the_timer() -> io::Result<()> {
        let poller = Poller::new()?;
        let mut events = Events::with_capacity(8);
        interrupted_wait(
            &poller,
            &mut events,
            Instant::now() + Duration::from_millis(50),
        )?;
        poller.wait_deadline(&mut events, Some(Instant::now()))?;

        let waker = poller.waker();
        let start = Instant::now();
        let notifier = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            waker.notify()
        });
        poller.wait_deadline(&mut events, None)?;
        assert!(start.elapsed() >= Duration::from_millis(300));
        notifier.join().unwrap()
    }

    /// STATEMENT: A wait for a later deadline re-arms the timer, the timer armed for an earlier
    /// deadline does not end it early.
    ///
    /// HOW:
    /// - Arm the timer for 50 ms with a wait ended early by a notification.
    /// - Wait for a deadline 300 ms ahead and confirm it returns at that deadline, not before.
    #[test]
    fn wait_for_a_later_deadline_rearms_the_timer() -> io::Result<()> {
        let poller = Poller::new()?;
        let mut events = Events::with_capacity(8);
        interrupted_wait(
            &poller,
            &mut events,
            Instant::now() + Duration::from_millis(50),
        )?;
        let deadline = Instant::now() + Duration::from_millis(300);
        poller.wait_deadline(&mut events, Some(deadline))?;
        assert!(Instant::now() >= deadline);
        Ok(())
    }

    #[cfg(not(polling_test_epoll_pipe))]
    fn notifier_fd(poller: &Poller) -> &OwnedFd {
        match &*poller.notifier {
            Notifier::EventFd(fd) => fd,
            Notifier::Pipe { .. } => panic!("eventfd is not available"),
        }
    }

    #[cfg(not(polling_test_epoll_pipe))]
    fn counter(fd: &OwnedFd) -> io::Result<u64> {
        let mut buf = [0u8; 8];
        read(fd, &mut buf)?;
        Ok(u64::from_ne_bytes(buf))
    }

    /// STATEMENT: Each notification wakes the poller although waits never read the eventfd,
    /// and a wait without a notification is not woken by an earlier one.
    ///
    /// HOW:
    /// - Notify and wait twice, each wait returns long before its 10 s deadline.
    /// - Wait 50 ms without a notification and confirm it times out.
    /// - Read the eventfd counter directly and confirm it still holds both notifications.
    #[test]
    #[cfg(not(polling_test_epoll_pipe))]
    fn notifications_wake_without_reading_eventfd() -> io::Result<()> {
        let poller = Poller::new()?;
        let mut events = Events::with_capacity(8);
        for _ in 0..2 {
            poller.waker().notify()?;
            let start = Instant::now();
            poller.wait_deadline(&mut events, Some(start + Duration::from_secs(10)))?;
            assert!(start.elapsed() < Duration::from_secs(5));
        }

        let start = Instant::now();
        poller.wait_deadline(&mut events, Some(start + Duration::from_millis(50)))?;
        assert!(start.elapsed() >= Duration::from_millis(50));
        assert_eq!(counter(notifier_fd(&poller))?, 2);
        Ok(())
    }

    /// STATEMENT: A notification wakes the poller when the eventfd counter is full.
    ///
    /// HOW:
    /// - Write the largest value the eventfd accepts and consume the wakeup of that write
    ///   with a zero wait; a further write fails with `EAGAIN`.
    /// - Notify and confirm a wait with a 10 s deadline returns within 5 s.
    /// - Read the counter directly and confirm the notification reset it to 1.
    #[test]
    #[cfg(not(polling_test_epoll_pipe))]
    fn notification_resets_full_eventfd_counter() -> io::Result<()> {
        let poller = Poller::new()?;
        let fd = notifier_fd(&poller);
        write(fd, &(u64::MAX - 1).to_ne_bytes())?;
        let mut events = Events::with_capacity(8);
        poller.wait_deadline(&mut events, Some(Instant::now()))?;
        assert_eq!(write(fd, &1u64.to_ne_bytes()), Err(Errno::AGAIN));

        poller.waker().notify()?;
        let start = Instant::now();
        poller.wait_deadline(&mut events, Some(start + Duration::from_secs(10)))?;
        assert!(start.elapsed() < Duration::from_secs(5));
        assert_eq!(counter(fd)?, 1);
        Ok(())
    }
}
