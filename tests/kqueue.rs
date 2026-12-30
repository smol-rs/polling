//! kqueue specific behavior.
#![cfg(all(
    any(
        target_vendor = "apple",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly",
    ),
    not(polling_test_poll_backend)
))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::num::NonZeroI32;
use std::os::unix::io::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use ntex_polling::os::kqueue::{PollerKqueueExt, Process, ProcessOps, Timer};
use ntex_polling::{Event, Events, PollMode, Poller};

struct Counting;

thread_local! {
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.with(|c| c.set(c.get() + 1));
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

#[test]
fn notify_and_modify_do_not_allocate() -> io::Result<()> {
    let poller = Poller::new()?;
    let notifier = poller.notifier();
    let (sock, _peer) = UnixStream::pair()?;
    unsafe { poller.add(&sock, Event::none(1))? };
    let mut events = Events::with_capacity(8.try_into().unwrap());

    let before = ALLOCS.with(Cell::get);
    for i in 0..100 {
        notifier.notify()?;
        poller.modify(&sock, Event::new(1, i % 2 == 0, true))?;
        poller.wait(&mut events, Some(Duration::ZERO))?;
        events.clear();
    }
    assert_eq!(ALLOCS.with(Cell::get) - before, 0);

    poller.delete(&sock)
}

#[test]
fn failed_add_is_not_registered() -> io::Result<()> {
    let poller = Poller::new()?;
    let other = Poller::new()?;

    // a kqueue can't be added to itself
    let fd = poller.as_raw_fd();
    let err = unsafe { poller.add(fd, Event::readable(1)) }.unwrap_err();
    assert_ne!(err.kind(), io::ErrorKind::AlreadyExists);
    let retry = unsafe { poller.add(fd, Event::readable(1)) }.unwrap_err();
    assert_eq!(retry.raw_os_error(), err.raw_os_error());

    // the fd is still registrable with another poller
    unsafe { other.add(fd, Event::readable(1))? };
    other.delete(&poller)
}

#[test]
fn failed_add_filter_is_not_registered() -> io::Result<()> {
    let poller = Poller::new()?;
    let pid = NonZeroI32::new(i32::MAX).unwrap();
    let process = unsafe { Process::from_pid(pid, ProcessOps::Exit) };

    let err = poller
        .add_filter(&process, 1, PollMode::Oneshot)
        .unwrap_err();
    assert_ne!(err.kind(), io::ErrorKind::AlreadyExists);
    let retry = poller
        .add_filter(&process, 1, PollMode::Oneshot)
        .unwrap_err();
    assert_eq!(retry.raw_os_error(), err.raw_os_error());

    let err = poller
        .modify_filter(&process, 1, PollMode::Oneshot)
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);
    Ok(())
}

#[test]
fn filter_reserved_key_is_rejected() -> io::Result<()> {
    let poller = Poller::new()?;
    let timer = Timer {
        id: 1,
        timeout: Duration::from_millis(1),
    };

    let err = poller
        .add_filter(timer, usize::MAX, PollMode::Oneshot)
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // the rejected filter was not registered
    let err = poller
        .modify_filter(timer, 1, PollMode::Oneshot)
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::NotFound);

    poller.add_filter(timer, 1, PollMode::Oneshot)?;
    let err = poller
        .modify_filter(timer, usize::MAX, PollMode::Oneshot)
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // the original key is still delivered
    let mut events = Events::new();
    poller.wait(&mut events, Some(Duration::from_secs(5)))?;
    assert_eq!(events.iter().map(|ev| ev.key).collect::<Vec<_>>(), [1]);
    poller.delete_filter(timer)
}

/// How the peer ends a connection.
#[derive(Debug, Clone, Copy, PartialEq)]
enum End {
    HalfClose,
    Close,
    Reset,
}

/// How an interest is changed.
#[derive(Debug, Clone, Copy)]
enum Change {
    Immediate,
    Deferred,
}

fn tcp_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let a = TcpStream::connect(listener.local_addr()?)?;
    let (b, _) = listener.accept()?;
    Ok((a.into(), b.into()))
}

fn unix_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let (a, b) = UnixStream::pair()?;
    Ok((a.into(), b.into()))
}

fn end(peer: OwnedFd, end: End) -> io::Result<Option<OwnedFd>> {
    let sock = socket2::Socket::from(peer);
    match end {
        End::HalfClose => {
            sock.shutdown(Shutdown::Write)?;
            Ok(Some(sock.into()))
        }
        End::Close => Ok(None),
        End::Reset => {
            sock.set_linger(Some(Duration::ZERO))?;
            Ok(None)
        }
    }
}

fn change(poller: &Poller, sock: &OwnedFd, interest: Event, change: Change) -> io::Result<()> {
    match change {
        Change::Immediate => poller.modify_with_mode(sock, interest, PollMode::Level),
        Change::Deferred => poller.modify_with_mode_deferred(sock, interest, PollMode::Level),
    }
}

/// Waits for events, returns `readable`, `writable` and `is_rd_interrupt()` of each.
fn wait(poller: &Poller, timeout: Duration) -> io::Result<Vec<(bool, bool, bool)>> {
    let mut events = Events::new();
    poller.wait(&mut events, Some(timeout))?;
    Ok(events
        .iter()
        .map(|ev| {
            assert_eq!(ev.key, 1);
            (ev.readable, ev.writable, ev.is_rd_interrupt())
        })
        .collect())
}

/// Time for an unwanted event to arrive.
const SILENCE: Duration = Duration::from_millis(50);
/// Limit for an expected event.
const LIMIT: Duration = Duration::from_secs(5);

const DATA: (bool, bool, bool) = (true, false, false);
const CLOSED: (bool, bool, bool) = (true, true, true);

/// STATEMENT: An interest of only `with_rd_interrupt` is silent for data and reports every
/// way a peer ends the connection.
///
/// HOW:
/// - Set the interest on TCP and Unix sockets, with an immediate and with a deferred change.
/// - Send data and confirm that no event arrives.
/// - End the connection by a half-close, a close and a reset (TCP only), and confirm one
///   event with `is_rd_interrupt`.
/// - Unless it was a reset, confirm that the data and then EOF can still be read.
#[test]
fn rd_interrupt_ignores_data_and_reports_the_end() -> io::Result<()> {
    type Pair = fn() -> io::Result<(OwnedFd, OwnedFd)>;
    let cases: [(Pair, End); 5] = [
        (tcp_pair, End::HalfClose),
        (tcp_pair, End::Close),
        (tcp_pair, End::Reset),
        (unix_pair, End::HalfClose),
        (unix_pair, End::Close),
    ];
    for (id, (pair, how)) in cases.into_iter().enumerate() {
        for via in [Change::Immediate, Change::Deferred] {
            let poller = Poller::new()?;
            let (sock, peer) = pair()?;
            unsafe { poller.add_with_mode(&sock, Event::none(1), PollMode::Level)? };
            change(&poller, &sock, Event::none(1).with_rd_interrupt(), via)?;

            std::fs::File::from(peer.try_clone()?).write_all(b"data")?;
            assert_eq!(wait(&poller, SILENCE)?, [], "case {id} {how:?} {via:?}");

            let _peer = end(peer, how)?;
            assert_eq!(wait(&poller, LIMIT)?, [CLOSED], "case {id} {how:?} {via:?}");

            if how != End::Reset {
                let mut data = Vec::new();
                std::fs::File::from(sock.try_clone()?).read_to_end(&mut data)?;
                assert_eq!(data, b"data");
            }
            poller.delete(&sock)?;
        }
    }
    Ok(())
}

/// STATEMENT: An interest can switch between data, the close of the peer and nothing in any
/// order, by immediate and by deferred changes.
///
/// HOW:
/// - Queue data on a socket and go through every pair of interests, with every combination
///   of an immediate and a deferred change.
/// - Confirm that only readable interest reports the data, and without `is_rd_interrupt`.
/// - Close the peer and go through the pairs again: both interests report the close, also
///   when they were set after it, and `Event::none` reports nothing.
#[test]
fn rd_interrupt_switches_with_other_interests() -> io::Result<()> {
    let poller = Poller::new()?;
    let (sock, peer) = unix_pair()?;
    unsafe { poller.add_with_mode(&sock, Event::none(1), PollMode::Level)? };
    std::fs::File::from(peer.try_clone()?).write_all(b"data")?;

    let readable = Event::readable(1).with_rd_interrupt();
    let closed = Event::none(1).with_rd_interrupt();
    let none = Event::none(1);

    let check = |reported: &dyn Fn(Event) -> Vec<(bool, bool, bool)>| -> io::Result<()> {
        for from in [readable, closed, none] {
            for to in [readable, closed, none] {
                for from_via in [Change::Immediate, Change::Deferred] {
                    for to_via in [Change::Immediate, Change::Deferred] {
                        let case = format!("{from:?} {from_via:?} -> {to:?} {to_via:?}");
                        change(&poller, &sock, from, from_via)?;
                        assert_eq!(wait(&poller, Duration::ZERO)?, reported(from), "{case}");
                        change(&poller, &sock, to, to_via)?;
                        assert_eq!(wait(&poller, Duration::ZERO)?, reported(to), "{case}");
                    }
                }
            }
        }
        Ok(())
    };

    check(&|ev| if ev == readable { vec![DATA] } else { vec![] })?;
    drop(peer);
    check(&|ev| if ev == none { vec![] } else { vec![CLOSED] })?;

    poller.delete(&sock)
}

/// STATEMENT: `is_rd_interrupt` describes the sending side of the peer, not the write filter.
///
/// HOW:
/// - Close the peer of a socket with only writable interest, and confirm a writable event
///   without `is_rd_interrupt`.
/// - Add `with_rd_interrupt` and confirm that the close is reported next to it.
#[test]
fn write_filter_reports_no_rd_interrupt() -> io::Result<()> {
    const WRITABLE: (bool, bool, bool) = (false, true, false);

    let poller = Poller::new()?;
    let (sock, peer) = unix_pair()?;
    unsafe { poller.add_with_mode(&sock, Event::writable(1), PollMode::Level)? };
    drop(peer);
    assert_eq!(wait(&poller, LIMIT)?, [WRITABLE]);

    let interest = Event::writable(1).with_rd_interrupt();
    poller.modify_with_mode(sock.as_fd(), interest, PollMode::Level)?;
    let mut events = wait(&poller, LIMIT)?;
    events.sort_unstable();
    assert_eq!(events, [WRITABLE, CLOSED]);

    poller.delete(&sock)
}
