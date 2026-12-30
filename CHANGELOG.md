# Changes

## [4.5.0] - 2026-12-30

* kqueue: Support `set_rd_interrupt`, `with_rd_interrupt` and `is_rd_interrupt`.
  A socket without readable interest can report that its peer closed the
  connection

* kqueue: `modify` works again after `modify_deferred` removed an interest, its
  events were never reported

* Remove the optional `tracing` feature

* Update `windows-sys` to 0.101

* Bump MSRV to 1.97 and edition to 2024

## [4.4.0] - 2026-11-30

* Add `Poller::delete_before_close` for a source that is closed before the next
  wait. On kqueue it forgets the source and its deferred changes without a
  system call, the close removes its filters. Other backends delete it as
  `delete` does

* kqueue: Hash registered sources and deferred changes with a multiplicative
  hash instead of SipHash

* IOCP: An edge-triggered mode is rejected with `ErrorKind::Unsupported` instead
  of `InvalidInput`, as on the poll and event ports backends

* epoll: A notified or timed-out wait no longer reads the eventfd, every
  notification is a new edge; a notification resets the counter only when it is
  full

* epoll: The timer is armed only for a new deadline. A wait with a zero timeout
  keeps it and only a wait without a deadline disarms it, so a `wait_deadline`
  repeated for the same deadline makes no `timerfd_settime` call

## [4.3.0] - 2026-11-11

* `Poller::wait` clears a pending notification only when one is set, it no
  longer writes the shared flag after every wait

## [4.2.0] - 2026-10-19

* kqueue: Coalesce deferred changes per fd and remove them in constant time on
  immediate modify/delete; reclaim oversized change and event buffers after
  bursts

## [4.1.0] - 2026-10-18

* kqueue: Submit immediate changes and wakeups without a heap allocation

* kqueue: A source whose `add` or `add_filter` fails is no longer left
  registered, it can be added again

* kqueue: `add_filter` and `modify_filter` reject the reserved key `usize::MAX`
  with `InvalidInput`; events registered with it were silently dropped

* poll, event ports: Interest flags set with `set_interrupt`, `set_rd_interrupt`
  and `set_priority` are passed to the OS, `Event::none` with them was never
  reported

* poll: A `modify` rejected for an unsupported mode no longer changes the
  registration

* poll, event ports: `set_rd_interrupt` is a no-op where `POLLRDHUP` is not
  available, fixes builds for Solaris, Fuchsia, Hermit, Haiku and the poll
  backend on macOS

* `wait` returns the number of newly appended events, a full `Events` grows to
  receive new events, and events kept from earlier calls are not dropped on
  `EINTR`

## [4.0.0] - 2026-10-02

* epoll: Arm the timer only for a positive timeout and drop the notifier and
  timer re-arm after every wait, reducing syscalls per wait

* Add `Poller::modify_deferred` and `Poller::modify_with_mode_deferred`, which
  apply the change with the next wait

* kqueue: Submit deferred changes with the wait call in a single `kevent`

* Breaking: `Poller` is no longer `Sync`, it is used by the waiting thread only,
  which removes the internal locks (poll backend `Mutex`/`Condvar`, kqueue
  `RwLock`/`Mutex`). Use `Poller::notifier()` to get a `Notifier` that wakes the
  poller from other threads. On Windows, `NotifierIocpExt::post()` posts
  completion packets from other threads

## [3.11.0] - 2025-09-14

* Bump MSRV to 1.71 (#251)

* Update to `windows-sys` v0.61 (#251)

## [3.10.0] - 2025-08-03

* Add `wait_deadline` function (#226)

## [3.9.0] - 2025-07-19

* Add a new optional `tracing` feature. When enabled, this feature adds logging
  to the implementation. By default it is disabled (#238)

* Update to `windows-sys` v0.60 (#239)

## [3.8.0] - 2025-05-25

* Implement `AsRawFd` and `AsFd` for `Poller` on Redox OS (#235)

* Update `hermit-abi` to v0.5.0 (#229)

* Update `rustix` to 1.0 (#230). This also fixed a bug in `wait` which
  (contradicting docs) cleared the events vector instead of appending to it

* Add support for QNX (#201)

## [3.7.4] - 2024-11-07

* Add support for visionOS (#217)

* Fix typos in documentation (#216)

## [3.7.3] - 2024-08-10

* Update to `windows-sys` v0.59 (#214)

## [3.7.2] - 2024-06-15

* Update `hermit-abi` to v0.4.0 (#209)

## [3.7.1] - 2024-06-01

* Fix a typo in `Event::is_err()` (#204)

## [3.7.0] - 2024-04-22

* Add support for the PS Vita as a platform (#160)

## [3.6.0] - 2024-03-24

* Add an `is_err` method to `Event` to tell when an error has occurred (#189)

* Deprecate the `is_connect_failed` function (#189)

* Add support for HermitOS to `polling` (#194)

## [3.5.0] - 2024-02-18

* Use the `epoll` backend when RedoxOS is enabled (#190)

## [3.4.0] - 2024-02-06

* Add the ability to identify whether socket connection has failed (#185)

* On BSD, add the ability to wait on a process by its PID. Previously, it was
  only possible to wait on a process by a `Child` object (#180)

* On ESP-IDF, annotate `eventfd` initialization failures with a message
  indicating the source of those failures (#186)

## [3.3.2] - 2024-01-14

* When AFD fails to initialize, the resulting error now references the
  underlying system error (#174)

## [3.3.1] - 2023-11-24

* Bump `windows-sys` to v0.52.0 (#169)

## [3.3.0] - 2023-10-29

* Automatically restarts polling when `ErrorKind::Interrupted` is returned,
  rather than relying on the user to handle it (#164)

* Fix bad link in documentation for `Poller::wait()` (#163)

## [3.2.0] - 2023-10-02

* The `kqueue` backend previously allowed the following operations that other
  backends forbid. Now these operations result in an error: (#153)
  * Inserting a source that was already inserted
  * Modifying/deleting a source that was not already inserted

* Add support for Haiku OS (#154)

## [3.1.0] - 2023-09-25

* Add an `Event::new()` constructor to simplify creating `Event`s (#149)

## [3.0.0] - 2023-09-05

* Replace `libc` in all backends with the `rustix` crate (#108)

* Use `tracing` instead of `log` for logging (#119)

* Breaking: Rework the API to use I/O safety. Note that this makes several
  previously safe functions unsafe (#123)

* Add support for the ESP-IDF platform (#128)

* Breaking: Make `Event` partially opaque, and create a new `Events` struct for
  holding events (#133)

* Add support for running `polling` in Linux containers without `eventfd`
  available (#134)

* Specify the behavior when registered in multiple `Poller`s (#136)

* Breaking: Use `c_int` from the standard library in `polling::os::kqueue`
  instead of defining our own (#143)

* Breaking: Remove the useless `std` feature (#147)

## [2.8.0] - 2023-04-20

* Add functionality for posting events to the IOCP (#101)

## [2.7.0] - 2023-04-07

* Add edge/oneshot combination mode (#96)

* Update windows-sys requirement from 0.45 to 0.48 (#103)

## [2.6.0] - 2023-03-08

* Add level and edge triggered modes to the poller (#59)

* Support tvOS and watchOS (#60)

* Prevent large timeouts from causing panics on certain backends (#71)

* For certain BSDs, use `EVFILT_USER` to wake up the poller instead of a pipe
  (#73)

* For Solaris/illumos, use `port_send` to wake up the poller instead of a pipe
  (#74)

* Update `windows_sys` from 0.42 to 0.45 (#80)

* Expose other `kqueue` filter types (#83)

* Replace the Windows backend with a hand-written version, rather than bringing
  in a C dependency (#88)

## [2.5.2] - 2022-12-13

* Update use of `libc::timespec` to prepare for future libc version (#55)

* Update use of `libc::kevent` to prepare for future libc version (#56)

* Add error message for Wepoll (#54)

## [2.5.1] - 2022-11-29

* Fix the build error with MSRV on Windows

## [2.5.0] - 2022-11-27

* Switch from `winapi` to `windows-sys` (#47)

## [2.4.0] - 2022-10-23

* Fix the build error on illumos and Solaris (#43)

* Bump MSRV to 1.47 (#40)

* Optimize `Poller` internal representation (#40)

## [2.3.0] - 2022-08-21

* Implement `AsRawFd` for `Poller` on most Unix systems (#39)

* Implement `AsRawHandle` for `Poller` on Windows (#39)

* Implement I/O safety traits on Rust 1.63+ (#39)

## [2.2.0] - 2021-11-10

* Support VxWorks, Fuchsia and other Unix systems by using poll (#26)

## [2.1.0] - 2021-06-14

* Switch from `wepoll-sys` to `wepoll-ffi`

## [2.0.3] - 2021-03-20

* Update `cfg-if` dependency to 1

## [2.0.2] - 2020-10-18

* Replace manual pointer conversion with `as_ptr()` and `as_mut_ptr()`

## [2.0.1] - 2020-10-09

* Minor docs improvements

## [2.0.0] - 2020-10-03

* Add `Event` argument to `Poller::insert()`

* Don't put fd/socket in non-blocking mode upon insertion

* Rename `insert()`/`interest()`/`remove()` to `add()`/`modify()`/`delete()`

* Replace `wepoll-sys-stjepang` with an `wepoll-sys`

## [1.1.0] - 2020-09-20

* Add "std" cargo feature

## [1.0.3] - 2020-09-16

* Remove `libc` dependency on Windows

## [1.0.2] - 2020-09-15

* Bump MSRV to 1.40.0

* Replace the `epoll_create1` hack with a cleaner solution

* Pass timeout to `epoll_wait` to support systems without `timerfd`

## [1.0.1] - 2020-09-07

* Fix a typo in the readme

## [1.0.0] - 2020-09-07

* Stabilize

## [0.1.9] - 2020-09-06

* Fix compilation on x86_64-unknown-linux-gnux32

## [0.1.8] - 2020-09-03

* Replace `log::debug!` with `log::trace!`

## [0.1.7] - 2020-09-01

* Specify oneshot mode in epoll/wepoll at insert

## [0.1.6] - 2020-08-29

* Add logging

## [0.1.5] - 2020-08-15

* Fix a bug where epoll would block when the timeout is set to zero

* More tests

## [0.1.4] - 2020-08-14

* Optimize notifications

* Fix a bug in timeouts on Windows where it would trigger too early

* Support sub-nanosecond precision on Linux/Android

## [0.1.3] - 2020-08-12

* Improve error handling around event ports fcntl

## [0.1.2] - 2020-08-11

* Add support for event ports (illumos and Solaris)

## [0.1.1] - 2020-08-08

* Improve documentation

* Fix a bug in `Event::none()`

## [0.1.0] - 2020-08-06

* Initial version
