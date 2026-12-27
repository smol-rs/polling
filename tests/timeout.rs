use std::io;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use polling::{Events, Poller};

#[test]
fn twice() -> io::Result<()> {
    let poller = Poller::new()?;
    let mut events = Events::new();

    for _ in 0..2 {
        let start = Instant::now();
        poller.wait(&mut events, Some(Duration::from_secs(1)))?;
        let elapsed = start.elapsed();

        assert!(elapsed >= Duration::from_secs(1));
    }

    Ok(())
}

#[test]
fn non_blocking() -> io::Result<()> {
    let poller = Poller::new()?;
    let mut events = Events::new();

    for _ in 0..100 {
        poller.wait(&mut events, Some(Duration::from_secs(0)))?;
    }

    Ok(())
}

#[test]
fn untimed_after_early_timed() -> io::Result<()> {
    let poller = Arc::new(Poller::new()?);
    let mut events = Events::new();

    poller.notify()?;
    poller.wait(&mut events, Some(Duration::from_millis(100)))?;

    let start = Instant::now();
    let p = poller.clone();
    let notifier = thread::spawn(move || {
        thread::sleep(Duration::from_millis(500));
        p.notify()
    });

    poller.wait(&mut events, None)?;
    let elapsed = start.elapsed();
    notifier.join().unwrap()?;

    assert!(elapsed >= Duration::from_millis(500));

    Ok(())
}

#[test]
fn untimed_after_early_timed_and_zero() -> io::Result<()> {
    let poller = Arc::new(Poller::new()?);
    let mut events = Events::new();

    poller.notify()?;
    poller.wait(&mut events, Some(Duration::from_millis(100)))?;
    poller.wait(&mut events, Some(Duration::ZERO))?;

    let start = Instant::now();
    let p = poller.clone();
    let notifier = thread::spawn(move || {
        thread::sleep(Duration::from_millis(500));
        p.notify()
    });

    poller.wait(&mut events, None)?;
    let elapsed = start.elapsed();
    notifier.join().unwrap()?;

    assert!(elapsed >= Duration::from_millis(500));

    Ok(())
}

#[test]
fn untimed_after_expired_timed() -> io::Result<()> {
    let poller = Arc::new(Poller::new()?);
    let mut events = Events::new();

    poller.notify()?;
    poller.wait(&mut events, Some(Duration::from_millis(10)))?;
    thread::sleep(Duration::from_millis(50));

    let start = Instant::now();
    let p = poller.clone();
    let notifier = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        p.notify()
    });

    poller.wait(&mut events, None)?;
    let elapsed = start.elapsed();
    notifier.join().unwrap()?;

    assert!(elapsed >= Duration::from_millis(300));

    Ok(())
}
