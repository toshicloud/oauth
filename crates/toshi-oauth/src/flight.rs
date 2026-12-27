//! Single-flight refresh inside one process.
//!
//! Callers that share a record between processes hold their own lock around a refresh and re-read the
//! record under it. This is the guard inside one process: concurrent refreshes of the same refresh token share one token request, and for a short while after it a
//! refresh that still presents the old token gets the record that replaced it, instead of replaying a
//! rotated refresh token the provider would treat as stolen and revoke.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

/// How long a successful refresh answers a replay of the token it consumed, in seconds.
pub(crate) const KEEP_SECS: i64 = 60;

/// How many consumed tokens are remembered at once.
const KEEP_MAX: usize = 64;

/// A flight's key: a digest of the token request's inputs, so the map holds no token.
pub(crate) type Key = [u8; 32];

pub(crate) struct Flights<T> {
    inner: Mutex<Inner<T>>,
}

struct Inner<T> {
    running: HashMap<Key, Arc<Flight<T>>>,
    /// Consumed tokens' keys, oldest first, with the second their answer stops being reused and the answer.
    done: VecDeque<(Key, i64, T)>,
}

struct Flight<T> {
    result: Mutex<Option<T>>,
    ready: Condvar,
    waiting: AtomicUsize,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<T: Clone> Flights<T> {
    pub(crate) fn new() -> Self {
        Flights {
            inner: Mutex::new(Inner {
                running: HashMap::new(),
                done: VecDeque::new(),
            }),
        }
    }

    /// The answer for key: a recent one, the running flight's, or work's own when this caller leads. keep
    /// says whether an answer may serve later replays (a failure never does). abandoned is what the
    /// followers get if the leader's work panics.
    pub(crate) fn run(
        &self,
        key: Key,
        now: i64,
        work: impl FnOnce() -> T,
        keep: impl Fn(&T) -> bool,
        abandoned: impl Fn() -> T,
    ) -> T {
        let flight = {
            let mut inner = lock(&self.inner);
            inner.done.retain(|(_, until, _)| *until > now);
            if let Some((_, _, answer)) = inner.done.iter().find(|(done, _, _)| *done == key) {
                return answer.clone();
            }
            if let Some(flight) = inner.running.get(&key).cloned() {
                flight.waiting.fetch_add(1, Ordering::SeqCst);
                drop(inner);
                return follow(&flight);
            }
            let flight = Arc::new(Flight {
                result: Mutex::new(None),
                ready: Condvar::new(),
                waiting: AtomicUsize::new(0),
            });
            inner.running.insert(key, Arc::clone(&flight));
            flight
        };
        let mut guard = Lead {
            flights: self,
            key,
            flight: &flight,
            abandoned: &abandoned,
            finished: false,
        };
        let answer = work();
        guard.finish(answer.clone(), keep(&answer).then_some(now + KEEP_SECS));
        answer
    }

    /// How many callers wait on a running flight, for a test that must know they joined.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        lock(&self.inner)
            .running
            .values()
            .map(|flight| flight.waiting.load(Ordering::SeqCst))
            .sum()
    }
}

fn follow<T: Clone>(flight: &Flight<T>) -> T {
    let mut result = lock(&flight.result);
    loop {
        if let Some(answer) = result.as_ref() {
            return answer.clone();
        }
        result = flight
            .ready
            .wait(result)
            .unwrap_or_else(PoisonError::into_inner);
    }
}

/// The leader's side: it publishes the answer, or, if the work unwinds, the abandoned answer, so no
/// follower waits forever.
struct Lead<'a, T: Clone, A: Fn() -> T> {
    flights: &'a Flights<T>,
    key: Key,
    flight: &'a Flight<T>,
    abandoned: &'a A,
    finished: bool,
}

impl<T: Clone, A: Fn() -> T> Lead<'_, T, A> {
    fn finish(&mut self, answer: T, keep_until: Option<i64>) {
        self.finished = true;
        *lock(&self.flight.result) = Some(answer.clone());
        self.flight.ready.notify_all();
        let mut inner = lock(&self.flights.inner);
        inner.running.remove(&self.key);
        if let Some(until) = keep_until {
            inner.done.retain(|(done, _, _)| *done != self.key);
            if inner.done.len() >= KEEP_MAX {
                inner.done.pop_front();
            }
            inner.done.push_back((self.key, until, answer));
        }
    }
}

impl<T: Clone, A: Fn() -> T> Drop for Lead<'_, T, A> {
    fn drop(&mut self) {
        if !self.finished {
            let answer = (self.abandoned)();
            self.finish(answer, None);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier, mpsc};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::{Flights, KEEP_SECS};

    const KEY: [u8; 32] = [7; 32];

    fn wait_for(what: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !what() {
            assert!(Instant::now() < deadline, "timed out");
            thread::yield_now();
        }
    }

    #[test]
    fn concurrent_callers_share_one_run_of_the_work() {
        let flights = Arc::new(Flights::<Result<u32, String>>::new());
        let runs = Arc::new(AtomicUsize::new(0));
        let (release, released) = mpsc::channel::<()>();
        let started = Arc::new(Barrier::new(2));
        let leader = {
            let (flights, runs, started) = (
                Arc::clone(&flights),
                Arc::clone(&runs),
                Arc::clone(&started),
            );
            thread::spawn(move || {
                flights.run(
                    KEY,
                    0,
                    || {
                        runs.fetch_add(1, Ordering::SeqCst);
                        started.wait();
                        released.recv().ok();
                        Ok(42)
                    },
                    Result::is_ok,
                    || Err("abandoned".into()),
                )
            })
        };
        started.wait();
        let followers: Vec<_> = (0..4)
            .map(|_| {
                let (flights, runs) = (Arc::clone(&flights), Arc::clone(&runs));
                thread::spawn(move || {
                    flights.run(
                        KEY,
                        0,
                        || {
                            runs.fetch_add(1, Ordering::SeqCst);
                            Ok(0)
                        },
                        Result::is_ok,
                        || Err("abandoned".into()),
                    )
                })
            })
            .collect();
        wait_for(|| flights.waiting() == 4);
        release.send(()).ok();
        assert_eq!(leader.join().ok(), Some(Ok(42)));
        for follower in followers {
            assert_eq!(follower.join().ok(), Some(Ok(42)));
        }
        assert_eq!(runs.load(Ordering::SeqCst), 1, "the work ran once");
    }

    #[test]
    fn a_kept_answer_serves_a_replay_until_it_ages_out() {
        let flights = Flights::<Result<u32, String>>::new();
        let ok = |n: u32| move || -> Result<u32, String> { Ok(n) };
        assert_eq!(
            flights.run(KEY, 100, ok(1), Result::is_ok, || Err(String::new())),
            Ok(1)
        );
        assert_eq!(
            flights.run(KEY, 100 + KEEP_SECS - 1, ok(2), Result::is_ok, || Err(
                String::new()
            )),
            Ok(1),
            "the replay gets the first answer"
        );
        assert_eq!(
            flights.run(KEY, 100 + KEEP_SECS, ok(3), Result::is_ok, || Err(
                String::new()
            )),
            Ok(3),
            "after the window the work runs again"
        );
        assert_eq!(
            flights.run([8; 32], 100, ok(4), Result::is_ok, || Err(String::new())),
            Ok(4),
            "another key is its own flight"
        );
    }

    #[test]
    fn a_failure_is_shared_but_never_kept() {
        let flights = Flights::<Result<u32, String>>::new();
        assert_eq!(
            flights.run(
                KEY,
                0,
                || Err("refused".into()),
                Result::is_ok,
                || Err(String::new())
            ),
            Err("refused".to_owned())
        );
        assert_eq!(
            flights.run(KEY, 0, || Ok(5), Result::is_ok, || Err(String::new())),
            Ok(5),
            "the retry runs the work"
        );
    }

    #[test]
    fn a_panicking_leader_releases_its_followers() {
        let flights = Arc::new(Flights::<Result<u32, String>>::new());
        let (release, released) = mpsc::channel::<()>();
        let started = Arc::new(Barrier::new(2));
        let leader = {
            let (flights, started) = (Arc::clone(&flights), Arc::clone(&started));
            thread::spawn(move || {
                flights.run(
                    KEY,
                    0,
                    || -> Result<u32, String> {
                        started.wait();
                        released.recv().ok();
                        panic!("the work failed")
                    },
                    Result::is_ok,
                    || Err("abandoned".into()),
                )
            })
        };
        started.wait();
        let follower = {
            let flights = Arc::clone(&flights);
            thread::spawn(move || {
                flights.run(KEY, 0, || Ok(9), Result::is_ok, || Err("abandoned".into()))
            })
        };
        wait_for(|| flights.waiting() == 1);
        release.send(()).ok();
        assert!(
            leader.join().is_err(),
            "the leader's panic surfaces on its own thread"
        );
        assert_eq!(follower.join().ok(), Some(Err("abandoned".to_owned())));
        assert_eq!(
            flights.run(KEY, 0, || Ok(10), Result::is_ok, || Err(String::new())),
            Ok(10),
            "nothing stays stuck"
        );
    }
}
