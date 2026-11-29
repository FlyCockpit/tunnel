//! Fixed-window rate limiters, per IP or per any key (e.g. a username).
//! At capacity, the oldest windows are evicted to admit new keys.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(60);
/// Above this many tracked addresses, stale windows are dropped, at most once per `PRUNE_EVERY`.
const PRUNE_ABOVE: usize = 10_000;
const PRUNE_EVERY: Duration = Duration::from_secs(10);
/// Hard cap on tracked addresses; the oldest windows are evicted in batches.
const MAX_TRACKED: usize = 100_000;

/// Per-IP limiter (IPv6 per /64).
pub type RateLimiter = Limiter<IpAddr>;

pub struct Limiter<K> {
    per_min: u32,
    /// How long one budget lasts (a minute unless made with `per_hour`).
    window: Duration,
    max_tracked: usize,
    windows: Mutex<Windows<K>>,
}

struct Windows<K> {
    map: HashMap<K, (Instant, u32)>,
    last_prune: Instant,
}

impl RateLimiter {
    /// Count one attempt from `ip`; `false` if it exceeds the per-minute budget.
    pub fn check(&self, ip: IpAddr) -> bool {
        self.check_key(bucket(ip))
    }

    /// [`Self::check`], or how long until `ip` has budget again.
    pub fn try_ip(&self, ip: IpAddr) -> Result<(), Duration> {
        self.try_key(bucket(ip))
    }
}

impl<K: Hash + Eq> Limiter<K> {
    /// `per_min == 0` disables limiting.
    pub fn new(per_min: u32) -> Self {
        Self {
            per_min,
            window: WINDOW,
            max_tracked: MAX_TRACKED,
            windows: Mutex::new(Windows { map: HashMap::new(), last_prune: Instant::now() }),
        }
    }

    /// At most `per_hour` per key in an hour (sustained budgets, e.g. mail to one address).
    pub fn per_hour(per_hour: u32) -> Self {
        Self { window: Duration::from_secs(3600), ..Self::new(per_hour) }
    }

    /// Count one attempt for `key`; `false` if it exceeds the per-minute budget.
    pub fn check_key(&self, key: K) -> bool {
        self.try_key(key).is_ok()
    }

    /// [`Self::check_key`], or how long until `key` has budget again.
    pub fn try_key(&self, key: K) -> Result<(), Duration> {
        if self.per_min == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let mut guard = self.windows.lock().expect("ratelimit lock");
        let w = &mut *guard;
        if w.map.len() > PRUNE_ABOVE && now.duration_since(w.last_prune) >= PRUNE_EVERY {
            w.map.retain(|_, (start, _)| now.duration_since(*start) < self.window);
            w.last_prune = now;
        }
        if w.map.len() >= self.max_tracked && !w.map.contains_key(&key) {
            let count = (self.max_tracked / 10).max(1);
            let mut starts: Vec<_> = w.map.values().map(|(start, _)| *start).collect();
            let (_, cutoff, _) = starts.select_nth_unstable_by_key(count - 1, |start| *start);
            let cutoff = *cutoff;
            let older = starts.iter().filter(|start| **start < cutoff).count();
            let mut tied = count - older;
            w.map.retain(|_, (start, _)| {
                if *start < cutoff {
                    false
                } else if *start == cutoff && tied > 0 {
                    tied -= 1;
                    false
                } else {
                    true
                }
            });
        }
        let entry = w.map.entry(key).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        if entry.1 >= self.per_min {
            return Err(self.window.saturating_sub(now.duration_since(entry.0)));
        }
        entry.1 += 1;
        Ok(())
    }
}

/// IPv4-mapped addresses count as IPv4 (the listener binds `[::]`), and IPv6
/// clients are bucketed per /64 since one host typically owns the whole prefix.
pub(crate) fn bucket(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut seg = v6.segments();
            seg[4..].fill(0);
            IpAddr::V6(seg.into())
        }
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_table_evicts_oldest_windows_and_stays_bounded() {
        let mut rl = Limiter::new(1);
        rl.max_tracked = 10;
        let now = Instant::now();
        {
            let mut windows = rl.windows.lock().unwrap();
            for key in 0..10 {
                windows.map.insert(key, (now - Duration::from_secs(10 - key), 1));
            }
        }
        assert!(rl.check_key(10));
        {
            let windows = rl.windows.lock().unwrap();
            assert!(!windows.map.contains_key(&0));
            assert!(windows.map.contains_key(&9));
            assert_eq!(windows.map.len(), 10);
        }
        assert!(!rl.check_key(9));
        for key in 11..100 {
            assert!(rl.check_key(key));
            assert!(rl.windows.lock().unwrap().map.len() <= rl.max_tracked);
        }
    }

    #[test]
    fn limits_per_window() {
        let rl = RateLimiter::new(2);
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        assert!(rl.check(ip));
        assert!(rl.check(ip));
        assert!(!rl.check(ip));
        assert!(rl.check("203.0.113.6".parse().unwrap()));
    }

    #[test]
    fn a_refusal_says_when_the_window_resets() {
        let rl = RateLimiter::new(1);
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        assert_eq!(rl.try_ip(ip), Ok(()));
        let wait = rl.try_ip(ip).unwrap_err();
        assert!(wait > Duration::from_secs(55) && wait <= WINDOW, "{wait:?}");
        let mut windows = rl.windows.lock().unwrap();
        windows.map.values_mut().for_each(|(start, _)| *start -= Duration::from_secs(50));
        drop(windows);
        let wait = rl.try_ip(ip).unwrap_err();
        assert!(wait > Duration::from_secs(5) && wait <= Duration::from_secs(10), "{wait:?}");
    }

    #[test]
    fn an_hourly_budget_outlasts_a_minute() {
        let rl = Limiter::<&str>::per_hour(1);
        assert!(rl.check_key("a"));
        assert!(!rl.check_key("a"));
        assert_eq!(rl.window, Duration::from_secs(3600));
    }

    #[test]
    fn zero_is_unlimited() {
        let rl = RateLimiter::new(0);
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        for _ in 0..1000 {
            assert!(rl.check(ip));
        }
    }

    #[test]
    fn ipv6_shares_a_64() {
        let rl = RateLimiter::new(1);
        assert!(rl.check("2001:db8::1".parse().unwrap()));
        assert!(!rl.check("2001:db8::2".parse().unwrap()));
        assert!(rl.check("2001:db8:0:1::1".parse().unwrap()));
    }
}
