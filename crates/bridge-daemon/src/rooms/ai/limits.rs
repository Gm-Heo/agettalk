//! Limits on AI rooms and processes (design §4.1, T52, SEC-PROC-05). The caller owns the state
//! (`Arc<Mutex<AiLimits>>`, given to [`super::AiRooms::new`]); this module checks and counts.
//!
//! - Rooms: Bridge [`MAX_ROOMS_BRIDGE`], device [`MAX_ROOMS_DEVICE`]. The caller gives the stored
//!   counts ([`RoomCounts`]); rooms being created are added here, so two creations at the same
//!   time cannot both take the last place.
//! - Running AI processes: Bridge [`MAX_PROCESSES_BRIDGE`], device [`MAX_PROCESSES_DEVICE`]
//!   (counted for the device that started it), from the reservation before the identity check
//!   until the process is gone or the start failed ([`ProcessSlot`]).
//! - Starts: [`STARTS_PER_MINUTE`] per device in any 60 seconds, failed ones included.
//!
//! The mutex is only held for these counters; nothing else is taken while it is held.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::types::FailCode;

pub const MAX_ROOMS_BRIDGE: usize = 256;
pub const MAX_ROOMS_DEVICE: usize = 16;
pub const MAX_PROCESSES_BRIDGE: usize = 8;
pub const MAX_PROCESSES_DEVICE: usize = 4;
pub const STARTS_PER_MINUTE: usize = 4;
const RATE_WINDOW: Duration = Duration::from_secs(60);

/// The rooms the store holds now (all kinds), as the caller counts them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoomCounts {
    pub total: usize,
    pub of_device: usize,
}

#[derive(Debug, Default)]
pub struct AiLimits {
    running: usize,
    running_by_device: BTreeMap<String, usize>,
    pending_rooms: usize,
    pending_by_device: BTreeMap<String, usize>,
    starts: BTreeMap<String, VecDeque<Instant>>,
}

impl AiLimits {
    pub fn new() -> Self {
        Self::default()
    }

    /// Running (or starting) AI processes.
    pub fn running(&self) -> usize {
        self.running
    }

    pub fn running_of(&self, device: &str) -> usize {
        self.running_by_device.get(device).copied().unwrap_or(0)
    }

    /// Rooms being created (not stored yet).
    pub fn pending_rooms(&self) -> usize {
        self.pending_rooms
    }

    fn check_rooms(&self, device: &str, counts: RoomCounts) -> Result<(), FailCode> {
        let of_device = counts.of_device + self.pending_by_device.get(device).copied().unwrap_or(0);
        if counts.total + self.pending_rooms >= MAX_ROOMS_BRIDGE || of_device >= MAX_ROOMS_DEVICE {
            return Err(FailCode::RoomLimit);
        }
        Ok(())
    }

    fn add_pending(&mut self, device: &str) {
        self.pending_rooms += 1;
        *self.pending_by_device.entry(device.to_owned()).or_default() += 1;
    }

    fn remove_pending(&mut self, device: &str) {
        self.pending_rooms = self.pending_rooms.saturating_sub(1);
        if let Some(n) = self.pending_by_device.get_mut(device) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.pending_by_device.remove(device);
            }
        }
    }

    /// The process and start-rate checks; on success the start is counted.
    fn take_process(&mut self, device: &str, now: Instant) -> Result<(), FailCode> {
        let full =
            self.running >= MAX_PROCESSES_BRIDGE || self.running_of(device) >= MAX_PROCESSES_DEVICE;
        let starts = self.starts.entry(device.to_owned()).or_default();
        while starts
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= RATE_WINDOW)
        {
            starts.pop_front();
        }
        if starts.len() >= STARTS_PER_MINUTE {
            return Err(FailCode::RateLimited);
        }
        if full {
            return Err(FailCode::RateLimited);
        }
        starts.push_back(now);
        self.running += 1;
        *self.running_by_device.entry(device.to_owned()).or_default() += 1;
        Ok(())
    }

    fn give_process(&mut self, device: &str) {
        self.running = self.running.saturating_sub(1);
        if let Some(n) = self.running_by_device.get_mut(device) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.running_by_device.remove(device);
            }
        }
    }
}

fn lock(limits: &Mutex<AiLimits>) -> std::sync::MutexGuard<'_, AiLimits> {
    limits.lock().unwrap_or_else(|e| e.into_inner())
}

/// A place among the rooms, held while a new room is created. Released on drop.
#[derive(Debug)]
pub struct PendingRoom {
    limits: Arc<Mutex<AiLimits>>,
    device: String,
}

impl PendingRoom {
    /// The draft check: `room.limit` when there is no place.
    pub fn take(
        limits: &Arc<Mutex<AiLimits>>,
        device: &str,
        counts: RoomCounts,
    ) -> Result<Self, FailCode> {
        let mut l = lock(limits);
        l.check_rooms(device, counts)?;
        l.add_pending(device);
        Ok(Self {
            limits: limits.clone(),
            device: device.to_owned(),
        })
    }
}

impl Drop for PendingRoom {
    fn drop(&mut self) {
        lock(&self.limits).remove_pending(&self.device);
    }
}

/// One running (or starting) AI process of a device. Released on drop, which the room's actor
/// does once the process is gone or its start failed.
#[derive(Debug)]
pub struct ProcessSlot {
    limits: Arc<Mutex<AiLimits>>,
    device: String,
}

impl ProcessSlot {
    /// The validating checks: `rate.limited` when too many processes run or too many starts were
    /// made in the last minute.
    pub fn take(
        limits: &Arc<Mutex<AiLimits>>,
        device: &str,
        now: Instant,
    ) -> Result<Self, FailCode> {
        lock(limits).take_process(device, now)?;
        Ok(Self {
            limits: limits.clone(),
            device: device.to_owned(),
        })
    }
}

impl Drop for ProcessSlot {
    fn drop(&mut self) {
        lock(&self.limits).give_process(&self.device);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared() -> Arc<Mutex<AiLimits>> {
        Arc::new(Mutex::new(AiLimits::new()))
    }

    /// SEC-PROC-05 (pure part): 4 processes per device, 8 per Bridge, released on drop.
    #[test]
    fn sec_proc_05_process_limits() {
        let l = shared();
        let t = Instant::now();
        let mut slots = Vec::new();
        for i in 0..4 {
            // Spread over time so that the start rate does not refuse first.
            let at = t + RATE_WINDOW * i;
            slots.push(ProcessSlot::take(&l, "a", at).unwrap());
        }
        let late = t + RATE_WINDOW * 10;
        assert_eq!(
            ProcessSlot::take(&l, "a", late).unwrap_err(),
            FailCode::RateLimited
        );
        for _ in 0..4 {
            slots.push(ProcessSlot::take(&l, "b", late).unwrap());
        }
        assert_eq!(
            ProcessSlot::take(&l, "c", late).unwrap_err(),
            FailCode::RateLimited
        );
        assert_eq!(lock(&l).running(), 8);
        slots.pop();
        assert_eq!(lock(&l).running_of("b"), 3);
        ProcessSlot::take(&l, "c", late).unwrap();
    }

    /// SEC-PROC-05 (pure part): 4 starts per device per minute, failed ones included.
    #[test]
    fn sec_proc_05_start_rate() {
        let l = shared();
        let t = Instant::now();
        for _ in 0..4 {
            drop(ProcessSlot::take(&l, "a", t).unwrap());
        }
        assert_eq!(
            ProcessSlot::take(&l, "a", t + Duration::from_secs(59)).unwrap_err(),
            FailCode::RateLimited
        );
        ProcessSlot::take(&l, "b", t).unwrap();
        ProcessSlot::take(&l, "a", t + RATE_WINDOW).unwrap();
    }

    #[test]
    fn room_limits_count_rooms_being_created() {
        let l = shared();
        let near = RoomCounts {
            total: MAX_ROOMS_BRIDGE - 1,
            of_device: 0,
        };
        let p = PendingRoom::take(&l, "a", near).unwrap();
        assert_eq!(
            PendingRoom::take(&l, "b", near).unwrap_err(),
            FailCode::RoomLimit
        );
        drop(p);
        PendingRoom::take(&l, "b", near).unwrap();
        let full = RoomCounts {
            total: 0,
            of_device: MAX_ROOMS_DEVICE,
        };
        assert_eq!(
            PendingRoom::take(&l, "a", full).unwrap_err(),
            FailCode::RoomLimit
        );
    }
}
