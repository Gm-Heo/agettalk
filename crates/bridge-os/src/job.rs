//! Windows: a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so a child process tree ends
//! when the Bridge ends (docs/design/agent-browser.md "Process lifetime").
//!
//! The job handle is held by this process only (not inheritable). When the last handle closes,
//! Windows terminates every process in the job, including processes those processes started
//! later (unless they were created with breakaway, which the job does not allow). That happens
//! when [`KillOnCloseJob`] is dropped **and** when the Bridge exits or crashes, because the kernel
//! closes the handle then.
//!
//! The caller must assign the child **before it runs any code**: create it suspended, assign it,
//! then resume its main thread. Otherwise the child could start a grandchild outside the job.

use std::io;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};

use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};

/// An unnamed job that kills its processes when its handle closes. Not inheritable.
#[derive(Debug)]
pub struct KillOnCloseJob {
    handle: OwnedHandle,
}

impl KillOnCloseJob {
    /// Create the job and set the kill-on-close limit. No other limit is set (no memory, CPU or
    /// process-count cap: owner decision 2026-12-15).
    #[allow(unsafe_code)]
    pub fn new() -> io::Result<Self> {
        // SAFETY: no security attributes (default, not inheritable) and no name (an unnamed job
        // cannot be opened by another process by name). The result is checked before use.
        let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `CreateJobObjectW` succeeded, so `raw` is a new handle that nothing else owns.
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `handle` is open; `info` is a valid, aligned structure of the size passed, the
        // one `JobObjectExtendedLimitInformation` expects. The call only reads it.
        let ok = unsafe {
            SetInformationJobObject(
                handle.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { handle })
    }

    /// Put `process` (a process handle with `PROCESS_SET_QUOTA | PROCESS_TERMINATE`, as
    /// `CreateProcessW` returns) into the job. Do this while the process is still suspended.
    #[allow(unsafe_code)]
    pub fn assign(&self, process: BorrowedHandle<'_>) -> io::Result<()> {
        // SAFETY: both handles are open for the duration of the call (`self` and the borrow).
        let ok = unsafe {
            AssignProcessToJobObject(self.handle.as_raw_handle(), process.as_raw_handle())
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// End every process in the job now (the handle stays open; dropping it would do the same).
    #[allow(unsafe_code)]
    pub fn terminate(&self, exit_code: u32) -> io::Result<()> {
        // SAFETY: the job handle is open for the call.
        let ok = unsafe { TerminateJobObject(self.handle.as_raw_handle(), exit_code) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::io::AsHandle;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    /// A child in the job ends when the job is dropped. (The child here is not started
    /// suspended: std cannot do that; the launcher in bridge-browser does.)
    #[test]
    fn dropping_the_job_kills_the_child() {
        let job = KillOnCloseJob::new().unwrap();
        // `ping -n 30` waits about 30 seconds and needs nothing else.
        let mut child = Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        job.assign(child.as_handle()).unwrap();
        assert!(child.try_wait().unwrap().is_none());
        drop(job);
        let start = Instant::now();
        loop {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "child still running"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn terminate_ends_the_child() {
        let job = KillOnCloseJob::new().unwrap();
        let mut child = Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        job.assign(child.as_handle()).unwrap();
        job.terminate(7).unwrap();
        let status = child.wait().unwrap();
        assert_eq!(status.code(), Some(7));
    }
}
