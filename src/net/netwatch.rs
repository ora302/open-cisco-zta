//! OS network-change and system-resume notifications.
//!
//! The official client rebuilds its steering state on `NetworkChangeService`
//! events and re-checks posture on `PowerEventMonitor` resume events. Without
//! an equivalent, a Wi-Fi roam, a DHCP lease change or a laptop resume leaves
//! our TUN routes and NRPT rules pointing at an interface that no longer
//! carries traffic, and the cached HTTP/2 mux connection bound to an address
//! that no longer exists. Both symptoms look like "connected but nothing
//! loads" until the periodic ConfigSync happens to bring a policy update.
//!
//! Three independent sources feed one debounced callback:
//!
//! 1. `NotifyIpInterfaceChange` (Windows) / `ip monitor link` (Linux) — address
//!    or link state changes.
//! 2. `PowerRegisterSuspendResumeNotification` (Windows) — explicit resume.
//! 3. A clock-jump watchdog on every platform: `tokio` timers use the
//!    monotonic clock, which stops while the machine is suspended, so a wall
//!    clock jump far larger than the elapsed monotonic time means we slept.
//!    This also covers hypervisors that never deliver a power event.

use anyhow::Result;
use std::time::Duration;

/// How long to keep collecting events before acting: a single DHCP renewal or
/// Wi-Fi roam emits a burst of interface notifications, and rebuilding the
/// routing table once per burst beats doing it five times.
const DEBOUNCE: Duration = Duration::from_secs(3);

/// Minimum wall-clock overshoot (relative to the monotonic clock) that counts
/// as a resume-from-sleep rather than ordinary scheduling jitter.
const CLOCK_JUMP_THRESHOLD: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetEvent {
    /// An interface or address changed: routes and NRPT rules must be re-applied.
    InterfaceChanged,
    /// The machine resumed from sleep: every socket is suspect.
    Resumed,
}

impl NetEvent {
    /// Merge two events collected inside the same debounce window. A resume
    /// subsumes an interface change: the recovery action is identical, and the
    /// log line should name the stronger cause.
    fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Resumed, _) | (_, Self::Resumed) => Self::Resumed,
            _ => Self::InterfaceChanged,
        }
    }
}

/// Live registrations plus the channel keep-alive. Drop it to stop watching.
pub struct WatchGuard {
    _tx: tokio::sync::mpsc::UnboundedSender<NetEvent>,
    clock: tokio::task::JoinHandle<()>,
    #[cfg(target_os = "windows")]
    _win: Option<win::WinWatch>,
    #[cfg(target_os = "linux")]
    link: Option<tokio::process::Child>,
    #[cfg(target_os = "macos")]
    _mac: Option<nwi::MacWatch>,
}

impl Drop for WatchGuard {
    fn drop(&mut self) {
        self.clock.abort();
        #[cfg(target_os = "linux")]
        if let Some(mut child) = self.link.take() {
            let _ = child.start_kill();
        }
        // The macOS poller is a tokio task; `MacWatch`'s Drop aborts it when
        // the Option is dropped at the end of scope.
    }
}

/// Start watching for network/power events. The handler runs on a tokio worker
/// thread and must not block; spawn work if it needs to await something.
pub fn spawn<F>(handler: F) -> Result<WatchGuard>
where
    F: Fn(NetEvent) + Send + 'static,
{
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(dispatch(rx, handler));

    #[cfg(target_os = "windows")]
    let win = Some(win::register(tx.clone())?);
    #[cfg(target_os = "linux")]
    let link = Some(link::register(tx.clone())?);
    #[cfg(target_os = "macos")]
    let mac = Some(nwi::register(tx.clone())?);

    let clock = tokio::spawn(watch_clock_jump(tx.clone()));

    Ok(WatchGuard {
        _tx: tx,
        clock,
        #[cfg(target_os = "windows")]
        _win: win,
        #[cfg(target_os = "linux")]
        link,
        #[cfg(target_os = "macos")]
        _mac: mac,
    })
}

/// Collapse bursts of events into a single handler invocation.
async fn dispatch<F>(mut rx: tokio::sync::mpsc::UnboundedReceiver<NetEvent>, handler: F)
where
    F: Fn(NetEvent),
{
    while let Some(first) = rx.recv().await {
        let mut event = first;
        loop {
            match tokio::time::timeout(DEBOUNCE, rx.recv()).await {
                Ok(Some(next)) => event = event.merge(next),
                // Sender side is gone: deliver what we have, then stop.
                Ok(None) => {
                    handler(event);
                    return;
                }
                Err(_) => break,
            }
        }
        tracing::info!(
            "network watch: {:?} settled after {:?}, re-applying network state",
            event,
            DEBOUNCE
        );
        handler(event);
    }
}

/// Detects suspend/resume without a power notification channel.
async fn watch_clock_jump(tx: tokio::sync::mpsc::UnboundedSender<NetEvent>) {
    let mut ticker = tokio::time::interval(Duration::from_secs(30));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await; // the first tick is immediate

    let mut anchor_wall = std::time::SystemTime::now();
    let mut anchor_mono = tokio::time::Instant::now();
    loop {
        ticker.tick().await;
        let now_wall = std::time::SystemTime::now();
        let wall = now_wall
            .duration_since(anchor_wall)
            .unwrap_or(Duration::ZERO);
        let mono = anchor_mono.elapsed();
        if is_clock_jump(wall, mono) {
            tracing::info!(
                "network watch: wall clock advanced {:?} while only {:?} of monotonic time \
                 elapsed; treating as resume from sleep",
                wall,
                mono
            );
            let _ = tx.send(NetEvent::Resumed);
        }
        anchor_wall = now_wall;
        anchor_mono = tokio::time::Instant::now();
    }
}

/// True when the wall clock moved further than the monotonic clock by more
/// than the resume threshold. Both deltas are measured between the same pair
/// of samples, so ordinary running time cancels out.
fn is_clock_jump(wall: Duration, monotonic: Duration) -> bool {
    wall > monotonic + CLOCK_JUMP_THRESHOLD
}

/// Normalise `scutil --nwi` output into a stable fingerprint: every
/// `address :` line (sorted, so interface reordering does not count) plus the
/// active interface list after `Network interfaces:`. Only an actual address
/// or interface-set change counts as an `InterfaceChanged`; reach-flag and
/// cosmetic text differences are ignored.
#[cfg(any(target_os = "macos", test))]
fn nwi_fingerprint(output: &str) -> String {
    let mut addrs: Vec<&str> = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if line.starts_with("address :") {
            addrs.push(line);
        }
    }
    addrs.sort_unstable();
    let mut fp = addrs.join("\n");
    if let Some(rest) = output.split("Network interfaces:").nth(1) {
        let ifaces: Vec<&str> = rest.split_whitespace().collect();
        fp.push('#');
        fp.push_str(&ifaces.join(" "));
    }
    fp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resume_supersedes_interface_change() {
        assert_eq!(
            NetEvent::InterfaceChanged.merge(NetEvent::Resumed),
            NetEvent::Resumed
        );
        assert_eq!(
            NetEvent::Resumed.merge(NetEvent::InterfaceChanged),
            NetEvent::Resumed
        );
        assert_eq!(
            NetEvent::InterfaceChanged.merge(NetEvent::InterfaceChanged),
            NetEvent::InterfaceChanged
        );
    }

    #[test]
    fn clock_jump_needs_to_exceed_the_threshold() {
        let secs = Duration::from_secs;
        // Ordinary scheduling jitter: wall and monotonic agree.
        assert!(!is_clock_jump(secs(30), secs(30)));
        // Timers can fire a little late.
        assert!(!is_clock_jump(secs(35), secs(30)));
        // Two hours asleep: monotonic advanced by one tick only.
        assert!(is_clock_jump(secs(7200), secs(30)));
        // Just under the threshold is still not a resume.
        assert!(!is_clock_jump(secs(89), secs(30)));
        assert!(is_clock_jump(secs(91), secs(30)));
    }

    /// Sample `scutil --nwi` output, trimmed to what the fingerprint reads.
    const NWI_A: &str = "Network information\n\
        \n\
        IPv4 network interface information\n\
        \tnetwork address : 192.168.1.161\n\
        \taddress : 192.168.1.161\n\
        \treach : 0x00000002 (Reachable)\n\
        \n\
        Network interfaces: en0 en1 utun5\n";

    #[test]
    fn nwi_fingerprint_is_stable_and_ignores_irrelevant_differences() {
        // Identical input -> identical fingerprint.
        assert_eq!(nwi_fingerprint(NWI_A), nwi_fingerprint(NWI_A));
        // Reachability text and interface ordering do not count as a change:
        // only the address set and the active interface list matter.
        let reordered = "IPv4 network interface information\n\
            \taddress : 192.168.1.161\n\
            \treach : 0x00000001 (Not Reachable)\n\
            \n\
            Network interfaces: en0 en1 utun5\n";
        assert_eq!(nwi_fingerprint(NWI_A), nwi_fingerprint(reordered));
    }

    #[test]
    fn nwi_fingerprint_changes_on_roam_or_interface_set_change() {
        // DHCP lease change: same interface, new address.
        let new_addr = "IPv4 network interface information\n\
            \taddress : 10.0.0.7\n\
            \treach : 0x00000002 (Reachable)\n\
            \n\
            Network interfaces: en0 en1 utun5\n";
        assert_ne!(nwi_fingerprint(NWI_A), nwi_fingerprint(new_addr));
        // Interface set changes even when the address stays the same.
        let new_iface = "IPv4 network interface information\n\
            \taddress : 192.168.1.161\n\
            \treach : 0x00000002 (Reachable)\n\
            \n\
            Network interfaces: en0 utun5\n";
        assert_ne!(nwi_fingerprint(NWI_A), nwi_fingerprint(new_iface));
        // Extra address (e.g. a VPN tunnel coming up) is a change.
        let extra_addr = "IPv4 network interface information\n\
            \taddress : 192.168.1.161\n\
            \taddress : 10.8.0.2\n\
            \treach : 0x00000002 (Reachable)\n\
            \n\
            Network interfaces: en0 en1 utun5\n";
        assert_ne!(nwi_fingerprint(NWI_A), nwi_fingerprint(extra_addr));
    }
}

#[cfg(target_os = "windows")]
mod win {
    use super::{NetEvent, Result};
    use std::ffi::c_void;
    use tokio::sync::mpsc::UnboundedSender;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        CancelMibChangeNotify2, NotifyIpInterfaceChange, MIB_IPINTERFACE_ROW,
        MIB_NOTIFICATION_TYPE,
    };
    use windows_sys::Win32::System::Power::{
        HPOWERNOTIFY, PowerRegisterSuspendResumeNotification,
        PowerUnregisterSuspendResumeNotification, DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMECRITICAL, PBT_APMRESUMESUSPEND,
    };

    /// Shared context handed to both callbacks. Both run on OS threads, so it
    /// only forwards into an unbounded channel (never blocks, never awaits).
    struct Ctx {
        tx: UnboundedSender<NetEvent>,
    }

    pub(super) struct WinWatch {
        iface: HANDLE,
        power: HPOWERNOTIFY,
        params: *mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS,
        ctx: *mut Ctx,
    }

    // Raw pointers are owned exclusively by this struct and only released in
    // `Drop`, after both registrations have been cancelled.
    unsafe impl Send for WinWatch {}

    impl Drop for WinWatch {
        fn drop(&mut self) {
            unsafe {
                // Cancelling waits for in-flight callbacks, so `ctx` is no
                // longer reachable when we free it below.
                let _ = CancelMibChangeNotify2(self.iface);
                if self.power != 0 {
                    let _ = PowerUnregisterSuspendResumeNotification(self.power);
                }
                if !self.params.is_null() {
                    drop(Box::from_raw(self.params));
                }
                if !self.ctx.is_null() {
                    drop(Box::from_raw(self.ctx));
                }
            }
        }
    }

    unsafe extern "system" fn on_interface_change(
        ctx: *const c_void,
        _row: *const MIB_IPINTERFACE_ROW,
        _change: MIB_NOTIFICATION_TYPE,
    ) {
        if ctx.is_null() {
            return;
        }
        let ctx = &*(ctx as *const Ctx);
        let _ = ctx.tx.send(NetEvent::InterfaceChanged);
    }

    unsafe extern "system" fn on_power_event(
        ctx: *const c_void,
        event: u32,
        _setting: *const c_void,
    ) -> u32 {
        if !ctx.is_null()
            && matches!(
                event,
                PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMECRITICAL | PBT_APMRESUMESUSPEND
            )
        {
            let ctx = &*(ctx as *const Ctx);
            let _ = ctx.tx.send(NetEvent::Resumed);
        }
        0 // ERROR_SUCCESS
    }

    pub(super) fn register(tx: UnboundedSender<NetEvent>) -> Result<WinWatch> {
        let ctx = Box::into_raw(Box::new(Ctx { tx }));
        let ctx_ptr = ctx as *const c_void;

        // AF_UNSPEC (0) covers both IPv4 and IPv6 notifications.
        let mut iface: HANDLE = std::ptr::null_mut();
        let rc = unsafe {
            NotifyIpInterfaceChange(0, Some(on_interface_change), ctx_ptr, false, &mut iface)
        };
        if rc != 0 {
            unsafe { drop(Box::from_raw(ctx)) };
            anyhow::bail!("NotifyIpInterfaceChange failed with Win32 error {rc}");
        }

        let params = Box::into_raw(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
            Callback: Some(on_power_event),
            Context: ctx as *mut c_void,
        }));
        let mut raw: *mut c_void = std::ptr::null_mut();
        let rc = unsafe {
            PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                params as *mut c_void,
                &mut raw,
            )
        };
        if rc != 0 {
            unsafe {
                let _ = CancelMibChangeNotify2(iface);
                drop(Box::from_raw(params));
                drop(Box::from_raw(ctx));
            }
            anyhow::bail!("PowerRegisterSuspendResumeNotification failed with Win32 error {rc}");
        }

        tracing::info!(
            "network watch: subscribed to interface change and suspend/resume notifications"
        );

        Ok(WinWatch {
            iface,
            power: raw as HPOWERNOTIFY,
            params,
            ctx,
        })
    }
}

#[cfg(target_os = "linux")]
mod link {
    use super::{NetEvent, Result};
    use anyhow::Context;
    use std::process::Stdio;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::process::Command;

    pub(super) fn register(
        tx: tokio::sync::mpsc::UnboundedSender<NetEvent>,
    ) -> Result<tokio::process::Child> {
        let mut child = Command::new("ip")
            .args(["monitor", "link"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .context("failed to start `ip monitor link` (is iproute2 installed?)")?;
        let stdout = child
            .stdout
            .take()
            .context("`ip monitor link` produced no stdout handle")?;

        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                tracing::debug!("network watch: ip monitor: {}", line.trim());
                let _ = tx.send(NetEvent::InterfaceChanged);
            }
            tracing::warn!(
                "network watch: `ip monitor link` exited; link changes are no longer watched"
            );
        });

        tracing::info!("network watch: subscribed to `ip monitor link`");
        Ok(child)
    }
}

/// macOS has no `ip monitor link` / `NotifyIpInterfaceChange` equivalent that
/// does not pull in SystemConfiguration bindings. `scutil --nwi` prints the
/// current network information (per-interface addresses and reachability plus
/// the active interface list), so a cheap periodic poll + diff gives the same
/// signal. Polling also covers a subtle thing the Linux watcher misses: a
/// DHCP lease change that keeps the interface up but swaps its address.
#[cfg(target_os = "macos")]
mod nwi {
    use super::{NetEvent, Result};
    use std::time::Duration;

    /// Poll cadence. `scutil --nwi` is a tiny CLI; 10 s is cheap and well
    /// inside the debounce window so a roam still produces one event.
    const POLL_INTERVAL: Duration = Duration::from_secs(10);

    pub(super) struct MacWatch {
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for MacWatch {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn probe() -> Option<String> {
        let out = std::process::Command::new("scutil")
            .args(["--nwi"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        Some(super::nwi_fingerprint(&String::from_utf8_lossy(
            &out.stdout,
        )))
    }

    pub(super) fn register(tx: tokio::sync::mpsc::UnboundedSender<NetEvent>) -> Result<MacWatch> {
        let task = tokio::spawn(async move {
            let mut last = probe();
            tracing::info!(
                "network watch: polling `scutil --nwi` every {:?} for interface changes",
                POLL_INTERVAL
            );
            let mut ticker = tokio::time::interval(POLL_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await; // the first tick is immediate
            loop {
                ticker.tick().await;
                let now = probe();
                if let (Some(prev), Some(cur)) = (last.as_deref(), now.as_deref()) {
                    if prev != cur {
                        tracing::info!(
                            "network watch: scutil --nwi changed; emitting InterfaceChanged"
                        );
                        let _ = tx.send(NetEvent::InterfaceChanged);
                        last = Some(cur.to_string());
                    }
                } else if last.is_none() {
                    // First probe may have raced a transient scutil failure;
                    // adopt whatever the next successful read returns.
                    last = now;
                }
            }
        });
        Ok(MacWatch { task })
    }
}
