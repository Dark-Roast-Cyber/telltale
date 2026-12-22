//! Opt-in measurements stay at the process boundary, not in the scanner.

use super::*;

pub(super) struct Measurements {
    name: &'static str,
    pub(super) samples: Vec<Value>,
    hwm_kib: Option<u64>,
    rss_kib: Option<u64>,
    exit_peak_kib: Option<u64>,
    pid: Option<u32>,
}

impl Measurements {
    pub(super) fn new(name: &'static str) -> Self {
        Self {
            name,
            samples: Vec::new(),
            hwm_kib: None,
            rss_kib: None,
            exit_peak_kib: None,
            pid: None,
        }
    }

    pub(super) fn enabled() -> bool {
        std::env::var_os("TELLTALE_WORKLOAD_REPORT_DIR").is_some()
    }

    pub(super) fn reset_process(&mut self, pid: u32) {
        self.pid = Some(pid);
        self.hwm_kib = None;
        self.rss_kib = None;
        self.exit_peak_kib = None;
    }

    pub(super) fn observe(&mut self, pid: u32) {
        if !Self::enabled() {
            return;
        }
        if self.pid != Some(pid) {
            self.reset_process(pid);
        }
        if let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) {
            for (key, target) in [("VmHWM:", &mut self.hwm_kib), ("VmRSS:", &mut self.rss_kib)] {
                if let Some(value) = status.lines().find_map(|line| {
                    line.strip_prefix(key)?
                        .split_whitespace()
                        .next()?
                        .parse::<u64>()
                        .ok()
                }) {
                    *target = Some(target.unwrap_or(0).max(value));
                }
            }
        }
    }

    pub(super) fn sample(&mut self, stage: &str, elapsed: Duration, state: &Path, log: &Path) {
        if !Self::enabled() {
            return;
        }
        self.samples.push(serde_json::json!({
            "stage": stage, "latency_ms": elapsed.as_secs_f64() * 1000.0,
            "observed_process_pid":self.pid,
            "observed_process_hwm_kib": self.hwm_kib,
            "sampled_process_rss_max_kib": self.rss_kib,
            "exit_process_peak_rss_kib": self.exit_peak_kib,
            "state_bytes": fs::metadata(state).ok().map(|m| m.len()),
            "active_log_bytes": fs::metadata(log).ok().map(|m| m.len()),
        }));
    }

    pub(super) fn source_counts(&mut self, summary: &Value) {
        if let Some(sample) = self.samples.last_mut() {
            sample["source_processing"] = summary["source_processing"].clone();
            sample["emitted_count"] = summary["emitted_count"].clone();
            sample["source_exclusion_bytes"] = Value::Null;
            sample["source_byte_visits"] = Value::Null;
        }
    }

    // Unlike observe(), this is one settled, live-process sample, not a
    // lifetime maximum. Missing procfs measurements remain null.
    pub(super) fn settled(&mut self, pid: u32, details: Value) {
        if let Some(sample) = self.samples.last_mut() {
            let status = fs::read_to_string(format!("/proc/{pid}/status")).ok();
            for (key, field) in [
                ("VmRSS:", "settled_current_rss_kib"),
                ("VmHWM:", "settled_cumulative_hwm_kib"),
            ] {
                sample[field] = status
                    .as_ref()
                    .and_then(|s| {
                        s.lines().find_map(|line| {
                            line.strip_prefix(key)?
                                .split_whitespace()
                                .next()?
                                .parse::<u64>()
                                .ok()
                        })
                    })
                    .map(Value::from)
                    .unwrap_or(Value::Null);
            }
            sample["settled_fd_count"] = fs::read_dir(format!("/proc/{pid}/fd"))
                .ok()
                .and_then(|entries| entries.collect::<Result<Vec<_>, _>>().ok())
                .map(|entries| Value::from(entries.len()))
                .unwrap_or(Value::Null);
            sample["settled"] = details;
        }
    }

    pub(super) fn sample_count(&self) -> usize {
        self.samples.len()
    }

    pub(super) fn run(&mut self, command: &mut Command) -> std::process::Output {
        if !Self::enabled() {
            return command.output().unwrap();
        }
        let stdout = tempfile::NamedTempFile::new().unwrap();
        let stderr = tempfile::NamedTempFile::new().unwrap();
        command
            .stdout(stdout.reopen().unwrap())
            .stderr(stderr.reopen().unwrap());
        let child = WatchChildGuard::new(command.spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(30);
        self.hwm_kib = None;
        self.rss_kib = None;
        self.exit_peak_kib = None;
        let status = loop {
            self.observe(child.id());
            let mut status = 0;
            // This guard exclusively owns the child; no other waiter can reap
            // it. wait4 writes initialized status/rusage only on a positive PID.
            let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
            let waited = unsafe {
                libc::wait4(
                    child.id() as libc::pid_t,
                    &mut status,
                    libc::WNOHANG,
                    usage.as_mut_ptr(),
                )
            };
            if waited > 0 {
                let usage = unsafe { usage.assume_init() };
                self.exit_peak_kib = u64::try_from(usage.ru_maxrss).ok();
                use std::os::unix::process::ExitStatusExt;
                break std::process::ExitStatus::from_raw(status);
            }
            if waited < 0 {
                let error = std::io::Error::last_os_error();
                assert_eq!(
                    error.kind(),
                    std::io::ErrorKind::Interrupted,
                    "wait4 failed"
                );
            }
            assert!(Instant::now() < deadline, "measured CLI timeout");
            thread::sleep(Duration::from_millis(2));
        };
        // wait4 above already reaped this PID; a second std::process wait
        // would return ECHILD. Disarm only after that successful native wait.
        #[allow(clippy::zombie_processes)]
        let _ = child.disarm();
        std::process::Output {
            status,
            stdout: fs::read(stdout.path()).unwrap(),
            stderr: fs::read(stderr.path()).unwrap(),
        }
    }

    pub(super) fn finish(
        &self,
        fixtures: &[&[u8]],
        fixture_scope: &str,
        options: Value,
        retention: Value,
    ) {
        let Some(directory) = std::env::var_os("TELLTALE_WORKLOAD_REPORT_DIR") else {
            return;
        };
        let digest = |bytes: &[u8]| hex::encode(sha2::Sha256::digest(bytes));
        let output = |program: &str, args: &[&str]| {
            let result = Command::new(program).args(args).output().unwrap();
            assert!(
                result.status.success(),
                "measurement provenance command failed"
            );
            result.stdout
        };
        let mut fixture = Vec::new();
        for bytes in fixtures {
            fixture.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
            fixture.extend_from_slice(bytes);
        }
        let mut latencies = self
            .samples
            .iter()
            .map(|v| v["latency_ms"].as_f64().unwrap())
            .collect::<Vec<_>>();
        latencies.sort_by(f64::total_cmp);
        let percentile = |p: usize| {
            latencies
                .get((latencies.len() * p).div_ceil(100).saturating_sub(1))
                .copied()
        };
        let cpu = fs::read_to_string("/proc/cpuinfo").ok().and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("model name\t: ").map(str::to_owned))
        });
        let memory = fs::read_to_string("/proc/meminfo").ok().and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("MemTotal:").map(|v| v.trim().to_owned()))
        });
        let report = serde_json::json!({
            "format_version": 2, "workload": self.name,
            "source_sha": String::from_utf8(output("git", &["rev-parse", "HEAD"])).unwrap().trim(),
            "tracked_patch_sha256": digest(&output("git", &["diff", "HEAD", "--binary"])),
            "untracked_files_present": !output("git", &["ls-files", "--others", "--exclude-standard"]).is_empty(),
            "cli_binary_sha256": digest(&fs::read(env!("CARGO_BIN_EXE_telltale")).unwrap()),
            "fixture_fingerprint_sha256": digest(&fixture), "fixture_fingerprint_scope": fixture_scope,
            "fixture_fingerprint_encoding": "ordered u64 little-endian length then bytes",
            "toolchain": String::from_utf8(output("rustc", &["-Vv"])).unwrap(),
            "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
            "features": "root CLI default features; opencode-sqlite dependencies enabled",
            "host": { "os": std::env::consts::OS, "arch": std::env::consts::ARCH, "kernel": String::from_utf8(output("uname", &["-r"])).unwrap().trim(), "cpu": cpu, "memory": memory },
            "options": options, "samples": self.samples,
            "latency_ms": { "p50": percentile(50), "p95": percentile(95), "max": latencies.last() },
            "rss_scope": "Linux scan exit peak uses wait4 ru_maxrss (KiB); watch exit peak unavailable. Watch VmHWM and sampled VmRSS maxima are cumulative over process lifetime through each sample, not per-cycle peaks. VmHWM is observed while alive, a lower bound if exit precedes final read. VmRSS is sampled, not a peak guarantee. settled_current_rss_kib is one live VmRSS read after settling, not a cumulative maximum; settled_cumulative_hwm_kib is the live process lifetime VmHWM at that read. New watch cases observe at settled/stage boundaries, not at high frequency, and do not measure an exact exit peak. Exited rejection-stage memory is cleared rather than attributed from another process or an earlier live sample. null means unavailable.",
            "retention": retention,
        });
        fs::create_dir_all(&directory).unwrap();
        fs::write(
            Path::new(&directory).join(format!("{}.json", self.name)),
            serde_json::to_vec_pretty(&report).unwrap(),
        )
        .unwrap();
    }
}
