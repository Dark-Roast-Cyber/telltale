//! Running `telltale watch` as a child process: readiness, output and cleanup.

use super::*;

#[cfg(target_os = "linux")]
pub(super) fn inotify_directories(fdinfo: &str) -> Vec<(u64, u64)> {
    fdinfo
        .lines()
        .filter_map(|line| {
            if !line.trim_start().starts_with("inotify wd:") {
                return None;
            }
            let mut wd = None;
            let mut ino = None;
            let mut sdev = None;
            for field in line.split_whitespace() {
                if let Some(value) = field.strip_prefix("wd:") {
                    wd = u32::from_str_radix(value, 16).ok();
                }
                if let Some(value) = field.strip_prefix("ino:") {
                    ino = u64::from_str_radix(value, 16).ok();
                }
                if let Some(value) = field.strip_prefix("sdev:") {
                    sdev = u64::from_str_radix(value, 16).ok();
                }
            }
            wd.zip(ino).zip(sdev).map(|((_, ino), sdev)| (ino, sdev))
        })
        .collect()
}

#[cfg(target_os = "linux")]
pub(super) fn inotify_directory_identity(directory: &Path) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;

    let metadata = fs::metadata(directory).expect("watched directory metadata");
    assert!(
        metadata.is_dir(),
        "watch readiness target must be a directory"
    );
    // fdinfo's sdev uses the kernel's dev_t layout, not libc's st_dev layout.
    let dev = metadata.dev();
    (
        metadata.ino(),
        ((libc::major(dev) as u64) << 20) | libc::minor(dev) as u64,
    )
}

#[cfg(target_os = "linux")]
pub(super) fn observed_inotify_directories(pid: u32) -> Result<Vec<(u64, u64)>, String> {
    let mut observed = Vec::new();
    for entry in fs::read_dir(format!("/proc/{pid}/fd")).map_err(|error| error.to_string())? {
        let entry = entry.map_err(|error| error.to_string())?;
        match fs::read_link(entry.path()) {
            Ok(target) if target.to_string_lossy().contains("inotify") => {
                let path = format!("/proc/{pid}/fdinfo/{}", entry.file_name().to_string_lossy());
                match fs::read_to_string(path) {
                    Ok(info) => observed.extend(inotify_directories(&info)),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.to_string()),
                }
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.to_string()),
        }
    }
    Ok(observed)
}

pub(super) fn fail_watch(child: &mut std::process::Child, reason: &str) -> ! {
    if child.try_wait().ok().flatten().is_none() {
        let _ = child.kill();
    }
    let _ = child.wait();
    let stdout = child.stdout.take().map(|mut pipe| {
        let mut bytes = Vec::new();
        pipe.read_to_end(&mut bytes).expect("read watch stdout");
        String::from_utf8_lossy(&bytes).into_owned()
    });
    let stderr = child.stderr.take().map(|mut pipe| {
        let mut bytes = Vec::new();
        pipe.read_to_end(&mut bytes).expect("read watch stderr");
        String::from_utf8_lossy(&bytes).into_owned()
    });
    panic!("{reason}; child stdout: {stdout:?}; child stderr: {stderr:?}");
}

#[cfg(target_os = "linux")]
pub(super) fn wait_for_watch_ready(child: &mut std::process::Child, directory: &Path) {
    let expected = inotify_directory_identity(directory);
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = child.try_wait().expect("poll watch readiness") {
            fail_watch(
                child,
                &format!(
                    "watch exited before directory registration: {status:?}; expected {expected:x?}"
                ),
            );
        }
        let observed = observed_inotify_directories(child.id()).unwrap_or_else(|error| {
            fail_watch(child, &format!("cannot inspect inotify watches: {error}"))
        });
        if observed.contains(&expected) {
            return;
        }
        if Instant::now() >= deadline {
            fail_watch(
                child,
                &format!(
                    "watch did not register target directory; expected {expected:x?}, observed {observed:x?}"
                ),
            );
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Watch prints "telltale watch: ready" on stderr once every watch is
/// registered. Outside Linux a test cannot see registration, and a write made
/// before it is never seen, so a fixed sleep fails whenever startup is slower
/// than the sleep. The thread keeps every stderr line for failure output.
pub(super) fn watch_ready_line(
    child: &mut std::process::Child,
) -> (
    std::sync::mpsc::Receiver<()>,
    thread::JoinHandle<Vec<String>>,
) {
    use std::io::BufRead;
    let stderr = std::io::BufReader::new(child.stderr.take().expect("watch stderr"));
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let lines = thread::spawn(move || {
        let mut lines = Vec::new();
        for line in stderr.lines().map_while(Result::ok) {
            if line.starts_with("telltale watch: ready") {
                let _ = ready_tx.send(());
            }
            lines.push(line);
        }
        lines
    });
    (ready_rx, lines)
}

#[cfg(target_os = "linux")]
#[test]
fn watch_readiness_matches_whole_inotify_record_and_device() {
    let info = "inotify wd:1 ino:abc sdev:fc00000 mask:2\n\
                inotify wd:2 ino:def sdev:fc00000 mask:2\n\
                inotify wd:3 ino:abc sdev:fb00000 mask:2\n\
                inotify wd:4 ino:bad sdev:invalid mask:2\n\
                inotify wd:5 ino:invalid sdev:fc00000 mask:2\n\
                inotify wd:6 ino:abc mask:2\n\
                inotify wd:7 sdev:fc00000 mask:2\n\
                inotify wd:invalid ino:abc sdev:fc00000 mask:2";
    let watched = inotify_directories(info);
    assert!(watched.contains(&(0xabc, 0xfc00000)));
    assert!(!watched.contains(&(0xdef, 0xfb00000)));
    assert!(!watched.contains(&(0xabc, 0xfd00000)));
    assert_eq!(watched.len(), 3);
    assert!(
        !inotify_directories("inotify wd:1 ino:abc sdev:fb00000").contains(&(0xabc, 0xfc00000))
    );
    assert!(
        !inotify_directories("inotify wd:1 ino:def sdev:fc00000").contains(&(0xabc, 0xfc00000))
    );
    assert!(inotify_directories("inotify wd:1 ino:abc\ninotify wd:2 sdev:fc00000").is_empty());
}

#[cfg(target_os = "linux")]
#[test]
fn watch_readiness_waits_for_nested_directory_registration() {
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;

    let temp = tempdir().expect("tempdir");
    let ancestor = temp.path().join("codex");
    let target = ancestor.join("sessions/2026/04");
    fs::create_dir_all(&target).expect("create nested fixture directory");
    let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC) };
    assert!(
        fd >= 0,
        "create inotify: {}",
        std::io::Error::last_os_error()
    );
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    let register = |directory: &Path| {
        let name =
            std::ffi::CString::new(directory.as_os_str().as_bytes()).expect("path without NUL");
        let wd = unsafe {
            libc::inotify_add_watch(
                std::os::fd::AsRawFd::as_raw_fd(&fd),
                name.as_ptr(),
                libc::IN_MODIFY,
            )
        };
        assert!(
            wd >= 0,
            "register directory: {}",
            std::io::Error::last_os_error()
        );
    };
    register(&ancestor);
    let expected = inotify_directory_identity(&target);
    let ancestor_only =
        observed_inotify_directories(std::process::id()).expect("inspect ancestor watch");
    assert!(!ancestor_only.is_empty());
    assert!(!ancestor_only.contains(&expected));
    register(&target);
    let with_target =
        observed_inotify_directories(std::process::id()).expect("inspect target watch");
    assert!(
        with_target.contains(&expected),
        "expected {expected:x?}, observed {with_target:x?}"
    );
}

#[cfg(target_os = "linux")]
pub(super) struct WatchChildGuard {
    child: Option<std::process::Child>,
}

#[cfg(target_os = "linux")]
impl WatchChildGuard {
    pub(super) fn new(child: std::process::Child) -> Self {
        Self { child: Some(child) }
    }

    pub(super) fn id(&self) -> u32 {
        self.child.as_ref().expect("watch child guard").id()
    }

    pub(super) fn child_mut(&mut self) -> &mut std::process::Child {
        self.child.as_mut().expect("watch child guard")
    }

    pub(super) fn disarm(mut self) -> std::process::Child {
        self.child.take().expect("watch child guard")
    }
}

#[cfg(target_os = "linux")]
impl Drop for WatchChildGuard {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut() {
            if child.try_wait().ok().flatten().is_none() {
                let _ = child.kill();
            }
            let _ = child.wait();
        }
    }
}

pub(super) struct WatchProcess {
    pub(super) child: std::process::Child,
    stdout: Option<thread::JoinHandle<Vec<Value>>>,
    stderr: Option<thread::JoinHandle<Vec<String>>>,
    pub(super) summaries: mpsc::Receiver<Value>,
    pub(super) ready: String,
    /// The stderr lines so far.
    pub(super) messages: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl WatchProcess {
    pub(super) fn spawn(command: Command) -> Self {
        Self::spawn_telling(command, |_| {})
    }

    /// Tells `on_message` each line on stderr, also before watch is ready.
    pub(super) fn spawn_telling(
        mut command: Command,
        mut on_message: impl FnMut(&str) + Send + 'static,
    ) -> Self {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn telltale watch");
        let stdout = BufReader::new(child.stdout.take().expect("watch stdout"));
        let (summary_tx, summaries) = mpsc::channel();
        let stdout = thread::spawn(move || {
            let mut summaries = Vec::new();
            for line in stdout.lines() {
                let line = line.expect("watch stdout line");
                let summary: Value = serde_json::from_str(&line).expect("summary json");
                let _ = summary_tx.send(summary.clone());
                summaries.push(summary);
            }
            summaries
        });
        let stderr = BufReader::new(child.stderr.take().expect("watch stderr"));
        let (ready_tx, ready_rx) = mpsc::channel();
        let messages = std::sync::Arc::<std::sync::Mutex<Vec<String>>>::default();
        let seen = std::sync::Arc::clone(&messages);
        let stderr = thread::spawn(move || {
            let mut lines = Vec::new();
            for line in stderr.lines() {
                let line = line.expect("watch stderr line");
                if line.starts_with("telltale watch: ready") {
                    let _ = ready_tx.send(line.clone());
                }
                seen.lock().unwrap().push(line.clone());
                on_message(&line);
                lines.push(line);
            }
            lines
        });
        let mut watch = Self {
            child,
            stdout: Some(stdout),
            stderr: Some(stderr),
            summaries,
            ready: String::new(),
            messages,
        };
        // An initial scan can read large sessions, on a busy machine.
        watch.ready = match ready_rx.recv_timeout(Duration::from_secs(300)) {
            Ok(line) => line,
            Err(_) => watch.fail("watch did not report readiness"),
        };
        watch
    }

    /// The reader threads own both pipes, so `fail_watch` would report no output.
    pub(super) fn fail(&mut self, reason: &str) -> ! {
        let _ = self.child.kill();
        let status = self.child.wait();
        let stdout = self.stdout.take().map(thread::JoinHandle::join);
        let stderr = self.stderr.take().map(thread::JoinHandle::join);
        panic!("{reason}; status: {status:?}; summaries: {stdout:?}; stderr: {stderr:?}");
    }

    pub(super) fn next_summary(&mut self, timeout: Duration) -> Value {
        match self.summaries.recv_timeout(timeout) {
            Ok(summary) => summary,
            Err(_) => self.fail("watch did not report a scan summary"),
        }
    }

    /// The first summary that is the wanted one. Others can come before it: a file can be
    /// seen half written, and a notification can come late.
    pub(super) fn next_summary_that(
        &mut self,
        timeout: Duration,
        is_wanted: impl Fn(&Value) -> bool,
    ) -> Value {
        let deadline = Instant::now() + timeout;
        loop {
            let summary = self.next_summary(deadline.saturating_duration_since(Instant::now()));
            if is_wanted(&summary) {
                return summary;
            }
        }
    }

    pub(super) fn wait_for_exit(mut self, timeout: Duration) -> Vec<Value> {
        let deadline = Instant::now() + timeout;
        while self.child.try_wait().expect("poll watch").is_none() {
            if Instant::now() > deadline {
                self.fail("watch did not exit in time");
            }
            thread::sleep(Duration::from_millis(50));
        }
        let status = self.child.wait().expect("watch status");
        let stderr = self.stderr.take().unwrap().join().expect("join stderr");
        assert!(status.success(), "stderr: {stderr:?}");
        self.stdout.take().unwrap().join().expect("join stdout")
    }

    pub(super) fn kill(mut self) -> Vec<Value> {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = self.stderr.take().unwrap().join();
        self.stdout.take().unwrap().join().expect("join stdout")
    }
}

impl Drop for WatchProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(stderr) = self.stderr.take() {
            let _ = stderr.join();
        }
        if let Some(stdout) = self.stdout.take() {
            let _ = stdout.join();
        }
    }
}

/// On every platform: an open input keeps watch running, closing it ends watch
/// cleanly, and without the flag a closed input changes nothing.
#[test]
fn watch_ends_with_its_input_only_when_asked() {
    use std::io::{BufRead, BufReader};
    let home = tempfile::tempdir().expect("home");
    fs::create_dir_all(home.path().join(".codex/sessions")).expect("store");
    let state = tempfile::tempdir().expect("state");
    let start = |flags: &[&str], input: Stdio| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_telltale"))
            .args(["watch", "--client", "codex", "--root"])
            .arg(home.path())
            .arg("--state-path")
            .arg(state.path().join("state.json"))
            .arg("--log-path")
            .arg(state.path().join("events.jsonl"))
            .args(flags)
            .stdin(input)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start watch");
        let mut lines = BufReader::new(child.stderr.take().expect("stderr")).lines();
        assert!(
            lines.any(|line| line
                .expect("stderr line")
                .starts_with("telltale watch: ready")),
            "watch ended before it was ready"
        );
        (child, lines)
    };

    let (mut child, _lines) = start(&["--exit-on-stdin-close"], Stdio::piped());
    std::thread::sleep(Duration::from_secs(1));
    assert!(child.try_wait().expect("poll").is_none(), "input is open");
    drop(child.stdin.take());
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            panic!("watch outlived its input");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert!(status.success(), "{status}");

    let (mut child, _lines) = start(&[], Stdio::null());
    std::thread::sleep(Duration::from_secs(1));
    let running = child.try_wait().expect("poll").is_none();
    let _ = child.kill();
    let _ = child.wait();
    assert!(running, "a closed input ended watch without the flag");
}
