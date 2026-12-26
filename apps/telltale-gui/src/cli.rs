//! Runs the installed `telltale` executable. Arguments are passed as a list,
//! never through a shell, and output is bounded.

use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::Deserialize;

/// Most output one command may produce before it is stopped.
const MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;
const POLL: Duration = Duration::from_millis(30);

/// The executable's name on this platform.
pub const PROGRAM: &str = if cfg!(windows) {
    "telltale.exe"
} else {
    "telltale"
};

#[derive(Clone, Debug)]
pub struct Cli {
    program: PathBuf,
    /// Stops whatever this and its clones run.
    stop: Cancel,
}

/// A finished command.
#[derive(Clone, Debug, Default)]
pub struct Output {
    pub stdout: String,
    pub stderr: String,
    /// `None` when a signal or [`Cancel`] stopped it.
    pub code: Option<i32>,
}

impl Output {
    pub fn success(&self) -> bool {
        self.code == Some(0)
    }

    /// Standard output, or why the command failed in one short line.
    pub fn text(self) -> Result<String, String> {
        if self.success() {
            Ok(self.stdout)
        } else {
            Err(self.reason())
        }
    }

    pub fn json<T: serde::de::DeserializeOwned>(self) -> Result<T, String> {
        let text = self.text()?;
        serde_json::from_str(&text)
            .map_err(|_| "telltale answered in a form this app cannot read".to_owned())
    }

    fn reason(&self) -> String {
        let line = self
            .stderr
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .map(|line| line.strip_prefix("error: ").unwrap_or(line));
        match (line, self.code) {
            (Some(line), _) => line.to_owned(),
            (None, Some(code)) => format!("telltale stopped with status {code}"),
            (None, None) => "telltale was stopped".to_owned(),
        }
    }
}

/// Stops a running command from another thread.
#[derive(Clone, Debug, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

impl Cli {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            stop: Cancel::default(),
        }
    }

    /// The same executable, whose commands also end with `stop`.
    pub fn stopped_by(self, stop: Cancel) -> Self {
        Self { stop, ..self }
    }

    /// The chosen executable, else the one beside this app, else the first on
    /// `PATH`. Only absolute directories are searched.
    pub fn locate(chosen: Option<&Path>) -> Option<Self> {
        if let Some(chosen) = chosen {
            return (chosen.is_absolute() && is_program(chosen)).then(|| Self::new(chosen));
        }
        let beside = std::env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(Path::to_path_buf));
        let search = std::env::var_os("PATH").unwrap_or_default();
        beside
            .into_iter()
            .chain(std::env::split_paths(&search))
            .filter(|directory| directory.is_absolute())
            .map(|directory| directory.join(PROGRAM))
            .find(|path| is_program(path))
            .map(Self::new)
    }

    pub fn program(&self) -> &Path {
        &self.program
    }

    pub fn command(&self, args: impl IntoIterator<Item = impl AsRef<OsStr>>) -> Command {
        let mut command = Command::new(&self.program);
        command
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        hide_console(&mut command);
        command
    }

    /// Runs a command to its end. Blocking: call it from a job.
    pub fn run(
        &self,
        args: impl IntoIterator<Item = impl Into<OsString>>,
        cancel: &Cancel,
    ) -> io::Result<Output> {
        let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
        self.finish(self.command(&args), cancel, None)
    }

    /// Runs `command`, made by [`Self::command`], to its end, for at most
    /// `limit`.
    pub fn finish(
        &self,
        mut command: Command,
        cancel: &Cancel,
        limit: Option<Duration>,
    ) -> io::Result<Output> {
        let started = Instant::now();
        let mut child = start(&mut command)
            .map_err(|error| io::Error::other(format!("telltale did not start: {error}")))?;
        let overflow = Cancel::default();
        let stdout = drain(child.stdout.take(), overflow.clone());
        let stderr = drain(child.stderr.take(), overflow.clone());
        let code = loop {
            if let Some(status) = child.try_wait()? {
                break status.code();
            }
            let late = limit.is_some_and(|limit| started.elapsed() > limit);
            let stopped = cancel.is_cancelled() || self.stop.is_cancelled();
            if stopped || late || overflow.is_cancelled() {
                stop(&mut child);
                child.wait()?;
                if late && !stopped {
                    return Err(io::Error::other("telltale did not answer"));
                }
                // Windows gives a stopped process an exit code like any other.
                break None;
            }
            std::thread::sleep(POLL);
        };
        let output = Output {
            stdout: stdout.join().unwrap_or_default(),
            stderr: stderr.join().unwrap_or_default(),
            code,
        };
        if overflow.is_cancelled() {
            return Err(io::Error::other("telltale printed too much output"));
        }
        Ok(output)
    }
}

fn is_program(path: &Path) -> bool {
    let Ok(metadata) = path.metadata() else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    metadata.is_file()
}

fn drain(
    pipe: Option<impl Read + Send + 'static>,
    overflow: Cancel,
) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(pipe) = pipe {
            let _ = pipe.take(MAX_OUTPUT_BYTES + 1).read_to_end(&mut bytes);
        }
        if bytes.len() as u64 > MAX_OUTPUT_BYTES {
            overflow.cancel();
        }
        String::from_utf8_lossy(&bytes).into_owned()
    })
}

/// Asks the process to end, and ends it when it does not within two seconds.
/// `telltale` handles the signal at a safe point.
pub fn stop(child: &mut Child) {
    #[cfg(unix)]
    {
        let mut kill = Command::new("/bin/kill");
        kill.args(["-TERM", &child.id().to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let asked = start(&mut kill)
            .and_then(|mut kill| kill.wait())
            .is_ok_and(|status| status.success());
        if asked && ends_soon(child) {
            return;
        }
    }
    let _ = child.kill();
}

/// Starts `command`; every child is started here, one at a time. macOS cannot
/// create a pipe that is private from the first moment, so a child started just
/// then would inherit it, and the pipe's reader would wait for that child too.
pub fn start(command: &mut Command) -> io::Result<Child> {
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    command.spawn()
}

/// Waits up to two seconds for `child` to end by itself.
pub fn ends_soon(child: &mut Child) -> bool {
    for _ in 0..66 {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return true;
        }
        std::thread::sleep(POLL);
    }
    false
}

/// `text` as one word of a POSIX shell or PowerShell.
pub fn quote(text: &str, powershell: bool) -> String {
    let plain = |c: char| {
        c.is_ascii_alphanumeric()
            || "-_./:=+".contains(c)
            || (powershell && c == '\\')
            || (!powershell && "@%,".contains(c))
    };
    // zsh replaces `=name` with the path of that program.
    if !text.is_empty() && !text.starts_with('=') && text.chars().all(plain) {
        text.to_owned()
    } else if powershell {
        // PowerShell also ends a string at the curly single quotes.
        let doubled: String = text
            .chars()
            .flat_map(|c| {
                let twice = matches!(c, '\'' | '‘' | '’' | '‚' | '‛');
                std::iter::repeat_n(c, if twice { 2 } else { 1 })
            })
            .collect();
        format!("'{doubled}'")
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

#[cfg(windows)]
fn hide_console(command: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    command.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_console(_: &mut Command) {}

/// `telltale commands`: every command and flag the installed version has.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct Catalog {
    pub commands: Vec<CommandSpec>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Effect {
    Read,
    Write,
    /// Irreversibly drops stored state.
    Discard,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    Once,
    LongRunning,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct CommandSpec {
    pub path: Vec<String>,
    pub about: String,
    pub effect: Effect,
    pub run: RunMode,
    /// Needs a person at a terminal; the app shows the command instead.
    #[serde(default)]
    pub terminal_only: bool,
    #[serde(default)]
    pub args: Vec<ArgSpec>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ArgKind {
    Flag,
    Value,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ValueHint {
    File,
    Directory,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct ArgSpec {
    pub id: String,
    pub long: Option<String>,
    pub kind: ArgKind,
    #[serde(default)]
    pub positional: bool,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub repeatable: bool,
    pub value_name: Option<String>,
    pub value_hint: Option<ValueHint>,
    pub default: Option<String>,
    #[serde(default)]
    pub choices: Vec<String>,
    #[serde(default)]
    pub sensitive: bool,
    #[serde(default)]
    pub help: String,
    /// Ids of arguments that cannot be given together with this one.
    #[serde(default)]
    pub conflicts_with: Vec<String>,
}

impl Catalog {
    pub fn has(&self, path: &[&str]) -> bool {
        self.commands.iter().any(|command| command.path == path)
    }

    /// Whether the command at `path` accepts `--long`.
    pub fn accepts(&self, path: &[&str], long: &str) -> bool {
        self.commands
            .iter()
            .filter(|command| command.path == path)
            .flat_map(|command| &command.args)
            .any(|arg| arg.long.as_deref() == Some(long))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_is_one_line_without_the_prefix() {
        let output = Output {
            stderr: "\nerror: invalid policy\n  more detail\n".into(),
            code: Some(1),
            ..Output::default()
        };
        assert_eq!(output.text().unwrap_err(), "invalid policy");
    }

    #[cfg(unix)]
    #[test]
    fn arguments_are_never_read_by_a_shell() {
        let output = Cli::new("/bin/echo")
            .run(["$(id)", "a b; c"], &Cancel::default())
            .unwrap();
        assert_eq!(output.stdout, "$(id) a b; c\n");
    }

    /// A child that inherits another's pipe holds that command up for as long
    /// as it runs itself.
    #[cfg(unix)]
    #[test]
    fn commands_started_at_once_do_not_wait_for_each_other() {
        let stop = Cancel::default();
        let slow = Cli::new("/bin/sleep").stopped_by(stop.clone());
        let longest = std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    for _ in 0..12 {
                        scope.spawn(|| slow.run(["30"], &Cancel::default()));
                    }
                });
            }
            let quick = (0..8).map(|_| {
                scope.spawn(|| {
                    let echo = Cli::new("/bin/echo");
                    let took = (0..12).map(|_| {
                        let started = Instant::now();
                        let limit = Some(Duration::from_secs(5));
                        echo.finish(echo.command(["a"]), &Cancel::default(), limit)
                            .unwrap();
                        started.elapsed()
                    });
                    took.max().unwrap()
                })
            });
            let quick: Vec<_> = quick.collect();
            // Ends what is held up, so that a failure is told and not waited for.
            scope.spawn(|| {
                let started = Instant::now();
                while !stop.is_cancelled() && started.elapsed() < Duration::from_secs(10) {
                    std::thread::sleep(POLL);
                }
                stop.cancel();
            });
            let took = quick.into_iter().map(|thread| thread.join());
            let longest = took.map(|took| took.unwrap_or(Duration::MAX)).max();
            stop.cancel();
            longest.unwrap()
        });
        assert!(longest < Duration::from_secs(8), "{longest:?}");
    }

    #[test]
    fn a_cancelled_command_ends() {
        let (program, args): (_, &[&str]) = if cfg!(windows) {
            (r"C:\Windows\System32\ping.exe", &["-n", "30", "127.0.0.1"])
        } else {
            ("/bin/sleep", &["30"])
        };
        let cancel = Cancel::default();
        cancel.cancel();
        let started = std::time::Instant::now();
        let output = Cli::new(program).run(args, &cancel).unwrap();
        assert!(output.code.is_none() && started.elapsed().as_secs() < 5);
    }

    #[test]
    fn a_program_that_is_gone_is_named_in_the_error() {
        let result = Cli::new("/no/such/telltale").run(["x"], &Cancel::default());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .starts_with("telltale did not start")
        );
    }

    #[test]
    fn a_chosen_program_that_is_missing_is_not_replaced_by_another() {
        assert!(Cli::locate(Some("/no/such/telltale".as_ref())).is_none());
    }
}
