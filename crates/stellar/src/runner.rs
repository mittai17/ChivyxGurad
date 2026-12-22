//! Process execution abstraction enabling deterministic offline testing.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::error::StellarError;

const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(90);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Specification for invoking the `stellar` CLI binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    /// Executable program name or path (defaults to `"stellar"`).
    pub program: String,
    /// Ordered CLI arguments passed directly without shell expansion.
    pub args: Vec<String>,
    /// Optional UTF-8 stdin payload (e.g. transaction XDR for `stellar tx simulate`).
    pub stdin: Option<String>,
}

impl CommandSpec {
    /// Creates a [`CommandSpec`] with the given program and argument list.
    pub fn new(program: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            program: program.into(),
            args,
            stdin: None,
        }
    }

    /// Attaches a UTF-8 stdin payload to this command specification.
    #[must_use]
    pub fn with_stdin(mut self, stdin: impl Into<String>) -> Self {
        self.stdin = Some(stdin.into());
        self
    }
}

/// Captured stdout, stderr, and exit status from running a [`CommandSpec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Process exit status (`None` when terminated by a signal).
    pub status_code: Option<i32>,
    /// Captured UTF-8 stdout.
    pub stdout: String,
    /// Captured UTF-8 stderr.
    pub stderr: String,
}

/// Abstraction over external CLI execution so tests can inject deterministic mocks.
pub trait CommandRunner: Send + Sync + core::fmt::Debug {
    /// Executes `spec` and returns its captured output.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError`] on spawn failure, I/O error, or timeout.
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, StellarError>;
}

/// Production [`CommandRunner`] executing commands via [`std::process::Command`].
#[derive(Debug, Clone, Copy)]
pub struct ProcessCommandRunner {
    timeout: Option<Duration>,
}

impl Default for ProcessCommandRunner {
    fn default() -> Self {
        Self {
            timeout: Some(DEFAULT_COMMAND_TIMEOUT),
        }
    }
}

impl ProcessCommandRunner {
    /// Creates a [`ProcessCommandRunner`] with the default 90-second wall-clock timeout.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`ProcessCommandRunner`] enforcing an explicit wall-clock `timeout`.
    pub fn with_timeout(timeout: Duration) -> Self {
        Self {
            timeout: Some(timeout),
        }
    }

    /// Creates a [`ProcessCommandRunner`] with no wall-clock timeout.
    pub fn without_timeout() -> Self {
        Self { timeout: None }
    }
}

impl CommandRunner for ProcessCommandRunner {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, StellarError> {
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if spec.stdin.is_some() {
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }

        let child = cmd.spawn().map_err(|source| StellarError::ProcessIo {
            program: spec.program.clone(),
            source,
        })?;

        let command_label = spec
            .args
            .first()
            .cloned()
            .unwrap_or_else(|| spec.program.clone());

        collect_child_output(
            child,
            spec.stdin.as_deref(),
            self.timeout,
            &command_label,
            &spec.program,
        )
    }
}

fn collect_child_output(
    mut child: std::process::Child,
    stdin_payload: Option<&str>,
    timeout: Option<Duration>,
    command_label: &str,
    program: &str,
) -> Result<CommandOutput, StellarError> {
    let child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let (wait_result, stdout_res, stderr_res, stdin_res) = std::thread::scope(|scope| {
        let stdin_handle = scope.spawn(move || -> std::io::Result<()> {
            if let (Some(mut writer), Some(data)) = (child_stdin, stdin_payload) {
                writer.write_all(data.as_bytes())?;
                writer.flush()?;
            }
            Ok(())
        });

        let stdout_handle = scope.spawn(move || read_pipe(child_stdout));
        let stderr_handle = scope.spawn(move || read_pipe(child_stderr));

        let status_res = wait_with_timeout(&mut child, timeout);

        let stdout_out = stdout_handle
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("stdout reader thread panicked")));
        let stderr_out = stderr_handle
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("stderr reader thread panicked")));
        let stdin_out = stdin_handle
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("stdin writer thread panicked")));

        (status_res, stdout_out, stderr_out, stdin_out)
    });

    let status = match wait_result {
        Ok(Some(status)) => status,
        Ok(None) => {
            return Err(StellarError::CommandTimeout {
                command: command_label.to_owned(),
                timeout_secs: timeout.map_or(0, |d| d.as_secs()),
            });
        }
        Err(source) => {
            return Err(StellarError::ProcessIo {
                program: program.to_owned(),
                source,
            });
        }
    };

    if let Err(source) = stdin_res
        && source.kind() != std::io::ErrorKind::BrokenPipe
    {
        return Err(StellarError::ProcessIo {
            program: program.to_owned(),
            source,
        });
    }

    let stdout_bytes = stdout_res.map_err(|source| StellarError::ProcessIo {
        program: program.to_owned(),
        source,
    })?;
    let stderr_bytes = stderr_res.map_err(|source| StellarError::ProcessIo {
        program: program.to_owned(),
        source,
    })?;

    let stdout = String::from_utf8(stdout_bytes).map_err(|err| StellarError::UnexpectedOutput {
        context: format!("{command_label} stdout"),
        details: format!("non-UTF-8 output: {err}"),
    })?;
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();

    Ok(CommandOutput {
        status_code: status.code(),
        stdout,
        stderr,
    })
}

fn read_pipe<R: Read>(pipe: Option<R>) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    if let Some(mut reader) = pipe {
        reader.read_to_end(&mut buf)?;
    }
    Ok(buf)
}

fn wait_with_timeout(
    child: &mut std::process::Child,
    timeout: Option<Duration>,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if let Some(limit) = timeout
            && start.elapsed() >= limit
        {
            let _ = child.kill();
            let _ = child.wait();
            return Ok(None);
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}
