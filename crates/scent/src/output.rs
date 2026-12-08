//! How results and errors leave the process.
//!
//! Agent mode prints exactly one compact JSON line on stdout, success or
//! failure, so an agent parses one stream:
//!
//! ```json
//! {"ok":true,"command":"run","data":{...},"meta":{...}}
//! {"ok":false,"command":"k8s","error":{"code":"permission","message":"...","fix":"..."}}
//! ```

use std::fmt;
use std::io::Write;

use serde::Serialize;
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    /// A flag, target or file is wrong.
    Invalid,
    /// The capture needs rights the process does not have.
    Permission,
    /// The pod, workload, process or file does not exist.
    NotFound,
    /// The Kubernetes API refused or failed.
    Kubernetes,
    /// The platform or build cannot do this.
    Unsupported,
    /// A change needs explicit consent (--yes).
    ConfirmationRequired,
    Internal,
}

impl Code {
    pub fn exit(self) -> i32 {
        match self {
            Code::Internal => 1,
            Code::Permission => 2,
            Code::Invalid | Code::ConfirmationRequired => 3,
            Code::NotFound => 4,
            Code::Kubernetes => 5,
            Code::Unsupported => 6,
        }
    }
}

/// An error that says what happened and how to fix it.
#[derive(Debug, Serialize)]
pub struct Failure {
    pub code: Code,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

impl Failure {
    pub fn new(code: Code, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            fix: None,
        }
    }

    pub fn fix(mut self, fix: impl Into<String>) -> Self {
        self.fix = Some(fix.into());
        self
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Failure {}

impl From<scent_capture::Error> for Failure {
    fn from(error: scent_capture::Error) -> Self {
        let code = match &error {
            scent_capture::Error::Permission { .. } => Code::Permission,
            scent_capture::Error::Unsupported(_) => Code::Unsupported,
            scent_capture::Error::NoInterface { .. } => Code::Invalid,
            scent_capture::Error::Io { .. } => Code::Internal,
        };
        let fix = error.fix().map(str::to_owned);
        Failure {
            code,
            message: error.to_string(),
            fix,
        }
    }
}

impl From<scent_k8s::Error> for Failure {
    fn from(error: scent_k8s::Error) -> Self {
        let code = match error.kind {
            scent_k8s::Kind::NotFound => Code::NotFound,
            scent_k8s::Kind::Invalid => Code::Invalid,
            scent_k8s::Kind::Forbidden => Code::Permission,
            scent_k8s::Kind::Api | scent_k8s::Kind::Probe => Code::Kubernetes,
        };
        Failure {
            code,
            message: error.message,
            fix: error.fix,
        }
    }
}

static COMMAND: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

/// The command every envelope names; `main` sets it once, from the parsed
/// arguments, so no command repeats its own name.
pub fn set_command(name: &'static str) {
    let _ = COMMAND.set(name);
}

fn command() -> &'static str {
    COMMAND.get().copied().unwrap_or("scent")
}

pub fn print_envelope(data: Value, meta: Value) {
    let mut envelope = serde_json::json!({ "ok": true, "command": command(), "data": data });
    if !meta.is_null() {
        envelope["meta"] = meta;
    }
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{envelope}");
}

pub fn print_failure(agent: bool, failure: &Failure) {
    if agent {
        let envelope = serde_json::json!({ "ok": false, "command": command(), "error": failure });
        let _ = writeln!(std::io::stdout().lock(), "{envelope}");
    } else {
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "scent: {}", failure.message);
        if let Some(fix) = &failure.fix {
            let _ = writeln!(err, "fix: {fix}");
        }
    }
}

pub fn write_text(path: Option<&std::path::Path>, text: &str) -> Result<(), Failure> {
    match path {
        Some(path) => std::fs::write(path, text).map_err(|e| {
            Failure::new(
                Code::Invalid,
                format!("cannot write {}: {e}", path.display()),
            )
            .fix("Choose a writable path for --output.")
        }),
        None => {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(text.as_bytes());
            let _ = out.flush();
            Ok(())
        }
    }
}
