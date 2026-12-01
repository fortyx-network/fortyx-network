//! FORTE compilation bridge (Phase 3).
//!
//! FORTE's compiler exists only as Python in the tree
//! (`fortress/forte_contract.py::compile_contract`); the Rust core
//! carries the *verifier* (`fortress_core::forte::verify_program`),
//! which is what consensus runs. Compilation therefore shells out to
//! the tree's own compiler through `tools/forte_bridge.py` — the real
//! compiler, not a port or a re-implementation — and every compiled
//! program is then re-checked with the Rust verifier, so a program the
//! chain would reject can never be marked compiled here.
//!
//! Configuration (environment):
//! - `FAP_FORTE_TREE` — directory containing the `fortress` package
//!   (default: `<crate>/../app-current-20261120`).
//! - `FAP_FORTE_PYTHON` — Python interpreter with the tree's
//!   dependencies importable (default: the tree's sibling integration
//!   venv when present, else `python3`).
//! - `FAP_FORTE_BRIDGE` — bridge script path (default:
//!   `<crate>/tools/forte_bridge.py`).
//!
//! Compilation is fail-closed: a missing compiler, a timeout, or
//! malformed bridge output is an error, never a silent pass. The
//! bridge is a pure function (source in, program/error out); it holds
//! no chain state and no credentials.

use crate::error::FapResult;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// One structured compiler error, fed back to the LLM repair loop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompileFailure {
    pub error_type: String,
    pub message: String,
}

impl std::fmt::Display for CompileFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.error_type, self.message)
    }
}

pub struct ForteCompiler {
    python: String,
    tree: PathBuf,
    bridge: PathBuf,
    timeout: Duration,
}

#[derive(Deserialize)]
struct BridgeReply {
    ok: bool,
    program: Option<serde_json::Value>,
    error_type: Option<String>,
    error: Option<String>,
}

impl ForteCompiler {
    pub fn from_env() -> FapResult<Self> {
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let tree = std::env::var("FAP_FORTE_TREE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| manifest.join("../app-current-20261120"));
        let bridge = std::env::var("FAP_FORTE_BRIDGE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| manifest.join("tools/forte_bridge.py"));
        let python = std::env::var("FAP_FORTE_PYTHON").unwrap_or_else(|_| {
            // The tree's integration venv (used by the tree's own test
            // harnesses) carries the `cryptography` dependency the
            // fortress package needs; system python3 may not.
            let venv = manifest.join("../work/.venv-integration/bin/python");
            if venv.exists() {
                venv.to_string_lossy().to_string()
            } else {
                "python3".to_string()
            }
        });
        Ok(Self { python, tree, bridge, timeout: Duration::from_secs(30) })
    }

    /// Compile FORTE source with the tree's real compiler. On success
    /// returns the program JSON (already re-verified with the Rust
    /// verifier); on failure returns the compiler's structured error.
    pub fn compile(&self, source: &str) -> Result<serde_json::Value, CompileFailure> {
        let request = serde_json::json!({"source": source}).to_string();
        let out = self.run_bridge(&request).map_err(|e| CompileFailure {
            error_type: "BridgeError".into(),
            message: e,
        })?;
        let reply: BridgeReply = serde_json::from_str(&out).map_err(|e| CompileFailure {
            error_type: "BridgeError".into(),
            message: format!("malformed bridge reply: {e}"),
        })?;
        if !reply.ok {
            return Err(CompileFailure {
                error_type: reply.error_type.unwrap_or_else(|| "CompileError".into()),
                message: reply.error.unwrap_or_else(|| "compilation failed".into()),
            });
        }
        let program = reply.program.ok_or_else(|| CompileFailure {
            error_type: "BridgeError".into(),
            message: "bridge reported success without a program".into(),
        })?;
        // Second gate: the chain's own Rust verifier must accept the
        // program (it re-checks the code hash and every static rule).
        let core = crate::convert::to_core(&program).map_err(|e| CompileFailure {
            error_type: "VerifyError".into(),
            message: e.to_string(),
        })?;
        fortress_core::forte::verify_program(&core).map_err(|e| CompileFailure {
            error_type: "VerifyError".into(),
            message: e.0,
        })?;
        Ok(program)
    }

    fn run_bridge(&self, request: &str) -> Result<String, String> {
        let mut child = Command::new(&self.python)
            // Never write .pyc caches into the (possibly resident,
            // read-only-by-policy) compiler tree.
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .arg(&self.bridge)
            .arg("--tree")
            .arg(&self.tree)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot start FORTE compiler bridge ({}): {e}", self.python))?;
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(request.as_bytes());
        }
        let deadline = Instant::now() + self.timeout;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => {
                    let out = child
                        .wait_with_output()
                        .map_err(|e| format!("bridge output read failed: {e}"))?;
                    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
                    if stdout.trim().is_empty() {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        return Err(format!(
                            "compiler bridge produced no output (stderr: {})",
                            stderr.chars().take(400).collect::<String>()
                        ));
                    }
                    return Ok(stdout);
                }
                Ok(None) => {
                    if Instant::now() > deadline {
                        let _ = child.kill();
                        return Err(format!(
                            "compiler bridge timed out after {}s",
                            self.timeout.as_secs()
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(format!("bridge wait failed: {e}")),
            }
        }
    }
}

/// The FORTE knowledge base used by the developer pipeline: the
/// curated contract-language spec shipped with FAP
/// (`phase3/FORTE_SPEC.md`, derived from the tree's compiler grammar
/// and examples), plus — when readable — the tree's own language
/// document. The compiler remains the ground truth: anything outside
/// the real grammar fails compilation regardless of what any document
/// (or the LLM) believes.
pub fn forte_knowledge_base() -> String {
    // The curated spec is embedded at compile time so the knowledge
    // base is available wherever the binary runs (the VPS harness
    // executes far from this source tree).
    let mut parts = vec![include_str!("../phase3/FORTE_SPEC.md").to_string()];
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Ok(doc) = std::fs::read_to_string(
        manifest.join("../app-current-20261120/docs/FORTE_LANGUAGE.md"),
    ) {
        parts.push(format!(
            "# Reference: tree docs/FORTE_LANGUAGE.md (v0.4 policy dialect — context only; the contract dialect above governs)\n{doc}"
        ));
    }
    parts.join("\n\n")
}

impl ForteCompiler {
    /// Async wrapper: the bridge is a blocking subprocess call.
    pub async fn compile_async(&self, source: &str) -> Result<serde_json::Value, CompileFailure> {
        // ForteCompiler is not Sync-friendly to move into a blocking
        // closure by reference; rebuild a lightweight handle from the
        // stored config (all plain data).
        let python = self.python.clone();
        let tree = self.tree.clone();
        let bridge = self.bridge.clone();
        let timeout = self.timeout;
        let source = source.to_string();
        tokio::task::spawn_blocking(move || {
            let c = ForteCompiler { python, tree, bridge, timeout };
            c.compile(&source)
        })
        .await
        .map_err(|e| CompileFailure {
            error_type: "BridgeError".into(),
            message: format!("compile task join failed: {e}"),
        })?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "contract Tiny { state n: u64 = 0; pub fn add(by: u64) -> u64 { set n = n + by; return n; } }";

    #[test]
    fn compiles_with_the_real_compiler() {
        let c = ForteCompiler::from_env().unwrap();
        let program = c.compile(GOOD).expect("real compiler must accept the fixture source");
        assert_eq!(program["name"], "Tiny");
        assert!(program["code_hash"].as_str().unwrap().len() == 64);
        assert!(program["functions"]["add"].is_object());
    }

    #[test]
    fn compiler_errors_are_structured() {
        let c = ForteCompiler::from_env().unwrap();
        let err = c.compile("contract Broken { state x: u64 = ; }").unwrap_err();
        assert_eq!(err.error_type, "CompileError");
        assert!(!err.message.is_empty());
        // Syntax that does not exist in FORTE must fail, not pass.
        let err2 = c.compile("contract Nope { state x: u64 = 0; pub fn f() { while (true) { set x = 1; } } }").unwrap_err();
        assert_eq!(err2.error_type, "CompileError");
    }
}
