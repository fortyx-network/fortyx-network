pub mod codeutil;
pub mod compiler;
pub mod error;
pub mod json;
pub mod lexer;
pub mod sha3;
pub mod verify;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("");
    match cmd {
        "compile" => {
            let path = require_arg(&args, 2, "compile <source.forte>");
            let source = read_file(&path);
            match compile_source(&source) {
                Ok(program) => {
                    println!("{}", program.canonical_string());
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{err}");
                    ExitCode::FAILURE
                }
            }
        }
        "verify" => {
            let path = require_arg(&args, 2, "verify <program.json>");
            let text = read_file(&path);
            let program = match json::parse(&text) {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("malformed or unsafe bytecode: {err}");
                    return ExitCode::FAILURE;
                }
            };
            match verify::verify_program(&program) {
                Ok(()) => {
                    println!("{{\"ok\":true}}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{err}");
                    ExitCode::FAILURE
                }
            }
        }
        "tokens" => {
            let path = require_arg(&args, 2, "tokens <source.forte>");
            let source = read_file(&path);
            match lexer::tokenize(&source) {
                Ok(toks) => {
                    let items: Vec<json::Value> = toks
                        .iter()
                        .map(|t| {
                            json::Value::Array(vec![
                                json::Value::Str(t.text.clone()),
                                json::Value::Int(t.start as i128),
                            ])
                        })
                        .collect();
                    println!(
                        "{}",
                        json::Value::Array(items).canonical_string()
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("{err}");
                    ExitCode::FAILURE
                }
            }
        }
        "digest" => {
            let path = require_arg(&args, 2, "digest <program.json>");
            let text = read_file(&path);
            let program = json::parse(&text).expect("parse program json");
            println!("{}", json::program_digest(&program));
            ExitCode::SUCCESS
        }
        "driver" => {
            // Batch protocol identical to forte-corpus/runner/py_driver.py:
            // --ops ops.json --out results.json
            let mut ops_path = None;
            let mut out_path = None;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--ops" => {
                        ops_path = args.get(i + 1).cloned();
                        i += 2;
                    }
                    "--out" => {
                        out_path = args.get(i + 1).cloned();
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            let ops_path = ops_path.expect("--ops required");
            let out_path = out_path.expect("--out required");
            let text = read_file(&ops_path);
            let ops = json::parse(&text).expect("parse ops json");
            let results = run_driver(&ops);
            let out = json::Value::obj(vec![
                ("variant".to_string(), json::Value::Str("Rust-P2".to_string())),
                ("results".to_string(), json::Value::Array(results)),
            ]);
            std::fs::write(&out_path, out.canonical_string()).expect("write results");
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!(
                "usage: forte-compiler <compile|verify|tokens|digest|driver> ..."
            );
            ExitCode::from(2)
        }
    }
}

fn require_arg(args: &[String], index: usize, usage: &str) -> String {
    match args.get(index) {
        Some(v) => v.clone(),
        None => {
            eprintln!("usage: forte-compiler {usage}");
            std::process::exit(2);
        }
    }
}

fn read_file(path: &str) -> String {
    match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(err) => {
            eprintln!("cannot read {path}: {err}");
            std::process::exit(2);
        }
    }
}

pub fn compile_source(source: &str) -> Result<json::Value, error::CompileError> {
    compiler::Compiler::new(source)?.compile()
}

fn run_driver(ops: &json::Value) -> Vec<json::Value> {
    let empty = Vec::new();
    let list = ops.get("ops").and_then(|v| v.as_array()).unwrap_or(&empty);
    let mut results = Vec::new();
    for op in list {
        let id = op.get("id").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let kind = op.get("op").and_then(|v| v.as_str()).unwrap_or("");
        let mut result = json::Value::obj(vec![("id".to_string(), json::Value::Str(id))]);
        match kind {
            "compile" => {
                let source = op.get("source").and_then(|v| v.as_str()).unwrap_or("");
                match compile_source(source) {
                    Ok(program) => {
                        let hash = program
                            .get("code_hash")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        if let json::Value::Object(pairs) = &mut result {
                            pairs.push((
                                "status".to_string(),
                                json::Value::Str("accept".to_string()),
                            ));
                            pairs.push(("program".to_string(), program));
                            pairs.push(("code_hash".to_string(), json::Value::Str(hash)));
                        }
                    }
                    Err(err) => {
                        if let json::Value::Object(pairs) = &mut result {
                            pairs.push((
                                "status".to_string(),
                                json::Value::Str("reject".to_string()),
                            ));
                            pairs.push((
                                "error_type".to_string(),
                                json::Value::Str("CompileError".to_string()),
                            ));
                            pairs.push((
                                "error".to_string(),
                                json::Value::Str(err.message.clone()),
                            ));
                        }
                    }
                }
            }
            "verify" => {
                let program = op.get("program").cloned().unwrap_or(json::Value::Null);
                match verify::verify_program(&program) {
                    Ok(()) => {
                        if let json::Value::Object(pairs) = &mut result {
                            pairs.push((
                                "status".to_string(),
                                json::Value::Str("accept".to_string()),
                            ));
                        }
                    }
                    Err(err) => {
                        if let json::Value::Object(pairs) = &mut result {
                            pairs.push((
                                "status".to_string(),
                                json::Value::Str("reject".to_string()),
                            ));
                            pairs.push((
                                "error_type".to_string(),
                                json::Value::Str("CompileError".to_string()),
                            ));
                            pairs.push((
                                "error".to_string(),
                                json::Value::Str(err.message.clone()),
                            ));
                        }
                    }
                }
            }
            _ => {
                if let json::Value::Object(pairs) = &mut result {
                    pairs.push((
                        "status".to_string(),
                        json::Value::Str("reject".to_string()),
                    ));
                    pairs.push((
                        "error".to_string(),
                        json::Value::Str(format!("unsupported op {kind}")),
                    ));
                }
            }
        }
        results.push(result);
    }
    results
}
