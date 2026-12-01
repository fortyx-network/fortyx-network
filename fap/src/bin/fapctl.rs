//! `fapctl` — small operator CLI for a running `fap-agentd`.
//!
//! Usage:
//!   fapctl [--url http://127.0.0.1:8910] status
//!   fapctl agent create --owner <fort1...> [--kind wallet] [--label x]
//!   fapctl agent start|stop|emergency-stop <agent_id>
//!   fapctl task submit <agent_id> "<instruction>"
//!   fapctl task get <agent_id> <task_id>
//!   fapctl task approve|resume <agent_id> <task_id>
//!   fapctl chat <agent_id> "<message>"   (natural-language instruction;
//!                                         polls until the reply settles)
//!   fapctl coordinate <agent_id> "<instruction>"
//!   fapctl develop <agent_id> "<spec>" [--attempts N]   (Phase 3 pipeline)
//!   fapctl drafts <agent_id>
//!   fapctl deploy-draft <agent_id> <draft_id>           (creates the deploy
//!                                         task; approve it via task approve)
//!   fapctl verify-deployment <agent_id> <draft_id>
//!   fapctl wallet-analysis <agent_id> [--address <fort1...>]
//!   fapctl commerce offer --requester <id> --provider <id> --reward N
//!                         --deadline <unix> --title T --spec S --deliverable D
//!   fapctl commerce list | get <commerce_id>
//!   fapctl commerce accept|decline <agent_id> <commerce_id>
//!   fapctl commerce submit <agent_id> <commerce_id> "<artifact>"
//!   fapctl commerce accept-completion|reject-completion <agent_id> <commerce_id>
//!   fapctl commerce abort <agent_id> <commerce_id> ["<reason>"]
//!   fapctl commerce rate <agent_id> <commerce_id> <score 1-5> ["<comment>"]
//!   fapctl commerce sweep-expired
//!   fapctl trust <agent_id>
//!   fapctl inbox <agent_id>
//!   fapctl marketplace publish --agent <id> --title T --price N
//!                         --capabilities a,b --deliverable D [--description S]
//!                         [--listing <id> to update an existing listing]
//!   fapctl marketplace search [--q text] [--capability tag]
//!                         [--max-price N] [--min-trust F] [--kind k]
//!   fapctl marketplace order <listing_id> --requester <id> --spec S
//!                         --deadline <unix>
//!   fapctl marketplace unlist|remove <agent_id> <listing_id>
//!   fapctl marketplace mine <agent_id>
//!   fapctl llm-key register --owner <fort1...> [--provider openai]
//!                         (key read from env FAP_BYOK_API_KEY, never argv)
//!   fapctl llm-key remove --owner <fort1...> [--provider openai]
//!   fapctl llm-access <owner>
//!   fapctl llm-config <agent_id> [--mode inherit|byok|operator|local]
//!                         [--provider openai] [--model name]
//!   fapctl usage-report <agent_id>
//!   fapctl operator-policy [--set calls,tokens,cost_micros [--off]]
//!   fapctl capability <agent_id>
//!   fapctl audit <agent_id>
//!   fapctl mode read_only|testnet_write
//!   fapctl provider mock|openai|ollama
//!   fapctl emergency on|off

use std::process::ExitCode;

async fn req(
    client: &reqwest::Client,
    method: &str,
    url: &str,
    body: Option<serde_json::Value>,
) -> Result<serde_json::Value, String> {
    let mut b = match method {
        "POST" => client.post(url),
        _ => client.get(url),
    };
    if let Some(body) = body {
        b = b.json(&body);
    }
    let resp = b.send().await.map_err(|e| format!("request failed: {e}"))?;
    let status = resp.status();
    let v: serde_json::Value = resp.json().await.map_err(|e| format!("decode: {e}"))?;
    if !status.is_success() {
        return Err(format!("http {status}: {}", v["error"]));
    }
    Ok(v)
}

fn print(v: &serde_json::Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

/// Minimal percent-encoding for query parameter values.
fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut base = "http://127.0.0.1:8910".to_string();
    let mut rest: Vec<String> = vec![];
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--url" && i + 1 < args.len() {
            base = args[i + 1].clone();
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    let client = reqwest::Client::new();
    let run = async {
        match rest.first().map(|s| s.as_str()) {
            Some("status") => print(&req(&client, "GET", &format!("{base}/api/fap/status"), None).await?),
            Some("mode") => {
                let mode = rest.get(1).ok_or("mode value required")?;
                print(&req(&client, "POST", &format!("{base}/api/fap/mode"), Some(serde_json::json!({"mode": mode}))).await?)
            }
            Some("provider") => {
                let p = rest.get(1).ok_or("provider name required")?;
                print(&req(&client, "POST", &format!("{base}/api/fap/provider"), Some(serde_json::json!({"provider": p}))).await?)
            }
            Some("emergency") => {
                let on = rest.get(1).map(|s| s == "on").ok_or("on|off required")?;
                print(&req(&client, "POST", &format!("{base}/api/fap/emergency-stop"), Some(serde_json::json!({"on": on}))).await?)
            }
            Some("agent") => match rest.get(1).map(|s| s.as_str()) {
                Some("create") => {
                    let mut owner = "";
                    let mut kind = "generic";
                    let mut label = "";
                    let mut j = 2;
                    while j < rest.len() {
                        match rest[j].as_str() {
                            "--owner" => { owner = rest.get(j + 1).map(|s| s.as_str()).unwrap_or(""); j += 2; }
                            "--kind" => { kind = rest.get(j + 1).map(|s| s.as_str()).unwrap_or("generic"); j += 2; }
                            "--label" => { label = rest.get(j + 1).map(|s| s.as_str()).unwrap_or(""); j += 2; }
                            _ => { j += 1; }
                        }
                    }
                    if owner.is_empty() {
                        return Err("--owner required".to_string());
                    }
                    print(&req(&client, "POST", &format!("{base}/api/fap/agents"),
                        Some(serde_json::json!({"owner": owner, "kind": kind, "label": label}))).await?)
                }
                Some("start") | Some("stop") | Some("emergency-stop") => {
                    let action = rest[1].clone();
                    let id = rest.get(2).ok_or("agent id required")?;
                    print(&req(&client, "POST", &format!("{base}/api/fap/agents/{id}/{action}"), Some(serde_json::json!({}))).await?)
                }
                _ => return Err("agent create|start|stop|emergency-stop".into()),
            },
            Some("task") => match rest.get(1).map(|s| s.as_str()) {
                Some("submit") => {
                    let id = rest.get(2).ok_or("agent id required")?;
                    let instr = rest.get(3).ok_or("instruction required")?;
                    print(&req(&client, "POST", &format!("{base}/api/fap/agents/{id}/tasks"),
                        Some(serde_json::json!({"instruction": instr}))).await?)
                }
                Some("get") => {
                    let id = rest.get(2).ok_or("agent id required")?;
                    let tid = rest.get(3).ok_or("task id required")?;
                    print(&req(&client, "GET", &format!("{base}/api/fap/agents/{id}/tasks/{tid}"), None).await?)
                }
                Some("approve") | Some("resume") => {
                    let action = rest[1].clone();
                    let id = rest.get(2).ok_or("agent id required")?;
                    let tid = rest.get(3).ok_or("task id required")?;
                    print(&req(&client, "POST", &format!("{base}/api/fap/agents/{id}/tasks/{tid}/{action}"), Some(serde_json::json!({}))).await?)
                }
                _ => return Err("task submit|get|approve|resume".into()),
            },
            Some("chat") => {
                let id = rest.get(1).ok_or("agent id required")?;
                let msg = rest.get(2).ok_or("message required")?;
                let mut reply = req(&client, "POST", &format!("{base}/api/fap/agents/{id}/chat"),
                    Some(serde_json::json!({"message": msg}))).await?;
                // Poll until the reply settles (terminal / approval / paused).
                for _ in 0..120 {
                    if reply["pending"].as_bool() != Some(true) {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    let tid = reply["task_id"].as_str().unwrap_or_default().to_string();
                    reply = req(&client, "GET", &format!("{base}/api/fap/agents/{id}/chat/{tid}"), None).await?;
                }
                println!("{}", reply["text"].as_str().unwrap_or_default());
                print(&reply);
            }
            Some("coordinate") => {
                let id = rest.get(1).ok_or("coordinator agent id required")?;
                let instr = rest.get(2).ok_or("instruction required")?;
                print(&req(&client, "POST", &format!("{base}/api/fap/agents/{id}/coordinate"),
                    Some(serde_json::json!({"instruction": instr}))).await?)
            }
            Some("develop") => {
                let id = rest.get(1).ok_or("agent id required")?;
                let spec = rest.get(2).ok_or("specification required")?;
                let mut body = serde_json::json!({"spec": spec});
                if rest.get(3).map(|s| s.as_str()) == Some("--attempts") {
                    if let Some(n) = rest.get(4).and_then(|s| s.parse::<usize>().ok()) {
                        body["max_attempts"] = serde_json::json!(n);
                    }
                }
                print(&req(&client, "POST", &format!("{base}/api/fap/agents/{id}/develop"), Some(body)).await?)
            }
            Some("drafts") => {
                let id = rest.get(1).ok_or("agent id required")?;
                print(&req(&client, "GET", &format!("{base}/api/fap/agents/{id}/drafts"), None).await?)
            }
            Some("deploy-draft") => {
                let id = rest.get(1).ok_or("agent id required")?;
                let did = rest.get(2).ok_or("draft id required")?;
                print(&req(&client, "POST", &format!("{base}/api/fap/agents/{id}/drafts/{did}/deploy"), Some(serde_json::json!({}))).await?)
            }
            Some("verify-deployment") => {
                let id = rest.get(1).ok_or("agent id required")?;
                let did = rest.get(2).ok_or("draft id required")?;
                print(&req(&client, "GET", &format!("{base}/api/fap/agents/{id}/drafts/{did}/verify"), None).await?)
            }
            Some("wallet-analysis") => {
                let id = rest.get(1).ok_or("agent id required")?;
                let mut url = format!("{base}/api/fap/agents/{id}/wallet-analysis");
                if rest.get(2).map(|s| s.as_str()) == Some("--address") {
                    if let Some(a) = rest.get(3) {
                        url = format!("{url}?address={a}");
                    }
                }
                print(&req(&client, "GET", &url, None).await?)
            }
            Some("commerce") => match rest.get(1).map(|s| s.as_str()) {
                Some("offer") => {
                    let mut body = serde_json::json!({});
                    let mut j = 2;
                    while j < rest.len() {
                        let key = rest[j].trim_start_matches("--").to_string();
                        let val = rest.get(j + 1).cloned().unwrap_or_default();
                        if key == "reward" {
                            body["reward_fyx"] = serde_json::json!(val.parse::<i64>().map_err(|_| "reward must be an integer")?);
                        } else if key == "deadline" {
                            body["deadline_unix"] = serde_json::json!(val.parse::<u64>().map_err(|_| "deadline must be unix seconds")?);
                        } else {
                            body[key] = serde_json::json!(val);
                        }
                        j += 2;
                    }
                    print(&req(&client, "POST", &format!("{base}/api/fap/commerce/tasks"), Some(body)).await?)
                }
                Some("list") => print(&req(&client, "GET", &format!("{base}/api/fap/commerce/tasks"), None).await?),
                Some("get") => {
                    let id = rest.get(2).ok_or("commerce id required")?;
                    print(&req(&client, "GET", &format!("{base}/api/fap/commerce/tasks/{id}"), None).await?)
                }
                Some("accept") | Some("decline") | Some("accept-completion") => {
                    let action = rest[1].clone();
                    let agent = rest.get(2).ok_or("agent id required")?;
                    let id = rest.get(3).ok_or("commerce id required")?;
                    print(&req(&client, "POST", &format!("{base}/api/fap/commerce/tasks/{id}/{action}"),
                        Some(serde_json::json!({"agent": agent}))).await?)
                }
                Some("reject-completion") | Some("abort") => {
                    let action = rest[1].clone();
                    let agent = rest.get(2).ok_or("agent id required")?;
                    let id = rest.get(3).ok_or("commerce id required")?;
                    let reason = rest.get(4).cloned().unwrap_or_default();
                    print(&req(&client, "POST", &format!("{base}/api/fap/commerce/tasks/{id}/{action}"),
                        Some(serde_json::json!({"agent": agent, "reason": reason}))).await?)
                }
                Some("submit") => {
                    let agent = rest.get(2).ok_or("agent id required")?;
                    let id = rest.get(3).ok_or("commerce id required")?;
                    let artifact = rest.get(4).ok_or("artifact required")?;
                    print(&req(&client, "POST", &format!("{base}/api/fap/commerce/tasks/{id}/submit"),
                        Some(serde_json::json!({"agent": agent, "artifact": artifact, "evidence": {"kind": "data"}}))).await?)
                }
                Some("rate") => {
                    let agent = rest.get(2).ok_or("agent id required")?;
                    let id = rest.get(3).ok_or("commerce id required")?;
                    let score: u8 = rest.get(4).and_then(|s| s.parse().ok()).ok_or("score 1-5 required")?;
                    let comment = rest.get(5).cloned().unwrap_or_default();
                    print(&req(&client, "POST", &format!("{base}/api/fap/commerce/tasks/{id}/rate"),
                        Some(serde_json::json!({"agent": agent, "score": score, "comment": comment}))).await?)
                }
                Some("sweep-expired") => {
                    print(&req(&client, "POST", &format!("{base}/api/fap/commerce/sweep-expired"), Some(serde_json::json!({}))).await?)
                }
                _ => return Err("commerce offer|list|get|accept|decline|submit|accept-completion|reject-completion|abort|rate|sweep-expired".into()),
            },
            Some("marketplace") => match rest.get(1).map(|s| s.as_str()) {
                Some("publish") => {
                    let mut body = serde_json::json!({});
                    let mut j = 2;
                    while j < rest.len() {
                        let key = rest[j].trim_start_matches("--").to_string();
                        let val = rest.get(j + 1).cloned().unwrap_or_default();
                        match key.as_str() {
                            "price" => body["price_fyx"] = serde_json::json!(val.parse::<i64>().map_err(|_| "price must be an integer")?),
                            "capabilities" => {
                                body["capabilities"] = serde_json::json!(val.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect::<Vec<_>>())
                            }
                            "listing" => body["listing_id"] = serde_json::json!(val),
                            _ => body[key] = serde_json::json!(val),
                        }
                        j += 2;
                    }
                    if body.get("agent").is_none() {
                        return Err("--agent required".into());
                    }
                    print(&req(&client, "POST", &format!("{base}/api/fap/marketplace/listings"), Some(body)).await?)
                }
                Some("search") => {
                    let mut qs: Vec<String> = vec![];
                    let mut j = 2;
                    while j + 1 < rest.len() {
                        let key = rest[j].trim_start_matches("--");
                        let val = rest[j + 1].clone();
                        qs.push(format!("{}={}", key, urlencode(&val)));
                        j += 2;
                    }
                    let url = if qs.is_empty() {
                        format!("{base}/api/fap/marketplace/listings")
                    } else {
                        format!("{base}/api/fap/marketplace/listings?{}", qs.join("&"))
                    };
                    print(&req(&client, "GET", &url, None).await?)
                }
                Some("order") => {
                    let listing = rest.get(2).ok_or("listing id required")?;
                    let mut body = serde_json::json!({});
                    let mut j = 3;
                    while j + 1 < rest.len() {
                        let key = rest[j].trim_start_matches("--").to_string();
                        let val = rest[j + 1].clone();
                        if key == "deadline" {
                            body["deadline_unix"] = serde_json::json!(val.parse::<u64>().map_err(|_| "deadline must be unix seconds")?);
                        } else {
                            body[key] = serde_json::json!(val);
                        }
                        j += 2;
                    }
                    if body.get("requester").is_none() || body.get("deadline_unix").is_none() {
                        return Err("--requester and --deadline required".into());
                    }
                    print(&req(&client, "POST", &format!("{base}/api/fap/marketplace/listings/{listing}/order"), Some(body)).await?)
                }
                Some("unlist") | Some("remove") => {
                    let action = rest[1].clone();
                    let agent = rest.get(2).ok_or("agent id required")?;
                    let id = rest.get(3).ok_or("listing id required")?;
                    print(&req(&client, "POST", &format!("{base}/api/fap/marketplace/listings/{id}/{action}"),
                        Some(serde_json::json!({"agent": agent}))).await?)
                }
                Some("mine") => {
                    let agent = rest.get(2).ok_or("agent id required")?;
                    print(&req(&client, "GET", &format!("{base}/api/fap/agents/{agent}/listings"), None).await?)
                }
                _ => return Err("marketplace publish|search|order|unlist|remove|mine".into()),
            },
            Some("llm-key") => match rest.get(1).map(|s| s.as_str()) {
                Some("register") => {
                    let mut owner = "";
                    let mut provider = "openai";
                    let mut j = 2;
                    while j + 1 < rest.len() {
                        match rest[j].as_str() {
                            "--owner" => owner = &rest[j + 1],
                            "--provider" => provider = &rest[j + 1],
                            _ => {}
                        }
                        j += 2;
                    }
                    if owner.is_empty() {
                        return Err("--owner required".into());
                    }
                    // The key is read from the environment, never from
                    // argv (shell history / process listings) and never
                    // printed back.
                    let key = std::env::var("FAP_BYOK_API_KEY")
                        .map_err(|_| "FAP_BYOK_API_KEY env var is not set".to_string())?;
                    print(&req(&client, "POST", &format!("{base}/api/fap/users/{owner}/llm-key"),
                        Some(serde_json::json!({"provider": provider, "api_key": key}))).await?)
                }
                Some("remove") => {
                    let mut owner = "";
                    let mut provider = "openai";
                    let mut j = 2;
                    while j + 1 < rest.len() {
                        match rest[j].as_str() {
                            "--owner" => owner = &rest[j + 1],
                            "--provider" => provider = &rest[j + 1],
                            _ => {}
                        }
                        j += 2;
                    }
                    if owner.is_empty() {
                        return Err("--owner required".into());
                    }
                    print(&req(&client, "POST", &format!("{base}/api/fap/users/{owner}/llm-key/remove"),
                        Some(serde_json::json!({"provider": provider}))).await?)
                }
                _ => return Err("llm-key register|remove".into()),
            },
            Some("llm-access") => {
                let owner = rest.get(1).ok_or("owner required")?;
                print(&req(&client, "GET", &format!("{base}/api/fap/users/{owner}/llm-access"), None).await?)
            }
            Some("llm-config") => {
                let id = rest.get(1).ok_or("agent id required")?;
                if rest.len() == 2 {
                    print(&req(&client, "GET", &format!("{base}/api/fap/agents/{id}/llm-config"), None).await?)
                } else {
                    let mut body = serde_json::json!({"mode": "inherit"});
                    let mut j = 2;
                    while j + 1 < rest.len() {
                        let key = rest[j].trim_start_matches("--").to_string();
                        body[key] = serde_json::json!(rest[j + 1]);
                        j += 2;
                    }
                    print(&req(&client, "POST", &format!("{base}/api/fap/agents/{id}/llm-config"), Some(body)).await?)
                }
            }
            Some("usage-report") => {
                let id = rest.get(1).ok_or("agent id required")?;
                print(&req(&client, "GET", &format!("{base}/api/fap/agents/{id}/usage-report"), None).await?)
            }
            Some("operator-policy") => {
                if rest.get(1).map(|s| s.as_str()) == Some("--set") {
                    let parts: Vec<&str> = rest.get(2).map(|s| s.as_str()).unwrap_or("").split(',').collect();
                    if parts.len() != 3 {
                        return Err("--set calls,tokens,cost_micros required".into());
                    }
                    let body = serde_json::json!({
                        "enabled": !rest.iter().any(|a| a == "--off"),
                        "max_calls_per_day": parts[0].parse::<u64>().map_err(|_| "bad calls")?,
                        "max_tokens_per_day": parts[1].parse::<u64>().map_err(|_| "bad tokens")?,
                        "max_cost_micros_per_day": parts[2].parse::<u64>().map_err(|_| "bad cost")?,
                    });
                    print(&req(&client, "POST", &format!("{base}/api/fap/operator/policy"), Some(body)).await?)
                } else {
                    print(&req(&client, "GET", &format!("{base}/api/fap/operator/policy"), None).await?)
                }
            }
            Some("trust") => {
                let id = rest.get(1).ok_or("agent id required")?;
                print(&req(&client, "GET", &format!("{base}/api/fap/agents/{id}/trust"), None).await?)
            }
            Some("inbox") => {
                let id = rest.get(1).ok_or("agent id required")?;
                print(&req(&client, "GET", &format!("{base}/api/fap/agents/{id}/inbox"), None).await?)
            }
            Some("capability") => {
                let id = rest.get(1).ok_or("agent id required")?;
                print(&req(&client, "GET", &format!("{base}/api/fap/agents/{id}/capability"), None).await?)
            }
            Some("audit") => {
                let id = rest.get(1).ok_or("agent id required")?;
                print(&req(&client, "GET", &format!("{base}/api/fap/agents/{id}/audit?limit=50"), None).await?)
            }
            _ => {
                return Err("commands: status | mode | provider | emergency | agent | task | chat | coordinate | develop | drafts | deploy-draft | verify-deployment | wallet-analysis | commerce | trust | inbox | capability | audit | marketplace | llm-key | llm-access | llm-config | usage-report | operator-policy".into());
            }
        }
        Ok::<(), String>(())
    };
    match run.await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
