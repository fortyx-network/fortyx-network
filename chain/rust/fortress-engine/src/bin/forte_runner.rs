//! Run a single already-verified FORTE contract function over stdin/stdout JSON.
//! This is an experimental parity runner; never expose it as a network service.
use std::io::{self,Read};
fn main(){
    let mut src=String::new();
    if io::stdin().take(262144).read_to_string(&mut src).is_err(){
        eprintln!("failed to read request");std::process::exit(2);
    }
    let result=serde_json::from_str::<serde_json::Value>(&src)
        .map_err(|e|e.to_string())
        .and_then(|request|fortress_engine::full_vm::execute(&request));
    match result{
        Ok(value)=>println!("{}",value),
        Err(message)=>{eprintln!("FORTE native VM: {message}");std::process::exit(1);}
    }
}
