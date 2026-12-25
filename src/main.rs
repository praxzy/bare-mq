#![forbid(unsafe_code)]

use bare_mq::config::Limits;
use std::process::ExitCode;

fn main() -> ExitCode {
    match Limits::default().validate() {
        Ok(()) => {
            println!("bare-mq: default limits valid; MQTT transport is not implemented yet");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("invalid broker limits: {error}");
            ExitCode::FAILURE
        }
    }
}
