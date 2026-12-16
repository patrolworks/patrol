#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

const USAGE: &str = "Usage: patrol [--version]\n";

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("--version") | Some("-V") => {
            if args.next().is_some() {
                eprint!("{USAGE}");
                return ExitCode::from(2);
            }
            println!("patrol {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--help") | Some("-h") | None => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(_) => {
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
