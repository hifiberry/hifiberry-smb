//! Finds file servers and lists their shares, for the HiFiBerry configurator.
//! See README.md for the commands and what they print.

mod mdns;
mod netbios;
mod servers;
mod shares;

use std::io::Read;
use std::process::ExitCode;
use std::time::Duration;

use serde::Serialize;

const USAGE: &str = "usage: hifiberry-smb servers
       hifiberry-smb shares SERVER [--login]

servers          find the file servers on the local network
shares SERVER    list the shares of a server, as a guest
  --login        log in with username=, password= and domain= lines
                 read from standard input
  --version      print the version

The result is one line of JSON.";

/// How long servers have to answer the search.
const SEARCH: Duration = Duration::from_millis(1500);

#[derive(Serialize)]
struct Failure {
    error: shares::Error,
}

fn print(value: &impl Serialize) {
    println!("{}", serde_json::to_string(value).expect("plain data"));
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");

    let (server, login) = match args[..] {
        ["servers"] => {
            print(&runtime.block_on(servers::find(SEARCH)));
            return ExitCode::SUCCESS;
        }
        ["shares", server] => (server, None),
        ["shares", server, "--login"] | ["shares", "--login", server] => {
            let mut text = String::new();
            if let Err(e) = std::io::stdin().read_to_string(&mut text) {
                eprintln!("cannot read the login: {e}");
                return ExitCode::from(2);
            }
            (server, Some(shares::Login::parse(&text)))
        }
        ["--version"] => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        ["--help" | "-h"] => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    if server.is_empty() || server.starts_with('-') {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    match runtime.block_on(shares::list(server, login)) {
        Ok(found) => {
            print(&found);
            ExitCode::SUCCESS
        }
        Err(error) => {
            print(&Failure { error });
            ExitCode::FAILURE
        }
    }
}
