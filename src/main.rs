mod config;
mod dns;
#[cfg(feature = "gui")]
mod gui;
mod platform;
mod profile;
mod protocol;
mod runtime;
mod session;
#[cfg(test)]
mod tests;

fn main() -> std::process::ExitCode {
    match runtime::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}: {error:#}", env!("CARGO_PKG_NAME"));
            std::process::ExitCode::FAILURE
        }
    }
}
