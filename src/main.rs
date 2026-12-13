#![cfg_attr(all(windows, feature = "gui"), windows_subsystem = "windows")]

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
    #[cfg(all(windows, feature = "gui"))]
    let bare = std::env::args_os().len() == 1;
    #[cfg(all(windows, feature = "gui"))]
    if !bare {
        platform::attach_console();
    }
    match runtime::run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            #[cfg(all(windows, feature = "gui"))]
            if bare {
                platform::startup_error(&format!("{error:#}"));
            }
            eprintln!("{}: {error:#}", env!("CARGO_PKG_NAME"));
            std::process::ExitCode::FAILURE
        }
    }
}
