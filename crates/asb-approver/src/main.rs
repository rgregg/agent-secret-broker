//! ASB Approver for Linux (GNOME): the broker's pending requests in a tray icon and a window, notifications
//! with Approve and Deny, and sign-in through your OpenID Connect provider. See `crates/asb-approver/README.md`.

mod app;
mod desktop;
mod secret;
mod tray;
mod window;

use adw::prelude::*;
use gtk::{gio, glib};

fn main() -> glib::ExitCode {
    let mut args: Vec<String> = std::env::args().collect();
    if args.iter().skip(1).any(|a| a == "--version") {
        println!(
            "asb-approver {}",
            asb_approver_core::update::current_version()
        );
        return glib::ExitCode::SUCCESS;
    }
    // `--background` (Start at login): start in the tray without opening the window. GApplication would treat
    // an unknown argument as a file to open, so it is taken out here.
    let background = args.iter().skip(1).any(|a| a == "--background");
    args.retain(|a| a != "--background");

    let application = adw::Application::builder()
        .application_id(desktop::APP_ID)
        .flags(gio::ApplicationFlags::HANDLES_OPEN)
        .build();
    app::setup(&application, background);
    application.run_with_args(&args)
}
