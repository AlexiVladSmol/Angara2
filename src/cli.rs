//! Command-line interface.
//!
//! The M01 command surface is intentionally small and fixed, so it is parsed
//! directly without a CLI framework. Unknown commands and options are rejected
//! with exit code 2 and are not echoed, which keeps accidental secrets out of
//! diagnostics.

use std::ffi::OsString;
use std::io::{IsTerminal, Read};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::auth;
use crate::config::Config;
use crate::control::{ControlState, ReloadOutcome};
use crate::http::HttpServer;
use crate::logging::{Event, LogRecord, Logger, Outcome, spawn_stderr_worker};
use crate::runtime::AngaraRuntime;

/// Successful command.
pub const EXIT_OK: u8 = 0;
/// Configuration could not be read, parsed or validated.
pub const EXIT_CONFIG_ERROR: u8 = 1;
/// Command-line usage error.
pub const EXIT_USAGE: u8 = 2;
/// Server startup or unexpected server failure.
pub const EXIT_SERVER_ERROR: u8 = 3;

const USAGE: &str = "\
Usage:
  angara --version
  angara check --config <path>
  angara serve --config <path> [--control-read-socket <path>]
  angara control-write --config <path> [--socket <path>] [--read-socket <path>]
  angara tui [--socket <path>] [--refresh <sec>]
  angara users hash [--password-stdin]
  angara web serve --config <path>
  angara web user <add|passwd|role|revoke|list> [options]
  angara --help";

const HELP: &str = "\
Angara proxy

Usage:
  angara --version
  angara check --config <path>
  angara serve --config <path> [--control-read-socket <path>]
  angara control-write --config <path> [--socket <path>] [--read-socket <path>]
  angara tui [--socket <path>] [--refresh <sec>]
  angara users hash [--password-stdin]
  angara web serve --config <path>
  angara web user <add|passwd|role|revoke|list> [options]
  angara --help

Commands:
  check --config <path>       Validate the configuration without network access.
  serve --config <path>       Bind all listeners and run the HTTP/1.1 proxy
                              (HTTP and HTTPS ingress).
  control-write               Run the privileged local control writer.
  tui                         Open the terminal control panel.
  tui --refresh <sec>         Refresh status/current screen every 2..300 s
                              (default 10; 0 disables).
  users hash                  Read a password from the terminal without echo.
  users hash --password-stdin Read exactly one password line from stdin.
  web serve --config <path>   Run the local HTTPS web panel.
  web user add                Create a web account (root only).
  web user passwd             Change a web password (root only).
  web user role               Change a web role (root only).
  web user revoke             Remove a web account (root only).
  web user list               List web accounts and roles (root only).
  --version                   Print the version and stop.
  --help                      Print this help and stop.

The password is never accepted through argv or an environment variable.
Success prints one Argon2id PHC string to stdout. Without a terminal,
`users hash` exits with code 2 and asks for the explicit --password-stdin mode.
For `web user add|passwd`, `--password-stdin` is a test-only input mode.

Exit codes:
  0  success
  1  password input, hashing or local file error
  2  command-line usage error
  3  server startup or unexpected server failure";

/// Runs the CLI and returns the process exit code.
pub fn run<I>(args: I) -> u8
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter();
    let _program = args.next();

    let Some(command) = args.next() else {
        return usage_error("команда не указана");
    };

    match command.to_str() {
        Some("--version") | Some("-V") => {
            if args.next().is_some() {
                return usage_error("--version не принимает аргументов");
            }
            println!("angara {}", env!("CARGO_PKG_VERSION"));
            EXIT_OK
        }
        Some("--help") | Some("-h") => {
            if args.next().is_some() {
                return usage_error("--help не принимает аргументов");
            }
            println!("{HELP}");
            EXIT_OK
        }
        Some("check") => run_config_command(Mode::Check, args),
        Some("serve") => run_config_command(Mode::Serve, args),
        Some("control-write") => run_control_write(args),
        Some("tui") => run_tui(args),
        Some("users") => run_users(args),
        Some("web") => run_web(args),
        _ => usage_error("неизвестная команда или аргумент"),
    }
}

const USERS_USAGE: &str = "\
Usage:
  angara users hash [--password-stdin]";

fn run_users<I>(args: I) -> u8
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter();
    let Some(command) = args.next() else {
        return users_usage_error("не указана подкоманда users");
    };
    match command.to_str() {
        Some("hash") => run_users_hash(args),
        Some("--help") | Some("-h") => {
            if args.next().is_some() {
                return users_usage_error("users --help не принимает аргументов");
            }
            println!("{USERS_USAGE}");
            EXIT_OK
        }
        _ => users_usage_error("неизвестная подкоманда users"),
    }
}

fn run_users_hash<I>(args: I) -> u8
where
    I: IntoIterator<Item = OsString>,
{
    let mut password_stdin = false;
    for argument in args {
        match argument.to_str() {
            Some("--password-stdin") if !password_stdin => password_stdin = true,
            Some("--help") | Some("-h") => {
                println!("{USERS_USAGE}");
                return EXIT_OK;
            }
            _ => return users_usage_error("неподдерживаемый аргумент users hash"),
        }
    }

    let password = if password_stdin {
        match read_password_stdin() {
            Ok(password) => password,
            Err(error) => {
                eprintln!("error: {error}");
                return EXIT_CONFIG_ERROR;
            }
        }
    } else {
        if !std::io::stdin().is_terminal() {
            eprintln!("error: stdin is not a terminal; use `angara users hash --password-stdin`");
            return EXIT_USAGE;
        }
        let first = match rpassword::prompt_password("Password: ") {
            Ok(password) => zeroize::Zeroizing::new(password),
            Err(_) => {
                eprintln!("error: cannot read the password from the terminal");
                return EXIT_CONFIG_ERROR;
            }
        };
        let confirmation = match rpassword::prompt_password("Confirm password: ") {
            Ok(password) => zeroize::Zeroizing::new(password),
            Err(_) => {
                eprintln!("error: cannot read the password confirmation from the terminal");
                return EXIT_CONFIG_ERROR;
            }
        };
        let first = match auth::prepare_password(first.as_str()) {
            Ok(password) => password,
            Err(error) => {
                eprintln!("error: {error}");
                return EXIT_CONFIG_ERROR;
            }
        };
        let confirmation = match auth::prepare_password(confirmation.as_str()) {
            Ok(password) => password,
            Err(error) => {
                eprintln!("error: {error}");
                return EXIT_CONFIG_ERROR;
            }
        };
        if first.as_str() != confirmation.as_str() {
            eprintln!("error: password confirmation does not match");
            return EXIT_CONFIG_ERROR;
        }
        first
    };

    let salt = match auth::generate_salt() {
        Ok(salt) => salt,
        Err(error) => {
            eprintln!("error: {error}");
            return EXIT_CONFIG_ERROR;
        }
    };
    match auth::hash_password(password.as_str(), &salt) {
        Ok(phc) => {
            println!("{phc}");
            EXIT_OK
        }
        Err(error) => {
            eprintln!("error: {error}");
            EXIT_CONFIG_ERROR
        }
    }
}

fn read_password_stdin() -> Result<zeroize::Zeroizing<String>, auth::PasswordInputError> {
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    std::io::stdin()
        .lock()
        .take(1_028)
        .read_to_end(&mut bytes)
        .map_err(|_| auth::PasswordInputError::Read)?;
    auth::parse_password_stdin(&bytes)
}

fn users_usage_error(message: &str) -> u8 {
    eprintln!("error: {message}");
    eprintln!("{USERS_USAGE}");
    EXIT_USAGE
}

const WEB_USAGE: &str = "\
Usage:
  angara web serve --config <path>
  angara web user add    --username <name> --role admin|observer [--password-stdin]
  angara web user passwd --username <name> [--password-stdin]
  angara web user role   --username <name> --role admin|observer
  angara web user revoke --username <name>
  angara web user list";

fn run_web<I>(args: I) -> u8
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter();
    let Some(command) = args.next() else {
        return web_usage_error("не указана подкоманда web");
    };
    match command.to_str() {
        Some("serve") => run_web_serve(args),
        Some("user") => run_web_user(args),
        Some("--help") | Some("-h") => {
            if args.next().is_some() {
                return web_usage_error("web --help не принимает аргументов");
            }
            println!("{WEB_USAGE}");
            EXIT_OK
        }
        _ => web_usage_error("неизвестная подкоманда web"),
    }
}

fn run_web_serve<I>(args: I) -> u8
where
    I: IntoIterator<Item = OsString>,
{
    let mut config_path = None;
    let mut arguments = args.into_iter();
    while let Some(argument) = arguments.next() {
        match argument.to_str() {
            Some("--help") | Some("-h") => {
                println!("Usage: angara web serve --config <path>");
                return EXIT_OK;
            }
            Some("--config") => {
                if config_path.is_some() {
                    return web_usage_error("--config указан повторно");
                }
                let Some(value) = arguments.next() else {
                    return web_usage_error("после --config требуется путь");
                };
                config_path = Some(PathBuf::from(value));
            }
            Some(value) if value.starts_with("--config=") => {
                if config_path.is_some() {
                    return web_usage_error("--config указан повторно");
                }
                config_path = Some(PathBuf::from(&value["--config=".len()..]));
            }
            _ => return web_usage_error("неподдерживаемый аргумент web serve"),
        }
    }
    let Some(config_path) = config_path else {
        return web_usage_error("не указан --config");
    };
    let config = match crate::web::WebConfig::load(&config_path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("error: {error}");
            return EXIT_CONFIG_ERROR;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("angara-web")
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("error: cannot build the web runtime");
            return EXIT_SERVER_ERROR;
        }
    };
    let result = runtime.block_on(async move {
        let server = crate::web::WebServer::bind(config).await?;
        eprintln!("angara-web: listening on https://{}", server.address());
        wait_for_web_shutdown().await;
        server.shutdown().await;
        Ok::<(), crate::web::WebServerError>(())
    });
    match result {
        Ok(()) => {
            runtime.shutdown_timeout(std::time::Duration::from_secs(5));
            EXIT_OK
        }
        Err(error) => {
            eprintln!("error: {error}");
            runtime.shutdown_timeout(std::time::Duration::from_secs(5));
            EXIT_SERVER_ERROR
        }
    }
}

async fn wait_for_web_shutdown() {
    #[cfg(unix)]
    {
        let mut terminate =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(signal) => signal,
                Err(_) => {
                    let _ = tokio::signal::ctrl_c().await;
                    return;
                }
            };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn run_web_user<I>(args: I) -> u8
where
    I: IntoIterator<Item = OsString>,
{
    let mut arguments = args.into_iter();
    let Some(command) = arguments.next() else {
        return web_usage_error("не указана подкоманда web user");
    };
    let command = match command.to_str() {
        Some("add") => "add",
        Some("passwd") => "passwd",
        Some("role") => "role",
        Some("revoke") => "revoke",
        Some("list") => "list",
        Some("--help") | Some("-h") => {
            println!("{WEB_USAGE}");
            return EXIT_OK;
        }
        _ => return web_usage_error("неизвестная подкоманда web user"),
    };

    let mut username = None;
    let mut role = None;
    let mut password_stdin = false;
    while let Some(argument) = arguments.next() {
        let Some(flag) = argument.to_str() else {
            return web_usage_error("неподдерживаемый аргумент web user");
        };
        if flag == "--help" || flag == "-h" {
            println!("{WEB_USAGE}");
            return EXIT_OK;
        }
        if flag == "--password-stdin" {
            if password_stdin {
                return web_usage_error("--password-stdin указан повторно");
            }
            password_stdin = true;
            continue;
        }
        let (name, inline) = match flag.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (flag, None),
        };
        match name {
            "--username" => {
                if username.is_some() {
                    return web_usage_error("--username указан повторно");
                }
                let value = match inline {
                    Some(value) => OsString::from(value),
                    None => match arguments.next() {
                        Some(value) => value,
                        None => return web_usage_error("после --username требуется имя"),
                    },
                };
                username = Some(value.to_string_lossy().into_owned());
            }
            "--role" => {
                if role.is_some() {
                    return web_usage_error("--role указан повторно");
                }
                let value = match inline {
                    Some(value) => value.to_owned(),
                    None => match arguments.next() {
                        Some(value) => value.to_string_lossy().into_owned(),
                        None => return web_usage_error("после --role требуется роль"),
                    },
                };
                let Some(value) = crate::web::Role::parse(&value) else {
                    return web_usage_error("роль должна быть admin или observer");
                };
                role = Some(value);
            }
            _ => return web_usage_error("неподдерживаемый аргумент web user"),
        }
    }

    if command == "list" {
        if username.is_some() || role.is_some() || password_stdin {
            return web_usage_error("web user list не принимает аргументов");
        }
        if !require_web_root() {
            return EXIT_CONFIG_ERROR;
        }
        return web_user_list();
    }
    let Some(username) = username else {
        return web_usage_error("не указан --username");
    };
    match command {
        "add" if role.is_none() => {
            return web_usage_error("для web user add требуется --role");
        }
        "passwd" if role.is_some() => {
            return web_usage_error("web user passwd не принимает --role");
        }
        "role" if password_stdin => {
            return web_usage_error("web user role не принимает --password-stdin");
        }
        "role" if role.is_none() => {
            return web_usage_error("для web user role требуется --role");
        }
        "revoke" if role.is_some() || password_stdin => {
            return web_usage_error("web user revoke принимает только --username");
        }
        _ => {}
    }
    if !require_web_root() {
        return EXIT_CONFIG_ERROR;
    }
    match command {
        "add" => web_user_add(&username, role.expect("validated role"), password_stdin),
        "passwd" => web_user_passwd(&username, password_stdin),
        "role" => web_user_role(&username, role.expect("validated role")),
        "revoke" => web_user_revoke(&username),
        _ => unreachable!(),
    }
}

fn web_account_path() -> PathBuf {
    PathBuf::from(crate::web::config::DEFAULT_ACCOUNTS_FILE)
}

fn require_web_root() -> bool {
    if crate::web::is_root() {
        true
    } else {
        eprintln!("error: команда angara web user требует root");
        false
    }
}

fn web_user_add(username: &str, role: crate::web::Role, password_stdin: bool) -> u8 {
    let password = match read_web_password(password_stdin) {
        Ok(password) => password,
        Err(error) => {
            eprintln!("error: {error}");
            return EXIT_CONFIG_ERROR;
        }
    };
    let salt = match auth::generate_salt() {
        Ok(salt) => salt,
        Err(error) => {
            eprintln!("error: {error}");
            return EXIT_CONFIG_ERROR;
        }
    };
    let phc = match auth::hash_password(password.as_str(), &salt) {
        Ok(phc) => phc,
        Err(error) => {
            eprintln!("error: {error}");
            return EXIT_CONFIG_ERROR;
        }
    };
    let path = web_account_path();
    let mut editor = match crate::web::AccountEditor::open(&path) {
        Ok(editor) => editor,
        Err(error) => {
            eprintln!("error: {error}");
            return EXIT_CONFIG_ERROR;
        }
    };
    if let Err(error) = editor.add(username, role, &phc) {
        eprintln!("error: {error}");
        return EXIT_CONFIG_ERROR;
    }
    println!("web account added: {username} role={}", role.as_str());
    reload_web_service();
    EXIT_OK
}

fn web_user_passwd(username: &str, password_stdin: bool) -> u8 {
    let password = match read_web_password(password_stdin) {
        Ok(password) => password,
        Err(error) => {
            eprintln!("error: {error}");
            return EXIT_CONFIG_ERROR;
        }
    };
    let salt = match auth::generate_salt() {
        Ok(salt) => salt,
        Err(error) => {
            eprintln!("error: {error}");
            return EXIT_CONFIG_ERROR;
        }
    };
    let phc = match auth::hash_password(password.as_str(), &salt) {
        Ok(phc) => phc,
        Err(error) => {
            eprintln!("error: {error}");
            return EXIT_CONFIG_ERROR;
        }
    };
    let path = web_account_path();
    let mut editor = match crate::web::AccountEditor::open(&path) {
        Ok(editor) => editor,
        Err(error) => {
            eprintln!("error: {error}");
            return EXIT_CONFIG_ERROR;
        }
    };
    if let Err(error) = editor.set_password(username, &phc) {
        eprintln!("error: {error}");
        return EXIT_CONFIG_ERROR;
    }
    println!("web password changed: {username}");
    reload_web_service();
    EXIT_OK
}

fn web_user_role(username: &str, role: crate::web::Role) -> u8 {
    let path = web_account_path();
    let mut editor = match crate::web::AccountEditor::open(&path) {
        Ok(editor) => editor,
        Err(error) => {
            eprintln!("error: {error}");
            return EXIT_CONFIG_ERROR;
        }
    };
    if let Err(error) = editor.set_role(username, role) {
        eprintln!("error: {error}");
        return EXIT_CONFIG_ERROR;
    }
    println!("web role changed: {username} role={}", role.as_str());
    reload_web_service();
    EXIT_OK
}

fn web_user_revoke(username: &str) -> u8 {
    let path = web_account_path();
    let mut editor = match crate::web::AccountEditor::open(&path) {
        Ok(editor) => editor,
        Err(error) => {
            eprintln!("error: {error}");
            return EXIT_CONFIG_ERROR;
        }
    };
    if let Err(error) = editor.revoke(username) {
        eprintln!("error: {error}");
        return EXIT_CONFIG_ERROR;
    }
    println!("web account revoked: {username}");
    reload_web_service();
    EXIT_OK
}

fn web_user_list() -> u8 {
    let path = web_account_path();
    let accounts = match crate::web::AccountSet::load(&path) {
        Ok(accounts) => accounts,
        Err(error) => {
            eprintln!("error: {error}");
            return EXIT_CONFIG_ERROR;
        }
    };
    for (username, role) in accounts.list() {
        println!("{username} {}", role.as_str());
    }
    EXIT_OK
}

fn read_web_password(password_stdin: bool) -> Result<zeroize::Zeroizing<String>, String> {
    if password_stdin {
        return read_password_stdin().map_err(|error| error.to_string());
    }
    if !std::io::stdin().is_terminal() {
        return Err("stdin is not a terminal; use --password-stdin for automated tests".to_owned());
    }
    let first = rpassword::prompt_password("Password: ")
        .map_err(|_| "cannot read the password from the terminal".to_owned())?;
    let confirmation = rpassword::prompt_password("Confirm password: ")
        .map_err(|_| "cannot read the password confirmation from the terminal".to_owned())?;
    let first = zeroize::Zeroizing::new(first);
    let confirmation = zeroize::Zeroizing::new(confirmation);
    let first = auth::prepare_password(first.as_str()).map_err(|error| error.to_string())?;
    let confirmation =
        auth::prepare_password(confirmation.as_str()).map_err(|error| error.to_string())?;
    if first.as_str() != confirmation.as_str() {
        return Err("password confirmation does not match".to_owned());
    }
    Ok(first)
}

fn reload_web_service() {
    let result = std::process::Command::new("systemctl")
        .args([
            "kill",
            "--signal=HUP",
            "--kill-whom=main",
            "angara-web.service",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    if !result.is_ok_and(|status| status.success()) {
        eprintln!(
            "warning: cannot signal angara-web.service; the new accounts file applies at the next start"
        );
    }
}

fn web_usage_error(message: &str) -> u8 {
    eprintln!("error: {message}");
    eprintln!("{WEB_USAGE}");
    EXIT_USAGE
}

#[derive(Clone, Copy)]
enum Mode {
    Check,
    Serve,
}

impl Mode {
    fn usage(self) -> &'static str {
        match self {
            Self::Check => "Usage: angara check --config <path>",
            Self::Serve => "Usage: angara serve --config <path> [--control-read-socket <path>]",
        }
    }
}

fn run_config_command<I>(mode: Mode, args: I) -> u8
where
    I: IntoIterator<Item = OsString>,
{
    let mut args = args.into_iter();
    let mut config_path = None;
    let mut control_socket = None;

    while let Some(argument) = args.next() {
        if argument == "--help" || argument == "-h" {
            println!("{}", mode.usage());
            return EXIT_OK;
        }

        if argument == "--config" {
            if config_path.is_some() {
                return usage_error("--config указан повторно");
            }
            let Some(value) = args.next() else {
                return usage_error("после --config требуется путь");
            };
            config_path = Some(PathBuf::from(value));
            continue;
        }

        if let Some(value) = argument
            .to_str()
            .and_then(|value| value.strip_prefix("--config="))
        {
            if config_path.is_some() {
                return usage_error("--config указан повторно");
            }
            config_path = Some(PathBuf::from(value));
            continue;
        }

        if argument == "--control-read-socket" && matches!(mode, Mode::Serve) {
            if control_socket.is_some() {
                return usage_error("--control-read-socket указан повторно");
            }
            let Some(value) = args.next() else {
                return usage_error("после --control-read-socket требуется путь");
            };
            control_socket = Some(PathBuf::from(value));
            continue;
        }

        if let Some(value) = argument
            .to_str()
            .and_then(|value| value.strip_prefix("--control-read-socket="))
            && matches!(mode, Mode::Serve)
        {
            if control_socket.is_some() {
                return usage_error("--control-read-socket указан повторно");
            }
            control_socket = Some(PathBuf::from(value));
            continue;
        }

        return usage_error("неподдерживаемый аргумент команды");
    }

    let Some(path) = config_path else {
        return usage_error("не указан --config");
    };
    let path = std::path::absolute(&path).unwrap_or(path);
    // The packaged unit uses an environment variable so an older M10 binary
    // can ignore the M11 private-reader setting during an A->B->A swap.
    let control_socket = if matches!(mode, Mode::Serve) {
        control_socket.or_else(|| {
            std::env::var_os("ANGARA_CONTROL_READ_SOCKET")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        })
    } else {
        None
    };

    let config = match Config::load(&path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("error: {error}");
            return EXIT_CONFIG_ERROR;
        }
    };

    match mode {
        Mode::Check => {
            println!(
                "config ok: schema_version={} listeners={} worker_threads={}",
                config.schema_version(),
                config.listeners().len(),
                config.runtime().worker_threads()
            );
            EXIT_OK
        }
        Mode::Serve => {
            let runtime = match AngaraRuntime::build(&config) {
                Ok(runtime) => runtime,
                Err(error) => {
                    eprintln!("error: {error}");
                    return EXIT_SERVER_ERROR;
                }
            };
            let observability = config.observability().clone();
            let config = Arc::new(config);
            let result = runtime.block_on(async move {
                let signals = match ShutdownSignals::install() {
                    Ok(signals) => signals,
                    Err(_) => {
                        return Err(crate::http::ServerError::new(
                            "cannot install shutdown signal handlers",
                        ));
                    }
                };
                let server = match control_socket {
                    Some(socket) => {
                        HttpServer::bind_with_path_and_control(config, path, socket).await?
                    }
                    None => HttpServer::bind_with_path(config, path).await?,
                };
                let telemetry = server.telemetry();
                let logger = if observability.log_level() == crate::config::LogLevel::Off {
                    Logger::disabled(telemetry)
                } else {
                    let (logger, receiver) = Logger::channel(
                        observability.log_queue_capacity(),
                        observability.log_level(),
                        telemetry.clone(),
                    );
                    spawn_stderr_worker(receiver, telemetry);
                    logger
                };
                server.set_logger(logger.clone());
                let generation = server.control().status().generation;
                let mut started = LogRecord::new(Event::ServiceStarted);
                started.generation = Some(generation);
                started.listeners = Some(
                    server
                        .addresses()
                        .iter()
                        .map(|(id, address)| format!("{id}={address}"))
                        .collect(),
                );
                logger.log(started);
                let control = server.control();
                let mut driver = ReloadDriver::new(signals, Arc::clone(&control));
                loop {
                    match driver.next().await {
                        DriverEvent::Shutdown => break,
                        DriverEvent::Reload(result) => match result {
                            Ok(outcome) => log_reload(&logger, &outcome),
                            Err(_) => log_reload(&logger, &ReloadOutcome::Internal),
                        },
                    }
                }
                let deadline = std::time::Instant::now() + control.shutdown_timeout();
                logger.log(LogRecord::new(Event::ShutdownStarted));
                server.shutdown_until(deadline).await;
                logger.log(LogRecord::new(Event::ServiceStopped));
                Ok::<std::time::Instant, crate::http::ServerError>(deadline)
            });
            match result {
                Ok(deadline) => {
                    runtime.shutdown_until(deadline);
                    EXIT_OK
                }
                Err(error) => {
                    runtime.shutdown();
                    eprintln!("error: {error}");
                    EXIT_SERVER_ERROR
                }
            }
        }
    }
}

#[cfg(unix)]
struct ShutdownSignals {
    interrupt: tokio::signal::unix::Signal,
    terminate: tokio::signal::unix::Signal,
    hangup: tokio::signal::unix::Signal,
}

#[cfg_attr(not(unix), allow(dead_code))]
enum SignalEvent {
    Shutdown,
    Hangup,
}

#[cfg(unix)]
impl ShutdownSignals {
    fn install() -> std::io::Result<Self> {
        Ok(Self {
            interrupt: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?,
            terminate: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?,
            hangup: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?,
        })
    }

    async fn next(&mut self) -> SignalEvent {
        tokio::select! {
            _ = self.interrupt.recv() => SignalEvent::Shutdown,
            _ = self.terminate.recv() => SignalEvent::Shutdown,
            _ = self.hangup.recv() => SignalEvent::Hangup,
        }
    }
}

#[cfg(not(unix))]
struct ShutdownSignals;

#[cfg(not(unix))]
impl ShutdownSignals {
    fn install() -> std::io::Result<Self> {
        Ok(Self)
    }

    async fn next(&mut self) -> SignalEvent {
        let _ = tokio::signal::ctrl_c().await;
        SignalEvent::Shutdown
    }
}

enum DriverEvent {
    Shutdown,
    Reload(Result<ReloadOutcome, tokio::task::JoinError>),
}

/// Coalesces SIGHUP into at most one pending reload and lets SIGTERM abort an
/// in-flight reload before it can publish.
struct ReloadDriver {
    signals: ShutdownSignals,
    control: Arc<ControlState>,
    task: Option<tokio::task::JoinHandle<ReloadOutcome>>,
    pending: bool,
}

impl ReloadDriver {
    fn new(signals: ShutdownSignals, control: Arc<ControlState>) -> Self {
        Self {
            signals,
            control,
            task: None,
            pending: false,
        }
    }

    fn start(&mut self) {
        let control = Arc::clone(&self.control);
        let expected = control.status().generation;
        self.task = Some(tokio::spawn(async move { control.reload(expected).await }));
    }

    async fn next(&mut self) -> DriverEvent {
        loop {
            if let Some(task) = self.task.as_mut() {
                tokio::select! {
                    biased;
                    event = self.signals.next() => match event {
                        SignalEvent::Shutdown => {
                            if let Some(task) = self.task.take() {
                                task.abort();
                            }
                            return DriverEvent::Shutdown;
                        }
                        SignalEvent::Hangup => {
                            self.pending = true;
                        }
                    },
                    result = task => {
                        self.task = None;
                        let event = DriverEvent::Reload(result);
                        if self.pending {
                            self.pending = false;
                            self.start();
                        }
                        return event;
                    }
                }
            } else {
                match self.signals.next().await {
                    SignalEvent::Shutdown => return DriverEvent::Shutdown,
                    SignalEvent::Hangup => self.start(),
                }
            }
        }
    }
}

fn log_reload(logger: &Logger, outcome: &ReloadOutcome) {
    let mut record = LogRecord::new(Event::ReloadApplied);
    match outcome {
        ReloadOutcome::Applied { generation } => {
            record.generation = Some(*generation);
            record.outcome = Some(Outcome::Success);
        }
        ReloadOutcome::Valid { generation } => {
            record.generation = Some(*generation);
            record.outcome = Some(Outcome::Success);
            record.event = Event::ReloadRejected;
        }
        ReloadOutcome::Invalid { .. } => {
            record.event = Event::ReloadRejected;
            record.outcome = Some(Outcome::Invalid);
        }
        ReloadOutcome::RestartRequired { .. } => {
            record.event = Event::ReloadRejected;
            record.outcome = Some(Outcome::RestartRequired);
        }
        ReloadOutcome::Conflict { current } => {
            record.event = Event::ReloadRejected;
            record.outcome = Some(Outcome::Conflict);
            record.generation = Some(*current);
        }
        ReloadOutcome::Busy => {
            record.event = Event::ReloadRejected;
            record.outcome = Some(Outcome::Busy);
        }
        ReloadOutcome::GenerationBusy => {
            record.event = Event::ReloadRejected;
            record.outcome = Some(Outcome::GenerationBusy);
        }
        ReloadOutcome::TimedOut => {
            record.event = Event::ReloadRejected;
            record.outcome = Some(Outcome::TimedOut);
        }
        ReloadOutcome::Cancelled => {
            record.event = Event::ReloadRejected;
            record.outcome = Some(Outcome::Cancelled);
        }
        ReloadOutcome::ShuttingDown => {
            record.event = Event::ReloadRejected;
            record.outcome = Some(Outcome::ShuttingDown);
        }
        ReloadOutcome::Internal => {
            record.event = Event::ReloadRejected;
            record.outcome = Some(Outcome::Failed);
        }
    }
    logger.log(record);
}

fn run_control_write<I>(args: I) -> u8
where
    I: IntoIterator<Item = OsString>,
{
    const USAGE: &str = "Usage: angara control-write --config <path> [--socket <path>] [--read-socket <path>] [--admin-group <name>] [--socket-group <name>]";
    let mut config_path = None;
    let mut options = None::<crate::control_write::WriterOptions>;
    let mut arguments = args.into_iter();
    while let Some(argument) = arguments.next() {
        if argument == "--help" || argument == "-h" {
            println!("{USAGE}");
            return EXIT_OK;
        }
        let Some(flag) = argument.to_str() else {
            eprintln!("error: неподдерживаемый аргумент control-write");
            return EXIT_USAGE;
        };
        let value = match flag {
            "--config" | "--socket" | "--read-socket" | "--admin-group" | "--socket-group" => {
                let Some(value) = arguments.next() else {
                    eprintln!("error: после {flag} требуется значение");
                    return EXIT_USAGE;
                };
                value
            }
            _ => {
                eprintln!("error: неподдерживаемый аргумент control-write");
                return EXIT_USAGE;
            }
        };
        match flag {
            "--config" => config_path = Some(PathBuf::from(value)),
            "--socket" => {
                let mut current = options
                    .take()
                    .unwrap_or_else(|| crate::control_write::WriterOptions::new(PathBuf::new()));
                current.socket_path = PathBuf::from(value);
                options = Some(current);
            }
            "--read-socket" => {
                let mut current = options
                    .take()
                    .unwrap_or_else(|| crate::control_write::WriterOptions::new(PathBuf::new()));
                current.read_socket = PathBuf::from(value);
                options = Some(current);
            }
            "--admin-group" => {
                let mut current = options
                    .take()
                    .unwrap_or_else(|| crate::control_write::WriterOptions::new(PathBuf::new()));
                current.admin_group = value.to_string_lossy().into_owned();
                options = Some(current);
            }
            "--socket-group" => {
                let mut current = options
                    .take()
                    .unwrap_or_else(|| crate::control_write::WriterOptions::new(PathBuf::new()));
                current.socket_group = value.to_string_lossy().into_owned();
                options = Some(current);
            }
            _ => unreachable!(),
        }
    }
    let Some(config_path) = config_path else {
        eprintln!("error: не указан --config");
        eprintln!("{USAGE}");
        return EXIT_USAGE;
    };
    let config_path = std::path::absolute(&config_path).unwrap_or(config_path);
    let config = match Config::load(&config_path) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("error: {error}");
            return EXIT_CONFIG_ERROR;
        }
    };
    let mut options =
        options.unwrap_or_else(|| crate::control_write::WriterOptions::new(config_path.clone()));
    options.config_path = config_path;
    let runtime = match AngaraRuntime::build(&config) {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: {error}");
            return EXIT_SERVER_ERROR;
        }
    };
    let result = runtime.block_on(async move {
        let handle = crate::control_write::ControlWriter::start(options).await?;
        wait_for_control_signal().await;
        let socket = handle.socket_path.clone();
        handle.shutdown().await;
        Ok::<PathBuf, std::io::Error>(socket)
    });
    match result {
        Ok(socket) => {
            println!("control writer stopped: {}", socket.display());
            runtime.shutdown();
            EXIT_OK
        }
        Err(error) => {
            eprintln!("error: {error}");
            runtime.shutdown();
            EXIT_SERVER_ERROR
        }
    }
}

async fn wait_for_control_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(signal) => signal,
                Err(_) => {
                    let _ = tokio::signal::ctrl_c().await;
                    return;
                }
            };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn run_tui<I>(args: I) -> u8
where
    I: IntoIterator<Item = OsString>,
{
    const USAGE: &str = "Usage: angara tui [--socket <path>] [--refresh <sec>]";
    let mut socket = PathBuf::from(crate::control_write::DEFAULT_SOCKET);
    let mut refresh = Some(Duration::from_secs(10));
    let mut arguments = args.into_iter();
    while let Some(argument) = arguments.next() {
        if argument == "--help" || argument == "-h" {
            println!("{USAGE}");
            return EXIT_OK;
        }
        if argument == "--socket" {
            let Some(value) = arguments.next() else {
                eprintln!("error: после --socket требуется путь");
                return EXIT_USAGE;
            };
            socket = PathBuf::from(value);
            continue;
        }
        if argument == "--refresh" {
            let Some(value) = arguments.next() else {
                eprintln!("error: после --refresh требуется число секунд");
                eprintln!("{USAGE}");
                return EXIT_USAGE;
            };
            let value = value.to_string_lossy();
            match parse_refresh(&value) {
                Ok(parsed) => refresh = parsed,
                Err(()) => {
                    eprintln!("error: --refresh принимает 0 или 2..300 секунд");
                    eprintln!("{USAGE}");
                    return EXIT_USAGE;
                }
            }
            continue;
        }
        if let Some(value) = argument
            .to_str()
            .and_then(|value| value.strip_prefix("--refresh="))
        {
            match parse_refresh(value) {
                Ok(parsed) => refresh = parsed,
                Err(()) => {
                    eprintln!("error: --refresh принимает 0 или 2..300 секунд");
                    eprintln!("{USAGE}");
                    return EXIT_USAGE;
                }
            }
            continue;
        }
        eprintln!("error: неподдерживаемый аргумент tui");
        eprintln!("{USAGE}");
        return EXIT_USAGE;
    }
    match crate::tui::run(&socket, refresh) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error}");
            EXIT_CONFIG_ERROR
        }
    }
}

fn usage_error(message: &str) -> u8 {
    eprintln!("error: {message}");
    eprintln!("{USAGE}");
    EXIT_USAGE
}

fn parse_refresh(value: &str) -> Result<Option<Duration>, ()> {
    let seconds = value.parse::<u64>().map_err(|_| ())?;
    match seconds {
        0 => Ok(None),
        2..=300 => Ok(Some(Duration::from_secs(seconds))),
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::{EXIT_USAGE, parse_refresh, run};
    use std::ffi::OsString;

    #[test]
    fn tui_refresh_bounds_are_strict() {
        assert_eq!(parse_refresh("0"), Ok(None));
        assert_eq!(
            parse_refresh("2").map(|value| value.unwrap().as_secs()),
            Ok(2)
        );
        assert_eq!(
            parse_refresh("300").map(|value| value.unwrap().as_secs()),
            Ok(300)
        );
        assert!(parse_refresh("1").is_err());
        assert!(parse_refresh("301").is_err());
        assert!(parse_refresh("abc").is_err());
    }

    #[test]
    fn tui_refresh_rejects_invalid_cli_values() {
        for value in ["1", "301", "abc"] {
            let args: Vec<OsString> = ["angara", "tui", "--refresh", value]
                .into_iter()
                .map(OsString::from)
                .collect();
            assert_eq!(run(args), EXIT_USAGE, "{value}");
        }
        let args: Vec<OsString> = ["angara", "tui", "--refresh", "--socket"]
            .into_iter()
            .map(OsString::from)
            .collect();
        assert_eq!(run(args), EXIT_USAGE);
    }
}
