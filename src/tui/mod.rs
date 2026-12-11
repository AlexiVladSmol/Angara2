//! Terminal control panel (Ratatui + Crossterm).
//!
//! The terminal layer only renders a [`viewmodel::ViewModel`] and turns input
//! into actions. Network/protocol work lives in [`client`].

pub mod client;
pub mod view;
pub mod viewmodel;

use std::io;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::mpsc::SyncSender;
use std::time::{Duration, Instant};

use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::control::ReloadOutcome;
use crate::control_protocol::{
    AccessChange, ApiError, Event as ControlEvent, EventEnvelope, Response, WriteOutcome,
};
use client::{Client, Command, Update};
use viewmodel::{FormKind, Pending, Screen, ViewModel};

const SIGNAL_HUP: i32 = 1;
const SIGNAL_QUIT: i32 = 3;
const SIGNAL_TERM: i32 = 15;

static TERMINATION_SIGNAL: AtomicI32 = AtomicI32::new(0);

/// Runs the TUI until the operator quits or the terminal is lost.
///
/// Returns `0` for a normal quit, or `128 + signal` when the process was
/// asked to terminate with `SIGHUP`, `SIGQUIT` or `SIGTERM`.
pub fn run(socket: &std::path::Path, refresh: Option<Duration>) -> io::Result<u8> {
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tui requires an interactive terminal",
        ));
    }
    install_signal_handlers()?;
    let mut terminal = ratatui::init();
    let result = run_terminal(&mut terminal, socket, refresh);
    ratatui::restore();
    let signal = TERMINATION_SIGNAL.swap(0, Ordering::SeqCst);
    exit_code(signal, result)
}

fn exit_code(signal: i32, result: io::Result<()>) -> io::Result<u8> {
    if signal != 0 {
        Ok((128 + signal) as u8)
    } else {
        result?;
        Ok(0)
    }
}

fn install_signal_handlers() -> io::Result<()> {
    let (ready, wait) = std::sync::mpsc::sync_channel(1);
    let fallback = ready.clone();
    std::thread::Builder::new()
        .name("angara-tui-signals".to_owned())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = fallback.try_send(Err(error));
                    return;
                }
            };
            if let Err(error) = runtime.block_on(wait_for_signal(ready)) {
                let _ = fallback.try_send(Err(error));
            }
        })
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("cannot start the TUI signal handler: {error}"),
            )
        })?;
    match wait.recv() {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "TUI signal handler exited before initialization",
        )),
    }
}

async fn wait_for_signal(ready: SyncSender<io::Result<()>>) -> io::Result<()> {
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let mut quit = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::quit())?;
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    ready
        .send(Ok(()))
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "TUI signal receiver is gone"))?;
    let signal = tokio::select! {
        _ = hup.recv() => SIGNAL_HUP,
        _ = quit.recv() => SIGNAL_QUIT,
        _ = terminate.recv() => SIGNAL_TERM,
    };
    TERMINATION_SIGNAL.store(signal, Ordering::SeqCst);
    let second = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        tokio::select! {
            _ = hup.recv() => SIGNAL_HUP,
            _ = quit.recv() => SIGNAL_QUIT,
            _ = terminate.recv() => SIGNAL_TERM,
        }
    })
    .await;
    let code = match second {
        Ok(signal) => signal,
        Err(_) => signal,
    };
    std::process::exit(128 + code)
}

use std::io::IsTerminal;

fn run_terminal(
    terminal: &mut DefaultTerminal,
    socket: &std::path::Path,
    refresh: Option<Duration>,
) -> io::Result<()> {
    let client = Client::start(socket.to_path_buf());
    let mut model = ViewModel::new();
    model.set_connected(false);
    client.send(model.refresh_all_command());
    let mut next_refresh = refresh.map(|interval| Instant::now() + interval);
    loop {
        if TERMINATION_SIGNAL.load(Ordering::SeqCst) != 0 {
            return Ok(());
        }
        while let Some(update) = client.try_update() {
            apply_update(&mut model, update, &client);
        }
        if model.should_quit {
            return Ok(());
        }
        if let (Some(interval), Some(deadline)) = (refresh, next_refresh)
            && Instant::now() >= deadline
        {
            let now = Instant::now();
            let busy = client.is_busy();
            if !busy {
                for command in model.timer_commands() {
                    client.send_background(command);
                }
            }
            next_refresh = Some(next_refresh_deadline(now, interval, busy));
        }
        terminal.draw(|frame| view::draw(frame, &model))?;
        match event::poll(std::time::Duration::from_millis(100)) {
            Ok(true) => match event::read() {
                Ok(Event::Key(key)) if key.kind == KeyEventKind::Press => {
                    handle_key(&mut model, key, &client);
                }
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            },
            Ok(false) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

/// Retry quickly while a request is in flight, otherwise wait one interval.
fn next_refresh_deadline(now: Instant, interval: Duration, busy: bool) -> Instant {
    if busy {
        now + Duration::from_millis(200)
    } else {
        now + interval
    }
}

fn apply_update(model: &mut ViewModel, update: Update, client: &Client) {
    let refresh_all = update_requires_refresh_all(&update);
    match update {
        Update::Connected => model.set_connected(true),
        Update::Disconnected(message) => model.set_connected_error(message),
        Update::Snapshot(snapshot) => model.apply_snapshot(snapshot),
        Update::RefreshSnapshot(snapshot) => model.apply_refresh_snapshot(snapshot),
        Update::Status(status) => model.apply_status(status),
        Update::Connections(page) => model.apply_connections(page),
        Update::Users(page) => model.apply_users(page),
        Update::Blocks(page) => model.apply_blocks(page),
        Update::Access(page) => model.apply_access(page),
        Update::Config(state) => model.apply_config(state),
        Update::Events(page) => model.apply_events(page),
        Update::Event(event) => {
            let kind = event.kind;
            model.apply_event(event);
            match kind {
                crate::control_protocol::EventKind::UsersSaved
                | crate::control_protocol::EventKind::BlockExpired => {
                    client.send_background(Command::RefreshUsers {
                        query: model.filter.clone(),
                        offset: model.offset_for(Screen::Users),
                    });
                    client.send_background(Command::RefreshBlocks {
                        query: model.filter.clone(),
                        offset: model.offset_for(Screen::Blocks),
                    });
                }
                crate::control_protocol::EventKind::ConfigSaved
                | crate::control_protocol::EventKind::ConfigApplied
                | crate::control_protocol::EventKind::ConfigRejected => {
                    client.send_background(model.refresh_all_command());
                }
                crate::control_protocol::EventKind::Resync => {
                    client.send_background(model.refresh_all_command());
                }
            }
        }
        Update::Resync => {
            model.status_message = "пропущены события · обновляю снимок".to_owned();
            client.send_background(model.refresh_all_command());
        }
        Update::Write(outcome) => {
            model.apply_write(outcome);
            client.send_background(model.refresh_all_command());
        }
        Update::Reload(outcome) => {
            model.apply_reload(outcome);
            client.send_background(model.refresh_all_command());
        }
        Update::Preview(preview) => model.apply_preview(preview),
        Update::Error(error) => {
            model.apply_error(error);
            client.send_background(Command::RefreshConfig);
        }
        Update::BackgroundError(error) => {
            model.apply_background_error(error);
            client.send_background(Command::RefreshConfig);
        }
    }
    if refresh_all {
        client.send_background(model.refresh_all_command());
    }
}

pub(crate) fn update_requires_refresh_all(update: &Update) -> bool {
    matches!(update, Update::Snapshot(_))
}

fn handle_key(model: &mut ViewModel, key: KeyEvent, client: &Client) {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        model.should_quit = true;
        return;
    }
    if model.confirm.is_some() {
        match key.code {
            KeyCode::Enter => confirm(model, client),
            KeyCode::Esc | KeyCode::Char('n') => model.confirm = None,
            _ => {}
        }
        return;
    }
    if model.form.is_some() {
        handle_form_key(model, key, client);
        return;
    }
    if model.preview.is_some() {
        match key.code {
            KeyCode::Enter => confirm_preview(model, client),
            KeyCode::Esc => model.preview = None,
            _ => {}
        }
        return;
    }
    if model.palette {
        match key.code {
            KeyCode::Esc => model.palette = false,
            KeyCode::Char('q') => model.should_quit = true,
            KeyCode::Char('?') => {
                model.palette = false;
                model.help = true;
            }
            KeyCode::Char('1') => {
                model.switch_screen(Screen::Overview);
                client.send(model.search_command());
            }
            KeyCode::Char('2') => {
                model.switch_screen(Screen::Routes);
                client.send(model.search_command());
            }
            KeyCode::Char('3') => {
                model.switch_screen(Screen::Connections);
                client.send(model.search_command());
            }
            KeyCode::Char('4') => {
                model.switch_screen(Screen::Users);
                client.send(model.search_command());
            }
            KeyCode::Char('5') => {
                model.switch_screen(Screen::Blocks);
                client.send(model.search_command());
            }
            KeyCode::Char('6') => {
                model.switch_screen(Screen::Access);
                client.send(model.search_command());
            }
            KeyCode::Char('7') => {
                model.switch_screen(Screen::Config);
                client.send(model.search_command());
            }
            KeyCode::Char('8') => {
                model.switch_screen(Screen::Events);
                client.send(model.search_command());
            }
            _ => {}
        }
        return;
    }
    if model.help {
        if matches!(
            key.code,
            KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q')
        ) {
            model.help = false;
        }
        return;
    }
    if model.search_active {
        match key.code {
            KeyCode::Enter => {
                model.search_active = false;
                client.send(model.search_command());
            }
            KeyCode::Esc => {
                model.search_active = false;
                model.filter.clear();
                client.send(model.search_command());
            }
            KeyCode::Backspace => {
                model.filter.pop();
            }
            KeyCode::Char(character) if model.filter.len() < 64 && !character.is_control() => {
                model.filter.push(character);
            }
            _ => {}
        }
        return;
    }
    match key.code {
        KeyCode::Char('q') => model.should_quit = true,
        KeyCode::Char('?') => model.help = true,
        KeyCode::Char('p') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            model.palette = true;
        }
        KeyCode::Char('/') => model.search_active = true,
        KeyCode::Char('1') => {
            model.switch_screen(Screen::Overview);
            client.send(model.search_command());
        }
        KeyCode::Char('2') => {
            model.switch_screen(Screen::Routes);
            client.send(model.search_command());
        }
        KeyCode::Char('3') => {
            model.switch_screen(Screen::Connections);
            client.send(model.search_command());
        }
        KeyCode::Char('4') => {
            model.switch_screen(Screen::Users);
            client.send(model.search_command());
        }
        KeyCode::Char('5') => {
            model.switch_screen(Screen::Blocks);
            client.send(model.search_command());
        }
        KeyCode::Char('6') => {
            model.switch_screen(Screen::Access);
            client.send(model.search_command());
        }
        KeyCode::Char('7') => {
            model.switch_screen(Screen::Config);
            client.send(model.search_command());
        }
        KeyCode::Char('8') => {
            model.switch_screen(Screen::Events);
            client.send(model.search_command());
        }
        KeyCode::Right => {
            model.switch_screen(model.screen.next());
            client.send(model.search_command());
        }
        KeyCode::Left => {
            model.switch_screen(model.screen.previous());
            client.send(model.search_command());
        }
        KeyCode::Down | KeyCode::Char('j') => model.select_next(),
        KeyCode::Up | KeyCode::Char('k') => model.select_previous(),
        KeyCode::PageDown => model.select_page(1),
        KeyCode::PageUp => model.select_page(-1),
        KeyCode::Esc => {
            model.clear_transient();
            client.send(model.search_command());
        }
        KeyCode::Char('r') => client.send(model.search_command()),
        KeyCode::Char('f') if model.screen == Screen::Events => model.cycle_event_filter(),
        KeyCode::Char(']') => {
            model.next_page();
            client.send(model.search_command());
        }
        KeyCode::Char('[') => {
            model.previous_page();
            client.send(model.search_command());
        }
        KeyCode::Char('c') if model.screen == Screen::Config => {
            client.send(Command::ConfigValidate);
        }
        KeyCode::Char('A') if model.screen == Screen::Config => {
            if let Some(version) = model.disk_config_version() {
                model.confirm = Some(viewmodel::Confirm {
                    title: "Применить конфигурацию".to_owned(),
                    detail: "Проверить и применить файл с диска? Активное поколение изменится только после успешного reload."
                        .to_owned(),
                    pending: Pending::ConfigApply {
                        expected_version: version,
                    },
                });
            }
        }
        KeyCode::Char('a') => action_add(model, client),
        KeyCode::Char('e') | KeyCode::Char('p') if model.screen == Screen::Users => {
            action_edit(model);
        }
        KeyCode::Char('b') if model.screen == Screen::Users => {
            model.start_block_form();
        }
        KeyCode::Char('u') if model.screen == Screen::Users => {
            model.start_clear_user_block();
        }
        KeyCode::Char('e') => action_edit(model),
        KeyCode::Char('d') => action_delete(model),
        KeyCode::Char('x') if model.screen == Screen::Blocks => action_delete(model),
        KeyCode::Char('J') => action_move(model, true, client),
        KeyCode::Char('K') => action_move(model, false, client),
        KeyCode::Char('v') if model.screen == Screen::Access => {
            model.cycle_access_section();
            client.send(model.search_command());
        }
        KeyCode::Char('i') if model.screen == Screen::Access => {
            model.start_ip_default_form();
        }
        KeyCode::Char('s') if model.screen == Screen::Access => {
            model.start_source_form();
        }
        KeyCode::Char('x') if model.screen == Screen::Access => {
            model.start_source_remove();
        }
        KeyCode::Enter => action_enter(model, client),
        _ => {}
    }
}

fn action_add(model: &mut ViewModel, _client: &Client) {
    match model.screen {
        Screen::Users => model.start_add_user(),
        Screen::Blocks => model.start_block_form(),
        Screen::Access => model.start_access_form(None),
        _ => {}
    }
}

fn action_edit(model: &mut ViewModel) {
    match model.screen {
        Screen::Users => model.start_password_form(),
        Screen::Blocks => model.start_block_edit(),
        Screen::Access => model.start_access_form(Some(model.selected_index())),
        _ => {}
    }
}

fn action_delete(model: &mut ViewModel) {
    if let Some(pending) = model.delete_pending() {
        model.confirm = Some(viewmodel::Confirm {
            title: "Подтверждение".to_owned(),
            detail: model.delete_detail(),
            pending,
        });
    }
}

fn action_move(model: &mut ViewModel, down: bool, _client: &Client) {
    if model.screen != Screen::Access {
        return;
    }
    model.move_rule(down);
}

fn action_enter(model: &mut ViewModel, client: &Client) {
    match model.screen {
        Screen::Config => {
            client.send(Command::ConfigValidate);
        }
        Screen::Users => model.start_password_form(),
        Screen::Blocks => model.start_block_edit(),
        Screen::Access => model.start_access_form(Some(model.selected_index())),
        _ => {}
    }
}

fn handle_form_key(model: &mut ViewModel, key: KeyEvent, client: &Client) {
    let Some(form) = model.form.as_mut() else {
        return;
    };
    match key.code {
        KeyCode::Esc => {
            if model.form_is_dirty() {
                let subject = model
                    .form
                    .as_ref()
                    .and_then(|form| {
                        form.subject.clone().or_else(|| {
                            form.fields
                                .first()
                                .map(|field| field.value.as_str().to_owned())
                                .filter(|value| !value.is_empty())
                        })
                    })
                    .unwrap_or_else(|| "форма".to_owned());
                model.confirm = Some(viewmodel::Confirm {
                    title: "Отменить изменения?".to_owned(),
                    detail: format!("Несохранённые данные формы «{subject}» будут потеряны."),
                    pending: Pending::DiscardForm,
                });
            } else {
                model.discard_form();
            }
        }
        KeyCode::Tab => form.focus_next(false),
        KeyCode::BackTab => form.focus_next(true),
        KeyCode::Up => form.focus_next(true),
        KeyCode::Down => form.focus_next(false),
        KeyCode::Left => {
            form.adjust_choice(-1);
        }
        KeyCode::Right => {
            form.adjust_choice(1);
        }
        KeyCode::Char(' ') if form.has_choices() => {
            form.adjust_choice(1);
        }
        KeyCode::Enter => {
            if let Some((kind, username)) = model.take_submission() {
                submit(model, client, kind, username);
            }
        }
        KeyCode::Backspace => form.backspace(),
        KeyCode::Char(character) if !character.is_control() => form.push(character),
        _ => {}
    }
}

fn submit(model: &mut ViewModel, client: &Client, kind: FormKind, username: Option<String>) {
    let operation_id = next_operation_id();
    let command = match kind {
        FormKind::AddUser => {
            let Some((password, confirmation, expected)) = model.take_password_fields() else {
                return;
            };
            Command::UserAdd {
                username: username.unwrap_or_default(),
                password,
                password_confirm: confirmation,
                operation_id,
                expected_version: expected,
            }
        }
        FormKind::ChangePassword => {
            let Some((password, confirmation, expected)) = model.take_password_fields() else {
                return;
            };
            Command::UserPassword {
                username: username.unwrap_or_default(),
                password,
                password_confirm: confirmation,
                operation_id,
                expected_version: expected,
            }
        }
        FormKind::SetBlock { permanent: _ } => {
            let Some((until, expected)) = model.take_block_fields() else {
                return;
            };
            Command::BlockSet {
                username: username.unwrap_or_default(),
                permanent: until.is_none(),
                until,
                expected_version: expected,
            }
        }
        FormKind::Source { remove } => {
            let Some((value, index, expected)) = model.take_source_fields() else {
                return;
            };
            let change = if remove {
                AccessChange::SourceRemove {
                    index: index.unwrap_or(0),
                }
            } else {
                AccessChange::SourceAdd {
                    value: value.unwrap_or_default(),
                    index: None,
                }
            };
            model.preview_change = Some(change.clone());
            Command::AccessPreview {
                change,
                expected_version: expected,
            }
        }
        FormKind::Rule { index } => {
            let Some((draft, expected)) = model.take_rule_fields() else {
                return;
            };
            let change = match index {
                Some(index) => AccessChange::RuleUpdate { index, rule: draft },
                None => AccessChange::RuleCreate {
                    index: None,
                    rule: draft,
                },
            };
            model.preview_change = Some(change.clone());
            Command::AccessPreview {
                change,
                expected_version: expected,
            }
        }
        FormKind::IpRule { index } => {
            let Some((draft, expected)) = model.take_ip_rule_fields() else {
                return;
            };
            let change = match index {
                Some(index) => AccessChange::IpUpdate { index, rule: draft },
                None => AccessChange::IpCreate {
                    index: None,
                    rule: draft,
                },
            };
            model.preview_change = Some(change.clone());
            Command::AccessPreview {
                change,
                expected_version: expected,
            }
        }
        FormKind::IpDefault => {
            let Some((value, expected)) = model.take_default_fields() else {
                return;
            };
            let change = AccessChange::IpDefault { value };
            model.preview_change = Some(change.clone());
            Command::AccessPreview {
                change,
                expected_version: expected,
            }
        }
    };
    model.pending = true;
    client.send(command);
}

fn confirm(model: &mut ViewModel, client: &Client) {
    let Some(confirm) = model.confirm.clone() else {
        return;
    };
    model.confirm = None;
    match confirm.pending {
        Pending::ClearBlock {
            username,
            expected_version,
        } => {
            model.pending = true;
            client.send(Command::BlockClear {
                username,
                expected_version,
            });
        }
        Pending::DeleteRule { change } => {
            model.pending = true;
            client.send(Command::AccessApply {
                change,
                expected_version: model.config_version().unwrap_or_default(),
            });
        }
        Pending::MoveRule { change } => {
            model.pending = true;
            client.send(Command::AccessApply {
                change,
                expected_version: model.config_version().unwrap_or_default(),
            });
        }
        Pending::ConfigApply { expected_version } => {
            model.pending = true;
            client.send(Command::ConfigApply { expected_version });
        }
        Pending::DiscardForm => model.discard_form(),
    }
}

fn confirm_preview(model: &mut ViewModel, client: &Client) {
    let Some(preview) = model.preview.take() else {
        return;
    };
    model.pending = true;
    client.send(Command::AccessApply {
        change: preview.change,
        expected_version: model.config_version().unwrap_or_default(),
    });
}

fn next_operation_id() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    format!(
        "tui-{}-{}-{}",
        std::process::id(),
        nanos,
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// Re-exported so the terminal module can keep one small error rendering path.
pub fn describe_error(error: &ApiError) -> String {
    match error.code {
        crate::control_protocol::ErrorCode::Conflict => "конфликт версии",
        crate::control_protocol::ErrorCode::Unauthorized => "нет права изменения",
        crate::control_protocol::ErrorCode::InvalidCandidate => "кандидат отклонён",
        crate::control_protocol::ErrorCode::RestartRequired => "требуется перезапуск",
        crate::control_protocol::ErrorCode::UnknownResult => "результат неизвестен",
        crate::control_protocol::ErrorCode::ResyncRequired => "нужен новый снимок",
        _ => "ошибка",
    }
    .to_owned()
}

// Keep these imports used by the protocol-facing helpers above.
#[allow(dead_code)]
fn _protocol_types(
    _: &ControlEvent,
    _: &EventEnvelope,
    _: &Response,
    _: &WriteOutcome,
    _: &ReloadOutcome,
) {
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_protocol::UserStatus;
    use crate::tui::viewmodel::Field;
    use zeroize::Zeroizing;

    #[test]
    fn signal_code_wins_over_normal_and_error_results() {
        assert_eq!(exit_code(0, Ok(())).unwrap(), 0);
        assert_eq!(exit_code(SIGNAL_TERM, Ok(())).unwrap(), 143);
        let error = io::Error::other("terminal closed");
        assert_eq!(exit_code(SIGNAL_HUP, Err(error)).unwrap(), 129);
        let error = io::Error::other("terminal closed");
        assert!(exit_code(0, Err(error)).is_err());
    }
    #[test]
    fn refresh_deadline_retries_quickly_only_while_busy() {
        let now = Instant::now();
        let interval = Duration::from_secs(10);
        assert_eq!(
            next_refresh_deadline(now, interval, true),
            now + Duration::from_millis(200)
        );
        assert_eq!(next_refresh_deadline(now, interval, false), now + interval);
    }

    #[test]
    fn background_refresh_error_is_not_written_into_an_open_form() {
        let client = test_client();
        let mut model = ViewModel::new();
        model.start_add_user();
        apply_update(
            &mut model,
            Update::BackgroundError(ApiError::new(
                crate::control_protocol::ErrorCode::Internal,
                "writer unavailable",
            )),
            &client,
        );
        assert!(model.form.as_ref().unwrap().error.is_none());
        assert!(model.error.is_some());
    }

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn test_client() -> Client {
        Client::start(std::path::PathBuf::from("/tmp/angara-tui-missing.sock"))
    }

    #[test]
    fn arrows_switch_screens_and_stay_inactive_while_searching() {
        let client = test_client();
        let mut model = ViewModel::new();
        handle_key(&mut model, key(KeyCode::Right), &client);
        assert_eq!(model.screen, Screen::Routes);
        handle_key(&mut model, key(KeyCode::Right), &client);
        assert_eq!(model.screen, Screen::Connections);
        handle_key(&mut model, key(KeyCode::Left), &client);
        assert_eq!(model.screen, Screen::Routes);
        model.search_active = true;
        handle_key(&mut model, key(KeyCode::Right), &client);
        assert_eq!(model.screen, Screen::Routes);
    }

    #[test]
    fn form_arrows_focus_fields_and_rotate_choices() {
        let client = test_client();
        let mut model = ViewModel::new();
        model.switch_screen(Screen::Access);
        model.start_ip_default_form();
        handle_key(&mut model, key(KeyCode::Right), &client);
        assert_eq!(
            model.form.as_ref().unwrap().fields[0].value.as_str(),
            "public_only"
        );
        handle_key(&mut model, key(KeyCode::Char(' ')), &client);
        assert_eq!(
            model.form.as_ref().unwrap().fields[0].value.as_str(),
            "deny"
        );
        model.form.as_mut().unwrap().fields.push(Field {
            label: "other",
            value: Zeroizing::new(String::new()),
            secret: false,
            choices: None,
        });
        handle_key(&mut model, key(KeyCode::Down), &client);
        assert_eq!(model.form.as_ref().unwrap().focus, 1);
        handle_key(&mut model, key(KeyCode::Up), &client);
        assert_eq!(model.form.as_ref().unwrap().focus, 0);
    }

    #[test]
    fn users_screen_starts_block_and_clear_actions() {
        let client = test_client();
        let mut model = ViewModel::new();
        model.switch_screen(Screen::Users);
        model.snapshot = Some(snapshot_for_keys());
        model.users = vec![
            UserStatus {
                username: "alice".to_owned(),
                block: "active".to_owned(),
                blocked_until: None,
                remaining_seconds: None,
            },
            UserStatus {
                username: "bob".to_owned(),
                block: "permanent".to_owned(),
                blocked_until: None,
                remaining_seconds: None,
            },
        ];
        model.selected[Screen::Users.index()] = 1;
        handle_key(&mut model, key(KeyCode::Char('b')), &client);
        assert_eq!(model.form.as_ref().unwrap().fields[0].value.as_str(), "bob");
        model.form = None;
        handle_key(&mut model, key(KeyCode::Char('u')), &client);
        assert!(model.confirm.is_some());
    }

    fn snapshot_for_keys() -> crate::control_protocol::Snapshot {
        crate::control_protocol::Snapshot {
            proxy: crate::control_protocol::ProxySnapshot {
                api_version: 1,
                instance_id: "test".to_owned(),
                generation: 1,
                config_version: "sha256:00".to_owned(),
                users_version: Some("sha256:11".to_owned()),
                config_path: "/etc/angara/angara.toml".to_owned(),
                users_path: None,
                status: crate::control::StatusSnapshot {
                    lifecycle: crate::control::Lifecycle::Running,
                    generation: 1,
                    config_version: "sha256:00".to_owned(),
                    users_version: Some("sha256:11".to_owned()),
                    live_generations: 1,
                    uptime_ms: 1,
                    worker_threads: 1,
                    listeners: Vec::new(),
                    egress: Vec::new(),
                    max_client_connections: 1,
                    max_connections: 1,
                    client_active: 0,
                    outbound_active: 0,
                    tls_active: 0,
                    connect_active: 0,
                    auth_active: 0,
                    dns_active: 0,
                    pool_idle: 0,
                    pool_leased: 0,
                    reload_busy: false,
                    last_reload: None,
                },
                access: crate::control::AccessSummary {
                    source_allow: Vec::new(),
                    rule_count: 0,
                    ip_rule_count: 0,
                    ip_default: "deny".to_owned(),
                },
                routing: crate::control_protocol::RoutingSummary {
                    default_egress: "system".to_owned(),
                    default_parent: None,
                    rule_count: 0,
                },
                counters: crate::control_protocol::CounterSummary::default(),
                user_count: 0,
                block_count: 0,
                connection_count: 0,
                limits: crate::control_protocol::ApiLimits::default(),
            },
            event_cursor: 0,
            writable: true,
        }
    }
}
