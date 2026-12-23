//! The screens: the workspace list and the new-workspace form.

use std::io::{stdout, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::style::{Attribute, Color, Print, SetAttribute, SetForegroundColor};
use crossterm::terminal::{self, ClearType};
use crossterm::{cursor, execute, queue};

use crate::scope::Result;
use crate::workspaces::{self, Workspace};
use crate::{envfile, logo, opencode};

const REDS: [u8; 7] = [52, 88, 124, 160, 196, 203, 217];
const HELP: &str = "enter open   n new   e edit scope   q quit";

/// The checkout that holds .opencode/, opencode.json and engagements/.
pub fn project() -> PathBuf {
    std::env::var_os("AUTONOM_HOME")
        .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")), PathBuf::from)
}

pub fn root() -> PathBuf {
    project().join("engagements")
}

/// Raw mode on an alternate screen, restored when dropped.
struct Screen;

impl Screen {
    fn enter() -> std::io::Result<Screen> {
        terminal::enable_raw_mode()?;
        let screen = Screen;
        execute!(stdout(), terminal::EnterAlternateScreen, cursor::Hide)?;
        Ok(screen)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = execute!(
            stdout(),
            SetAttribute(Attribute::Reset),
            cursor::Show,
            terminal::LeaveAlternateScreen
        );
        let _ = terminal::disable_raw_mode();
    }
}

/// Write text at (x, y), cut to the screen. `shade` picks a red.
fn put(x: u16, y: u16, text: &str, shade: Option<usize>, extra: Attribute) -> std::io::Result<()> {
    let (width, height) = terminal::size()?;
    if y >= height || x + 1 >= width {
        return Ok(());
    }
    let cut: String = text.chars().take(usize::from(width - 1 - x)).collect();
    let colour = shade.map_or(Color::Reset, |s| Color::AnsiValue(REDS[s]));
    queue!(
        stdout(),
        cursor::MoveTo(x, y),
        SetAttribute(Attribute::Reset),
        SetAttribute(extra),
        SetForegroundColor(colour),
        Print(cut)
    )
}

fn draw_logo(step: u64, stars: &[logo::Star]) -> std::io::Result<u16> {
    let (width, height) = terminal::size()?;
    if width <= logo::WIDTH || height < logo::HEIGHT + 9 {
        put(2, 0, "AuToNoM", Some(4), Attribute::Bold)?;
        return Ok(2);
    }
    for (x, y, c, shade) in logo::cells(step, stars) {
        put(x, y, &c.to_string(), Some(shade), Attribute::Reset)?;
    }
    Ok(logo::HEIGHT + 1)
}

enum Action {
    Quit,
    New,
    Edit(Workspace),
    Open(Workspace),
}

fn is_interrupt(key: &KeyEvent) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c')
}

/// The next key press within `wait`.
fn key(wait: Duration) -> std::io::Result<Option<KeyEvent>> {
    if event::poll(wait)? {
        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Release {
                return Ok(Some(key));
            }
        }
    }
    Ok(None)
}

fn list_screen(selected: &mut usize, message: &str) -> std::io::Result<Action> {
    let _screen = Screen::enter()?;
    let stars = logo::make_stars(45);
    let (mut step, mut items) = (0u64, Vec::new());
    loop {
        if step % 40 == 0 {
            items = workspaces::list(&root());
        }
        *selected = (*selected).min(items.len().saturating_sub(1));
        queue!(stdout(), terminal::Clear(ClearType::All))?;
        let top = draw_logo(step, &stars)?;
        put(2, top, "WORKSPACES", Some(4), Attribute::Bold)?;
        let height = terminal::size()?.1;
        let rows = usize::from(height.saturating_sub(top + 5)).max(1);
        let first = (*selected + 1).saturating_sub(rows);
        if items.is_empty() {
            put(4, top + 2, "none yet: press n", None, Attribute::Reset)?;
        }
        for (line, item) in items.iter().enumerate().skip(first).take(rows) {
            let chosen = line == *selected;
            let text = format!(
                "{} {:<28.28} {:<8} {}",
                if chosen { '>' } else { ' ' },
                item.name,
                item.kind_name(),
                item.status
            );
            let (shade, weight) = if chosen {
                (Some(5), Attribute::Bold)
            } else {
                (None, Attribute::Reset)
            };
            put(2, top + 2 + (line - first) as u16, &text, shade, weight)?;
        }
        let bottom = height.saturating_sub(1);
        put(
            2,
            bottom.saturating_sub(1),
            message,
            Some(5),
            Attribute::Reset,
        )?;
        put(2, bottom, HELP, None, Attribute::Dim)?;
        stdout().flush()?;
        step += 2;
        let Some(pressed) = key(Duration::from_millis(60))? else {
            continue;
        };
        if is_interrupt(&pressed) {
            return Ok(Action::Quit);
        }
        match pressed.code {
            KeyCode::Char('q') | KeyCode::Esc => return Ok(Action::Quit),
            KeyCode::Up | KeyCode::Char('k') => *selected = selected.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => *selected += 1,
            KeyCode::Char('n') => return Ok(Action::New),
            KeyCode::Char('e') if !items.is_empty() => {
                return Ok(Action::Edit(items[*selected].clone()))
            }
            KeyCode::Enter if !items.is_empty() => {
                return Ok(Action::Open(items[*selected].clone()))
            }
            _ => {}
        }
    }
}

/// Read one line of text. None means cancelled.
fn ask(line: u16, question: &str) -> std::io::Result<Option<String>> {
    put(2, line, question, Some(5), Attribute::Reset)?;
    let mut text = String::new();
    loop {
        let width = usize::from(terminal::size()?.0.saturating_sub(6));
        let skip = text.chars().count().saturating_sub(width);
        let shown: String = text.chars().skip(skip).collect();
        queue!(
            stdout(),
            cursor::MoveTo(4, line + 1),
            terminal::Clear(ClearType::UntilNewLine)
        )?;
        put(4, line + 1, &shown, None, Attribute::Reset)?;
        queue!(
            stdout(),
            cursor::MoveTo(4 + shown.chars().count() as u16, line + 1),
            cursor::Show
        )?;
        stdout().flush()?;
        let Some(pressed) = key(Duration::from_secs(3600))? else {
            continue;
        };
        if is_interrupt(&pressed) {
            return Ok(None);
        }
        match pressed.code {
            KeyCode::Esc => return Ok(None),
            KeyCode::Enter => return Ok(Some(text.trim().to_string())),
            KeyCode::Backspace => {
                text.pop();
            }
            KeyCode::Char(c) if !c.is_control() && text.chars().count() < 200 => text.push(c),
            _ => {}
        }
    }
}

/// Returns a message for the list screen.
fn new_screen() -> std::io::Result<String> {
    let _screen = Screen::enter()?;
    let clear = || -> std::io::Result<()> { queue!(stdout(), terminal::Clear(ClearType::All)) };
    clear()?;
    put(
        2,
        0,
        "NEW WORKSPACE   (Esc cancels)",
        Some(4),
        Attribute::Bold,
    )?;
    let mut answers = Vec::new();
    let mut line = 2;
    for (_, question) in workspaces::FIELDS {
        if line + 2 > terminal::size()?.1 {
            clear()?;
            line = 0;
        }
        match ask(line, question)? {
            Some(answer) => answers.push(answer),
            None => return Ok("cancelled".into()),
        }
        line += 3;
    }
    Ok(match workspaces::create(&root(), &answers) {
        Ok(()) => format!("created {}", answers[0]),
        Err(reason) => format!("not created: {reason}"),
    })
}

pub fn edit_workspace(item: &Workspace) -> Result<String> {
    let path = root().join(&item.name).join("scope.txt");
    if !path.exists() {
        std::fs::copy(root().join("scope.example.txt"), &path)
            .map_err(|e| format!("cannot create scope.txt: {e}"))?;
    }
    let editor = std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .unwrap_or_default();
    let mut words = editor.split_whitespace();
    Command::new(words.next().unwrap_or("vi"))
        .args(words)
        .arg(&path)
        .status()
        .map_err(|e| format!("cannot start the editor: {e}"))?;
    let status = workspaces::describe(&root(), &item.name).status;
    Ok(format!("{}: {status}", item.name))
}

pub fn open_workspace(project: &Path, name: &str) -> Result<()> {
    // Re-read: the list on screen may be a few seconds old.
    let folder = project.join("engagements").join(name);
    let item = workspaces::describe(&project.join("engagements"), name);
    if !item.ready() {
        return Err(format!(
            "{name}: {}. Edit its scope.txt first.",
            item.status
        ));
    }
    println!("Opening {name} in OpenCode...");
    let settings = envfile::load(&project.join(".env"))?;
    let chosen = std::env::var("AUTONOM_MODEL")
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| settings.get("AUTONOM_MODEL").cloned());
    let model = chosen.as_deref().map(envfile::model_ref).transpose()?;
    let session = opencode::session_for(project, &folder, &item, model, &mut opencode::api)?;
    let mut command = Command::new("opencode");
    command.args(["--session", &session]).current_dir(project);
    if !settings.is_empty() {
        // The background service never sees our environment; a private one does.
        command.arg("--standalone");
    }
    // Variables already set in the shell win over .env.
    command.envs(
        settings
            .iter()
            .filter(|(key, _)| std::env::var_os(key).is_none()),
    );
    command
        .status()
        .map_err(|e| format!("cannot start opencode: {e}"))?;
    Ok(())
}

pub fn run() -> std::io::Result<()> {
    let (mut selected, mut message) = (0, String::new());
    loop {
        message = match list_screen(&mut selected, &message)? {
            Action::Quit => return Ok(()),
            Action::New => new_screen()?,
            Action::Edit(item) => edit_workspace(&item).unwrap_or_else(|reason| reason),
            Action::Open(item) => open_workspace(&project(), &item.name)
                .err()
                .unwrap_or_default(),
        };
    }
}
