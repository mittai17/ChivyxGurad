//! Read-only terminal evidence viewer.

mod evidence;

use std::{
    env,
    io::{self, IsTerminal, Stdout},
    panic,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};

use anyhow::{Context, Result, ensure};
use crossterm::{
    cursor::Show,
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::Line,
    widgets::{Block, Paragraph, Tabs, Wrap},
};

/// Local evidence sources; explicit report and receipt paths only affect their display tabs.
#[derive(Debug, clap::Args)]
#[command(
    after_help = "Keys: Tab / Shift+Tab switch views; Up / Down, Page Up / Page Down, \
    Home / End scroll; r reloads local files; q or Ctrl+C exits."
)]
pub(super) struct Inputs {
    /// Verify a local release packet offline.
    #[arg(long, value_name = "DIR")]
    packet: Option<PathBuf>,
    /// Display a `DiffReport` JSON file, instead of the packet's report.json.
    #[arg(long, value_name = "FILE")]
    report: Option<PathBuf>,
    /// Display a `ReceiptRecord` JSON file, instead of the packet's receipt.json.
    #[arg(long, value_name = "FILE")]
    receipt: Option<PathBuf>,
}

type DashboardTerminal = Terminal<CrosstermBackend<Stdout>>;

/// Opens the terminal viewer and restores terminal state before returning.
///
/// # Errors
/// Returns an error if the process is not attached to a terminal or terminal I/O fails.
pub(super) fn run(inputs: &Inputs) -> Result<()> {
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "dashboard requires a terminal on stdin and stdout"
    );
    let mut state = State::load(inputs);
    let _session = TerminalSession::enter()?;
    let result = Terminal::new(CrosstermBackend::new(io::stdout()))
        .context("initialize dashboard terminal")
        .and_then(|mut terminal| interact(&mut terminal, &mut state, inputs));
    let restored = TerminalSession::close().context("restore dashboard terminal");
    result.and(restored)
}

// A panic hook also restores the terminal in the release profile, which aborts on panic.
// Only this command installs it, and it performs no terminal I/O once the session closes.
static TERMINAL_ACTIVE: AtomicBool = AtomicBool::new(false);

struct TerminalSession;

impl TerminalSession {
    fn enter() -> Result<Self> {
        let hook = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            let _ = Self::restore();
            hook(info);
        }));
        enable_raw_mode().context("enable dashboard raw mode")?;
        let guard = Self;
        TERMINAL_ACTIVE.store(true, Ordering::Relaxed);
        execute!(io::stdout(), EnterAlternateScreen).context("enter dashboard screen")?;
        Ok(guard)
    }

    fn close() -> io::Result<()> {
        Self::restore()
    }

    fn restore() -> io::Result<()> {
        if !TERMINAL_ACTIVE.swap(false, Ordering::Relaxed) {
            return Ok(());
        }
        let raw = disable_raw_mode();
        let screen = execute!(io::stdout(), LeaveAlternateScreen);
        let cursor = execute!(io::stdout(), Show);
        raw.and(screen).and(cursor)
    }
}

impl Drop for TerminalSession {
    fn drop(&mut self) {
        let _ = Self::restore();
    }
}

const TABS: [&str; 3] = ["Verify", "Comparison", "Receipt"];

struct State {
    pages: [Vec<String>; TABS.len()],
    scroll: [u16; TABS.len()],
    tab: usize,
    height: u16,
    max_scroll: u16,
    highlight: Style,
}

impl State {
    fn load(inputs: &Inputs) -> Self {
        let highlight = Style::new().add_modifier(Modifier::BOLD | Modifier::REVERSED);
        let highlight = if env::var_os("NO_COLOR").is_some_and(|value| !value.is_empty()) {
            highlight
        } else {
            highlight.fg(Color::Cyan)
        };
        Self {
            pages: evidence::load(inputs),
            scroll: [0; TABS.len()],
            tab: if inputs.packet.is_some() {
                0
            } else if inputs.report.is_some() {
                1
            } else if inputs.receipt.is_some() {
                2
            } else {
                0
            },
            height: 1,
            max_scroll: 0,
            highlight,
        }
    }

    fn handle(&mut self, key: KeyEvent, inputs: &Inputs) -> bool {
        if key.kind == KeyEventKind::Release {
            return true;
        }
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return false;
        }
        let scroll = &mut self.scroll[self.tab];
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return false,
            KeyCode::Tab | KeyCode::Right => self.tab = (self.tab + 1) % TABS.len(),
            KeyCode::BackTab | KeyCode::Left => self.tab = (self.tab + TABS.len() - 1) % TABS.len(),
            KeyCode::Up => *scroll = scroll.saturating_sub(1),
            KeyCode::Down => *scroll = scroll.saturating_add(1).min(self.max_scroll),
            KeyCode::PageUp => *scroll = scroll.saturating_sub(self.height),
            KeyCode::PageDown => *scroll = scroll.saturating_add(self.height).min(self.max_scroll),
            KeyCode::Home => *scroll = 0,
            KeyCode::End => *scroll = self.max_scroll,
            KeyCode::Char('r') if key.kind == KeyEventKind::Press => {
                self.pages = evidence::load(inputs);
                self.scroll.fill(0);
            }
            _ => {}
        }
        true
    }

    fn draw(&mut self, frame: &mut Frame<'_>) {
        let area = frame.area();
        if area.width < 42 || area.height < 9 {
            frame.render_widget(Paragraph::new("Resize to 42×9 or press q."), area);
            return;
        }
        let [title, tabs, body, controls] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(2),
        ])
        .areas(area);
        frame.render_widget(
            Paragraph::new("ChivyxGurad  /  Local evidence").style(Style::new().bold()),
            title,
        );
        frame.render_widget(
            Tabs::new(TABS)
                .select(self.tab)
                .highlight_style(self.highlight),
            tabs,
        );
        let lines: Vec<_> = self.pages[self.tab]
            .iter()
            .map(|line| Line::raw(line.as_str()))
            .collect();
        let panel = Block::bordered();
        let Rect { width, height, .. } = panel.inner(body);
        let content = Paragraph::new(lines).block(panel).wrap(Wrap { trim: true });
        let total = u16::try_from(content.line_count(width.saturating_add(2))).unwrap_or(u16::MAX);
        self.height = height;
        self.max_scroll = total.saturating_sub(height);
        let cursor = &mut self.scroll[self.tab];
        *cursor = (*cursor).min(self.max_scroll);
        frame.render_widget(content.scroll((*cursor, 0)), body);
        let first = cursor.saturating_add(1);
        let last = cursor.saturating_add(height).min(total);
        frame.render_widget(
            Paragraph::new(vec![
                Line::raw(format!("Tab: views   ↑↓: scroll   {first}–{last}/{total}")),
                Line::raw("PgUp/PgDn: page   r: reload   q: quit"),
            ]),
            controls,
        );
    }
}

fn interact(terminal: &mut DashboardTerminal, state: &mut State, inputs: &Inputs) -> Result<()> {
    loop {
        terminal
            .draw(|frame| state.draw(frame))
            .context("draw dashboard")?;
        if let Event::Key(key) = event::read().context("read dashboard input")?
            && !state.handle(key, inputs)
        {
            return Ok(());
        }
    }
}
