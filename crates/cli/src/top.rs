//! `avi top`: full-screen live counter view.

use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use avi_core::maps::is_loaded;
use avi_core::stats::{ObsStats, Stats};
use crossterm::event::{self, Event, KeyCode};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::prelude::*;
use ratatui::widgets::{Bar, BarChart, BarGroup, Block, Borders, Paragraph, Row, Table};

/// Runs the full-screen live counter view until 'q' or Esc.
pub fn run() -> Result<()> {
    if !is_loaded() {
        bail!("datapath not attached; run `avi up` first");
    }
    enable_raw_mode()?;
    let mut out = std::io::stdout();
    execute!(out, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(out);
    let mut term = Terminal::new(backend)?;
    let mut prev = Stats::read().unwrap_or_default();
    let res = run_top(&mut term, &mut prev);
    disable_raw_mode().ok();
    execute!(term.backend_mut(), LeaveAlternateScreen).ok();
    term.show_cursor().ok();
    res
}

/// Draw/poll loop for `top`.
fn run_top<B: Backend>(term: &mut Terminal<B>, prev: &mut Stats) -> Result<()> {
    let mut at = Instant::now();
    loop {
        let s = Stats::read().unwrap_or_default();
        let o = ObsStats::read().unwrap_or_default();
        let admit = s.admitted();
        let block = s.blocked();
        let total = (admit + block).max(1);
        // Per-second rates since the last frame.
        let dt = at.elapsed().as_secs_f64().max(1e-3);
        at = Instant::now();
        let admit_ps = s.admitted().saturating_sub(prev.admitted()) as f64 / dt;
        let block_ps = s.blocked().saturating_sub(prev.blocked()) as f64 / dt;
        *prev = s.clone();

        term.draw(|f| {
            let area = f.area();
            let rows = Layout::vertical([
                Constraint::Length(3),
                Constraint::Length(9),
                Constraint::Min(6),
                Constraint::Length(1),
            ])
            .split(area);

            let pct = 100.0 * admit as f64 / total as f64;
            let header = Paragraph::new(format!(
                "admitted {admit} ({pct:.1}%, {admit_ps:.0}/s)   blocked {block} ({block_ps:.0}/s)"
            ))
            .block(Block::default().borders(Borders::ALL).title(" avi top "));
            f.render_widget(header, rows[0]);

            let tiers = BarChart::default()
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .title(" queries by tier "),
                )
                .bar_width(9)
                .data(
                    BarGroup::default().bars(&[
                        Bar::default()
                            .label(Line::from("T0 unk"))
                            .value(s.get("queries_t0")),
                        Bar::default()
                            .label(Line::from("T1 ret"))
                            .value(s.get("queries_t1")),
                        Bar::default()
                            .label(Line::from("T2 prv"))
                            .value(s.get("queries_t2")),
                    ]),
                );
            f.render_widget(tiers, rows[1]);

            let drops = [
                ("source", s.get("drop_source")),
                ("prefix", s.get("drop_prefix")),
                ("pool", s.get("drop_pool")),
                ("heavy", s.get("drop_heavy")),
                ("banned", s.get("drop_banned")),
                ("slip (TX)", s.get("tx_slip")),
                ("cookie ok", s.get("cookie_ok")),
                ("promote T1", s.get("promote_t1")),
                ("nxdomain%", (o.nxdomain_ratio() * 100.0) as u64),
                ("tcp proofs", o.get("proofs")),
            ];
            let trows: Vec<Row> = drops
                .iter()
                .map(|(k, v)| Row::new(vec![k.to_string(), v.to_string()]))
                .collect();
            let table = Table::new(trows, [Constraint::Length(14), Constraint::Min(8)])
                .block(Block::default().borders(Borders::ALL).title(" reasons "));
            f.render_widget(table, rows[2]);

            f.render_widget(
                Paragraph::new("q / Esc to quit").style(Style::new().dim()),
                rows[3],
            );
        })
        .map_err(|e| anyhow::anyhow!("draw: {e}"))?;

        if event::poll(Duration::from_millis(500)).map_err(|e| anyhow::anyhow!("{e}"))?
            && let Event::Key(k) = event::read().map_err(|e| anyhow::anyhow!("{e}"))?
            && matches!(k.code, KeyCode::Char('q') | KeyCode::Esc)
        {
            return Ok(());
        }
    }
}
