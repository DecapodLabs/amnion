use crate::actions::{ActionOperation, PendingAckLifecycle, ReceiptState};
use crate::app::{App, DetailTab, InputMode, Verbosity};
use crate::decapod_todo::ALLOWED_TODO_PRIORITIES;
use crate::events::{RequestMode, SourceFreshness};
use crate::fleet::DeliveryApprovalAlternative;
use crate::projection::{
    Attention, AttentionCategory, AuthoritativeProofState, DeliveryLinkState,
    InquisitionCapabilityState, InquisitionProjection, IntentProjection, OperationalState,
};
use crate::warroom::DimensionVerdict;
use crate::workbench::PreconditionVerdict;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, List, ListItem, ListState, Padding, Paragraph, Wrap,
};

/// Calibrated Decapod Labs "Molecular Continuity" truecolor palette.
///
/// Matches `decapodlabs.ai` and `Darkmatter` 1:1 while preserving strict
/// typographic-only fallback when `--monochrome` or `NO_COLOR` is active.
mod molecular {
    use ratatui::style::Color;

    /// Subtle elevated obsidian surface for selected rows, active tabs, and modals.
    pub const SURFACE_ELEVATED: Color = Color::Rgb(20, 23, 31);
    /// Quiet obsidian-graphite capsule surface for mode chips and keycaps.
    pub const SURFACE_CAPSULE: Color = Color::Rgb(28, 32, 43);

    /// Luminous Warm Ivory — primary ink for headings, active values, and titles.
    pub const INK_PRIMARY: Color = Color::Rgb(243, 240, 232);
    /// Brushed Platinum — secondary ink for field labels, hints, and inactive items.
    pub const INK_SECONDARY: Color = Color::Rgb(152, 158, 172);
    /// Subtle Slate — muted ink for punctuation, dividers, timestamps, and incomplete states.
    pub const INK_MUTED: Color = Color::Rgb(104, 111, 126);

    /// Quiet Obsidian-Graphite — hairline borders and rules at rest.
    pub const BORDER_QUIET: Color = Color::Rgb(46, 51, 64);
    /// Luminous Silver — focused architectural frame borders.
    pub const BORDER_FOCUS: Color = Color::Rgb(126, 134, 152);

    /// Covalent Ember — brand and primary focus accent.
    pub const COVALENT_EMBER: Color = Color::Rgb(224, 72, 38);
    /// Neutrino Ice-Blue — telemetry, read-only inquiry, keycap, and spatial accent.
    pub const NEUTRINO_ICE: Color = Color::Rgb(124, 198, 232);

    /// Mineral Sage — completed, verified, calm, acknowledged, pass.
    pub const MINERAL_SAGE: Color = Color::Rgb(110, 207, 158);
    /// Warm Amber Gold — waiting, external prerequisite, attention, pending, counterfactual.
    pub const AMBER_GOLD: Color = Color::Rgb(234, 184, 96);
    /// Soft Coral Vermilion — blocked, denied, failed, rejected, broken custody link.
    pub const CORAL_VERMILION: Color = Color::Rgb(238, 108, 108);

    /// Mineral Amethyst — stale or historical evidence (calm replacement for harsh ANSI magenta).
    pub const MINERAL_AMETHYST: Color = Color::Rgb(176, 148, 212);
    /// Steel Cobalt — authoritative pending proof (calm replacement for harsh ANSI blue).
    pub const STEEL_COBALT: Color = Color::Rgb(138, 174, 224);
}

struct Palette {
    monochrome: bool,
}

impl Palette {
    fn new(monochrome: bool) -> Self {
        Self { monochrome }
    }

    fn brand_pill(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
        } else {
            Style::default()
                .fg(molecular::INK_PRIMARY)
                .bg(molecular::COVALENT_EMBER)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn brand(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
        } else {
            Style::default()
                .fg(molecular::COVALENT_EMBER)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn primary(&self) -> Style {
        if self.monochrome {
            Style::default()
        } else {
            Style::default().fg(molecular::INK_PRIMARY)
        }
    }

    fn heading(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
                .fg(molecular::INK_PRIMARY)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn secondary(&self) -> Style {
        if self.monochrome {
            Style::default()
        } else {
            Style::default().fg(molecular::INK_SECONDARY)
        }
    }

    fn label(&self) -> Style {
        if self.monochrome {
            Style::default()
        } else {
            Style::default().fg(molecular::INK_SECONDARY)
        }
    }

    fn muted(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::DIM)
        } else {
            Style::default().fg(molecular::INK_MUTED)
        }
    }

    fn border_quiet(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::DIM)
        } else {
            Style::default().fg(molecular::BORDER_QUIET)
        }
    }

    fn border_focus(&self) -> Style {
        if self.monochrome {
            Style::default()
        } else {
            Style::default().fg(molecular::BORDER_FOCUS)
        }
    }

    fn border_ember(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(molecular::COVALENT_EMBER)
        }
    }

    fn border_ice(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(molecular::NEUTRINO_ICE)
        }
    }

    fn border_amber(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default().fg(molecular::AMBER_GOLD)
        }
    }

    fn surface_modal(&self) -> Style {
        if self.monochrome {
            Style::default()
        } else {
            Style::default()
                .fg(molecular::INK_PRIMARY)
                .bg(molecular::SURFACE_ELEVATED)
        }
    }

    fn key(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
        } else {
            Style::default()
                .fg(molecular::NEUTRINO_ICE)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn keycap(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
        } else {
            Style::default()
                .fg(molecular::NEUTRINO_ICE)
                .bg(molecular::SURFACE_CAPSULE)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn selected(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .fg(molecular::INK_PRIMARY)
                .bg(molecular::SURFACE_ELEVATED)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn selected_surface(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::REVERSED)
        } else {
            Style::default().bg(molecular::SURFACE_ELEVATED)
        }
    }

    fn selected_rail(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .fg(molecular::COVALENT_EMBER)
                .bg(molecular::SURFACE_ELEVATED)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn selected_sub(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::REVERSED)
        } else {
            Style::default()
                .fg(molecular::INK_SECONDARY)
                .bg(molecular::SURFACE_ELEVATED)
        }
    }

    fn on_selected(&self, base: Style) -> Style {
        if self.monochrome {
            base.add_modifier(Modifier::REVERSED)
        } else {
            base.bg(molecular::SURFACE_ELEVATED)
        }
    }

    fn attention(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
                .fg(molecular::AMBER_GOLD)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn calm(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
                .fg(molecular::MINERAL_SAGE)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn danger(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
                .fg(molecular::CORAL_VERMILION)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn telemetry(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
                .fg(molecular::NEUTRINO_ICE)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn freshness(&self, freshness: &SourceFreshness) -> Style {
        if self.monochrome {
            return Style::default();
        }
        let color = match freshness {
            SourceFreshness::Fresh => molecular::MINERAL_SAGE,
            SourceFreshness::Stale { .. } => molecular::AMBER_GOLD,
            SourceFreshness::Unavailable { .. } => molecular::CORAL_VERMILION,
            SourceFreshness::Unknown => molecular::INK_MUTED,
        };
        Style::default().fg(color)
    }

    fn status(&self, attention: &Attention) -> Style {
        if self.monochrome {
            return Style::default().add_modifier(Modifier::BOLD);
        }
        let color = match attention {
            Attention::None => molecular::MINERAL_SAGE,
            Attention::ExternalBlocker
            | Attention::EvidenceRequired
            | Attention::HandoffDecision
            | Attention::Interrupted => molecular::AMBER_GOLD,
            Attention::StaleSource | Attention::AuthorityUnavailable => molecular::MINERAL_AMETHYST,
            Attention::DeniedOrInvalidOperation
            | Attention::Blocked
            | Attention::ValidationFailure
            | Attention::ProofFailure
            | Attention::SourceConflict
            | Attention::CustodyMissing
            | Attention::UnsupportedSource => molecular::CORAL_VERMILION,
        };
        Style::default().fg(color).add_modifier(Modifier::BOLD)
    }

    fn receipt(&self, state: ReceiptState) -> Style {
        if self.monochrome {
            return Style::default().add_modifier(Modifier::BOLD);
        }
        let color = match state {
            ReceiptState::Acknowledged => molecular::MINERAL_SAGE,
            ReceiptState::Requested => molecular::AMBER_GOLD,
            ReceiptState::Rejected | ReceiptState::TimedOut | ReceiptState::Unavailable => {
                molecular::CORAL_VERMILION
            }
        };
        Style::default().fg(color).add_modifier(Modifier::BOLD)
    }

    fn active_tab(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .fg(molecular::INK_PRIMARY)
                .bg(molecular::SURFACE_ELEVATED)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn active_tab_num(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
                .fg(molecular::COVALENT_EMBER)
                .bg(molecular::SURFACE_ELEVATED)
                .add_modifier(Modifier::BOLD)
        }
    }

    fn inactive_tab_num(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::DIM)
        } else {
            Style::default().fg(molecular::INK_MUTED)
        }
    }

    fn inactive_tab_label(&self) -> Style {
        if self.monochrome {
            Style::default().add_modifier(Modifier::DIM)
        } else {
            Style::default().fg(molecular::INK_SECONDARY)
        }
    }

    fn mode(&self, mode: RequestMode) -> Style {
        if self.monochrome {
            return match mode {
                RequestMode::ReadOnly => Style::default().add_modifier(Modifier::BOLD),
                RequestMode::GovernedChange => {
                    Style::default().add_modifier(Modifier::BOLD | Modifier::REVERSED)
                }
            };
        }
        match mode {
            RequestMode::ReadOnly => Style::default()
                .fg(molecular::NEUTRINO_ICE)
                .bg(molecular::SURFACE_CAPSULE)
                .add_modifier(Modifier::BOLD),
            RequestMode::GovernedChange => Style::default()
                .fg(molecular::COVALENT_EMBER)
                .bg(molecular::SURFACE_CAPSULE)
                .add_modifier(Modifier::BOLD),
        }
    }

    fn proof(&self, state: AuthoritativeProofState) -> Style {
        if self.monochrome {
            return Style::default().add_modifier(Modifier::BOLD);
        }
        let color = match state {
            AuthoritativeProofState::VerifiedCurrent => molecular::MINERAL_SAGE,
            AuthoritativeProofState::Historical => molecular::MINERAL_AMETHYST,
            AuthoritativeProofState::ClaimedUnverified => molecular::AMBER_GOLD,
            AuthoritativeProofState::Blocked => molecular::CORAL_VERMILION,
            AuthoritativeProofState::Incomplete => molecular::INK_MUTED,
        };
        Style::default().fg(color).add_modifier(Modifier::BOLD)
    }

    fn category(&self, category: AttentionCategory) -> Style {
        if self.monochrome {
            return Style::default().add_modifier(Modifier::BOLD);
        }
        let color = match category {
            AttentionCategory::ExternalBlocker => molecular::AMBER_GOLD,
            AttentionCategory::DeniedOrInvalidOperation | AttentionCategory::UnavailableSource => {
                molecular::CORAL_VERMILION
            }
            AttentionCategory::AutonomousRepair => molecular::NEUTRINO_ICE,
            AttentionCategory::AuthoritativePendingProof => molecular::STEEL_COBALT,
            AttentionCategory::StaleEvidence => molecular::MINERAL_AMETHYST,
            AttentionCategory::Advisory => molecular::INK_MUTED,
        };
        Style::default().fg(color).add_modifier(Modifier::BOLD)
    }

    fn operational(&self, state: OperationalState) -> Style {
        if self.monochrome {
            return Style::default().add_modifier(Modifier::BOLD);
        }
        let color = match state {
            OperationalState::VerifiedDelivery | OperationalState::ReadOnlyCompleted => {
                molecular::MINERAL_SAGE
            }
            OperationalState::AutonomousRepair | OperationalState::Observing => {
                molecular::NEUTRINO_ICE
            }
            OperationalState::AuthoritativePendingProof => molecular::STEEL_COBALT,
            OperationalState::ExternalBlocker | OperationalState::PausedOrCancelled => {
                molecular::AMBER_GOLD
            }
            OperationalState::DeniedOrInvalidOperation => molecular::CORAL_VERMILION,
        };
        Style::default().fg(color).add_modifier(Modifier::BOLD)
    }

    fn delivery_link(&self, state: DeliveryLinkState) -> Style {
        if self.monochrome {
            return match state {
                DeliveryLinkState::Broken => Style::default().add_modifier(Modifier::BOLD),
                _ => Style::default(),
            };
        }
        let color = match state {
            DeliveryLinkState::Verified => molecular::MINERAL_SAGE,
            DeliveryLinkState::DegradedStale => molecular::AMBER_GOLD,
            DeliveryLinkState::Broken => molecular::CORAL_VERMILION,
            DeliveryLinkState::Unobserved | DeliveryLinkState::Unavailable => molecular::INK_MUTED,
        };
        let style = Style::default().fg(color);
        if matches!(state, DeliveryLinkState::Broken) {
            style.add_modifier(Modifier::BOLD)
        } else {
            style
        }
    }

    fn precondition(&self, verdict: PreconditionVerdict) -> Style {
        if self.monochrome {
            return Style::default().add_modifier(Modifier::BOLD);
        }
        let color = match verdict {
            PreconditionVerdict::Pass => molecular::MINERAL_SAGE,
            PreconditionVerdict::Warning => molecular::AMBER_GOLD,
            PreconditionVerdict::Fail => molecular::CORAL_VERMILION,
            PreconditionVerdict::Unobserved | PreconditionVerdict::Unavailable => {
                molecular::INK_MUTED
            }
        };
        Style::default().fg(color).add_modifier(Modifier::BOLD)
    }

    fn dimension(&self, verdict: DimensionVerdict) -> Style {
        if self.monochrome {
            return Style::default().add_modifier(Modifier::BOLD);
        }
        let color = match verdict {
            DimensionVerdict::Pass => molecular::MINERAL_SAGE,
            DimensionVerdict::Fail => molecular::CORAL_VERMILION,
            DimensionVerdict::Stale => molecular::AMBER_GOLD,
            DimensionVerdict::Unobserved => molecular::INK_MUTED,
        };
        Style::default().fg(color).add_modifier(Modifier::BOLD)
    }
}

fn panel_block<'a>(
    title: impl Into<Line<'a>>,
    border_style: Style,
    title_style: Style,
    area: Rect,
) -> Block<'a> {
    let padding = if area.width >= 50 {
        Padding::new(1, 1, 0, 0)
    } else {
        Padding::ZERO
    };
    Block::default()
        .title(title)
        .title_style(title_style)
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(border_style)
        .padding(padding)
}

fn kv_line(label: &str, value: impl Into<String>, palette: &Palette) -> Line<'static> {
    Line::from(vec![
        Span::styled(label.to_string(), palette.label()),
        Span::styled(value.into(), palette.primary()),
    ])
}

fn compact_tab_label(tab: DetailTab) -> &'static str {
    match tab {
        DetailTab::Summary => "Sum",
        DetailTab::Conversation => "Conv",
        DetailTab::Workspace => "Work",
        DetailTab::Validation => "Val",
        DetailTab::Events => "Evt",
        DetailTab::Inbox => "Inbx",
        DetailTab::Inquisition => "Inq",
        DetailTab::Review => "Rev",
        DetailTab::WarRoom => "War",
        DetailTab::Scorecard => "Card",
    }
}

pub fn draw(frame: &mut Frame<'_>, app: &App) {
    let area = frame.area();
    if area.width < 10 || area.height < 6 {
        frame.render_widget(Paragraph::new("AMNION"), area);
        return;
    }

    let palette = Palette::new(app.monochrome);
    let compact_height = area.height < 16;
    let header_height = if compact_height { 1 } else { 2 };
    let footer_height = if compact_height { 1 } else { 2 };

    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(header_height),
            Constraint::Min(4),
            Constraint::Length(footer_height),
        ])
        .split(area);

    draw_header(frame, app, &palette, outer[0], compact_height);

    if area.width < 76 {
        let list_rows = if area.height < 18 { 4 } else { 6 };
        let stacked = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(list_rows), Constraint::Min(4)])
            .split(outer[1]);
        draw_intent_list(frame, app, &palette, stacked[0], true);
        draw_detail(frame, app, &palette, stacked[1]);
    } else {
        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(34), Constraint::Min(40)])
            .split(outer[1]);
        draw_intent_list(frame, app, &palette, body[0], false);
        draw_detail(frame, app, &palette, body[1]);
    }

    draw_footer(frame, app, &palette, outer[2], compact_height);

    if !matches!(app.input_mode, InputMode::Normal) {
        draw_modal(frame, app, &palette, area);
    }
}

fn truncate_chars(value: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = value.chars().count();
    if count <= max_chars {
        return value.to_string();
    }
    if max_chars <= 1 {
        return "…".to_string();
    }
    let prefix: String = value.chars().take(max_chars - 1).collect();
    format!("{prefix}…")
}

fn draw_header(frame: &mut Frame<'_>, app: &App, palette: &Palette, area: Rect, compact: bool) {
    let ext_count = app.inbox.external_blocker_count;
    let denied_count = app.inbox.denied_operation_count;
    let repair_count = app.inbox.autonomous_repair_count;
    let full_chip = app
        .selection_context
        .as_ref()
        .map(|ctx| sanitize(&ctx.chip_label()))
        .unwrap_or_else(|| "[CTX:none]".to_string());

    let mut attention_spans = Vec::new();
    let attention_width: usize = if ext_count > 0 || denied_count > 0 {
        let ext_text = format!(" !{ext_count} ext");
        let denied_text = format!(" !{denied_count} denied");
        let len = ext_text.chars().count() + denied_text.chars().count();
        attention_spans.push(Span::styled(
            ext_text,
            if ext_count > 0 {
                palette.attention()
            } else {
                palette.muted()
            },
        ));
        attention_spans.push(Span::styled(
            denied_text,
            if denied_count > 0 {
                palette.danger()
            } else {
                palette.muted()
            },
        ));
        len
    } else if repair_count > 0 {
        let repair_text = format!(" ~{repair_count} repair");
        let len = repair_text.chars().count();
        attention_spans.push(Span::styled(repair_text, palette.telemetry()));
        len
    } else {
        let calm_text = " ● calm";
        let len = calm_text.chars().count();
        attention_spans.push(Span::styled(calm_text, palette.calm()));
        len
    };

    let mode_badge = app.request_mode.text_badge();
    let mut spans = if area.width < 60 {
        vec![
            Span::styled(" AMNION ", palette.brand_pill()),
            Span::raw(" "),
            Span::styled(mode_badge, palette.mode(app.request_mode)),
            Span::styled(format!(" {}", app.verbosity.label()), palette.secondary()),
        ]
    } else if area.width < 100 {
        let fixed = 10 + 1 + mode_badge.chars().count() + 1 + 2 + attention_width;
        let chip_budget = usize::from(area.width).saturating_sub(fixed).max(12);
        let chip = truncate_chars(&full_chip, chip_budget);
        vec![
            Span::styled(" ◈ AMNION ", palette.brand_pill()),
            Span::raw(" "),
            Span::styled(mode_badge, palette.mode(app.request_mode)),
            Span::raw(" "),
            Span::styled(chip, palette.secondary()),
            Span::styled(" ·", palette.muted()),
        ]
    } else {
        let source_lbl = sanitize(&app.source_label);
        let p_lbl = sanitize(&app.pincher_freshness.label());
        let d_lbl = sanitize(&app.decapod_freshness.label());
        let fixed = 10
            + 1
            + mode_badge.chars().count()
            + 1
            + 3
            + source_lbl.chars().count()
            + 5
            + p_lbl.chars().count()
            + 3
            + d_lbl.chars().count()
            + 2
            + attention_width;
        let chip_budget = usize::from(area.width).saturating_sub(fixed).max(14);
        let chip = truncate_chars(&full_chip, chip_budget);
        vec![
            Span::styled(" ◈ AMNION ", palette.brand_pill()),
            Span::raw(" "),
            Span::styled(mode_badge, palette.mode(app.request_mode)),
            Span::raw(" "),
            Span::styled(chip, palette.secondary()),
            Span::styled(" · ", palette.muted()),
            Span::styled(source_lbl, palette.secondary()),
            Span::styled(" · P:", palette.muted()),
            Span::styled(p_lbl, palette.freshness(&app.pincher_freshness)),
            Span::styled(" D:", palette.muted()),
            Span::styled(d_lbl, palette.freshness(&app.decapod_freshness)),
            Span::styled(" ·", palette.muted()),
        ]
    };
    spans.extend(attention_spans);
    let line = Line::from(spans);

    let widget = if compact {
        Paragraph::new(line)
    } else {
        Paragraph::new(line).block(
            Block::default()
                .borders(Borders::BOTTOM)
                .border_style(palette.border_quiet()),
        )
    };
    frame.render_widget(widget, area);
}

fn draw_footer(frame: &mut Frame<'_>, app: &App, palette: &Palette, area: Rect, compact: bool) {
    let push_hint = |spans: &mut Vec<Span<'static>>, keys: &str, desc: &str, compact_bar: bool| {
        if !spans.is_empty() {
            spans.push(Span::styled(
                if compact_bar { " " } else { " · " },
                palette.muted(),
            ));
        }
        spans.push(Span::styled(
            keys.to_string(),
            if compact_bar {
                palette.key()
            } else {
                palette.keycap()
            },
        ));
        spans.push(Span::styled(format!(" {desc}"), palette.secondary()));
    };

    let line = if let Some(notice) = &app.status_notice {
        Line::from(vec![
            Span::styled("◈ status: ", palette.brand()),
            Span::styled(sanitize(notice), palette.primary()),
        ])
    } else if area.width < 82 {
        let mut spans = Vec::new();
        push_hint(&mut spans, "j/k", "nav", true);
        push_hint(&mut spans, "1-0/i/I/W", "tab", true);
        push_hint(&mut spans, "m", "mode", true);
        push_hint(&mut spans, "r", "reply", true);
        push_hint(&mut spans, "c/p/u", "run", true);
        push_hint(&mut spans, "h/H", "handoff", true);
        push_hint(&mut spans, "q", "quit", true);
        Line::from(spans)
    } else {
        let mut spans = Vec::new();
        let run_label = if area.width >= 134 {
            "cancel/pause/resume"
        } else {
            "run"
        };
        push_hint(&mut spans, "j/k", "nav", false);
        push_hint(&mut spans, "1-0/i/I/W/!/S", "tabs", false);
        push_hint(&mut spans, "e/n", "ask/new", false);
        push_hint(&mut spans, "t/w", "todo", false);
        push_hint(&mut spans, "m", "mode", false);
        push_hint(&mut spans, "r", "reply", false);
        push_hint(&mut spans, "c/p/u", run_label, false);
        push_hint(&mut spans, "h/H", "handoff", false);
        push_hint(&mut spans, "v", "verb", false);
        push_hint(&mut spans, "q", "quit", false);
        Line::from(spans)
    };

    let widget = if compact {
        Paragraph::new(line)
    } else {
        Paragraph::new(line).block(
            Block::default()
                .borders(Borders::TOP)
                .border_style(palette.border_quiet()),
        )
    };
    frame.render_widget(widget, area);
}

fn draw_intent_list(
    frame: &mut Frame<'_>,
    app: &App,
    palette: &Palette,
    area: Rect,
    compact: bool,
) {
    let items = app
        .projections()
        .iter()
        .enumerate()
        .map(|(index, projection)| {
            let is_selected = index == app.selected_index();
            let requires_attn = projection.attention.requires_attention();
            let marker = if requires_attn { "!" } else { "·" };
            let name = sanitize(projection.title.as_deref().unwrap_or(&projection.intent_id));
            let badge = projection.status.text_badge();
            let status_label = projection.status.label();
            let status_style = palette.status(&projection.attention);

            if is_selected {
                let marker_style = if requires_attn {
                    palette.on_selected(palette.attention())
                } else {
                    palette.selected_sub()
                };
                let item = if compact {
                    ListItem::new(Line::from(vec![
                        Span::styled("▎", palette.selected_rail()),
                        Span::styled(format!("{marker} "), marker_style),
                        Span::styled(format!("{badge} "), palette.on_selected(status_style)),
                        Span::styled(name, palette.selected()),
                    ]))
                } else {
                    ListItem::new(Text::from(vec![
                        Line::from(vec![
                            Span::styled("▎", palette.selected_rail()),
                            Span::styled(format!("{marker} "), marker_style),
                            Span::styled(name, palette.selected()),
                        ]),
                        Line::from(vec![
                            Span::styled("▎", palette.selected_rail()),
                            Span::styled("  ", palette.selected_surface()),
                            Span::styled(badge.to_string(), palette.on_selected(status_style)),
                            Span::styled(format!(" {status_label}"), palette.selected_sub()),
                        ]),
                    ]))
                };
                item.style(palette.selected_surface())
            } else {
                let marker_style = if requires_attn {
                    palette.attention()
                } else {
                    palette.muted()
                };
                let title_style = if requires_attn {
                    palette.attention()
                } else {
                    palette.primary()
                };
                if compact {
                    ListItem::new(Line::from(vec![
                        Span::raw(" "),
                        Span::styled(format!("{marker} "), marker_style),
                        Span::styled(format!("{badge} "), status_style),
                        Span::styled(name, title_style),
                    ]))
                } else {
                    ListItem::new(Text::from(vec![
                        Line::from(vec![
                            Span::raw(" "),
                            Span::styled(format!("{marker} "), marker_style),
                            Span::styled(name, title_style),
                        ]),
                        Line::from(vec![
                            Span::raw("   "),
                            Span::styled(badge.to_string(), status_style),
                            Span::styled(format!(" {status_label}"), palette.muted()),
                        ]),
                    ]))
                }
            }
        })
        .collect::<Vec<_>>();

    let mut list_state = ListState::default();
    if !app.projections().is_empty() {
        list_state.select(Some(app.selected_index()));
    }

    let title = format!(" Intents ({}) ", app.projections().len());
    let list = List::new(items).block(panel_block(
        title,
        palette.border_quiet(),
        palette.secondary().add_modifier(Modifier::BOLD),
        area,
    ));
    frame.render_stateful_widget(list, area, &mut list_state);
}

fn draw_detail(frame: &mut Frame<'_>, app: &App, palette: &Palette, area: Rect) {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(3)])
        .split(area);

    draw_tab_bar(frame, app, palette, vertical[0]);

    if app.active_tab == DetailTab::Inbox {
        let lines = build_inbox_tab(app, palette);
        let fleet_repos = app
            .fleet_portfolio
            .as_ref()
            .map(|f| f.group.repos.len())
            .unwrap_or(app.inbox.repo_count);
        let title = format!(
            " Portfolio Inbox ({} attn · {} repos) ",
            app.inbox.items.len(),
            fleet_repos
        );
        frame.render_widget(
            Paragraph::new(Text::from(lines))
                .block(panel_block(
                    title,
                    palette.border_focus(),
                    palette.heading(),
                    vertical[1],
                ))
                .wrap(Wrap { trim: true })
                .scroll((app.detail_scroll, 0)),
            vertical[1],
        );
        return;
    }

    if app.active_tab == DetailTab::Inquisition {
        let lines = build_inquisition_tab(app, palette);
        let unavail_count = app
            .active_inquisition()
            .map(InquisitionProjection::unavailable_capability_count)
            .unwrap_or(10);
        let title =
            format!(" Terminal Inquisition Lens (read-only · unavailable={unavail_count}) ");
        frame.render_widget(
            Paragraph::new(Text::from(lines))
                .block(panel_block(
                    title,
                    palette.border_focus(),
                    palette.heading(),
                    vertical[1],
                ))
                .wrap(Wrap { trim: true })
                .scroll((app.detail_scroll, 0)),
            vertical[1],
        );
        return;
    }

    if app.active_tab == DetailTab::Review {
        draw_review_workbench_tab(frame, app, palette, vertical[1]);
        return;
    }

    if app.active_tab == DetailTab::WarRoom {
        let lines = build_warroom_tab(app, palette);
        let sev = app
            .warroom
            .as_ref()
            .map(|w| w.severity.text_badge())
            .unwrap_or("[WARROOM:IDLE]");
        let title = format!(" Terminal Incident War-Room {sev} ");
        let border = if app.warroom.as_ref().is_some_and(|w| w.active) {
            palette.border_ember()
        } else {
            palette.border_focus()
        };
        frame.render_widget(
            Paragraph::new(Text::from(lines))
                .block(panel_block(title, border, palette.heading(), vertical[1]))
                .wrap(Wrap { trim: true })
                .scroll((app.detail_scroll, 0)),
            vertical[1],
        );
        return;
    }

    if app.active_tab == DetailTab::Scorecard {
        let lines = build_scorecard_tab(app, palette);
        let tier = app
            .group_scorecard
            .as_ref()
            .map(|g| g.effective_group_tier.text_badge())
            .or_else(|| app.repo_scorecard.as_ref().map(|s| s.tier.text_badge()))
            .unwrap_or("[TIER:UNSCORED]");
        let title = format!(" Engineering Maturity Scorecard {tier} ");
        frame.render_widget(
            Paragraph::new(Text::from(lines))
                .block(panel_block(
                    title,
                    palette.border_focus(),
                    palette.heading(),
                    vertical[1],
                ))
                .wrap(Wrap { trim: true })
                .scroll((app.detail_scroll, 0)),
            vertical[1],
        );
        return;
    }

    let Some(projection) = app.selected_projection() else {
        let mut empty_lines = vec![
            Line::from(vec![
                Span::styled("◈ ", palette.brand()),
                Span::styled("Amnion · Calm Custody Surface", palette.heading()),
            ]),
            Line::from(""),
            Line::from(vec![
                Span::styled("No governed intents available. Press ", palette.secondary()),
                Span::styled("'t'", palette.key()),
                Span::styled(
                    " to author a Decapod todo (no LLM required), ",
                    palette.secondary(),
                ),
                Span::styled("'e'", palette.key()),
                Span::styled(" to ask, or ", palette.secondary()),
                Span::styled("'m'", palette.key()),
                Span::styled(" then ", palette.secondary()),
                Span::styled("'n'", palette.key()),
                Span::styled(" to compose.", palette.secondary()),
            ]),
        ];
        if let Some(todo) = &app.last_authored_todo {
            empty_lines.push(Line::from(""));
            empty_lines.push(kv_line(
                "Last authored Decapod todo: ",
                format!(
                    "{} {}",
                    sanitize(&todo.id),
                    sanitize(&todo.backend.text_badge()),
                ),
                palette,
            ));
            empty_lines.push(kv_line(
                "Agent handoff: ",
                sanitize(&todo.handoff_prompt),
                palette,
            ));
            empty_lines.push(kv_line(
                "Quick prompt: ",
                format!(
                    "{}   (press 'm' then 'T' to hand off to Pincher)",
                    sanitize(&todo.short_command),
                ),
                palette,
            ));
        }
        frame.render_widget(
            Paragraph::new(Text::from(empty_lines))
                .block(panel_block(
                    " Selected intent ",
                    palette.border_focus(),
                    palette.heading(),
                    vertical[1],
                ))
                .wrap(Wrap { trim: true }),
            vertical[1],
        );
        return;
    };

    let lines = match app.active_tab {
        DetailTab::Summary => build_summary_tab(app, projection, palette),
        DetailTab::Conversation => build_conversation_tab(app, projection, palette),
        DetailTab::Workspace => build_workspace_tab(projection, palette),
        DetailTab::Validation => build_validation_tab(projection, palette),
        DetailTab::Events => build_events_tab(app, projection, palette),
        DetailTab::Inbox
        | DetailTab::Inquisition
        | DetailTab::Review
        | DetailTab::WarRoom
        | DetailTab::Scorecard => unreachable!(),
    };

    let title = format!(
        " {} · {} · {} ",
        app.active_tab.label(),
        app.verbosity.label(),
        if app.detail_open { "expanded" } else { "calm" }
    );
    frame.render_widget(
        Paragraph::new(Text::from(lines))
            .block(panel_block(
                title,
                palette.border_focus(),
                palette.heading(),
                vertical[1],
            ))
            .wrap(Wrap { trim: true })
            .scroll((app.detail_scroll, 0)),
        vertical[1],
    );
}

fn draw_tab_bar(frame: &mut Frame<'_>, app: &App, palette: &Palette, area: Rect) {
    let mut spans = Vec::new();
    for tab in DetailTab::all() {
        let is_active = tab == app.active_tab;
        if is_active {
            spans.push(Span::styled(
                format!(" {} ", tab.number()),
                palette.active_tab_num(),
            ));
            spans.push(Span::styled(
                format!("{} ", tab.label()),
                palette.active_tab(),
            ));
        } else if area.width < 68 {
            spans.push(Span::styled(
                format!(" {} ", tab.number()),
                palette.inactive_tab_num(),
            ));
        } else if area.width < 130 {
            spans.push(Span::styled(
                format!(" {}", tab.number()),
                palette.inactive_tab_num(),
            ));
            spans.push(Span::styled(
                format!(" {} ", compact_tab_label(tab)),
                palette.inactive_tab_label(),
            ));
        } else {
            spans.push(Span::styled(
                format!(" {}", tab.number()),
                palette.inactive_tab_num(),
            ));
            spans.push(Span::styled(
                format!(" {} ", tab.label()),
                palette.inactive_tab_label(),
            ));
        }
        spans.push(Span::raw(" "));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn build_summary_tab(
    app: &App,
    projection: &IntentProjection,
    palette: &Palette,
) -> Vec<Line<'static>> {
    let name = projection.title.as_deref().unwrap_or("Untitled intent");
    let todo = projection
        .custody
        .todo
        .as_ref()
        .map(|todo| format!("{} ({:?})", todo.id, todo.state))
        .unwrap_or_else(|| "Unknown".to_string());
    let workspace = projection
        .custody
        .workspace
        .as_ref()
        .map(|workspace| workspace.reference.clone())
        .unwrap_or_else(|| "Unknown".to_string());

    let mut lines = vec![
        Line::from(vec![
            Span::styled(sanitize(name), palette.heading()),
            Span::raw("  "),
            Span::styled(
                format!(
                    "{} {}",
                    projection.status.text_badge(),
                    projection.status.label()
                ),
                palette.status(&projection.attention),
            ),
        ]),
        Line::from(vec![
            Span::styled("Operational State: ", palette.label()),
            Span::styled(
                format!(
                    "{} {}",
                    projection.operational_state.text_badge(),
                    projection.operational_state.label()
                ),
                palette.operational(projection.operational_state),
            ),
            Span::styled("   Proof: ", palette.label()),
            Span::styled(
                format!(
                    "{} {}",
                    projection.proof_state.text_badge(),
                    projection.proof_state.label()
                ),
                palette.proof(projection.proof_state),
            ),
            Span::styled("   Mode: ", palette.label()),
            Span::styled(
                app.request_mode.text_badge(),
                palette.mode(app.request_mode),
            ),
        ]),
        Line::from(vec![
            Span::styled("Selection: ", palette.label()),
            Span::styled(
                app.selection_context
                    .as_ref()
                    .map(|c| sanitize(&c.chip_label()))
                    .unwrap_or_else(|| "[CTX:none]".to_string()),
                palette.primary(),
            ),
            Span::styled("   Scope: ", palette.label()),
            Span::styled(
                app.selection_context
                    .as_ref()
                    .map(|c| sanitize(&c.scope.summary()))
                    .unwrap_or_else(|| "none".to_string()),
                palette.secondary(),
            ),
        ]),
        kv_line("Attention: ", projection.attention.label(), palette),
        kv_line("Authority: ", projection.authority.label(), palette),
        kv_line("Freshness: ", projection.freshness.label(), palette),
        kv_line(
            "Observation: ",
            match &projection.observation_publication {
                Some(obs) => format!(
                    "{} {} (coverage={}, readback={}, attempts={}/{})",
                    obs.disposition.text_badge(),
                    obs.disposition.label(),
                    obs.coverage.as_str(),
                    obs.readback_verified,
                    obs.attempt_count,
                    obs.max_attempts.max(1),
                ),
                None => "none".to_string(),
            },
            palette,
        ),
        Line::from(vec![
            Span::styled("Todo: ", palette.label()),
            Span::styled(sanitize(&todo), palette.primary()),
            Span::styled("   Workspace: ", palette.label()),
            Span::styled(sanitize(&workspace), palette.secondary()),
        ]),
        Line::from(vec![
            Span::styled("Validation: ", palette.label()),
            Span::styled(
                format!(
                    "{:?} ({})",
                    projection.custody.validation.state,
                    projection
                        .custody
                        .validation
                        .source
                        .as_ref()
                        .map_or("none", |s| s.label()),
                ),
                palette.primary(),
            ),
            Span::styled("   Proof: ", palette.label()),
            Span::styled(
                format!(
                    "{:?} ({})",
                    projection.custody.proof.state,
                    projection
                        .custody
                        .proof
                        .source
                        .as_ref()
                        .map_or("none", |s| s.label()),
                ),
                palette.primary(),
            ),
        ]),
    ];

    if let Some(todo) = &app.last_authored_todo {
        lines.push(Line::from(format!(
            "Last Authored Todo: {} {} — {} (say: {})",
            sanitize(&todo.id),
            sanitize(&todo.backend.text_badge()),
            sanitize(&todo.handoff_prompt),
            sanitize(&todo.short_command),
        )));
    }

    if let Some(notice) = &app.selection_notice {
        lines.push(Line::from(Span::styled(
            format!("Selection notice: {}", sanitize(notice)),
            palette.attention(),
        )));
    }

    if !projection.model_binding.is_empty() {
        lines.push(Line::from(format!(
            "Model: {}",
            sanitize(&projection.model_binding.summary()),
        )));
    }
    if !projection.model_swaps.is_empty()
        && let Some(last_swap) = projection.model_swaps.last()
    {
        let seq_suffix = last_swap
            .at_sequence
            .map(|s| format!(" seq={s}"))
            .unwrap_or_default();
        lines.push(Line::from(Span::styled(
            format!(
                "Model Swaps ({}): [MODEL:SWAP] {} -> {}{seq_suffix}",
                projection.model_swaps.len(),
                sanitize(&last_swap.from_binding.short_attribution()),
                sanitize(&last_swap.to_binding.short_attribution()),
            ),
            palette.telemetry(),
        )));
    }
    for warn_line in model_capability_warning_lines(projection, palette) {
        lines.push(warn_line);
    }
    if let Some(ref err) = projection.last_provider_error {
        lines.push(Line::from(Span::styled(
            format!(
                "Provider Error: {} {} — {}",
                err.disposition.text_badge(),
                err.disposition.as_str(),
                sanitize(&err.message),
            ),
            palette.attention(),
        )));
    }

    if projection.branch.is_some()
        || projection.commit_sha.is_some()
        || projection.transport.is_some()
    {
        lines.push(Line::from(vec![
            Span::styled("Branch: ", palette.label()),
            Span::styled(
                sanitize(projection.branch.as_deref().unwrap_or("-")),
                palette.primary(),
            ),
            Span::styled("   Commit: ", palette.label()),
            Span::styled(
                sanitize(projection.commit_sha.as_deref().unwrap_or("-")),
                palette.secondary(),
            ),
            Span::styled("   Transport: ", palette.label()),
            Span::styled(
                sanitize(projection.transport.as_deref().unwrap_or("-")),
                palette.muted(),
            ),
        ]));
    }

    let prov = projection.provenance();
    let completion = projection.evidence_completion_summary();
    lines.push(Line::from(vec![
        Span::styled("Activity: ", palette.label()),
        Span::styled(
            format!(
                "{} {}",
                completion.activity_class.text_badge(),
                completion.activity_class.label(),
            ),
            palette.telemetry(),
        ),
        Span::styled("   Applicability: ", palette.label()),
        Span::styled(
            format!(
                "{} {}",
                completion.proof_applicability.text_badge(),
                completion.proof_applicability.as_str(),
            ),
            palette.secondary(),
        ),
    ]));
    let quiet_signals = projection.quiet_attention_signals();
    if !quiet_signals.is_empty() {
        let mut seen_badges = Vec::new();
        for ind in &quiet_signals {
            let badge = ind.signal.text_badge();
            if !seen_badges.contains(&badge) {
                seen_badges.push(badge);
            }
        }
        lines.push(Line::from(format!(
            "Quiet Signals: {}",
            seen_badges.join(" ")
        )));
        if app.verbosity != Verbosity::Quiet || app.detail_open {
            for ind in quiet_signals.iter().take(8) {
                lines.push(Line::from(format!(
                    "  {} {}: {}",
                    ind.signal.text_badge(),
                    ind.signal.label(),
                    sanitize(&ind.summary),
                )));
            }
        }
    }
    if (app.verbosity != Verbosity::Quiet || app.detail_open)
        && !projection.source_reported_outcomes.is_empty()
    {
        lines.push(Line::from(
            "Source-Reported Statuses (observational only; distinct from verified completion):",
        ));
        for rep in projection.source_reported_outcomes.iter().take(6) {
            lines.push(Line::from(format!(
                "  ~ [{}] {} reported={} (verified_completion={}, advances_work={})",
                sanitize(&rep.source),
                sanitize(&rep.external_uri),
                sanitize(&rep.reported_status),
                rep.verified_completion,
                rep.advances_work,
            )));
        }
    }
    if !projection.thread_notifications.is_empty() || !projection.deferred_thread_events.is_empty()
    {
        let unread_notif = projection
            .thread_notifications
            .iter()
            .filter(|n| n.unread)
            .count();
        let uncertain_cnt = projection
            .deferred_thread_events
            .iter()
            .filter(|d| d.uncertain)
            .count();
        let deferred_cnt = projection.deferred_thread_events.len();
        lines.push(Line::from(format!(
            "Thread Attention: [COALESCED:{}] unread={} [DEFERRED:{}] [UNCERTAIN:{}]",
            projection.thread_notifications.len(),
            unread_notif,
            deferred_cnt,
            uncertain_cnt,
        )));
        if app.verbosity != Verbosity::Quiet || app.detail_open {
            for notif in projection.thread_notifications.iter().take(6) {
                let relay_part = notif
                    .relayed_by
                    .as_deref()
                    .map(|r| format!(" relayed_by={}", sanitize(r)))
                    .unwrap_or_default();
                let alias_part = notif
                    .display_alias
                    .as_deref()
                    .map(|a| format!(" alias={}", sanitize(a)))
                    .unwrap_or_default();
                lines.push(Line::from(format!(
                    "  {} thread={} from={} via {}{alias_part}{relay_part}: {}",
                    notif.text_badge(),
                    sanitize(&notif.thread_id),
                    sanitize(&notif.sender_id),
                    sanitize(&notif.origin_source),
                    sanitize(&notif.summary),
                )));
            }
            for def in projection.deferred_thread_events.iter().take(6) {
                let promo = if def.starvation_promoted {
                    " [STARVATION-PROMOTED]"
                } else {
                    ""
                };
                let state_badge = if def.uncertain {
                    "[UNCERTAIN]"
                } else {
                    "[DEFERRED]"
                };
                lines.push(Line::from(format!(
                    "  {state_badge} {}{promo} thread={} from={} ({}): {}",
                    def.reason.text_badge(),
                    sanitize(&def.thread_id),
                    sanitize(&def.sender_id),
                    sanitize(&def.origin_source),
                    sanitize(&def.detail),
                )));
            }
        }
    }
    if let Some(ref next) = completion.next_action {
        lines.push(kv_line("Next Action: ", sanitize(next), palette));
    }
    if !completion.exclusions_and_limitations.is_empty() {
        let max_lim = match app.verbosity {
            Verbosity::Quiet => 2,
            Verbosity::Summary => 4,
            Verbosity::Detailed | Verbosity::Debug => 12,
        };
        for lim in completion.exclusions_and_limitations.iter().take(max_lim) {
            lines.push(Line::from(format!("  ! Limitation: {}", sanitize(lim))));
        }
    }
    if app.verbosity != Verbosity::Quiet || app.detail_open {
        if !completion.unresolved_abstentions.is_empty() {
            lines.push(Line::from(
                "Unresolved Abstentions (distinct from observed failures):",
            ));
            for abst in completion.unresolved_abstentions.iter().take(8) {
                lines.push(Line::from(format!("  ? {}", sanitize(abst))));
            }
        }
        if !completion.assessment_conflicts.is_empty() {
            lines.push(Line::from(Span::styled(
                "Assessment Identity Conflicts:",
                palette.attention(),
            )));
            for conflict in completion.assessment_conflicts.iter().take(8) {
                lines.push(Line::from(format!("  ! {}", sanitize(conflict))));
            }
        }
        lines.push(kv_line(
            "Provenance: ",
            format!(
                "repo={} session={} intent={} candidate={} rev={} receipt={}",
                sanitize(prov.repo_id.as_deref().unwrap_or("-")),
                sanitize(prov.session_id.as_deref().unwrap_or("-")),
                sanitize(&prov.intent_id),
                sanitize(prov.candidate_sha.as_deref().unwrap_or("-")),
                sanitize(prov.accepted_rev.as_deref().unwrap_or("-")),
                sanitize(prov.receipt_id.as_deref().unwrap_or("-")),
            ),
            palette,
        ));
        lines.push(kv_line(
            "Custody: ",
            format!(
                "run={} session={} work-unit={}",
                sanitize(projection.custody.run_id.as_deref().unwrap_or("-")),
                sanitize(
                    projection
                        .custody
                        .decapod_session_id
                        .as_deref()
                        .unwrap_or("-")
                ),
                sanitize(projection.custody.work_unit_id.as_deref().unwrap_or("-")),
            ),
            palette,
        ));
        if !completion.material_changes.is_empty() {
            let max_chg = if matches!(app.verbosity, Verbosity::Detailed | Verbosity::Debug) {
                12
            } else {
                4
            };
            let joined: Vec<String> = completion
                .material_changes
                .iter()
                .take(max_chg)
                .map(|c| sanitize(c))
                .collect();
            lines.push(Line::from(format!(
                "Material Changes: {}",
                joined.join(", ")
            )));
        }
        if !completion.observed_facts.is_empty() {
            let max_obs = if matches!(app.verbosity, Verbosity::Detailed | Verbosity::Debug) {
                12
            } else {
                4
            };
            lines.push(Line::from("Observed Progress:"));
            for fact in completion.observed_facts.iter().take(max_obs) {
                lines.push(Line::from(format!("  - {}", sanitize(fact))));
            }
        }
        if !completion.visual_functional_refs.is_empty() {
            lines.push(Line::from(
                "Visual/Functional Observations (non-authoritative; does not prove correctness):",
            ));
            for vf in completion.visual_functional_refs.iter().take(6) {
                lines.push(Line::from(format!(
                    "  * {} {} — {}",
                    vf.applicability.text_badge(),
                    sanitize(&vf.reference),
                    sanitize(&vf.observation),
                )));
            }
        }
    }
    if matches!(app.verbosity, Verbosity::Detailed | Verbosity::Debug) {
        if !completion.applicable_proof_refs.is_empty() {
            lines.push(Line::from(format!(
                "Evidence Refs ({}): {}",
                completion.applicable_proof_refs.len(),
                completion
                    .applicable_proof_refs
                    .iter()
                    .take(10)
                    .map(|r| sanitize(r))
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        if !completion.failed_rejected_retested.is_empty() {
            lines.push(Line::from("Failed / Rejected / Retested Findings:"));
            for finding in completion.failed_rejected_retested.iter().take(10) {
                lines.push(Line::from(format!("  ! {}", sanitize(finding))));
            }
        }
        if !projection.assessments.is_empty() {
            lines.push(Line::from(
                "Independent Assessments (non-authoritative; grants_readiness=false):",
            ));
            for ass in projection.assessments.iter().take(12) {
                let mut tags = Vec::new();
                if ass.is_abstention() {
                    tags.push("[ABSTAIN]".to_string());
                }
                if ass.identity_conflict {
                    tags.push("[CONFLICT]".to_string());
                }
                if let Some(ref by) = ass.superseded_by {
                    tags.push(format!("[SUPERSEDED:{by}]"));
                } else if ass.superseded {
                    tags.push("[SUPERSEDED]".to_string());
                }
                let tag_str = if tags.is_empty() {
                    String::new()
                } else {
                    format!(" {}", tags.join(" "))
                };
                let refs_str = if ass.evidence_refs.is_empty() {
                    "-".to_string()
                } else {
                    ass.evidence_refs
                        .iter()
                        .map(|r| sanitize(r))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                lines.push(Line::from(format!(
                    "  * {} [{} {}]{} subject={} criterion={} refs=[{}] grants_readiness={}",
                    sanitize(&ass.assessment_id),
                    sanitize(&ass.result),
                    ass.applicability.text_badge(),
                    tag_str,
                    sanitize(ass.subject_sha.as_deref().unwrap_or("-")),
                    sanitize(ass.criterion.as_deref().unwrap_or(&ass.kind)),
                    refs_str,
                    ass.grants_readiness,
                )));
            }
        }
    }

    if !projection.external_blockers.is_empty() {
        let open_ext: Vec<_> = projection
            .external_blockers
            .iter()
            .filter(|b| !b.resolved)
            .collect();
        if !open_ext.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                "External prerequisites (outside Decapod; not a Decapod approval gate):",
                palette.attention(),
            )));
            for ext in open_ext {
                lines.push(Line::from(format!(
                    "  [{}] {} — {} ({})",
                    sanitize(&ext.kind),
                    sanitize(&ext.prerequisite),
                    sanitize(&ext.reason),
                    ext.source.label(),
                )));
                if let Some(ref url) = ext.external_url {
                    lines.push(Line::from(format!("    external_url={}", sanitize(url))));
                }
            }
        }
    }

    if !projection.denied_actions.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Denied / invalid operations (kernel-rejected):",
            palette.operational(OperationalState::DeniedOrInvalidOperation),
        )));
        for denied in &projection.denied_actions {
            lines.push(Line::from(format!(
                "  ! [{}] {} — {}",
                denied.source.label(),
                sanitize(denied.tool.as_deref().unwrap_or(&denied.action)),
                sanitize(&denied.reason),
            )));
        }
    }

    if !projection.contract_transitions.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Autonomous contract evolution (session-native kernel adjudication):",
            palette.operational(OperationalState::AutonomousRepair),
        )));
        for tr in &projection.contract_transitions {
            lines.push(Line::from(format!(
                "  ~ [{}] {} ({}) — {}",
                sanitize(&tr.disposition),
                sanitize(&tr.scope),
                sanitize(&tr.transition_id),
                sanitize(&tr.summary),
            )));
        }
    }

    if let Some(handoff) = &projection.custody.handoff
        && (projection.attention == Attention::HandoffDecision || !handoff.authoritative)
    {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Handoff decision (press 'h' accept, 'H' reject):",
            palette.attention(),
        )));
        if app.detail_open || app.verbosity != Verbosity::Quiet {
            lines.push(Line::from(format!(
                "  state={} ref={} authoritative={}",
                sanitize(&handoff.state),
                sanitize(handoff.reference.as_deref().unwrap_or("-")),
                handoff.authoritative,
            )));
        } else {
            lines.push(Line::from(format!(
                "  Handoff {} — awaiting confirmation",
                sanitize(&handoff.state),
            )));
        }
    }

    if !projection.custody.blockers.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled("Blockers:", palette.attention())));
        for blocker in &projection.custody.blockers {
            lines.push(Line::from(format!("  ! {}", sanitize(&blocker.cause))));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Recent activity:",
        palette.heading(),
    )));
    let activities = app.visible_activity();
    if activities.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No meaningful activity yet. Press Enter or '2'-'5' to drill down.",
            palette.muted(),
        )));
    } else {
        for activity in activities {
            let (prefix, bullet_style) = if activity.meaningful {
                ("•", palette.telemetry())
            } else {
                ("·", palette.muted())
            };
            lines.push(Line::from(vec![
                Span::raw("  "),
                Span::styled(prefix, bullet_style),
                Span::styled(format!(" {}  ", activity.timestamp), palette.muted()),
                Span::styled(sanitize(&activity.text), palette.primary()),
            ]));
        }
    }

    let progressive_detail = app.detail_open || app.verbosity != Verbosity::Quiet;
    let pending_for_intent: Vec<_> = app
        .ack_ledger
        .pending_requests()
        .into_iter()
        .filter(|req| req.intent_id == projection.intent_id)
        .collect();

    if !pending_for_intent.is_empty() || !app.action_receipts.is_empty() {
        lines.push(Line::from(""));
        if !progressive_detail {
            // Calm default view: show concise meaningful action state only;
            // raw receipts and correlation IDs remain progressive detail.
            lines.push(Line::from(Span::styled(
                "Action state (press Enter or 'v' for receipt details):",
                palette.heading(),
            )));
            for req in pending_for_intent.iter().rev().take(3) {
                let state = req.state.receipt_state();
                let hint = match &req.state {
                    PendingAckLifecycle::Pending => "awaiting authoritative confirmation",
                    PendingAckLifecycle::Acknowledged { .. } => "confirmed by authority",
                    PendingAckLifecycle::Rejected { .. } => "declined by authority",
                    PendingAckLifecycle::Revoked { .. } => "authority revoked",
                    PendingAckLifecycle::Interrupted { .. } => "interrupted before confirmation",
                    PendingAckLifecycle::TimedOut { .. } => "safe to retry",
                };
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(format!("[{}]", req.state.label()), palette.receipt(state)),
                    Span::raw(format!(" {} — {hint}", req.operation.label())),
                ]));
            }
            for receipt in app
                .action_receipts
                .iter()
                .rev()
                .filter(|r| {
                    r.intent_id
                        .as_deref()
                        .is_none_or(|id| id == projection.intent_id)
                        && app.ack_ledger.get(&r.request_id).is_none()
                })
                .take(3)
            {
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(
                        format!("[{}]", receipt.state.label()),
                        palette.receipt(receipt.state),
                    ),
                    Span::raw(format!(" {}", human_action_label(&receipt.action_kind))),
                ]));
            }
        } else {
            lines.push(Line::from(Span::styled(
                "Action receipts & correlation (progressive detail):",
                palette.heading(),
            )));
            for req in pending_for_intent.iter().rev().take(5) {
                let state = req.state.receipt_state();
                let detail = match &req.state {
                    PendingAckLifecycle::Pending => "pending".to_string(),
                    PendingAckLifecycle::Acknowledged { receipt_id } => {
                        format!("ack={}", sanitize(receipt_id))
                    }
                    PendingAckLifecycle::Rejected { reason } => {
                        format!("rejected={}", sanitize(reason))
                    }
                    PendingAckLifecycle::Revoked { receipt_id, reason } => {
                        format!("revoked={} ({})", sanitize(receipt_id), sanitize(reason))
                    }
                    PendingAckLifecycle::Interrupted { reason } => {
                        format!("interrupted={}", sanitize(reason))
                    }
                    PendingAckLifecycle::TimedOut { elapsed_ms } => {
                        format!("timed_out ({elapsed_ms}ms)")
                    }
                };
                let retry_note = req
                    .retry_of_request_id
                    .as_deref()
                    .map(|id| format!(" retry_of={}", sanitize(id)))
                    .unwrap_or_default();
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(format!("[{}]", req.state.label()), palette.receipt(state)),
                    Span::raw(format!(
                        " {} req={} {detail}{retry_note}",
                        req.operation.as_str(),
                        sanitize(&req.request_id),
                    )),
                ]));
                lines.push(Line::from(format!(
                    "    corr: intent={} run={} session={} work_unit={}",
                    sanitize(&req.intent_id),
                    sanitize(req.run_id.as_deref().unwrap_or("-")),
                    sanitize(req.session_id.as_deref().unwrap_or("-")),
                    sanitize(req.work_unit_id.as_deref().unwrap_or("-")),
                )));
            }
            for receipt in app.action_receipts.iter().rev().take(5) {
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(
                        format!("[{}]", receipt.state.label()),
                        palette.receipt(receipt.state),
                    ),
                    Span::raw(format!(
                        " {} (req={}): {}",
                        sanitize(&receipt.action_kind),
                        sanitize(&receipt.request_id),
                        sanitize(&receipt.message)
                    )),
                ]));
                lines.push(Line::from(format!(
                    "    corr: intent={} run={} session={} work_unit={} authoritative={}",
                    sanitize(receipt.intent_id.as_deref().unwrap_or("-")),
                    sanitize(receipt.run_id.as_deref().unwrap_or("-")),
                    sanitize(receipt.session_id.as_deref().unwrap_or("-")),
                    sanitize(receipt.work_unit_id.as_deref().unwrap_or("-")),
                    receipt.authoritative,
                )));
            }
        }
    }

    if app.detail_open {
        lines.push(Line::from(""));
        lines.extend(compact_detail_lines(projection, palette));
    }

    lines
}

fn model_capability_warning_lines(
    projection: &IntentProjection,
    palette: &Palette,
) -> Vec<Line<'static>> {
    let mut warnings = Vec::new();
    let has_tool_mismatch = projection.model_binding.has_tool_capability_mismatch()
        || projection.last_provider_error.as_ref().is_some_and(|e| {
            e.disposition == crate::events::ProviderErrorDisposition::CapabilityMismatch
        });
    if has_tool_mismatch {
        warnings.push(Line::from(Span::styled(
            "Warning: [WARN:NO-TOOLS] Tool capability mismatch — active model does not support required tool calls"
                .to_string(),
            palette.attention(),
        )));
    }
    let has_ctx_limit = projection.last_provider_error.as_ref().is_some_and(|e| {
        e.disposition == crate::events::ProviderErrorDisposition::ContextLengthExceeded
    });
    if has_ctx_limit {
        let ctx_detail = projection
            .model_binding
            .context_window
            .map(|c| format!(" (context_window={c})"))
            .unwrap_or_default();
        warnings.push(Line::from(Span::styled(
            format!(
                "Warning: [WARN:CTX-LIMIT] Context length exceeded{ctx_detail} — compact context or switch to a larger-context model"
            ),
            palette.attention(),
        )));
    }
    let incompatible_mods = projection
        .model_binding
        .incompatible_conversational_modalities();
    if !incompatible_mods.is_empty() {
        warnings.push(Line::from(Span::styled(
            format!(
                "Warning: [WARN:MODALITY] Incompatible non-conversational modality ({}) — conversational turns require text_generation",
                sanitize(&incompatible_mods.join(", "))
            ),
            palette.attention(),
        )));
    }
    warnings
}

fn format_model_swap_line(
    swap: &crate::projection::ModelSwapRecord,
    palette: &Palette,
) -> Line<'static> {
    let seq_suffix = swap
        .at_sequence
        .map(|s| format!("seq={s} "))
        .unwrap_or_default();
    Line::from(Span::styled(
        format!(
            "--- [MODEL:SWAP] {} -> {} ({}@ {}) ---",
            sanitize(&swap.from_binding.short_attribution()),
            sanitize(&swap.to_binding.short_attribution()),
            seq_suffix,
            sanitize(&swap.at_timestamp),
        ),
        palette.telemetry(),
    ))
}

fn build_conversation_tab(
    app: &App,
    projection: &IntentProjection,
    palette: &Palette,
) -> Vec<Line<'static>> {
    let comparisons = app.visible_comparisons();
    let warnings = model_capability_warning_lines(projection, palette);
    if projection.conversation.is_empty()
        && comparisons.is_empty()
        && projection.model_swaps.is_empty()
        && warnings.is_empty()
    {
        return vec![
            Line::from("No conversational turns recorded yet."),
            Line::from("Press 'r' to send a reply or 'n' to compose a new intent."),
        ];
    }
    let mut lines = Vec::new();
    if !projection.model_binding.is_empty() {
        lines.push(Line::from(format!(
            "Active Model: {}",
            sanitize(&projection.model_binding.summary()),
        )));
    }
    if !warnings.is_empty() {
        lines.extend(warnings);
    }
    if !projection.model_binding.is_empty() || !projection.model_swaps.is_empty() {
        lines.push(Line::from(""));
    }
    if !app.focus_return_stack.is_empty() {
        lines.push(Line::from(Span::styled(
            format!(
                "[CITATION VIEW] Depth={} — press Backspace to return to prior work focus",
                app.focus_return_stack.len()
            ),
            palette.attention(),
        )));
        lines.push(Line::from(""));
    }
    for (c_idx, cmp) in comparisons.iter().enumerate() {
        let inflight = if cmp.in_flight { " [IN-FLIGHT]" } else { "" };
        lines.push(Line::from(vec![
            Span::styled(
                format!(
                    "[COMPARISON #{}] {}{inflight}",
                    c_idx + 1,
                    cmp.verdict_completeness.text_badge()
                ),
                palette.key(),
            ),
            Span::raw(format!(
                " id={} fp={}",
                sanitize(&cmp.comparison_id),
                sanitize(
                    &cmp.context
                        .pair_fingerprint
                        .chars()
                        .take(12)
                        .collect::<String>()
                )
            )),
        ]));
        if !cmp.question.is_empty() {
            lines.push(Line::from(format!("  Q: {}", sanitize(&cmp.question))));
        }
        lines.push(Line::from(format!(
            "  {} {}@{} ({}) cov={} avail={}",
            cmp.context.before.role.text_badge(),
            sanitize(&cmp.context.before.label),
            sanitize(&cmp.context.before.short_rev()),
            sanitize(&cmp.context.before.repo_id),
            cmp.context.before.coverage.as_str(),
            cmp.context.before.available,
        )));
        lines.push(Line::from(format!(
            "  {} {}@{} ({}) cov={} avail={}",
            cmp.context.after.role.text_badge(),
            sanitize(&cmp.context.after.label),
            sanitize(&cmp.context.after.short_rev()),
            sanitize(&cmp.context.after.repo_id),
            cmp.context.after.coverage.as_str(),
            cmp.context.after.available,
        )));
        for note in &cmp.coverage_notes {
            lines.push(Line::from(format!("  ! Limitation: {}", sanitize(note))));
        }
        if let Some(ans) = &cmp.answer {
            lines.push(Line::from(format!("  A: {}", sanitize(ans))));
        }
        if !cmp.citations.is_empty() {
            lines.push(Line::from(
                "  Citations ('[' / ']' select, 'g' follow, Backspace return):",
            ));
            for (k, cit) in cmp.citations.iter().enumerate() {
                let marker = if c_idx == app.selected_comparison && k == app.selected_citation {
                    ">"
                } else {
                    " "
                };
                let status = if !cit.resolvable {
                    " [UNRESOLVED]"
                } else if cit.superseded {
                    " [SUPERSEDED]"
                } else {
                    ""
                };
                let lim = cit
                    .limitation
                    .as_deref()
                    .map(|l| format!(" — {}", sanitize(l)))
                    .unwrap_or_default();
                lines.push(Line::from(format!(
                    "  {marker} {} {} @{} ({}) {}{status}{lim}",
                    cit.side.text_badge(),
                    sanitize(&cit.label),
                    sanitize(&cit.revision.chars().take(7).collect::<String>()),
                    sanitize(&cit.repo_id),
                    sanitize(&cit.path_or_ref),
                )));
            }
        }
        lines.push(Line::from(""));
    }
    for (turn_idx, turn) in projection.conversation.iter().enumerate() {
        for swap in &projection.model_swaps {
            if swap.at_turn_index == Some(turn_idx) {
                lines.push(format_model_swap_line(swap, palette));
                lines.push(Line::from(""));
            }
        }
        let streaming_tag = if turn.streaming {
            " (streaming...)"
        } else {
            ""
        };
        let auth_tag = if turn.thread_id.is_some() || turn.sender_id.is_some() {
            if turn.verified_intent {
                " [AUTH:INTENT]"
            } else {
                " [UNVER:NOTIF]"
            }
        } else {
            ""
        };
        let superseded_tag = if turn.superseded_by.is_some() {
            " [SUPERSEDED]"
        } else {
            ""
        };
        let mut meta_parts = Vec::new();
        if let Some(ref mb) = turn.model_binding
            && !mb.is_empty()
        {
            meta_parts.push(format!("model={}", sanitize(&mb.short_attribution())));
        }
        if let Some(ref tid) = turn.thread_id {
            meta_parts.push(format!("thread={}", sanitize(tid)));
        }
        if let Some(ref sender) = turn.sender_id {
            meta_parts.push(format!("from={}", sanitize(sender)));
        }
        if let Some(ref origin) = turn.origin_source {
            meta_parts.push(format!("via={}", sanitize(origin)));
        }
        if let Some(ref alias) = turn.display_alias {
            meta_parts.push(format!("alias={}", sanitize(alias)));
        }
        if let Some(ref relay) = turn.relayed_by {
            meta_parts.push(format!("relayed_by={}", sanitize(relay)));
        }
        let meta_suffix = if meta_parts.is_empty() {
            String::new()
        } else {
            format!(" ({})", meta_parts.join(" "))
        };
        lines.push(Line::from(vec![
            Span::styled(
                format!(
                    "[{}]{auth_tag}{superseded_tag}{streaming_tag}",
                    turn.role.label()
                ),
                palette.key(),
            ),
            Span::raw(format!(" {}{meta_suffix}", turn.timestamp)),
        ]));
        for content_line in turn.content.lines() {
            lines.push(Line::from(format!("  {}", sanitize(content_line))));
        }
        lines.push(Line::from(""));
    }
    for swap in &projection.model_swaps {
        if swap
            .at_turn_index
            .is_none_or(|idx| idx >= projection.conversation.len())
        {
            lines.push(format_model_swap_line(swap, palette));
        }
    }
    lines
}

fn build_workspace_tab(projection: &IntentProjection, palette: &Palette) -> Vec<Line<'static>> {
    let mut lines = vec![
        kv_line("Intent ID: ", sanitize(&projection.intent_id), palette),
        kv_line(
            "Workspace: ",
            projection
                .custody
                .workspace
                .as_ref()
                .map(|w| format!("{} (known={})", sanitize(&w.reference), w.known))
                .unwrap_or_else(|| "Unknown".to_string()),
            palette,
        ),
        kv_line(
            "Branch: ",
            sanitize(projection.branch.as_deref().unwrap_or("Unknown")),
            palette,
        ),
        kv_line(
            "Commit SHA: ",
            sanitize(projection.commit_sha.as_deref().unwrap_or("Unknown")),
            palette,
        ),
        Line::from(vec![
            Span::styled("Run: ", palette.label()),
            Span::styled(
                sanitize(projection.custody.run_id.as_deref().unwrap_or("-")),
                palette.primary(),
            ),
            Span::styled("   Session: ", palette.label()),
            Span::styled(
                sanitize(
                    projection
                        .custody
                        .decapod_session_id
                        .as_deref()
                        .unwrap_or("-"),
                ),
                palette.primary(),
            ),
            Span::styled("   Agent: ", palette.label()),
            Span::styled(
                sanitize(projection.custody.agent_id.as_deref().unwrap_or("-")),
                palette.secondary(),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            format!(
                "Touched files ({}):",
                projection.custody.touched_files.len()
            ),
            palette.heading(),
        )),
    ];

    if projection.custody.touched_files.is_empty() {
        lines.push(Line::from(Span::styled("  None observed", palette.muted())));
    } else {
        for path in &projection.custody.touched_files {
            lines.push(Line::from(vec![
                Span::styled("  · ", palette.muted()),
                Span::styled(sanitize(path), palette.primary()),
            ]));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!("Denied actions ({}):", projection.denied_actions.len()),
        if projection.denied_actions.is_empty() {
            palette.heading()
        } else {
            palette.danger()
        },
    )));
    if projection.denied_actions.is_empty() {
        lines.push(Line::from(Span::styled("  None", palette.muted())));
    } else {
        for denied in &projection.denied_actions {
            lines.push(Line::from(format!(
                "  ! [{}] {} — {} (policy: {})",
                denied.source.label(),
                sanitize(denied.tool.as_deref().unwrap_or(&denied.action)),
                sanitize(&denied.reason),
                sanitize(denied.policy_ref.as_deref().unwrap_or("-")),
            )));
        }
    }
    lines
}

fn build_validation_tab(projection: &IntentProjection, palette: &Palette) -> Vec<Line<'static>> {
    let val = &projection.custody.validation;
    let proof = &projection.custody.proof;
    let mut lines = vec![
        Line::from(Span::styled("Current Validation:", palette.heading())),
        Line::from(format!(
            "  State: {:?}   Source: {}   Ref: {}   Commit: {}",
            val.state,
            val.source.as_ref().map_or("none", |s| s.label()),
            sanitize(val.reference.as_deref().unwrap_or("-")),
            sanitize(val.commit_sha.as_deref().unwrap_or("-")),
        )),
    ];
    for err in &val.details {
        lines.push(Line::from(Span::styled(
            format!("  ! {}", sanitize(err)),
            palette.danger(),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "Validation History ({} attempts):",
            projection.validation_history.len()
        ),
        palette.heading(),
    )));
    if projection.validation_history.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No attempts recorded",
            palette.muted(),
        )));
    } else {
        for attempt in &projection.validation_history {
            lines.push(Line::from(format!(
                "  • {} [{:?}] id={} source={} commit={}",
                attempt.observed_at,
                attempt.state,
                sanitize(attempt.validation_id.as_deref().unwrap_or("-")),
                attempt.source.label(),
                sanitize(attempt.commit_sha.as_deref().unwrap_or("-")),
            )));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Proof Evidence:",
        palette.heading(),
    )));
    lines.push(Line::from(vec![
        Span::styled("  Authoritative Proof: ", palette.label()),
        Span::styled(
            format!(
                "{} {}",
                projection.proof_state.text_badge(),
                projection.proof_state.label()
            ),
            palette.proof(projection.proof_state),
        ),
    ]));
    lines.push(Line::from(format!(
        "  State: {:?}   Source: {}   Ref: {}   Proof Commit: {}   Head: {}",
        proof.state,
        proof.source.as_ref().map_or("none", |s| s.label()),
        sanitize(proof.reference.as_deref().unwrap_or("-")),
        sanitize(proof.commit_sha.as_deref().unwrap_or("-")),
        sanitize(projection.commit_sha.as_deref().unwrap_or("-")),
    )));
    for err in &proof.details {
        lines.push(Line::from(format!("  ! {}", sanitize(err))));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(format!(
        "Verified Delivery (canonical readback): {}",
        if projection.is_verified_delivery() {
            "YES (verified + publication_ready + exact provenance match)"
        } else {
            "NO (requires canonical Decapod ValidationReceipt matching HEAD and provenance)"
        }
    )));
    if let Some(ref rcpt) = projection.validation_receipt {
        lines.push(Line::from(format!(
            "  Receipt: id={} verified={} pub_ready={} revoked={} candidate={} rev={}",
            sanitize(&rcpt.receipt_id),
            rcpt.verified,
            rcpt.publication_ready,
            rcpt.revoked,
            sanitize(&rcpt.candidate_sha),
            sanitize(rcpt.accepted_rev.as_deref().unwrap_or("-")),
        )));
    }
    lines.push(Line::from(format!(
        "Authoritative Ready: {}",
        if projection.has_authoritative_ready_evidence() {
            "YES (Decapod validation + proof confirmed)"
        } else {
            "NO (requires Decapod validation + proof confirmation)"
        }
    )));

    if let Some(ref obs) = projection.observation_publication {
        lines.push(Line::from(""));
        lines.push(Line::from(format!(
            "Observation Publication (separate from proof): {} {}",
            obs.disposition.text_badge(),
            obs.disposition.label()
        )));
        lines.push(Line::from(format!(
            "  Obligation: {}   Commit: {}   Coverage: {}   Readback: {}   Attempts: {}/{}",
            sanitize(&obs.obligation_id),
            sanitize(&obs.commit_sha),
            obs.coverage.as_str(),
            obs.readback_verified,
            obs.attempt_count,
            obs.max_attempts.max(1),
        )));
        if let Some(ref reason) = obs.reason_code {
            lines.push(Line::from(format!("  Reason: {}", sanitize(reason))));
        }
        if !obs.evidence_refs.is_empty() {
            lines.push(Line::from(format!(
                "  Evidence Refs: {}",
                obs.evidence_refs
                    .iter()
                    .map(|r| sanitize(r))
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
    }

    if !projection.assessments.is_empty() || !projection.assessment_conflicts.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Independent Assessments (non-authoritative; grants_readiness=false):",
            palette.heading(),
        )));
        for conflict in &projection.assessment_conflicts {
            lines.push(Line::from(Span::styled(
                format!(
                    "  ! [CONFLICT:{}] {} — {}",
                    conflict.kind.as_str(),
                    sanitize(&conflict.assessment_id),
                    sanitize(&conflict.detail)
                ),
                palette.attention(),
            )));
        }
        for ass in &projection.assessments {
            let role_tag = if ass.is_abstention() {
                " [ABSTAIN:unresolved]"
            } else if ass.superseded {
                " [SUPERSEDED]"
            } else {
                ""
            };
            let conflict_tag = if ass.identity_conflict {
                " [CONFLICT]"
            } else {
                ""
            };
            let refs_str = if ass.evidence_refs.is_empty() {
                "-".to_string()
            } else {
                ass.evidence_refs
                    .iter()
                    .map(|r| sanitize(r))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            lines.push(Line::from(format!(
                "  • {} [{} {}]{}{} subject={} criterion={} refs=[{}] grants_readiness={}",
                sanitize(&ass.assessment_id),
                sanitize(&ass.result),
                ass.applicability.text_badge(),
                role_tag,
                conflict_tag,
                sanitize(ass.subject_sha.as_deref().unwrap_or("-")),
                sanitize(ass.criterion.as_deref().unwrap_or(&ass.kind)),
                refs_str,
                ass.grants_readiness,
            )));
        }
    }

    if let Some(handoff) = &projection.custody.handoff {
        lines.push(Line::from(format!(
            "Handoff: {} (ref={}, authoritative={})",
            sanitize(&handoff.state),
            sanitize(handoff.reference.as_deref().unwrap_or("-")),
            handoff.authoritative
        )));
    }

    if !projection.diagnostics.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Diagnostics:",
            palette.attention(),
        )));
        for diag in &projection.diagnostics {
            lines.push(Line::from(format!("  - {}", sanitize(diag))));
        }
    }

    lines
}

fn build_events_tab(
    app: &App,
    projection: &IntentProjection,
    palette: &Palette,
) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::from(vec![
            Span::styled("Observed events: ", palette.label()),
            Span::styled(projection.events.len().to_string(), palette.primary()),
            Span::styled("   Unknown preserved: ", palette.label()),
            Span::styled(
                projection.unknown_events.len().to_string(),
                palette.secondary(),
            ),
            Span::styled("   Diagnostics: ", palette.label()),
            Span::styled(
                projection.diagnostics.len().to_string(),
                if projection.diagnostics.is_empty() {
                    palette.secondary()
                } else {
                    palette.attention()
                },
            ),
        ]),
        Line::from(""),
    ];

    for event in &projection.events {
        let seq = event.sequence.map(|s| format!("#{s} ")).unwrap_or_default();
        lines.push(Line::from(vec![
            Span::styled(format!("{seq}{} ", event.source_timestamp), palette.muted()),
            Span::styled("· ", palette.muted()),
            Span::styled(sanitize(&event.event_type), palette.primary()),
            Span::styled(
                format!(
                    " · {} ({})",
                    event.source_type.label(),
                    sanitize(&event.event_id),
                ),
                palette.secondary(),
            ),
        ]));
        if matches!(app.verbosity, Verbosity::Debug | Verbosity::Detailed) {
            lines.push(Line::from(Span::styled(
                format!("  payload: {}", sanitize(&event.payload.to_string())),
                palette.muted(),
            )));
        }
    }

    if !projection.unknown_events.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from("Preserved unknown events:"));
        for event in &projection.unknown_events {
            lines.push(Line::from(format!(
                "  raw {} ({}): {}",
                sanitize(&event.event_id),
                sanitize(&event.event_type),
                sanitize(&event.payload.to_string())
            )));
        }
    }

    if !app.action_receipts.is_empty() || !app.ack_ledger.history().is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(format!(
            "Raw action receipts ({}) / Canonical acks ({}):",
            app.action_receipts.len(),
            app.ack_ledger.history().len()
        )));
        for receipt in app.action_receipts.iter().rev().take(12) {
            lines.push(Line::from(format!(
                "  receipt [{}] {} req={} intent={} run={} session={} work_unit={}: {}",
                receipt.state.label(),
                sanitize(&receipt.action_kind),
                sanitize(&receipt.request_id),
                sanitize(receipt.intent_id.as_deref().unwrap_or("-")),
                sanitize(receipt.run_id.as_deref().unwrap_or("-")),
                sanitize(receipt.session_id.as_deref().unwrap_or("-")),
                sanitize(receipt.work_unit_id.as_deref().unwrap_or("-")),
                sanitize(&receipt.message),
            )));
        }
        for ack in app.ack_ledger.history().iter().rev().take(12) {
            lines.push(Line::from(format!(
                "  ack {:?} {} id={} req={} rev={} basis={} sha={}",
                ack.status,
                ack.operation.as_str(),
                sanitize(&ack.receipt_id),
                sanitize(&ack.request_id),
                sanitize(&ack.subject_rev),
                sanitize(ack.authority_basis.as_deref().unwrap_or("-")),
                sanitize(&ack.receipt_sha256.chars().take(12).collect::<String>()),
            )));
        }
    }

    lines
}

fn build_inbox_tab(app: &App, palette: &Palette) -> Vec<Line<'static>> {
    let inbox = &app.inbox;
    let mut lines = vec![
        Line::from(format!(
            "Portfolio Attention Inbox | External: {} | Denied: {} (ValFail: {}) | Repair: {} | PendingProof: {} | Stale: {} | Unavail: {} | Info: {}",
            inbox.external_blocker_count,
            inbox.denied_operation_count,
            inbox.validation_failure_count,
            inbox.autonomous_repair_count,
            inbox.pending_proof_count,
            inbox.stale_evidence_count,
            inbox.unavailable_source_count,
            inbox.advisory_count,
        )),
        Line::from(format!(
            "Mode: {} ({})   Nav: j/k or [/]   Refresh ctx: R",
            app.request_mode.text_badge(),
            app.request_mode.label(),
        )),
        Line::from(""),
    ];

    if inbox.items.is_empty() {
        lines.push(Line::from(Span::styled(
            "Inbox calm: no external blockers, denied operations, stale evidence, or unavailable sources.",
            palette.calm(),
        )));
    } else {
        for (idx, item) in inbox.items.iter().enumerate() {
            let is_selected = idx == app.inbox_selected;
            let cursor = if is_selected { "▎" } else { " " };
            let dup_note = if item.observation_count > 1 {
                format!(" x{}", item.observation_count)
            } else {
                String::new()
            };
            let cat_style = if is_selected {
                palette.on_selected(palette.category(item.category))
            } else {
                palette.category(item.category)
            };
            let proof_style = if is_selected {
                palette.on_selected(palette.proof(item.proof_state))
            } else {
                palette.proof(item.proof_state)
            };
            let row_style = if is_selected {
                palette.selected()
            } else {
                palette.primary()
            };
            let spacer_style = if is_selected {
                palette.selected_surface()
            } else {
                Style::default()
            };
            lines.push(Line::from(vec![
                Span::styled(
                    format!("{cursor} "),
                    if is_selected {
                        palette.selected_rail()
                    } else {
                        Style::default()
                    },
                ),
                Span::styled(item.category.text_badge(), cat_style),
                Span::styled(" ", spacer_style),
                Span::styled(item.proof_state.text_badge(), proof_style),
                Span::styled(
                    format!(
                        " {} [{}]{dup_note}",
                        sanitize(&item.title),
                        sanitize(&item.repo_id)
                    ),
                    row_style,
                ),
            ]));
            lines.push(Line::from(Span::styled(
                format!(
                    "    id={} | {}",
                    sanitize(&item.canonical_decision_id),
                    sanitize(&item.reason),
                ),
                palette.muted(),
            )));
        }
    }

    if inbox.truncated_count > 0 {
        lines.push(Line::from(""));
        lines.push(Line::from(format!(
            "... {} additional inbox item(s) truncated at bounded limit.",
            inbox.truncated_count
        )));
    }

    if let Some(fleet) = &app.fleet_portfolio {
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled(
                format!(
                    "Multi-Repo Group: {} ({}) ",
                    sanitize(&fleet.group.group_name),
                    sanitize(&fleet.group.group_id),
                ),
                palette.brand(),
            ),
            Span::raw(format!(
                "atomic_global_snapshot={} | drift={} | unobs={} | grants_current_readiness={}",
                fleet.group.atomic_global_snapshot,
                fleet.group.drifted_edge_count,
                fleet.group.unobserved_repo_count,
                fleet.grants_current_readiness,
            )),
        ]));
        lines.push(Line::from(format!(
            "Group RPCs: convergence={} blast_radius={} lineage={}   Keys [MODE:GOV]: 'a' approval  'f' per-repo fan-out",
            fleet.group.convergence_capability.text_badge(),
            fleet.group.blast_radius_capability.text_badge(),
            fleet.group.lineage_capability.text_badge(),
        )));

        for repo in &fleet.group.repos {
            let wm = repo
                .watermark
                .as_ref()
                .map(|w| {
                    format!(
                        "{}@{} ({}{})",
                        sanitize(&w.branch),
                        sanitize(&w.short_sha()),
                        sanitize(&w.hash_alg),
                        if w.dirty { " dirty" } else { "" }
                    )
                })
                .unwrap_or_else(|| "unobserved".to_string());
            lines.push(Line::from(format!(
                "  • [{}] {} — {} (decapod={})",
                sanitize(&repo.role),
                sanitize(&repo.canonical_repo),
                wm,
                repo.has_decapod_state,
            )));
        }

        if !fleet.group.edges.is_empty() {
            lines.push(Line::from(Span::styled(
                "Cross-Repo Edges & Convergence Drift:",
                palette.heading(),
            )));
            for edge in &fleet.group.edges {
                let badge = if edge.drifted {
                    "[EDGE:DRIFT]"
                } else {
                    "[EDGE:SYNC]"
                };
                lines.push(Line::from(format!(
                    "  {badge} {} -> {} ({}) ref={}{}",
                    sanitize(&edge.from_repo),
                    sanitize(&edge.to_repo),
                    sanitize(&edge.edge_kind),
                    sanitize(&edge.pinned_ref),
                    edge.drift_reason
                        .as_deref()
                        .map(|r| format!(" — {}", sanitize(r)))
                        .unwrap_or_default(),
                )));
            }
        }

        for train in &fleet.group.release_trains {
            lines.push(Line::from(Span::styled(
                format!(
                    "Release Train: {} ({})",
                    sanitize(&train.name),
                    sanitize(&train.train_id)
                ),
                palette.heading(),
            )));
            for stage in &train.stages {
                lines.push(Line::from(format!(
                    "  {} {} [repos: {}] grants_downstream_readiness={}{}",
                    stage.status.text_badge(),
                    sanitize(&stage.label),
                    stage.repos.join(", "),
                    stage.grants_downstream_readiness,
                    if stage.blocking_reasons.is_empty() {
                        String::new()
                    } else {
                        format!(" — {}", sanitize(&stage.blocking_reasons.join("; ")))
                    },
                )));
            }
        }

        if !fleet.disputes.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!("FleetDispute Arena ({}):", fleet.disputes.len()),
                palette.heading(),
            )));
            for dispute in &fleet.disputes {
                lines.push(Line::from(format!(
                    "  {} {} [{}@{}] {} (grants_readiness={})",
                    dispute.status.text_badge(),
                    sanitize(&dispute.dispute_id),
                    sanitize(&dispute.repo_id),
                    sanitize(&dispute.candidate_sha.chars().take(7).collect::<String>()),
                    sanitize(&dispute.summary),
                    dispute.grants_readiness,
                )));
                if !dispute.counterexamples.is_empty() {
                    lines.push(Line::from(format!(
                        "    counterexamples: {}",
                        sanitize(&dispute.counterexamples.join(", "))
                    )));
                }
                if !dispute.conflicting_receipt_refs.is_empty() {
                    lines.push(Line::from(format!(
                        "    conflicting_receipts: {}",
                        sanitize(&dispute.conflicting_receipt_refs.join(", "))
                    )));
                }
                if !dispute.abstentions.is_empty() {
                    lines.push(Line::from(format!(
                        "    [ABSTAIN] {}",
                        sanitize(&dispute.abstentions.join("; "))
                    )));
                }
                if !dispute.unresolved_owners.is_empty() {
                    lines.push(Line::from(format!(
                        "    unresolved_owners: {}",
                        sanitize(&dispute.unresolved_owners.join(", "))
                    )));
                }
            }
        }

        if !fleet.handoffs.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(
                    "Reconstructed context ({}, no native resume or lease transfer)",
                    fleet.handoffs.len()
                ),
                palette.heading(),
            )));
            for h in &fleet.handoffs {
                lines.push(Line::from(format!(
                    "  [HANDOFF:V2] {} {}@{} ({} br={}) observed_gen={} bytes={} raw_transcript={} grants_readiness={}",
                    sanitize(&h.handoff_id),
                    sanitize(&h.repo_id),
                    sanitize(&h.commit_sha.chars().take(7).collect::<String>()),
                    sanitize(&h.hash_alg),
                    sanitize(&h.branch),
                    h.lease_generation,
                    h.encoded_bytes(),
                    h.contains_raw_transcript,
                    h.grants_readiness,
                )));
                if !h.unresolved_obligations.is_empty() {
                    lines.push(Line::from(format!(
                        "    obligations: {}",
                        sanitize(&h.unresolved_obligations.join("; "))
                    )));
                }
            }
        }

        if !fleet.delivery_approvals.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                format!(
                    "Scoped Delivery Approvals ({}, gated behind [MODE:GOV]):",
                    fleet.delivery_approvals.len()
                ),
                palette.heading(),
            )));
            for req in &fleet.delivery_approvals {
                lines.push(Line::from(format!(
                    "  {} {} {} {}@{} env={} verb={} val_verified={} exp={} corr_req={}",
                    req.decision_state.text_badge(),
                    req.policy_posture.text_badge(),
                    sanitize(&req.approval_id),
                    sanitize(&req.repo_id),
                    sanitize(&req.commit_sha.chars().take(7).collect::<String>()),
                    sanitize(&req.environment),
                    sanitize(&req.action_verb),
                    req.validation_verified_for_commit,
                    sanitize(&req.expires_at),
                    sanitize(req.correlation.request_id.as_deref().unwrap_or("-")),
                )));
                for alt in &req.alternatives {
                    let alt_line = match alt {
                        DeliveryApprovalAlternative::AutonomousContinue {
                            summary,
                            preconditions_met,
                        } => format!(
                            "    alt [AutonomousContinue] met={preconditions_met}: {}",
                            sanitize(summary)
                        ),
                        DeliveryApprovalAlternative::Hold { reason } => {
                            format!("    alt [Hold]: {}", sanitize(reason))
                        }
                        DeliveryApprovalAlternative::ScopedApprove { scope, expires_at } => {
                            format!(
                                "    alt [ScopedApprove] scope={} exp={}",
                                sanitize(scope),
                                sanitize(expires_at)
                            )
                        }
                        DeliveryApprovalAlternative::Reject { reason } => {
                            format!("    alt [Reject]: {}", sanitize(reason))
                        }
                    };
                    lines.push(Line::from(alt_line));
                }
            }
        }
    }

    if !app.outstanding_decisions.is_empty() || app.last_decision_action.is_some() {
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("Durable Human Decisions ", palette.heading()),
            Span::styled(
                format!("({}) ", app.outstanding_decisions.len()),
                palette.secondary(),
            ),
            Span::styled("[AUTH:NONE]", palette.muted()),
        ]));
        lines.push(Line::from(Span::styled(
            "Keys [MODE:GOV]: 'D' respond/resume via update_locked + strict Decapod/Git readback",
            palette.muted(),
        )));
        if app.outstanding_decisions.is_empty() {
            lines.push(Line::from(Span::styled(
                "  (no outstanding durable decisions)",
                palette.muted(),
            )));
        } else {
            for (idx, dec) in app.outstanding_decisions.iter().enumerate() {
                let marker = if idx == app.selected_durable_decision {
                    "▎"
                } else {
                    " "
                };
                lines.push(Line::from(vec![
                    Span::styled(format!("{marker} [DEC:HUMAN] "), palette.attention()),
                    Span::styled(
                        format!(
                            "{} (r{}) repo={} task={} rev={} exp={}",
                            sanitize(&dec.decision_id),
                            dec.decision_revision,
                            sanitize(&dec.subject.repo_id),
                            sanitize(&dec.subject.task_id),
                            sanitize(&dec.subject.subject_rev.chars().take(12).collect::<String>()),
                            sanitize(&dec.expires_at),
                        ),
                        palette.primary(),
                    ),
                ]));
                lines.push(Line::from(Span::styled(
                    format!("    Question: {}", sanitize(&dec.question)),
                    palette.secondary(),
                )));
                lines.push(Line::from(Span::styled(
                    format!(
                        "    Consequence: {} | Next: {}",
                        sanitize(&dec.consequence),
                        sanitize(&dec.continuation.admissible_action),
                    ),
                    palette.muted(),
                )));
            }
        }
        if let Some(ref report) = app.last_decision_action {
            let status_style = if report.admitted {
                palette.calm()
            } else {
                palette.danger()
            };
            lines.push(Line::from(vec![
                Span::styled("  Last Decision Action: ", palette.label()),
                Span::styled(
                    format!(
                        "{} {} action={}",
                        if report.admitted {
                            "[ADMITTED]"
                        } else {
                            "[REJECTED]"
                        },
                        report.native_resume_status.text_badge(),
                        sanitize(&report.action_taken),
                    ),
                    status_style,
                ),
            ]));
            lines.push(Line::from(Span::styled(
                format!(
                    "    Native resume: possible={} · open_checks_retained={} ({}) · grants_decapod_authority={}",
                    report.native_resume_possible,
                    report.open_checks_retained,
                    report.open_checks.len(),
                    report.grants_decapod_authority,
                ),
                palette.secondary(),
            )));
            lines.push(Line::from(Span::styled(
                format!("    Diagnostic: {}", sanitize(&report.diagnostic)),
                palette.muted(),
            )));
        }
    }

    lines
}

fn build_inquisition_tab(app: &App, palette: &Palette) -> Vec<Line<'static>> {
    let Some(inq) = app.active_inquisition() else {
        return vec![
            Line::from(Span::styled(
                "[INQ:UNAVAIL] Terminal Inquisition Lens — No Decapod inquisition observations loaded.",
                palette.attention(),
            )),
            Line::from(
                "Run with live Decapod RPC (`amnion`) or deterministic fixtures (`amnion --fixture`).",
            ),
        ];
    };

    let anchor_str = inq
        .commit_anchor
        .as_ref()
        .map(|a| sanitize(&a.compact_label()))
        .unwrap_or_else(|| "(unpinned)".to_string());
    let mut lines = vec![
        Line::from(vec![
            Span::styled("Terminal Inquisition Lens ", palette.brand()),
            Span::raw(format!(
                "Anchor: {anchor_str} | Freshness: {} | grants_current_readiness={}",
                sanitize(&inq.overall_freshness.label()),
                inq.grants_current_readiness,
            )),
        ]),
        Line::from(format!(
            "Capabilities: impact={} cov={} rca={} chain={} handoff={} | sdlc={} sc={} env={} meter={} cmp={}",
            inq.impact.status.text_badge(),
            inq.coverage.status.text_badge(),
            inq.root_cause.status.text_badge(),
            inq.delivery_chain.status.text_badge(),
            inq.handoff.status.text_badge(),
            inq.sdlc.sdlc_status.text_badge(),
            inq.sdlc.supply_chain_status.text_badge(),
            inq.sdlc.verification_envelopes_status.text_badge(),
            inq.sdlc.resource_accounting_status.text_badge(),
            inq.sdlc.compliance_status.text_badge(),
        )),
        Line::from(""),
    ];

    // 1. 8-Link Delivery Custody Chain with explicit `first_broken_link`.
    lines.push(Line::from(vec![
        Span::styled("1. Delivery Custody Chain ", palette.heading()),
        Span::styled(
            inq.delivery_chain.status.text_badge(),
            inquisition_status_style(&inq.delivery_chain.status, palette),
        ),
    ]));
    if let Some(ref broken) = inq.delivery_chain.first_broken_link {
        lines.push(Line::from(Span::styled(
            format!("  [BROKEN:FIRST] first_broken_link={}", sanitize(broken)),
            palette.danger(),
        )));
    }
    if inq.delivery_chain.links.is_empty() {
        lines.push(Line::from(Span::styled(
            format!("  {}", sanitize(&inq.delivery_chain.status.label())),
            palette.muted(),
        )));
    } else {
        for link in &inq.delivery_chain.links {
            let first_tag =
                if inq.delivery_chain.first_broken_link.as_deref() == Some(link.link_id.as_str()) {
                    " [BROKEN:FIRST]"
                } else {
                    ""
                };
            let detail = link
                .detail
                .as_deref()
                .map(|d| format!(" — {}", sanitize(d)))
                .unwrap_or_default();
            let ev_ref = link
                .evidence_ref
                .as_deref()
                .map(|r| format!(" ref={}", sanitize(r)))
                .unwrap_or_default();
            let style = palette.delivery_link(link.state);
            lines.push(Line::from(Span::styled(
                format!(
                    "  {}. {} {}{}{}{}",
                    link.index,
                    link.state.text_badge(),
                    sanitize(&link.label),
                    first_tag,
                    ev_ref,
                    detail,
                ),
                style,
            )));
        }
    }

    // 2. Blast-Radius Rings & Unmapped Paths (`inquisition.impact`).
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("2. Blast-Radius Impact ", palette.heading()),
        Span::styled(
            inq.impact.status.text_badge(),
            inquisition_status_style(&inq.impact.status, palette),
        ),
    ]));
    if inq.impact.blast_radius_rings.is_empty() {
        lines.push(Line::from(format!(
            "  {}",
            sanitize(&inq.impact.status.label())
        )));
    } else {
        for ring in &inq.impact.blast_radius_rings {
            lines.push(Line::from(format!(
                "  {} {}: {}",
                sanitize(&ring.risk_badge),
                sanitize(&ring.category),
                ring.targets
                    .iter()
                    .map(|t| sanitize(t))
                    .collect::<Vec<_>>()
                    .join(", "),
            )));
        }
    }
    if inq.impact.structural_observation_absent {
        lines.push(Line::from(Span::styled(
            "  ! [BLIND:STRUCT] STRUCTURAL_OBSERVATION_ABSENT",
            palette.attention(),
        )));
    }
    if !inq.impact.unmapped_changed_paths.is_empty() {
        lines.push(Line::from(format!(
            "  ! unmapped_changed_paths: {}",
            inq.impact
                .unmapped_changed_paths
                .iter()
                .map(|p| sanitize(p))
                .collect::<Vec<_>>()
                .join(", "),
        )));
    }

    // 3. Epistemic Coverage & Zero-Evidence Blind Spots (never synthetic %).
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("3. Epistemic Coverage (no synthetic %) ", palette.heading()),
        Span::styled(
            inq.coverage.status.text_badge(),
            inquisition_status_style(&inq.coverage.status, palette),
        ),
    ]));
    if inq.coverage.status.is_unavailable() {
        lines.push(Line::from(format!(
            "  {}",
            sanitize(&inq.coverage.status.label())
        )));
    } else {
        lines.push(Line::from(format!(
            "  verified_current={} | asserted_unproven={} | stale_or_drifted={} | contradicted={} | abstained={} | zero_evidence_blind_spots={}",
            inq.coverage.verified_current.len(),
            inq.coverage.asserted_unproven.len(),
            inq.coverage.stale_or_drifted.len(),
            inq.coverage.contradicted_or_counterexampled.len(),
            inq.coverage.abstained_or_inaccessible.len(),
            inq.coverage.zero_evidence_blind_spots.len(),
        )));
        if !inq.coverage.zero_evidence_blind_spots.is_empty() {
            lines.push(Line::from(Span::styled(
                format!(
                    "  ! [BLIND:ZERO-EV] {}",
                    inq.coverage
                        .zero_evidence_blind_spots
                        .iter()
                        .map(|s| sanitize(s))
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
                palette.attention(),
            )));
        }
    }

    // 4. Competing Root-Cause Hypotheses & Stale Assumptions.
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("4. Competing Root-Cause Hypotheses ", palette.heading()),
        Span::styled(
            inq.root_cause.status.text_badge(),
            inquisition_status_style(&inq.root_cause.status, palette),
        ),
    ]));
    if inq.root_cause.cause_unknown {
        lines.push(Line::from(Span::styled(
            "  [CAUSE:UNKNOWN] Counterfactual humility: causal attribution unresolved",
            palette.attention(),
        )));
    }
    if inq.root_cause.hypotheses.is_empty() && !inq.root_cause.cause_unknown {
        lines.push(Line::from(format!(
            "  {}",
            sanitize(&inq.root_cause.status.label())
        )));
    } else {
        for hyp in &inq.root_cause.hypotheses {
            let tag = if hyp.retracted {
                "[RETRACTED]"
            } else {
                "[ACTIVE]"
            };
            lines.push(Line::from(format!(
                "  #{} {} [{}] {} ({})",
                hyp.rank,
                tag,
                sanitize(&hyp.domain),
                sanitize(&hyp.summary),
                sanitize(&hyp.confidence_class),
            )));
            if let Some(ref note) = hyp.counterfactual_note {
                lines.push(Line::from(format!(
                    "     counterfactual: {}",
                    sanitize(note)
                )));
            }
        }
    }

    let mut all_stale = inq.root_cause.broken_assumptions.clone();
    for a in &inq.handoff.stale_assumptions {
        if !all_stale.iter().any(|x| x.assumption_id == a.assumption_id) {
            all_stale.push(a.clone());
        }
    }
    for a in &inq.sdlc.stale_assumptions {
        if !all_stale.iter().any(|x| x.assumption_id == a.assumption_id) {
            all_stale.push(a.clone());
        }
    }
    if !all_stale.is_empty() {
        lines.push(Line::from("  Stale / Broken Assumptions:"));
        for assump in &all_stale {
            lines.push(Line::from(format!(
                "    ! [ASSUMP:STALE] {}: {} ({})",
                sanitize(&assump.assumption_id),
                sanitize(&assump.summary),
                sanitize(&assump.stale_reason),
            )));
        }
    }

    // 5. Verification, Supply-Chain, Migration, CBOM & Compliance Blockers.
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "5. SDLC, Supply-Chain, Verification & Compliance Blockers",
        palette.heading(),
    )));
    if let Some(ref tier) = inq.sdlc.supply_chain_provenance_tier {
        lines.push(Line::from(format!(
            "  Supply-Chain Provenance: [SC:{}]",
            sanitize(&tier.to_ascii_uppercase())
        )));
    }
    for flake in &inq.sdlc.flaky_checks {
        let badge = if flake.retry_pass_masked {
            "[FLAKY:MASKED]"
        } else {
            "[FLAKY]"
        };
        lines.push(Line::from(format!(
            "  ! {badge} {} ({}) — {}",
            sanitize(&flake.check_name),
            sanitize(&flake.classification),
            sanitize(&flake.detail),
        )));
    }
    for dr in &inq.sdlc.stale_dr_drills {
        lines.push(Line::from(format!(
            "  ! [DR:STALE] {} state={} rpo={} rto={}",
            sanitize(&dr.drill_id),
            sanitize(&dr.state),
            sanitize(dr.rpo_measured.as_deref().unwrap_or("-")),
            sanitize(dr.rto_measured.as_deref().unwrap_or("-")),
        )));
    }
    for mig in &inq.sdlc.migration_blockers {
        lines.push(Line::from(format!(
            "  ! [MIG:BREAK] {} ({}) — {}",
            sanitize(&mig.migration_ref),
            sanitize(&mig.classification),
            sanitize(&mig.detail),
        )));
    }
    for cbom in &inq.sdlc.cbom_blockers {
        lines.push(Line::from(format!(
            "  ! [CBOM:GAP] {} {} @{} ({}) — {}",
            sanitize(&cbom.finding_id),
            sanitize(&cbom.algorithm),
            sanitize(&cbom.location),
            sanitize(&cbom.posture),
            sanitize(&cbom.detail),
        )));
    }
    for cmp in &inq.sdlc.compliance_verdicts {
        lines.push(Line::from(format!(
            "  * {} {}/{} — {}",
            cmp.text_badge(),
            sanitize(&cmp.framework),
            sanitize(&cmp.control_id),
            sanitize(&cmp.summary),
        )));
    }

    // 6. Live Token & Retry Burn (exact numeric; unavailable preserved as `unavailable`).
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled("6. Resource & Retry Burn ", palette.heading()),
        Span::styled(
            inq.sdlc.resource_accounting_status.text_badge(),
            inquisition_status_style(&inq.sdlc.resource_accounting_status, palette),
        ),
    ]));
    let burn = &inq.sdlc.resource_burn;
    let fmt_opt = |v: Option<u64>| {
        v.map(|n| n.to_string())
            .unwrap_or_else(|| "unavailable".to_string())
    };
    let mut flags_suffix = String::new();
    if burn.partial {
        flags_suffix.push_str(" [PARTIAL]");
    }
    if burn.corrected {
        flags_suffix.push_str(" [CORRECTED]");
    }
    lines.push(Line::from(format!(
        "  [BURN] {} tokens={} (in={} out={}) | retries={} | ci_flake_waste_s={} | freshness={} | src={}{}",
        burn.accounting_basis.text_badge(),
        fmt_opt(burn.total_tokens),
        fmt_opt(burn.input_tokens),
        fmt_opt(burn.output_tokens),
        fmt_opt(burn.retry_count),
        fmt_opt(burn.ci_flake_waste_seconds),
        sanitize(&burn.source_freshness.label()),
        if burn.telemetry_source.is_empty() {
            "unavailable".to_string()
        } else {
            sanitize(&burn.telemetry_source)
        },
        flags_suffix,
    )));
    if !inq.causal_session_refs.is_empty() {
        let refs = inq
            .causal_session_refs
            .iter()
            .map(|r| format!("{}={}", sanitize(&r.relation), sanitize(&r.session_id)))
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(Line::from(format!(
            "  [CAUSAL:ESTABLISHED] {refs} (grants_current_readiness=false)"
        )));
    }
    if !burn.regression_flags.is_empty() {
        lines.push(Line::from(format!(
            "  ! [BURN:REGRESS] {}",
            burn.regression_flags
                .iter()
                .map(|f| sanitize(f))
                .collect::<Vec<_>>()
                .join(", "),
        )));
    }

    // 7. Selectable SDLC / Compliance Signals -> One-Key Todo Authoring (#27).
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "7. Evidence-Anchored SDLC Signals ({}) — j/k select, 't'/'w' author Decapod todo",
            inq.sdlc.signals.len()
        ),
        palette.heading(),
    )));
    if inq.sdlc.signals.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No actionable SDLC/compliance signals observed.",
            palette.muted(),
        )));
    } else {
        for (idx, sig) in inq.sdlc.signals.iter().enumerate() {
            let is_selected = idx == app.inquisition_signal_selected;
            let cursor = if is_selected { "▎" } else { " " };
            let text = format!(
                " [{}] {} ({}) {}",
                sanitize(sig.entity_kind.label()),
                sanitize(&sig.title),
                sanitize(&sig.canonical_ref),
                sanitize(&sig.anchor.compact_label()),
            );
            if is_selected {
                lines.push(Line::from(vec![
                    Span::styled("  ", palette.selected_surface()),
                    Span::styled(cursor, palette.selected_rail()),
                    Span::styled(text, palette.selected()),
                ]));
            } else {
                lines.push(Line::from(vec![
                    Span::raw(format!("  {cursor}")),
                    Span::styled(text, palette.primary()),
                ]));
            }
        }
    }

    if !inq.diagnostics.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled("Diagnostics:", palette.muted())));
        for diag in inq.diagnostics.iter().take(6) {
            lines.push(Line::from(Span::styled(
                format!("  - {}", sanitize(diag)),
                palette.muted(),
            )));
        }
    }

    lines
}

fn inquisition_status_style(state: &InquisitionCapabilityState, palette: &Palette) -> Style {
    match state {
        InquisitionCapabilityState::Available => palette.calm(),
        InquisitionCapabilityState::NotAdvertised { .. } => palette.muted(),
        InquisitionCapabilityState::Stale { .. }
        | InquisitionCapabilityState::CapabilityUnavailable { .. }
        | InquisitionCapabilityState::Unsupported { .. }
        | InquisitionCapabilityState::Degraded => palette.attention(),
    }
}

fn draw_review_workbench_tab(frame: &mut Frame<'_>, app: &App, palette: &Palette, area: Rect) {
    let wb_lines = build_review_workbench_lines(app, palette);
    let drawer_hint = if app.simulation_drawer_open {
        "SimDrawer:OPEN ('s' close)"
    } else {
        "SimDrawer:CLOSED ('s' open)"
    };
    let title = format!(" Agent-PR Review Workbench · {drawer_hint} ");

    if app.simulation_drawer_open && area.height >= 12 {
        let split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(area);
        frame.render_widget(
            Paragraph::new(Text::from(wb_lines))
                .block(panel_block(
                    title,
                    palette.border_focus(),
                    palette.heading(),
                    split[0],
                ))
                .wrap(Wrap { trim: true })
                .scroll((app.detail_scroll, 0)),
            split[0],
        );
        let sim_lines = build_simulation_drawer_lines(app, palette);
        frame.render_widget(
            Paragraph::new(Text::from(sim_lines))
                .block(panel_block(
                    Span::styled(
                        " Pre-Merge Simulation Drawer [CounterfactualEstimate · grants_current_readiness=false] ",
                        palette.attention(),
                    ),
                    palette.border_amber(),
                    palette.attention(),
                    split[1],
                ))
                .wrap(Wrap { trim: true }),
            split[1],
        );
    } else {
        frame.render_widget(
            Paragraph::new(Text::from(wb_lines))
                .block(panel_block(
                    title,
                    palette.border_focus(),
                    palette.heading(),
                    area,
                ))
                .wrap(Wrap { trim: true })
                .scroll((app.detail_scroll, 0)),
            area,
        );
    }
}

fn build_review_workbench_lines(app: &App, palette: &Palette) -> Vec<Line<'static>> {
    let Some(wb) = &app.pr_workbench else {
        return vec![
            Line::from(Span::styled(
                "[PR:UNAVAIL] No Agent-PR Review Workbench projection loaded.",
                palette.attention(),
            )),
            Line::from("Run `amnion --fixture` or `amnion review` inside a Decapod worktree."),
        ];
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                format!("PR: {} ", sanitize(&wb.diff.proposed_title)),
                palette.heading(),
            ),
            Span::styled(
                wb.pr_manifest_capability.text_badge(),
                inquisition_status_style(&wb.pr_manifest_capability, palette),
            ),
        ]),
        Line::from(format!(
            "Branch: {} -> {} ({}..{}) | Plan: {} | Readiness: {} | Correspondence: {}",
            sanitize(&wb.diff.included_branch),
            sanitize(&wb.diff.target_base_branch),
            sanitize(&wb.diff.target_base_sha.chars().take(7).collect::<String>()),
            sanitize(&wb.diff.candidate_sha.chars().take(7).collect::<String>()),
            sanitize(&wb.diff.plan_approval_label),
            sanitize(&wb.diff.readiness_verdict),
            sanitize(&wb.diff.correspondence_state),
        )),
        Line::from(format!(
            "Diff Summary: {} changed ({} code, {} living-spec), {} uncommitted | Keys: 's' sim drawer  [MODE:GOV] 'a' approve 'x' revise 'E' escalate",
            wb.diff.changed_files.len(),
            wb.diff.code_files_changed.len(),
            wb.diff.living_spec_files_changed.len(),
            wb.diff.uncommitted_files.len(),
        )),
        Line::from(""),
    ];

    lines.push(Line::from(Span::styled(
        format!("Claim-to-Proof Bindings ({}):", wb.claim_bindings.len()),
        palette.heading(),
    )));
    if wb.claim_bindings.is_empty() {
        lines.push(Line::from("  No claim-to-proof bindings observed."));
    } else {
        for claim in &wb.claim_bindings {
            lines.push(Line::from(format!(
                "  {} {} — {} (gate={})",
                claim.status.text_badge(),
                sanitize(&claim.claim_id),
                sanitize(&claim.statement),
                sanitize(&claim.proof_gate),
            )));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "Unresolved Assumptions ({}) & IaC/Schema Compatibility {}:",
            wb.unresolved_assumptions.len(),
            wb.compatibility.capability_state.text_badge(),
        ),
        palette.heading(),
    )));
    for a in &wb.unresolved_assumptions {
        lines.push(Line::from(format!(
            "  ! [ASSUMP:STALE] {}: {} ({})",
            sanitize(&a.assumption_id),
            sanitize(&a.summary),
            sanitize(&a.stale_reason),
        )));
    }
    lines.push(Line::from(format!(
        "  IaC={} | Schema={} | LockRisk={}",
        sanitize(&wb.compatibility.iac_status),
        sanitize(&wb.compatibility.schema_status),
        sanitize(&wb.compatibility.lock_risk),
    )));

    lines.push(Line::from(""));
    lines.push(Line::from(format!(
        "Causal Blast-Radius Rings ({}) {} | Scorecard: {} (pass={} fail={} stale={} unobs={})",
        wb.impact.blast_radius_rings.len(),
        wb.impact.status.text_badge(),
        wb.scorecard.tier.text_badge(),
        wb.scorecard.pass_dimension_count,
        wb.scorecard.fail_dimension_count,
        wb.scorecard.stale_dimension_count,
        wb.scorecard.unobserved_dimension_count,
    )));
    for ring in &wb.impact.blast_radius_rings {
        lines.push(Line::from(format!(
            "  {} {}: {}",
            sanitize(&ring.risk_badge),
            sanitize(&ring.category),
            sanitize(&ring.targets.join(", ")),
        )));
    }

    if !wb.review_receipts.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "Recorded Review Dispositions ({}):",
                wb.review_receipts.len()
            ),
            palette.heading(),
        )));
        for r in wb.review_receipts.iter().rev().take(4) {
            lines.push(Line::from(format!(
                "  {} {} actor={} sha={} grants_merge_authority={}",
                r.disposition.text_badge(),
                sanitize(&r.receipt_id),
                sanitize(&r.actor),
                sanitize(&r.receipt_sha256.chars().take(12).collect::<String>()),
                r.grants_merge_authority,
            )));
        }
    }

    lines
}

fn build_simulation_drawer_lines(app: &App, palette: &Palette) -> Vec<Line<'static>> {
    let Some(wb) = &app.pr_workbench else {
        return vec![Line::from(
            "Simulation unavailable (no PR workbench loaded).",
        )];
    };
    let sim = &wb.simulation;
    let mut lines = vec![Line::from(vec![
        Span::styled(sim.overall_estimate.text_badge(), palette.attention()),
        Span::raw(format!(
            " {} | source={} | authoritative={} | grants_current_readiness={}",
            sanitize(&sim.classification),
            sim.source_capability.text_badge(),
            sim.authoritative,
            sim.grants_current_readiness,
        )),
    ])];
    for pre in &sim.preconditions {
        let style = palette.precondition(pre.verdict);
        lines.push(Line::from(vec![
            Span::styled(format!("  {} ", pre.verdict.text_badge()), style),
            Span::styled(format!("{}: ", sanitize(&pre.label)), palette.label()),
            Span::styled(sanitize(&pre.detail), palette.primary()),
        ]));
    }
    if let Some(ref sc) = sim.scorecard_tier_impact {
        lines.push(Line::from(format!("  Scorecard impact: {}", sanitize(sc))));
    }
    for blind in &sim.blind_spots {
        lines.push(Line::from(format!("  ! [BLIND] {}", sanitize(blind))));
    }
    lines
}

fn build_warroom_tab(app: &App, palette: &Palette) -> Vec<Line<'static>> {
    let Some(wr) = &app.warroom else {
        return vec![
            Line::from(Span::styled(
                "[WARROOM:IDLE] No active incident War-Room loaded.",
                palette.muted(),
            )),
            Line::from("Run `amnion --fixture` or `amnion warroom` to inspect incident triage."),
        ];
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                format!("{} ", wr.severity.text_badge()),
                palette.attention(),
            ),
            Span::styled(sanitize(&wr.title), palette.heading()),
            Span::raw(format!(
                "  id={} ref={} active={} grants_current_readiness={}",
                sanitize(&wr.incident_id),
                sanitize(&wr.incident_ref),
                wr.active,
                wr.grants_current_readiness,
            )),
        ]),
        Line::from(Span::styled(
            "Keys: 'N' capture postmortem note  'P' preview PostmortemHardeningPlan  [MODE:GOV] 'B' rollback admission",
            palette.secondary(),
        )),
        Line::from(""),
        Line::from(Span::styled(
            format!("1. Incident Timeline ({}):", wr.timeline.len()),
            palette.heading(),
        )),
    ];

    for entry in &wr.timeline {
        let sha = entry
            .commit_sha
            .as_deref()
            .map(|s| format!(" @{}", sanitize(&s.chars().take(7).collect::<String>())))
            .unwrap_or_default();
        lines.push(Line::from(format!(
            "  {} [{}]{} {}",
            sanitize(&entry.timestamp),
            sanitize(&entry.kind.to_ascii_uppercase()),
            sha,
            sanitize(&entry.summary),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "2. Deployment & Rollback Lineage ({}):",
            wr.deployment_lineage.len()
        ),
        palette.heading(),
    )));
    if wr.deployment_lineage.is_empty() {
        lines.push(Line::from("  [DEP:UNOBS] No deployment lineage observed."));
    } else {
        for dep in &wr.deployment_lineage {
            lines.push(Line::from(format!(
                "  {} {} {}@{} ({} env={}){}",
                dep.state.text_badge(),
                sanitize(&dep.release_id),
                sanitize(&dep.branch),
                sanitize(&dep.commit_sha.chars().take(7).collect::<String>()),
                sanitize(&dep.hash_alg),
                sanitize(&dep.environment),
                dep.drift_summary
                    .as_deref()
                    .map(|d| format!(" — DRIFT: {}", sanitize(d)))
                    .unwrap_or_default(),
            )));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!(
            "3. Competing Root-Cause Hypotheses {} & Blast-Radius {}:",
            wr.root_cause.status.text_badge(),
            wr.blast_radius.status.text_badge(),
        ),
        palette.heading(),
    )));
    if wr.root_cause.cause_unknown {
        lines.push(Line::from(
            "  [CAUSE:UNKNOWN] Counterfactual humility preserved; root cause unresolved.",
        ));
    }
    for hyp in &wr.root_cause.hypotheses {
        let tag = if hyp.retracted {
            "[RETRACTED]"
        } else {
            "[ACTIVE]"
        };
        lines.push(Line::from(format!(
            "  #{} {tag} [{}] {}",
            hyp.rank,
            sanitize(&hyp.domain),
            sanitize(&hyp.summary),
        )));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!("4. Active Mitigations ({}):", wr.mitigations.len()),
        palette.heading(),
    )));
    for mit in &wr.mitigations {
        lines.push(Line::from(format!(
            "  {} {} ({}): {}",
            mit.status.text_badge(),
            sanitize(&mit.mitigation_id),
            sanitize(&mit.owner),
            sanitize(&mit.summary),
        )));
    }

    if let Some(ref prompt) = wr.rollback_prompt {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "5. Governed Rollback ActionAdmissionDecision {} {}:",
                prompt.admission_status.text_badge(),
                prompt.delivery_posture.text_badge(),
            ),
            palette.attention(),
        )));
        lines.push(Line::from(format!(
            "  {} env={} {} -> {} (readback_required={}) — {}",
            sanitize(&prompt.decision_id),
            sanitize(&prompt.environment),
            sanitize(&prompt.from_commit_sha.chars().take(7).collect::<String>()),
            sanitize(&prompt.target_commit_sha.chars().take(7).collect::<String>()),
            prompt.requires_readback_verification,
            sanitize(&prompt.reason),
        )));
    }

    if !wr.live_postmortem_notes.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "6. Live Postmortem Capture ({} notes -> Wave 1 PostmortemHardeningPlan):",
                wr.live_postmortem_notes.len()
            ),
            palette.heading(),
        )));
        for note in &wr.live_postmortem_notes {
            lines.push(Line::from(format!("  - {}", sanitize(note))));
        }
    }

    lines
}

fn build_scorecard_tab(app: &App, palette: &Palette) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    if let Some(card) = &app.repo_scorecard {
        lines.push(Line::from(vec![
            Span::styled(format!("{} ", card.tier.text_badge()), palette.brand()),
            Span::raw(format!(
                "{} @{} ({}) | source={} | grants_current_readiness={}",
                sanitize(&card.repo_id),
                sanitize(&card.commit_sha.chars().take(7).collect::<String>()),
                sanitize(&card.branch),
                card.source_capability.text_badge(),
                card.grants_current_readiness,
            )),
        ]));
        lines.push(Line::from(format!(
            "Summary: pass={} fail={} stale={} unobserved={} (zero synthetic % when denominator=0)",
            card.pass_dimension_count,
            card.fail_dimension_count,
            card.stale_dimension_count,
            card.unobserved_dimension_count,
        )));
        lines.push(Line::from(format!(
            "Tier ceiling: {}",
            sanitize(&card.tier_ceiling_reason),
        )));
        lines.push(Line::from(""));
        for dim in &card.dimensions {
            let style = palette.dimension(dim.verdict);
            lines.push(Line::from(vec![
                Span::styled(format!("  {} ", dim.verdict.text_badge()), style),
                Span::styled(format!("{:<24} ", sanitize(&dim.label)), palette.primary()),
                Span::styled(
                    format!(
                        "denom={:<18}{}",
                        sanitize(&dim.denominator_display()),
                        dim.remediation_hint
                            .as_deref()
                            .map(|h| format!(" | hint: {}", sanitize(h)))
                            .unwrap_or_default(),
                    ),
                    palette.secondary(),
                ),
            ]));
        }
    } else {
        lines.push(Line::from(
            "[TIER:UNSCORED] No repository scorecard observed yet.",
        ));
    }

    if let Some(group) = &app.group_scorecard {
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled(
                format!(
                    "Multi-Repo Group Scorecard Rollup: {} ",
                    sanitize(&group.group_name),
                ),
                palette.heading(),
            ),
            Span::styled(group.effective_group_tier.text_badge(), palette.attention()),
            Span::raw(format!(
                " (unobserved_repos={} · strict min-tier ceiling)",
                group.unobserved_repo_count
            )),
        ]));
        for member in &group.repo_scorecards {
            lines.push(Line::from(format!(
                "  • {} {} pass={} fail={} stale={} unobs={}",
                member.tier.text_badge(),
                sanitize(&member.repo_id),
                member.pass_dimension_count,
                member.fail_dimension_count,
                member.stale_dimension_count,
                member.unobserved_dimension_count,
            )));
        }
    }

    lines
}

fn compact_detail_lines(projection: &IntentProjection, palette: &Palette) -> Vec<Line<'static>> {
    vec![
        kv_line("Intent ID: ", sanitize(&projection.intent_id), palette),
        kv_line(
            "Touched files: ",
            if projection.custody.touched_files.is_empty() {
                "Unknown".to_string()
            } else {
                projection
                    .custody
                    .touched_files
                    .iter()
                    .map(|p| sanitize(p))
                    .collect::<Vec<_>>()
                    .join(", ")
            },
            palette,
        ),
        kv_line(
            "Diagnostics: ",
            if projection.diagnostics.is_empty() {
                "None".to_string()
            } else {
                projection
                    .diagnostics
                    .iter()
                    .map(|d| sanitize(d))
                    .collect::<Vec<_>>()
                    .join("; ")
            },
            palette,
        ),
        kv_line(
            "Unknown events preserved: ",
            projection.unknown_events.len().to_string(),
            palette,
        ),
    ]
}

fn draw_modal(frame: &mut Frame<'_>, app: &App, palette: &Palette, area: Rect) {
    let (max_w, max_h) = match app.input_mode {
        InputMode::AuthorTodo { .. } | InputMode::ConfirmSdlcTodo { .. } => (76, 14),
        _ => (68, 10),
    };
    let modal_width = area
        .width
        .saturating_sub(4)
        .clamp(24, max_w)
        .min(area.width);
    let modal_height = area
        .height
        .saturating_sub(2)
        .clamp(6, max_h)
        .min(area.height);
    let x = area.x + area.width.saturating_sub(modal_width) / 2;
    let y = area.y + area.height.saturating_sub(modal_height) / 2;
    let popup = Rect::new(x, y, modal_width, modal_height);

    let (title, body_lines) = match &app.input_mode {
        InputMode::ComposeIntent { buffer } => (
            " Compose New Intent [MODE:GOV] ",
            vec![
                Line::from("Describe the governed intent to submit to Pincher:"),
                Line::from(""),
                Line::from(format!("> {}_", sanitize(buffer))),
                Line::from(""),
                Line::from("Enter: submit   Esc: cancel"),
            ],
        ),
        InputMode::AuthorTodo {
            title,
            description,
            priority_index,
            active_field,
        } => {
            let p_title = if *active_field == 0 { "> " } else { "  " };
            let p_desc = if *active_field == 1 { "> " } else { "  " };
            let p_prio = if *active_field == 2 { "> " } else { "  " };
            let priority = ALLOWED_TODO_PRIORITIES
                .get(*priority_index)
                .copied()
                .unwrap_or("medium");
            (
                " Author Decapod Todo [NO LLM REQUIRED] ",
                vec![
                    Line::from(format!(
                        "Backend: {} {}",
                        sanitize(&app.repo_backend.text_badge()),
                        sanitize(&app.repo_backend.label()),
                    )),
                    Line::from(format!("{p_title}Title: {}_", sanitize(title))),
                    Line::from(format!("{p_desc}Description: {}", sanitize(description))),
                    Line::from(format!(
                        "{p_prio}Priority: [{priority}] (Left/Right/Space to change)"
                    )),
                    Line::from(
                        "Persists directly via `decapod todo add --format json --headless`.",
                    ),
                    Line::from("Tab: next field   Enter: save to Decapod   Esc: cancel"),
                ],
            )
        }
        InputMode::ConfirmSdlcTodo {
            draft,
            signal_ref,
            commit_anchor,
        } => (
            " Author Evidence-Anchored Decapod Todo [grants_authority=false] ",
            vec![
                Line::from(format!(
                    "Backend: {} {}   Anchor: {}",
                    sanitize(&app.repo_backend.text_badge()),
                    sanitize(&app.repo_backend.label()),
                    sanitize(commit_anchor),
                )),
                Line::from(format!("Title: {}", sanitize(&draft.title))),
                Line::from(format!(
                    "Ref: {}   Scope: {}   Priority: {}",
                    sanitize(signal_ref),
                    sanitize(draft.scope.as_deref().unwrap_or("-")),
                    sanitize(draft.priority.as_deref().unwrap_or("medium")),
                )),
                Line::from(format!(
                    "Operation ID (idempotent): {}",
                    sanitize(draft.operation_id.as_deref().unwrap_or("-")),
                )),
                Line::from(format!(
                    "Tags: {}",
                    sanitize(draft.tags.as_deref().unwrap_or("-")),
                )),
                Line::from(
                    "Redacted empirical summary will persist via `decapod todo add --format json --headless`.",
                ),
                Line::from("Enter: confirm & author todo   Esc: cancel"),
            ],
        ),
        InputMode::ConfirmDeliveryApproval {
            approval_id,
            repo_id,
            commit_sha,
            environment,
            decision_index,
        } => {
            let choice = match decision_index {
                0 => "SCOPED_APPROVE",
                1 => "AUTONOMOUS_CONTINUE",
                2 => "HOLD",
                _ => "REJECT",
            };
            (
                " Scoped Delivery Approval [MODE:GOV · grants_validation_readiness=false] ",
                vec![
                    Line::from(format!(
                        "Approval: {} | Repo: {} | Env: {}",
                        sanitize(approval_id),
                        sanitize(repo_id),
                        sanitize(environment),
                    )),
                    Line::from(format!(
                        "Pinned Commit SHA: {}",
                        sanitize(&commit_sha.chars().take(12).collect::<String>())
                    )),
                    Line::from(format!("Decision: [{choice}] (Left/Right/Space to switch)")),
                    Line::from(
                        "Policy-bounded: ObserveOnly/expired/unverified commits fail closed.",
                    ),
                    Line::from("Enter: record audit receipt   Esc: cancel"),
                ],
            )
        }
        InputMode::ConfirmRepoFanOut {
            title,
            target_count,
        } => (
            " Per-Repo Confirmed GovernedChange Todo Fan-Out [MODE:GOV] ",
            vec![
                Line::from(format!(
                    "Target repositories: {target_count} (independent ActionReceiptAck per repo)"
                )),
                Line::from(format!("> Todo title: {}_", sanitize(title))),
                Line::from("Enter: confirm fan-out   Esc: cancel"),
            ],
        ),
        InputMode::ConfirmReviewDisposition {
            kind_index,
            target_ref,
            note,
            active_field,
        } => {
            let label = match kind_index {
                0 => "APPROVE",
                1 => "REQUEST COUNTEREXAMPLE / REVISION",
                _ => "ESCALATE",
            };
            let p_ref = if *active_field == 0 { "> " } else { "  " };
            let p_note = if *active_field == 1 { "> " } else { "  " };
            (
                " PR Review Disposition [MODE:GOV · grants_merge_authority=false] ",
                vec![
                    Line::from(format!("Disposition: [{label}]")),
                    Line::from(format!(
                        "{p_ref}Target ref / code: {}",
                        sanitize(target_ref)
                    )),
                    Line::from(format!("{p_note}Review note: {}_", sanitize(note))),
                    Line::from("Tab: switch field   Enter: record receipt   Esc: cancel"),
                ],
            )
        }
        InputMode::ConfirmRollbackAdmission {
            decision_id,
            environment,
            from_sha,
            target_sha,
            approve,
        } => (
            " Governed Rollback ActionAdmissionDecision [MODE:GOV] ",
            vec![
                Line::from(format!(
                    "Decision: {} | Env: {}",
                    sanitize(decision_id),
                    sanitize(environment)
                )),
                Line::from(format!(
                    "Rollback: {} -> {}",
                    sanitize(&from_sha.chars().take(7).collect::<String>()),
                    sanitize(&target_sha.chars().take(7).collect::<String>()),
                )),
                Line::from(format!(
                    "Action: [{}] (Left/Right/Space to toggle; readback required)",
                    if *approve {
                        "ADMIT_ROLLBACK"
                    } else {
                        "REJECT_ROLLBACK"
                    }
                )),
                Line::from("Enter: confirm decision   Esc: cancel"),
            ],
        ),
        InputMode::CaptureWarRoomNote { buffer } => (
            " Capture Live War-Room Postmortem Note ",
            vec![
                Line::from("Secret-redacted note appended to timeline & PostmortemBundleV1:"),
                Line::from(format!("> {}_", sanitize(buffer))),
                Line::from("Enter: record note   Esc: cancel"),
            ],
        ),
        InputMode::ContextualPrompt {
            mode,
            buffer,
            scope_paths,
            editing_scope,
        } => {
            let chip = app
                .selection_context
                .as_ref()
                .map(|c| sanitize(&c.chip_label()))
                .unwrap_or_else(|| "[CTX:none]".to_string());
            let prompt_prefix = if *editing_scope { "  " } else { "> " };
            let scope_prefix = if *editing_scope { "> " } else { "  " };
            (
                if *mode == RequestMode::ReadOnly {
                    " Ask / Investigate [MODE:RO] "
                } else {
                    " Governed Change [MODE:GOV] "
                },
                vec![
                    Line::from(format!("Context: {chip} ({})", mode.label())),
                    Line::from(format!("{prompt_prefix}Prompt: {}_", sanitize(buffer))),
                    Line::from(format!(
                        "{scope_prefix}Scope paths (comma-sep): {}",
                        sanitize(scope_paths)
                    )),
                    Line::from(
                        "Context only: never grants authority or transfers secrets/raw source.",
                    ),
                    Line::from("Tab: switch field   Enter: submit   Esc: cancel"),
                ],
            )
        }
        InputMode::ReplyMessage { run_id, buffer } => (
            " Reply to Run (optional conversation) ",
            vec![
                Line::from(format!("Run: {}", sanitize(run_id))),
                Line::from(format!("> {}_", sanitize(buffer))),
                Line::from("Enter: send   Esc: cancel"),
            ],
        ),
        InputMode::ConfirmCancel { run_id } => (
            " Confirm Cancel Run ",
            vec![
                Line::from(format!(
                    "Request cancellation for run {}?",
                    sanitize(run_id)
                )),
                Line::from("Note: awaits authoritative confirmation; local state stays unchanged."),
                Line::from("Enter: confirm cancel   Esc: back"),
            ],
        ),
        InputMode::ConfirmPause { run_id } => (
            " Confirm Pause Run ",
            vec![
                Line::from(format!("Request pause for run {}?", sanitize(run_id))),
                Line::from("Note: awaits authoritative confirmation; local state stays unchanged."),
                Line::from("Enter: confirm pause   Esc: back"),
            ],
        ),
        InputMode::ConfirmHandoff {
            run_id,
            handoff_id,
            accept,
            comment,
        } => (
            if *accept {
                " Confirm Accept Handoff "
            } else {
                " Confirm Reject Handoff "
            },
            vec![
                Line::from(format!(
                    "Action: {}   Handoff: {}   Run: {}",
                    if *accept { "ACCEPT" } else { "REJECT" },
                    sanitize(handoff_id),
                    sanitize(run_id),
                )),
                Line::from(format!("Optional comment: {}_", sanitize(comment))),
                Line::from("Note: awaits authoritative confirmation; local state stays unchanged."),
                Line::from("Enter: confirm   Esc: cancel"),
            ],
        ),
        InputMode::ResumeRun { run_id, buffer } => (
            " Resume Run ",
            vec![
                Line::from(format!("Resume run {} (optional note):", sanitize(run_id))),
                Line::from(format!("> {}_", sanitize(buffer))),
                Line::from("Enter: confirm resume   Esc: cancel"),
            ],
        ),
        InputMode::RespondDurableDecision {
            decision_id,
            task_id,
            subject_rev,
            action_index,
            rationale,
        } => {
            let choice = match action_index {
                0 => "APPROVE + ADMIT RESUME",
                1 => "APPROVE ONLY",
                2 => "ADMIT RESUME ONLY",
                _ => "DENY",
            };
            (
                " Durable Human Decision [MODE:GOV · update_locked + strict readback] ",
                vec![
                    Line::from(format!(
                        "Decision: {}   Task: {}   Rev: {}",
                        sanitize(decision_id),
                        sanitize(task_id),
                        sanitize(&subject_rev.chars().take(12).collect::<String>()),
                    )),
                    Line::from(format!("Action: [{choice}]   (Left/Right/Tab to switch)")),
                    Line::from(format!("Rationale: {}_", sanitize(rationale))),
                    Line::from(
                        "Boundary: readback_decapod_task_binding_strict · grants_decapod_authority=false · forges_verified_state=false",
                    ),
                    Line::from("Enter: execute locked update   Esc: cancel"),
                ],
            )
        }
        InputMode::Normal => return,
    };

    let (modal_border, modal_title_style) = match &app.input_mode {
        InputMode::ContextualPrompt {
            mode: RequestMode::ReadOnly,
            ..
        }
        | InputMode::CaptureWarRoomNote { .. } => (palette.border_ice(), palette.telemetry()),
        InputMode::AuthorTodo { .. } | InputMode::ConfirmSdlcTodo { .. } => {
            (palette.border_focus(), palette.telemetry())
        }
        _ => (palette.border_ember(), palette.brand()),
    };
    let modal_padding = if popup.width >= 36 {
        Padding::new(1, 1, 0, 0)
    } else {
        Padding::ZERO
    };

    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(Text::from(body_lines))
            .style(palette.surface_modal())
            .block(
                Block::default()
                    .title(Span::styled(title, modal_title_style))
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .border_style(modal_border)
                    .style(palette.surface_modal())
                    .padding(modal_padding),
            )
            .wrap(Wrap { trim: true }),
        popup,
    );
}

fn human_action_label(action_kind: &str) -> String {
    if let Some(op) = ActionOperation::parse(action_kind) {
        return op.label().to_string();
    }
    match action_kind {
        "submit_intent" | "governed_change" | "contextual.governed_change" => {
            "Governed change".to_string()
        }
        "decapod_todo_add" => "Author Decapod todo".to_string(),
        "submit_intent_for_todo" => "Dispatch todo to Pincher".to_string(),
        "contextual.read_only" => "Ask / explain".to_string(),
        "send_message" => "Reply".to_string(),
        other => sanitize(other),
    }
}

fn sanitize(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_control() || matches!(character, '\n' | '\t'))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{SourceEvent, SourceType};
    use crate::{fixtures, projection::Reducer};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use ratatui::style::Color;
    use serde_json::json;

    #[test]
    fn fixture_scenarios_render_without_panic() {
        for scenario in fixtures::all_scenarios() {
            let state = Reducer::new().reduce(fixtures::events_for(scenario));
            let app = App::new(state.projections());
            let backend = TestBackend::new(100, 40);
            let mut terminal = Terminal::new(backend).expect("terminal");
            terminal.draw(|frame| draw(frame, &app)).expect("draw");
        }
    }

    #[test]
    fn narrow_and_monochrome_render_cleanly_across_all_states_and_tabs() {
        let mut events = fixtures::demo_events();
        events.push(
            SourceEvent::new(
                "evt-int-1",
                "intent.created",
                "2026-12-05T10:00:00Z",
                SourceType::Pincher,
                "fixture/interrupted",
            )
            .with_payload(json!({"title": "Interrupted migration"})),
        );
        events.push(
            SourceEvent::new(
                "evt-int-2",
                "run.interrupted",
                "2026-12-05T10:00:05Z",
                SourceType::Pincher,
                "fixture/interrupted",
            )
            .with_run("run-int-1")
            .with_payload(json!({"reason": "waiting on human resume"})),
        );

        let state = Reducer::new().reduce(events);
        for (width, height) in [(40, 12), (60, 20), (100, 32)] {
            for monochrome in [false, true] {
                let mut app = App::new(state.projections());
                app.set_monochrome(monochrome);
                for tab in DetailTab::all() {
                    app.active_tab = tab;
                    let backend = TestBackend::new(width, height);
                    let mut terminal = Terminal::new(backend).expect("terminal");
                    terminal.draw(|frame| draw(frame, &app)).expect("draw");
                }
                // Also test modal rendering at narrow width.
                app.input_mode = InputMode::ComposeIntent {
                    buffer: "Add tests".to_string(),
                };
                let backend = TestBackend::new(width, height);
                let mut terminal = Terminal::new(backend).expect("terminal");
                terminal.draw(|frame| draw(frame, &app)).expect("draw");
            }
        }
    }

    #[test]
    fn malformed_text_is_stripped_before_rendering() {
        assert_eq!(sanitize("safe\u{1b}[31m text"), "safe[31m text");
    }

    #[test]
    fn molecular_palette_uses_calibrated_truecolor_tokens_and_strict_monochrome_fallback() {
        let color_pal = Palette::new(false);
        assert_eq!(color_pal.brand_pill().bg, Some(molecular::COVALENT_EMBER));
        assert_eq!(color_pal.brand_pill().fg, Some(molecular::INK_PRIMARY));
        assert_eq!(color_pal.selected().bg, Some(molecular::SURFACE_ELEVATED));
        assert_eq!(color_pal.selected().fg, Some(molecular::INK_PRIMARY));
        assert_eq!(color_pal.active_tab().bg, Some(molecular::SURFACE_ELEVATED));
        assert_eq!(
            color_pal.active_tab_num().fg,
            Some(molecular::COVALENT_EMBER)
        );
        assert_eq!(color_pal.key().fg, Some(molecular::NEUTRINO_ICE));
        assert_eq!(color_pal.border_quiet().fg, Some(molecular::BORDER_QUIET));
        assert_eq!(color_pal.border_focus().fg, Some(molecular::BORDER_FOCUS));
        assert_eq!(
            color_pal.status(&Attention::None).fg,
            Some(molecular::MINERAL_SAGE)
        );
        assert_eq!(
            color_pal.status(&Attention::ExternalBlocker).fg,
            Some(molecular::AMBER_GOLD)
        );
        assert_eq!(
            color_pal.status(&Attention::DeniedOrInvalidOperation).fg,
            Some(molecular::CORAL_VERMILION)
        );
        assert_eq!(
            color_pal.mode(RequestMode::ReadOnly).fg,
            Some(molecular::NEUTRINO_ICE)
        );
        assert_eq!(
            color_pal.mode(RequestMode::GovernedChange).fg,
            Some(molecular::COVALENT_EMBER)
        );

        let mono = Palette::new(true);
        let mono_styles = [
            mono.brand_pill(),
            mono.brand(),
            mono.primary(),
            mono.heading(),
            mono.secondary(),
            mono.label(),
            mono.muted(),
            mono.border_quiet(),
            mono.border_focus(),
            mono.border_ember(),
            mono.border_ice(),
            mono.border_amber(),
            mono.surface_modal(),
            mono.key(),
            mono.keycap(),
            mono.selected(),
            mono.selected_surface(),
            mono.selected_rail(),
            mono.selected_sub(),
            mono.attention(),
            mono.calm(),
            mono.danger(),
            mono.telemetry(),
            mono.active_tab(),
            mono.active_tab_num(),
            mono.inactive_tab_num(),
            mono.inactive_tab_label(),
            mono.status(&Attention::None),
            mono.status(&Attention::ExternalBlocker),
            mono.status(&Attention::StaleSource),
            mono.status(&Attention::DeniedOrInvalidOperation),
            mono.receipt(ReceiptState::Acknowledged),
            mono.receipt(ReceiptState::Requested),
            mono.receipt(ReceiptState::Rejected),
            mono.mode(RequestMode::ReadOnly),
            mono.mode(RequestMode::GovernedChange),
            mono.proof(AuthoritativeProofState::VerifiedCurrent),
            mono.proof(AuthoritativeProofState::Historical),
            mono.proof(AuthoritativeProofState::ClaimedUnverified),
            mono.proof(AuthoritativeProofState::Blocked),
            mono.proof(AuthoritativeProofState::Incomplete),
            mono.category(AttentionCategory::ExternalBlocker),
            mono.category(AttentionCategory::DeniedOrInvalidOperation),
            mono.category(AttentionCategory::AutonomousRepair),
            mono.category(AttentionCategory::AuthoritativePendingProof),
            mono.category(AttentionCategory::StaleEvidence),
            mono.category(AttentionCategory::Advisory),
            mono.operational(OperationalState::VerifiedDelivery),
            mono.operational(OperationalState::AutonomousRepair),
            mono.operational(OperationalState::AuthoritativePendingProof),
            mono.operational(OperationalState::ExternalBlocker),
            mono.operational(OperationalState::DeniedOrInvalidOperation),
            mono.delivery_link(DeliveryLinkState::Verified),
            mono.delivery_link(DeliveryLinkState::Broken),
            mono.precondition(PreconditionVerdict::Pass),
            mono.precondition(PreconditionVerdict::Fail),
            mono.dimension(DimensionVerdict::Pass),
            mono.dimension(DimensionVerdict::Fail),
        ];
        for style in mono_styles {
            assert_eq!(style.fg, None, "monochrome style must never set fg color");
            assert_eq!(style.bg, None, "monochrome style must never set bg color");
        }
    }

    #[test]
    fn monochrome_renders_zero_color_cells_across_all_tabs_and_modals() {
        let state = Reducer::new().reduce(fixtures::demo_events());
        let mut app = App::new(state.projections());
        let demo_inq = fixtures::demo_inquisition_projection();
        app.set_fleet_portfolio(Some(crate::fleet::demo_fleet_portfolio()));
        app.set_pr_workbench(Some(crate::workbench::demo_pr_workbench(&demo_inq)));
        app.set_warroom(Some(crate::warroom::demo_warroom_state(&demo_inq)));
        app.set_repo_scorecard(Some(crate::warroom::demo_repo_scorecard()));
        app.set_group_scorecard(Some(crate::warroom::demo_group_scorecard()));
        app.simulation_drawer_open = true;
        app.set_monochrome(true);

        for tab in DetailTab::all() {
            app.active_tab = tab;
            let backend = TestBackend::new(120, 36);
            let mut terminal = Terminal::new(backend).expect("terminal");
            terminal.draw(|frame| draw(frame, &app)).expect("draw");
            for cell in terminal.backend().buffer().content() {
                assert_eq!(
                    cell.fg,
                    Color::Reset,
                    "tab {tab:?} emitted non-Reset fg {:?} in monochrome mode",
                    cell.fg
                );
                assert_eq!(
                    cell.bg,
                    Color::Reset,
                    "tab {tab:?} emitted non-Reset bg {:?} in monochrome mode",
                    cell.bg
                );
            }
        }

        app.input_mode = InputMode::ComposeIntent {
            buffer: "Verify monochrome modal".to_string(),
        };
        let backend = TestBackend::new(120, 36);
        let mut terminal = Terminal::new(backend).expect("terminal");
        terminal.draw(|frame| draw(frame, &app)).expect("draw");
        for cell in terminal.backend().buffer().content() {
            assert_eq!(cell.fg, Color::Reset);
            assert_eq!(cell.bg, Color::Reset);
        }
    }

    #[test]
    fn rounded_borders_and_molecular_surfaces_render_cleanly_at_120x36_and_80x24() {
        let state = Reducer::new().reduce(fixtures::demo_events());
        let mut app = App::new(state.projections());
        app.set_source_metadata(
            "fixture/replay",
            SourceFreshness::Fresh,
            SourceFreshness::Fresh,
        );

        for (width, height) in [(120_u16, 36_u16), (80_u16, 24_u16)] {
            let backend = TestBackend::new(width, height);
            let mut terminal = Terminal::new(backend).expect("terminal");
            terminal.draw(|frame| draw(frame, &app)).expect("draw");
            let buf = terminal.backend().buffer();
            let mut rendered = String::new();
            for y in 0..height {
                for x in 0..width {
                    rendered.push_str(buf[(x, y)].symbol());
                }
                rendered.push('\n');
            }
            let header_line = rendered.lines().next().unwrap_or_default();
            let footer_line = rendered.lines().last().unwrap_or_default();
            assert!(
                rendered.contains('╭')
                    && rendered.contains('╮')
                    && rendered.contains('╰')
                    && rendered.contains('╯'),
                "expected rounded architectural borders at {width}x{height}:\n{rendered}"
            );
            assert!(
                header_line.contains("AMNION"),
                "expected AMNION brand mark in header at {width}x{height}: {header_line}"
            );
            assert!(
                header_line.contains("denied") || header_line.contains("calm"),
                "expected unclipped attention summary in header at {width}x{height}: {header_line}"
            );
            assert!(
                footer_line.contains("q quit"),
                "expected complete footer with 'q quit' without clipping at {width}x{height}: {footer_line}"
            );
            assert!(
                buf.content()
                    .iter()
                    .any(|cell| cell.bg == molecular::COVALENT_EMBER),
                "expected Covalent Ember brand surface at {width}x{height}"
            );
            assert!(
                buf.content()
                    .iter()
                    .any(|cell| cell.bg == molecular::SURFACE_ELEVATED),
                "expected elevated obsidian surface at {width}x{height}"
            );
            assert!(
                buf.content()
                    .iter()
                    .any(|cell| cell.fg == molecular::BORDER_QUIET),
                "expected quiet obsidian-graphite border at {width}x{height}"
            );
            assert!(
                buf.content()
                    .iter()
                    .any(|cell| cell.fg == molecular::BORDER_FOCUS),
                "expected luminous silver focused border at {width}x{height}"
            );
        }
    }
}
