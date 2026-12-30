//! Shared GPUI screen for the XF-10 spike.
//!
//! All GPUI 0.3.0 APIs used by the spike are contained in this adapter module
//! and `text_input.rs`; `xfeat-desktop` and `xfeat-web` call the public
//! entrypoints in `xfeat-ui` without importing GPUI directly.

use std::borrow::Cow;
use std::time::Duration;

use gpui::{
    App, Bounds, Context, FocusHandle, Focusable, KeyBinding, Role, ScrollStrategy,
    UniformListScrollHandle, Window, WindowBounds, WindowOptions, actions, div, prelude::*, px,
    rgb, size, uniform_list,
};
use web_time::Instant;

use super::text_input::{SpikeTextInput, bind_text_input_keys};
use crate::model::{
    BENCHMARK_DURATION_MS, BENCHMARK_MIN_FPS, BenchmarkSnapshot, FocusSlot, ROW_COUNT, SpikeModel,
    SpikeSnapshot, publish_snapshot, row_label, snapshot_json,
};

actions!(
    xfeat_spike,
    [Tab, TabPrev, Activate, Cancel, MoveUp, MoveDown]
);

/// Entry options for the XF-10 spike screen.
#[derive(Clone, Copy, Debug, Default)]
pub struct RunOptions {
    /// Run the scripted three-second 500-row list benchmark.
    pub benchmark: bool,
    /// Quit the application after the benchmark completes (Desktop only).
    pub exit_after_benchmark: bool,
}

const FONT_LATIN: &[u8] = include_bytes!("../../assets/fonts/IBMPlexSans-Regular.ttf");

enum BenchmarkPhase {
    Disabled,
    Running { started_at: Instant },
    Finished,
}

impl BenchmarkPhase {
    fn is_running(&self) -> bool {
        matches!(self, Self::Running { .. })
    }

    fn is_finished(&self) -> bool {
        matches!(self, Self::Finished)
    }

    fn has_started(&self) -> bool {
        !matches!(self, Self::Disabled)
    }

    fn elapsed_ms(&self) -> u64 {
        match self {
            Self::Running { started_at } => started_at.elapsed().as_millis() as u64,
            Self::Finished | Self::Disabled => BENCHMARK_DURATION_MS,
        }
    }
}

fn benchmark_fps(frames: u64, elapsed_ms: u64) -> f64 {
    let seconds = elapsed_ms as f64 / 1000.0;
    if seconds > 0.0 {
        frames as f64 / seconds
    } else {
        0.0
    }
}

fn benchmark_snapshot_state(
    phase: &BenchmarkPhase,
    frames: u64,
    elapsed_ms: u64,
    fps: f64,
    last_index: usize,
) -> BenchmarkSnapshot {
    BenchmarkSnapshot {
        active: phase.is_running(),
        done: phase.is_finished(),
        frames,
        elapsed_ms,
        fps,
        last_index,
        row_count: ROW_COUNT,
        min_fps: BENCHMARK_MIN_FPS,
        passed: phase.is_finished() && fps >= BENCHMARK_MIN_FPS,
    }
}

fn status_summary(
    focus: FocusSlot,
    selected_row: usize,
    activated_row: Option<usize>,
    reset_count: u64,
) -> String {
    format!(
        "focus={} | selected={} | activated={} | reset_count={}",
        focus.as_str(),
        selected_row + 1,
        activated_row.map_or_else(|| "none".to_owned(), |row| (row + 1).to_string()),
        reset_count,
    )
}

fn benchmark_summary(
    has_started: bool,
    fps: f64,
    frames: u64,
    elapsed_ms: u64,
    min_fps: f64,
) -> String {
    if has_started {
        format!(
            "500-row list benchmark: {:.1} FPS ({} frames / {} ms, min {:.0} FPS)",
            fps, frames, elapsed_ms, min_fps
        )
    } else {
        format!(
            "{} rows available; Tab / Shift-Tab focus, Enter activates, Esc clears",
            ROW_COUNT
        )
    }
}

fn bind_spike_keys(ctx: &mut App) {
    ctx.bind_keys([
        KeyBinding::new("tab", Tab, None),
        KeyBinding::new("shift-tab", TabPrev, None),
        KeyBinding::new("enter", Activate, None),
        KeyBinding::new("escape", Cancel, None),
        KeyBinding::new("up", MoveUp, None),
        KeyBinding::new("down", MoveDown, None),
    ]);
    bind_text_input_keys(ctx);
}

/// Run the shared XF-10 spike application.
pub fn run(options: RunOptions) {
    #[cfg(target_family = "wasm")]
    gpui_platform::web_init();

    gpui_platform::application().run(move |ctx| {
        let _ = ctx.text_system().add_fonts(vec![Cow::Borrowed(FONT_LATIN)]);
        bind_spike_keys(ctx);

        let bounds = Bounds::centered(None, size(px(1000.0), px(760.0)), ctx);
        let window_options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            titlebar: Some(gpui::TitlebarOptions {
                title: Some("XFeat XF-10 GPUI spike".into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        ctx.open_window(window_options, move |window, ctx| {
            ctx.new(|ctx| {
                SpikeScreen::new(window, ctx, options.benchmark, options.exit_after_benchmark)
            })
        })
        .detach_and_log_err(ctx);
        ctx.activate(true);
    });
}

/// JSON snapshot used by the Desktop smoke run and the Web integration probe.
pub fn current_snapshot_json() -> String {
    snapshot_json()
}

pub(crate) struct SpikeScreen {
    model: SpikeModel,
    text_input: gpui::Entity<SpikeTextInput>,
    list_focus: FocusHandle,
    input_focus: FocusHandle,
    reset_focus: FocusHandle,
    scroll_handle: UniformListScrollHandle,
    focus: FocusSlot,
    render_count: u64,
    benchmark_phase: BenchmarkPhase,
    benchmark_frames: u64,
    benchmark_elapsed_ms: u64,
    benchmark_fps: f64,
    exit_after_benchmark: bool,
}

impl SpikeScreen {
    fn new(
        window: &mut Window,
        ctx: &mut Context<Self>,
        benchmark: bool,
        exit_after_benchmark: bool,
    ) -> Self {
        let list_focus = ctx.focus_handle().tab_index(1).tab_stop(true);
        let input_focus = ctx.focus_handle().tab_index(2).tab_stop(true);
        let reset_focus = ctx.focus_handle().tab_index(3).tab_stop(true);
        let text_input_focus = input_focus.clone();
        let text_input = ctx.new(|_ctx| SpikeTextInput::new(text_input_focus));
        window.focus(&list_focus, ctx);

        let benchmark_phase = if benchmark {
            BenchmarkPhase::Running {
                started_at: Instant::now(),
            }
        } else {
            BenchmarkPhase::Disabled
        };
        let mut screen = Self {
            model: SpikeModel::default(),
            text_input,
            list_focus,
            input_focus,
            reset_focus,
            scroll_handle: UniformListScrollHandle::new(),
            focus: FocusSlot::List,
            render_count: 0,
            benchmark_phase,
            benchmark_frames: 0,
            benchmark_elapsed_ms: 0,
            benchmark_fps: 0.0,
            exit_after_benchmark,
        };
        screen.publish(window, ctx);

        if benchmark {
            screen.start_benchmark(ctx);
        }

        screen
    }

    fn start_benchmark(&mut self, ctx: &mut Context<Self>) {
        ctx.spawn(async move |this, ctx| {
            loop {
                ctx.background_executor()
                    .timer(Duration::from_millis(16))
                    .await;
                let finished = this
                    .update(ctx, |this, ctx| this.advance_benchmark(ctx))
                    .unwrap_or(true);
                if finished {
                    break;
                }
            }
        })
        .detach();
    }

    fn advance_benchmark(&mut self, ctx: &mut Context<Self>) -> bool {
        if !self.benchmark_phase.is_running() {
            return true;
        }
        let elapsed_ms = self.benchmark_phase.elapsed_ms();
        let next = (self.model.selected_row() + 17) % ROW_COUNT;
        self.model.select_row(next);
        self.scroll_handle
            .scroll_to_item(next, ScrollStrategy::Nearest);
        self.benchmark_elapsed_ms = elapsed_ms;
        ctx.notify();
        if elapsed_ms >= BENCHMARK_DURATION_MS {
            self.benchmark_phase = BenchmarkPhase::Finished;
            self.benchmark_fps = benchmark_fps(self.benchmark_frames, elapsed_ms);
            let snapshot = self.snapshot(ctx);
            publish_snapshot(snapshot);
            if self.exit_after_benchmark {
                use std::io::Write as _;
                println!("{}", snapshot_json());
                let _ = std::io::stdout().flush();
                ctx.quit();
            }
            true
        } else {
            false
        }
    }

    fn benchmark_snapshot(&self) -> BenchmarkSnapshot {
        benchmark_snapshot_state(
            &self.benchmark_phase,
            self.benchmark_frames,
            self.benchmark_elapsed_ms,
            self.benchmark_fps,
            self.model.selected_row(),
        )
    }

    fn snapshot(&self, ctx: &App) -> SpikeSnapshot {
        let input_text = self.text_input.read(ctx).content();
        self.model.snapshot(
            self.focus,
            input_text,
            self.render_count,
            &self.benchmark_snapshot(),
        )
    }

    fn update_focus(&mut self, window: &Window) {
        self.focus = if self.input_focus.is_focused(window) {
            FocusSlot::Input
        } else if self.reset_focus.is_focused(window) {
            FocusSlot::ResetButton
        } else {
            FocusSlot::List
        };
    }

    fn publish_and_notify(&mut self, window: &Window, ctx: &mut Context<Self>) {
        self.publish(window, ctx);
        ctx.notify();
    }

    fn notify_text_input(&mut self, ctx: &mut Context<Self>) {
        self.text_input.update(ctx, |_, ctx| ctx.notify());
    }

    fn focus_list(&mut self, window: &mut Window, ctx: &mut Context<Self>) {
        window.focus(&self.list_focus, ctx);
        self.notify_text_input(ctx);
    }

    fn change_focus(
        &mut self,
        window: &Window,
        ctx: &mut Context<Self>,
        focus: FocusSlot,
        label: &str,
    ) {
        self.focus = focus;
        self.model
            .set_status(format!("{label}: focus {}", self.focus.as_str()));
        self.notify_text_input(ctx);
        self.publish_and_notify(window, ctx);
    }

    fn move_selection(&mut self, window: &Window, ctx: &mut Context<Self>, delta: isize) {
        if !self.list_focus.is_focused(window) {
            return;
        }
        self.model.move_selection(delta);
        let selected_row = self.model.selected_row();
        self.scroll_handle
            .scroll_to_item(selected_row, ScrollStrategy::Nearest);
        self.publish_and_notify(window, ctx);
    }

    fn publish(&mut self, window: &Window, ctx: &App) {
        self.update_focus(window);
        let snapshot = self.snapshot(ctx);
        publish_snapshot(snapshot);
    }

    fn on_tab(&mut self, _: &Tab, window: &mut Window, ctx: &mut Context<Self>) {
        window.focus_next(ctx);
        let focus = self.focus.next();
        self.change_focus(window, ctx, focus, "tab");
    }

    fn on_tab_prev(&mut self, _: &TabPrev, window: &mut Window, ctx: &mut Context<Self>) {
        window.focus_prev(ctx);
        let focus = self.focus.previous();
        self.change_focus(window, ctx, focus, "shift-tab");
    }

    fn on_activate(&mut self, _: &Activate, window: &mut Window, ctx: &mut Context<Self>) {
        if self.input_focus.is_focused(window) {
            let text = self.text_input.read(ctx).content().to_owned();
            self.model.set_status(format!("submitted: {text}"));
        } else if self.reset_focus.is_focused(window) {
            self.reset(window, ctx);
            return;
        } else {
            self.model.activate_selected();
        }
        self.publish_and_notify(window, ctx);
    }

    fn on_cancel(&mut self, _: &Cancel, window: &mut Window, ctx: &mut Context<Self>) {
        self.model.cancel();
        self.scroll_handle.scroll_to_item(0, ScrollStrategy::Top);
        self.publish_and_notify(window, ctx);
    }

    fn on_move_up(&mut self, _: &MoveUp, window: &mut Window, ctx: &mut Context<Self>) {
        self.move_selection(window, ctx, -1);
    }

    fn on_move_down(&mut self, _: &MoveDown, window: &mut Window, ctx: &mut Context<Self>) {
        self.move_selection(window, ctx, 1);
    }

    fn reset(&mut self, window: &mut Window, ctx: &mut Context<Self>) {
        self.model.reset();
        self.text_input
            .update(ctx, |input, ctx| input.reset_from_parent(window, ctx));
        self.scroll_handle.scroll_to_item(0, ScrollStrategy::Top);
        self.publish_and_notify(window, ctx);
    }
}

impl Render for SpikeScreen {
    fn render(&mut self, window: &mut Window, ctx: &mut Context<Self>) -> impl IntoElement {
        self.render_count = self.render_count.wrapping_add(1);
        if self.benchmark_phase.is_running() {
            self.benchmark_frames = self.benchmark_frames.wrapping_add(1);
        }
        self.update_focus(window);
        let snapshot = self.snapshot(ctx);
        publish_snapshot(snapshot);

        let selected_row = self.model.selected_row();
        let activated_row = self.model.activated_row();
        let status = status_summary(
            self.focus,
            selected_row,
            activated_row,
            self.model.reset_count(),
        );
        let benchmark_text = benchmark_summary(
            self.benchmark_phase.has_started(),
            self.benchmark_fps,
            self.benchmark_frames,
            self.benchmark_elapsed_ms,
            BENCHMARK_MIN_FPS,
        );

        let reset_focus = self.reset_focus.clone();

        div()
            .id("spike-root")
            .role(Role::Application)
            .aria_label("XFeat XF-10 GPUI spike")
            .key_context("XfeatSpike")
            .on_action(ctx.listener(Self::on_tab))
            .on_action(ctx.listener(Self::on_tab_prev))
            .on_action(ctx.listener(Self::on_activate))
            .on_action(ctx.listener(Self::on_cancel))
            .on_action(ctx.listener(Self::on_move_up))
            .on_action(ctx.listener(Self::on_move_down))
            .size_full()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .bg(rgb(0xf3f4f6))
            .text_color(rgb(0x111827))
            .font_family("IBM Plex Sans")
            .child(
                div()
                    .id("spike-heading")
                    .role(Role::Heading)
                    .aria_level(1)
                    .aria_label("XFeat GPUI 0.3.0 spike")
                    .text_2xl()
                    .font_weight(gpui::FontWeight::BOLD)
                    .child("XFeat GPUI 0.3.0 spike"),
            )
            .child(
                div()
                    .id("spike-status")
                    .role(Role::Label)
                    .aria_label(status.clone())
                    .p_2()
                    .rounded_md()
                    .bg(rgb(0xdbeafe))
                    .text_color(rgb(0x1e3a8a))
                    .child(status),
            )
            .child(
                div()
                    .id("spike-benchmark")
                    .role(Role::Label)
                    .aria_label(benchmark_text.clone())
                    .child(benchmark_text),
            )
            .child(
                div()
                    .id("spike-input-row")
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .id("spike-input-label")
                            .role(Role::Label)
                            .aria_label("Text input")
                            .child("Input (Cyrillic / IME / clipboard)"),
                    )
                    .child(self.text_input.clone()),
            )
            .child(
                div()
                    .id("spike-list")
                    .role(Role::List)
                    .aria_label("500 row virtualized list")
                    .accessibility_id("spike.list")
                    .tab_index(1)
                    .tab_stop(true)
                    .track_focus(&self.list_focus)
                    .focus(|style| style.border_2().border_color(rgb(0x2563eb)))
                    .on_click(ctx.listener(|this, _event, window, ctx| {
                        this.focus_list(window, ctx);
                        this.publish_and_notify(window, ctx);
                    }))
                    .h(px(390.))
                    .w_full()
                    .border_1()
                    .border_color(rgb(0x9ca3af))
                    .rounded_md()
                    .bg(gpui::white())
                    .overflow_hidden()
                    .child(
                        uniform_list(
                            "spike-rows",
                            ROW_COUNT,
                            ctx.processor(move |this: &mut Self, range: std::ops::Range<usize>, _window, ctx| {
                                let selected = this.model.selected_row();
                                let activated = this.model.activated_row();
                                range
                                    .map(|index| {
                                        let is_selected = index == selected;
                                        let is_activated = activated == Some(index);
                                        let label = row_label(index);
                                        div()
                                            .id(("spike-row", index))
                                            .role(Role::ListItem)
                                            .aria_label(label.clone())
                                            .aria_position_in_set(index + 1)
                                            .aria_size_of_set(ROW_COUNT)
                                            .aria_selected(is_selected)
                                            .h(px(28.))
                                            .w_full()
                                            .flex()
                                            .items_center()
                                            .px_2()
                                            .when(is_selected, |row| row.bg(rgb(0xbfdbfe)))
                                            .when(is_activated, |row| {
                                                row.border_l_2().border_color(rgb(0x16a34a))
                                            })
                                            .hover(|style| style.bg(rgb(0xe5e7eb)))
                                            .cursor_pointer()
                                            .on_click(ctx.listener(move |this, _event, window, ctx| {
                                                this.focus_list(window, ctx);
                                                this.model.select_row(index);
                                                this.publish_and_notify(window, ctx);
                                            }))
                                            .child(label)
                                            .into_any_element()
                                    })
                                    .collect()
                            }),
                        )
                        .track_scroll(&self.scroll_handle)
                        .h_full()
                        .w_full(),
                    ),
            )
            .child(
                div()
                    .id("spike-actions")
                    .flex()
                    .flex_row()
                    .gap_3()
                    .items_center()
                    .child(
                        div()
                            .id("spike-reset")
                            .role(Role::Button)
                            .aria_label("Reset spike state")
                            .accessibility_id("spike.reset")
                            .tab_index(3)
                            .tab_stop(true)
                            .track_focus(&reset_focus)
                            .focus(|style| style.border_2().border_color(rgb(0x2563eb)))
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .bg(rgb(0x2563eb))
                            .text_color(gpui::white())
                            .cursor_pointer()
                            .hover(|style| style.bg(rgb(0x1d4ed8)))
                            .on_click(ctx.listener(|this, _event, window, ctx| {
                                window.focus(&this.reset_focus, ctx);
                                this.reset(window, ctx);
                            }))
                            .child("Reset"),
                    )
                    .child(
                        div()
                            .id("spike-focus-note")
                            .role(Role::Label)
                            .aria_label("Keyboard help")
                            .child("Tab / Shift-Tab move focus; Enter activates; Esc clears; Up/Down move selection"),
                    ),
            )
    }
}

impl Focusable for SpikeScreen {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.list_focus.clone()
    }
}

/// Render the Desktop screen through the real macOS Metal platform offscreen,
/// focus the input, type Cyrillic text and save a PNG. Requires the
/// `visual-test` feature and a macOS main thread (for example via an example).
#[cfg(feature = "visual-test")]
pub fn render_desktop_screenshot(path: &str) -> Result<(), String> {
    let (mut ctx, handle) = open_desktop_visual_window()?;
    dispatch_desktop_visual_keystrokes(&mut ctx, handle)?;
    assert_desktop_visual_snapshot()?;
    let image = capture_desktop_screenshot(&mut ctx, handle)?;
    ensure_screenshot_directory(path)?;
    validate_desktop_dark_pixels(&image)?;
    save_desktop_screenshot(&image, path)?;
    Ok(())
}

#[cfg(feature = "visual-test")]
fn open_desktop_visual_window()
-> Result<(gpui::VisualTestAppContext, gpui::AnyWindowHandle), String> {
    let platform = gpui_platform::current_platform(false);
    let mut ctx = gpui::VisualTestAppContext::new(platform);
    ctx.update(bind_spike_keys);
    let window = ctx
        .open_offscreen_window_default(|window, ctx| {
            ctx.new(|ctx| SpikeScreen::new(window, ctx, false, false))
        })
        .map_err(|error| format!("failed to open visual offscreen window: {error:#}"))?;
    let handle: gpui::AnyWindowHandle = window.into();
    Ok((ctx, handle))
}

#[cfg(feature = "visual-test")]
fn dispatch_desktop_visual_keystrokes(
    ctx: &mut gpui::VisualTestAppContext,
    handle: gpui::AnyWindowHandle,
) -> Result<(), String> {
    ctx.update_window(handle, |_, window, ctx| {
        window.activate_window();
        window.draw(ctx).clear(ctx);
        let tab = gpui::Keystroke::parse("tab")
            .map_err(|_| "failed to parse tab keystroke".to_owned())?;
        window.dispatch_keystroke(tab, ctx);
        window.draw(ctx).clear(ctx);
        for character in "Привет, XFeat".chars() {
            let text = character.to_string();
            let keystroke = gpui::Keystroke {
                modifiers: gpui::Modifiers::default(),
                key: text.clone(),
                key_char: Some(text),
            };
            window.dispatch_keystroke(keystroke, ctx);
        }
        window.draw(ctx).clear(ctx);
        Ok::<(), String>(())
    })
    .map_err(|error| format!("update window failed: {error:#}"))??;
    Ok(())
}

#[cfg(feature = "visual-test")]
fn assert_desktop_visual_snapshot() -> Result<(), String> {
    let snapshot = crate::model::snapshot();
    if snapshot.focus != "input" || snapshot.input_text != "Привет, XFeat" {
        return Err(format!(
            "desktop visual typing mismatch: focus={} input_text={:?}",
            snapshot.focus, snapshot.input_text
        ));
    }
    Ok(())
}

#[cfg(feature = "visual-test")]
fn capture_desktop_screenshot(
    ctx: &mut gpui::VisualTestAppContext,
    handle: gpui::AnyWindowHandle,
) -> Result<image::RgbaImage, String> {
    ctx.capture_screenshot(handle)
        .map_err(|error| format!("capture screenshot failed: {error:#}"))
}

#[cfg(feature = "visual-test")]
fn ensure_screenshot_directory(path: &str) -> Result<(), String> {
    if let Some(parent) = std::path::Path::new(path).parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("create screenshot directory failed: {error}"))?;
    }
    Ok(())
}

#[cfg(feature = "visual-test")]
fn validate_desktop_dark_pixels(image: &image::RgbaImage) -> Result<(), String> {
    let dark_pixels = image
        .pixels()
        .filter(|pixel| pixel[0] < 90 && pixel[1] < 90 && pixel[2] < 90)
        .count();
    if dark_pixels < 500 {
        return Err(format!(
            "desktop visual screenshot has too few dark text pixels: {dark_pixels}"
        ));
    }
    Ok(())
}

#[cfg(feature = "visual-test")]
fn save_desktop_screenshot(image: &image::RgbaImage, path: &str) -> Result<(), String> {
    image
        .save(path)
        .map_err(|error| format!("save screenshot failed: {error}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_summary_matches_rendered_text() {
        assert_eq!(
            status_summary(FocusSlot::List, 0, None, 0),
            "focus=list | selected=1 | activated=none | reset_count=0"
        );
        assert_eq!(
            status_summary(FocusSlot::Input, 41, Some(7), 2),
            "focus=input | selected=42 | activated=8 | reset_count=2"
        );
    }

    #[test]
    fn benchmark_summary_matches_rendered_text() {
        assert_eq!(
            benchmark_summary(false, 0.0, 0, 0, 30.0),
            "500 rows available; Tab / Shift-Tab focus, Enter activates, Esc clears"
        );
        assert_eq!(
            benchmark_summary(true, 60.04, 180, 2998, 30.0),
            "500-row list benchmark: 60.0 FPS (180 frames / 2998 ms, min 30 FPS)"
        );
    }

    #[test]
    fn benchmark_phase_reports_exact_state_flags() {
        let disabled = BenchmarkPhase::Disabled;
        assert!(!disabled.is_running());
        assert!(!disabled.is_finished());
        assert!(!disabled.has_started());

        let running = BenchmarkPhase::Running {
            started_at: Instant::now(),
        };
        assert!(running.is_running());
        assert!(!running.is_finished());
        assert!(running.has_started());

        let finished = BenchmarkPhase::Finished;
        assert!(!finished.is_running());
        assert!(finished.is_finished());
        assert!(finished.has_started());
    }

    #[test]
    fn finished_benchmark_reports_fps_passed_and_snapshot_flags() {
        assert_eq!(benchmark_fps(180, 0), 0.0);
        let elapsed_ms = 3_000;
        let fps = benchmark_fps(180, elapsed_ms);
        assert!((fps - 60.0).abs() < f64::EPSILON);
        let snapshot =
            benchmark_snapshot_state(&BenchmarkPhase::Finished, 180, elapsed_ms, fps, 17);
        assert!(!snapshot.active);
        assert!(snapshot.done);
        assert_eq!(snapshot.frames, 180);
        assert_eq!(snapshot.elapsed_ms, elapsed_ms);
        assert_eq!(snapshot.fps, fps);
        assert_eq!(snapshot.last_index, 17);
        assert_eq!(snapshot.row_count, ROW_COUNT);
        assert_eq!(snapshot.min_fps, BENCHMARK_MIN_FPS);
        assert!(snapshot.passed);

        let passing_snapshot =
            benchmark_snapshot_state(&BenchmarkPhase::Finished, 90, 3_000, BENCHMARK_MIN_FPS, 0);
        assert!(passing_snapshot.passed);

        let failing_snapshot = benchmark_snapshot_state(
            &BenchmarkPhase::Finished,
            87,
            3_000,
            BENCHMARK_MIN_FPS - 1.0,
            0,
        );
        assert!(!failing_snapshot.passed);

        let running_snapshot = benchmark_snapshot_state(
            &BenchmarkPhase::Running {
                started_at: Instant::now(),
            },
            10,
            100,
            100.0,
            5,
        );
        assert!(running_snapshot.active);
        assert!(!running_snapshot.done);
        assert!(!running_snapshot.passed);
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use gpui::TestAppContext;

    pub(crate) fn open_spike_window(ctx: &mut TestAppContext) -> gpui::WindowHandle<SpikeScreen> {
        ctx.update(bind_spike_keys);
        ctx.add_window(|window, ctx| SpikeScreen::new(window, ctx, false, false))
    }
}
