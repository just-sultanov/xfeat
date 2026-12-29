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
    benchmark_active: bool,
    benchmark_done: bool,
    benchmark_started: Option<Instant>,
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

        let mut screen = Self {
            model: SpikeModel::default(),
            text_input,
            list_focus,
            input_focus,
            reset_focus,
            scroll_handle: UniformListScrollHandle::new(),
            focus: FocusSlot::List,
            render_count: 0,
            benchmark_active: benchmark,
            benchmark_done: false,
            benchmark_started: benchmark.then(Instant::now),
            benchmark_frames: 0,
            benchmark_elapsed_ms: 0,
            benchmark_fps: 0.0,
            exit_after_benchmark,
        };
        screen.publish(window, ctx);

        if benchmark {
            ctx.spawn(async move |this, ctx| {
                loop {
                    ctx.background_executor()
                        .timer(Duration::from_millis(16))
                        .await;
                    let finished = this
                        .update(ctx, |this, ctx| {
                            if !this.benchmark_active {
                                return true;
                            }
                            let elapsed_ms = this
                                .benchmark_started
                                .map(|started| started.elapsed().as_millis() as u64)
                                .unwrap_or(BENCHMARK_DURATION_MS);
                            let next = (this.model.selected_row() + 17) % ROW_COUNT;
                            this.model.select_row(next);
                            this.scroll_handle
                                .scroll_to_item(next, ScrollStrategy::Nearest);
                            this.benchmark_elapsed_ms = elapsed_ms;
                            ctx.notify();
                            if elapsed_ms >= BENCHMARK_DURATION_MS {
                                this.benchmark_active = false;
                                this.benchmark_done = true;
                                let seconds = elapsed_ms as f64 / 1000.0;
                                this.benchmark_fps = if seconds > 0.0 {
                                    this.benchmark_frames as f64 / seconds
                                } else {
                                    0.0
                                };
                                let snapshot = this.snapshot(ctx);
                                publish_snapshot(snapshot);
                                if this.exit_after_benchmark {
                                    use std::io::Write as _;
                                    println!("{}", snapshot_json());
                                    let _ = std::io::stdout().flush();
                                    ctx.quit();
                                }
                                true
                            } else {
                                false
                            }
                        })
                        .unwrap_or(true);
                    if finished {
                        break;
                    }
                }
            })
            .detach();
        }

        screen
    }

    fn benchmark_snapshot(&self) -> BenchmarkSnapshot {
        BenchmarkSnapshot {
            active: self.benchmark_active,
            done: self.benchmark_done,
            frames: self.benchmark_frames,
            elapsed_ms: self.benchmark_elapsed_ms,
            fps: self.benchmark_fps,
            last_index: self.model.selected_row(),
            row_count: ROW_COUNT,
            min_fps: BENCHMARK_MIN_FPS,
            passed: self.benchmark_done && self.benchmark_fps >= BENCHMARK_MIN_FPS,
        }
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

    fn publish(&mut self, window: &Window, ctx: &App) {
        self.update_focus(window);
        let snapshot = self.snapshot(ctx);
        publish_snapshot(snapshot);
    }

    fn on_tab(&mut self, _: &Tab, window: &mut Window, ctx: &mut Context<Self>) {
        window.focus_next(ctx);
        self.focus = self.focus.next();
        self.model
            .set_status(format!("tab: focus {}", self.focus.as_str()));
        self.text_input.update(ctx, |_, ctx| ctx.notify());
        self.publish(window, ctx);
        ctx.notify();
    }

    fn on_tab_prev(&mut self, _: &TabPrev, window: &mut Window, ctx: &mut Context<Self>) {
        window.focus_prev(ctx);
        self.focus = self.focus.previous();
        self.model
            .set_status(format!("shift-tab: focus {}", self.focus.as_str()));
        self.text_input.update(ctx, |_, ctx| ctx.notify());
        self.publish(window, ctx);
        ctx.notify();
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
        self.publish(window, ctx);
        ctx.notify();
    }

    fn on_cancel(&mut self, _: &Cancel, window: &mut Window, ctx: &mut Context<Self>) {
        self.model.cancel();
        self.scroll_handle.scroll_to_item(0, ScrollStrategy::Top);
        self.publish(window, ctx);
        ctx.notify();
    }

    fn on_move_up(&mut self, _: &MoveUp, window: &mut Window, ctx: &mut Context<Self>) {
        if self.list_focus.is_focused(window) {
            self.model.move_selection(-1);
            let selected = self.model.selected_row();
            self.scroll_handle
                .scroll_to_item(selected, ScrollStrategy::Nearest);
            self.publish(window, ctx);
            ctx.notify();
        }
    }

    fn on_move_down(&mut self, _: &MoveDown, window: &mut Window, ctx: &mut Context<Self>) {
        if self.list_focus.is_focused(window) {
            self.model.move_selection(1);
            let selected = self.model.selected_row();
            self.scroll_handle
                .scroll_to_item(selected, ScrollStrategy::Nearest);
            self.publish(window, ctx);
            ctx.notify();
        }
    }

    fn reset(&mut self, window: &mut Window, ctx: &mut Context<Self>) {
        self.model.reset();
        let input = self.text_input.clone();
        input.update(ctx, |input, ctx| input.reset_from_parent(window, ctx));
        self.scroll_handle.scroll_to_item(0, ScrollStrategy::Top);
        self.publish(window, ctx);
        ctx.notify();
    }
}

impl Render for SpikeScreen {
    fn render(&mut self, window: &mut Window, ctx: &mut Context<Self>) -> impl IntoElement {
        self.render_count = self.render_count.wrapping_add(1);
        if self.benchmark_active {
            self.benchmark_frames = self.benchmark_frames.wrapping_add(1);
        }
        self.update_focus(window);
        let snapshot = self.snapshot(ctx);
        publish_snapshot(snapshot);

        let selected_row = self.model.selected_row();
        let activated_row = self.model.activated_row();
        let status = format!(
            "focus={} | selected={} | activated={} | reset_count={}",
            self.focus.as_str(),
            selected_row + 1,
            activated_row.map_or_else(|| "none".to_owned(), |row| (row + 1).to_string()),
            self.model.reset_count(),
        );
        let benchmark_text = if self.benchmark_started.is_some() {
            format!(
                "500-row list benchmark: {:.1} FPS ({} frames / {} ms, min {:.0} FPS)",
                self.benchmark_fps,
                self.benchmark_frames,
                self.benchmark_elapsed_ms,
                BENCHMARK_MIN_FPS
            )
        } else {
            format!(
                "{} rows available; Tab / Shift-Tab focus, Enter activates, Esc clears",
                ROW_COUNT
            )
        };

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
                        window.focus(&this.list_focus, ctx);
                        this.text_input.update(ctx, |_, ctx| ctx.notify());
                        this.publish(window, ctx);
                        ctx.notify();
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
                                        div()
                                            .id(("spike-row", index))
                                            .role(Role::ListItem)
                                            .aria_label(row_label(index))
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
                                                window.focus(&this.list_focus, ctx);
                                                this.text_input.update(ctx, |_, ctx| ctx.notify());
                                                this.model.select_row(index);
                                                this.publish(window, ctx);
                                                ctx.notify();
                                            }))
                                            .child(row_label(index))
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
    use gpui::VisualTestAppContext;

    let platform = gpui_platform::current_platform(false);
    let mut ctx = VisualTestAppContext::new(platform);
    ctx.update(bind_spike_keys);
    let window = ctx
        .open_offscreen_window_default(|window, ctx| {
            ctx.new(|ctx| SpikeScreen::new(window, ctx, false, false))
        })
        .map_err(|error| format!("failed to open visual offscreen window: {error:#}"))?;
    let handle: gpui::AnyWindowHandle = window.into();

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

    let snapshot = crate::model::snapshot();
    if snapshot.focus != "input" || snapshot.input_text != "Привет, XFeat" {
        return Err(format!(
            "desktop visual typing mismatch: focus={} input_text={:?}",
            snapshot.focus, snapshot.input_text
        ));
    }

    let image = ctx
        .capture_screenshot(handle)
        .map_err(|error| format!("capture screenshot failed: {error:#}"))?;
    if let Some(parent) = std::path::Path::new(path).parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| format!("create screenshot directory failed: {error}"))?;
    }
    let dark_pixels = image
        .pixels()
        .filter(|pixel| pixel[0] < 90 && pixel[1] < 90 && pixel[2] < 90)
        .count();
    if dark_pixels < 500 {
        return Err(format!(
            "desktop visual screenshot has too few dark text pixels: {dark_pixels}"
        ));
    }
    image
        .save(path)
        .map_err(|error| format!("save screenshot failed: {error}"))?;
    Ok(())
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
