//! Minimal GPUI text input used to exercise Cyrillic input, IME composition and
//! clipboard paste/copy in the XF-10 spike.
//!
//! Adapted from the GPUI 0.3.0 `input` example (Apache-2.0) and kept inside the
//! adapter layer so the rest of `xfeat-ui` does not depend on GPUI APIs.

use std::ops::Range;

use gpui::{
    App, Bounds, ClipboardItem, Context, CursorStyle, ElementId, ElementInputHandler, Entity,
    EntityInputHandler, FocusHandle, Focusable, GlobalElementId, InspectorElementId, LayoutId,
    MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad, Pixels, Point,
    ShapedLine, SharedString, Style, TextRun, UTF16Selection, UnderlineStyle, Window, actions, div,
    fill, hsla, point, prelude::*, px, relative, rgb, rgba, size, white,
};
use unicode_segmentation::UnicodeSegmentation;

actions!(
    spike_text_input,
    [
        Backspace,
        Delete,
        Left,
        Right,
        SelectLeft,
        SelectRight,
        SelectAll,
        Home,
        End,
        Paste,
        Cut,
        Copy,
    ]
);

pub(crate) fn bind_text_input_keys(ctx: &mut App) {
    ctx.bind_keys([
        gpui::KeyBinding::new("backspace", Backspace, None),
        gpui::KeyBinding::new("delete", Delete, None),
        gpui::KeyBinding::new("left", Left, None),
        gpui::KeyBinding::new("right", Right, None),
        gpui::KeyBinding::new("shift-left", SelectLeft, None),
        gpui::KeyBinding::new("shift-right", SelectRight, None),
        gpui::KeyBinding::new("cmd-a", SelectAll, None),
        gpui::KeyBinding::new("ctrl-a", SelectAll, None),
        gpui::KeyBinding::new("cmd-c", Copy, None),
        gpui::KeyBinding::new("ctrl-c", Copy, None),
        gpui::KeyBinding::new("cmd-x", Cut, None),
        gpui::KeyBinding::new("ctrl-x", Cut, None),
        gpui::KeyBinding::new("home", Home, None),
        gpui::KeyBinding::new("end", End, None),
    ]);
    // On Web the DOM `paste` event delivers clipboard data synchronously to
    // `EntityInputHandler::paste`; a GPUI binding would prevent it and the
    // synchronous clipboard read returns None in the browser.
    #[cfg(not(target_family = "wasm"))]
    ctx.bind_keys([
        gpui::KeyBinding::new("cmd-v", Paste, None),
        gpui::KeyBinding::new("ctrl-v", Paste, None),
    ]);
}

pub(crate) struct SpikeTextInput {
    focus_handle: FocusHandle,
    content: SharedString,
    placeholder: SharedString,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    last_layout: Option<ShapedLine>,
    last_bounds: Option<Bounds<Pixels>>,
    is_selecting: bool,
    change_count: u64,
}

impl SpikeTextInput {
    pub(crate) fn new(focus_handle: FocusHandle) -> Self {
        Self {
            focus_handle,
            content: "".into(),
            placeholder: "Type Cyrillic or paste text".into(),
            selected_range: 0..0,
            selection_reversed: false,
            marked_range: None,
            last_layout: None,
            last_bounds: None,
            is_selecting: false,
            change_count: 0,
        }
    }

    pub(crate) fn content(&self) -> &str {
        &self.content
    }

    fn left(&mut self, _: &Left, window: &mut Window, ctx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), window, ctx);
        } else {
            self.move_to(self.selected_range.start, window, ctx);
        }
    }

    fn right(&mut self, _: &Right, window: &mut Window, ctx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.selected_range.end), window, ctx);
        } else {
            self.move_to(self.selected_range.end, window, ctx);
        }
    }

    fn select_left(&mut self, _: &SelectLeft, window: &mut Window, ctx: &mut Context<Self>) {
        self.select_to(self.previous_boundary(self.cursor_offset()), window, ctx);
    }

    fn select_right(&mut self, _: &SelectRight, window: &mut Window, ctx: &mut Context<Self>) {
        self.select_to(self.next_boundary(self.cursor_offset()), window, ctx);
    }

    fn select_all(&mut self, _: &SelectAll, window: &mut Window, ctx: &mut Context<Self>) {
        self.move_to(0, window, ctx);
        self.select_to(self.content.len(), window, ctx);
    }

    fn home(&mut self, _: &Home, window: &mut Window, ctx: &mut Context<Self>) {
        self.move_to(0, window, ctx);
    }

    fn end(&mut self, _: &End, window: &mut Window, ctx: &mut Context<Self>) {
        self.move_to(self.content.len(), window, ctx);
    }

    fn backspace(&mut self, _: &Backspace, window: &mut Window, ctx: &mut Context<Self>) {
        self.delete_adjacent_grapheme(true, window, ctx);
    }

    fn delete(&mut self, _: &Delete, window: &mut Window, ctx: &mut Context<Self>) {
        self.delete_adjacent_grapheme(false, window, ctx);
    }

    fn delete_adjacent_grapheme(
        &mut self,
        towards_start: bool,
        window: &mut Window,
        ctx: &mut Context<Self>,
    ) {
        if self.selected_range.is_empty() {
            let offset = self.cursor_offset();
            let adjacent = if towards_start {
                self.previous_boundary(offset)
            } else {
                self.next_boundary(offset)
            };
            if offset == adjacent {
                window.play_system_bell();
                return;
            }
            self.select_to(adjacent, window, ctx);
        }
        self.replace_text_in_range(None, "", window, ctx);
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        ctx: &mut Context<Self>,
    ) {
        self.is_selecting = true;
        window.request_virtual_keyboard();
        if event.modifiers.shift {
            self.select_to(self.index_for_mouse_position(event.position), window, ctx);
        } else {
            self.move_to(self.index_for_mouse_position(event.position), window, ctx);
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _window: &mut Window, _ctx: &mut Context<Self>) {
        self.is_selecting = false;
    }

    fn on_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        window: &mut Window,
        ctx: &mut Context<Self>,
    ) {
        if self.is_selecting {
            self.select_to(self.index_for_mouse_position(event.position), window, ctx);
        }
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, ctx: &mut Context<Self>) {
        if let Some(text) = ctx.read_from_clipboard().and_then(|item| item.text()) {
            self.replace_text_in_range(None, &text.replace('\n', " "), window, ctx);
        }
    }

    fn selected_text(&self) -> Option<String> {
        if self.selected_range.is_empty() {
            None
        } else {
            Some(self.content[self.selected_range.clone()].to_string())
        }
    }

    fn copy(&mut self, _: &Copy, _window: &mut Window, ctx: &mut Context<Self>) {
        if let Some(text) = self.selected_text() {
            ctx.write_to_clipboard(ClipboardItem::new_string(text));
        }
    }

    fn cut(&mut self, _: &Cut, window: &mut Window, ctx: &mut Context<Self>) {
        if let Some(text) = self.selected_text() {
            ctx.write_to_clipboard(ClipboardItem::new_string(text));
            self.replace_text_in_range(None, "", window, ctx);
        }
    }

    fn move_to(&mut self, offset: usize, window: &Window, ctx: &mut Context<Self>) {
        self.selected_range = offset..offset;
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        ctx.notify();
    }

    fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        }
    }

    fn index_for_mouse_position(&self, position: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }
        let (Some(bounds), Some(line)) = (self.last_bounds.as_ref(), self.last_layout.as_ref())
        else {
            return 0;
        };
        if position.y < bounds.top() {
            return 0;
        }
        if position.y > bounds.bottom() {
            return self.content.len();
        }
        line.closest_index_for_x(position.x - bounds.left())
    }

    fn select_to(&mut self, offset: usize, window: &Window, ctx: &mut Context<Self>) {
        if self.selection_reversed {
            self.selected_range.start = offset;
        } else {
            self.selected_range.end = offset;
        }
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        window.notify_text_selection_changed(&self.focus_handle);
        ctx.notify();
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        offset_from_utf16_in(&self.content, offset)
    }

    fn offset_to_utf16(&self, offset: usize) -> usize {
        offset_to_utf16_in(&self.content, offset)
    }

    fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_to_utf16(range.start)..self.offset_to_utf16(range.end)
    }

    fn range_from_utf16(&self, range_utf16: &Range<usize>) -> Range<usize> {
        self.offset_from_utf16(range_utf16.start)..self.offset_from_utf16(range_utf16.end)
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .rev()
            .find_map(|(index, _)| (index < offset).then_some(index))
            .unwrap_or(0)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .find_map(|(index, _)| (index > offset).then_some(index))
            .unwrap_or(self.content.len())
    }

    fn reset(&mut self, window: &Window, ctx: &mut Context<Self>) {
        self.content = "".into();
        self.selected_range = 0..0;
        self.selection_reversed = false;
        self.marked_range = None;
        self.last_layout = None;
        self.last_bounds = None;
        self.is_selecting = false;
        self.change_count = self.change_count.wrapping_add(1);
        window.notify_text_input_changed(&self.focus_handle);
        ctx.notify();
    }

    fn resolve_replacement_range(&self, range_utf16: Option<Range<usize>>) -> Range<usize> {
        range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone())
    }

    fn apply_replacement(
        &mut self,
        updated_content: String,
        selected_range: Range<usize>,
        marked_range: Option<Range<usize>>,
        window: &Window,
        ctx: &mut Context<Self>,
    ) {
        self.content = updated_content.into();
        self.selected_range = selected_range;
        self.selection_reversed = false;
        self.marked_range = marked_range;
        self.change_count = self.change_count.wrapping_add(1);
        window.notify_text_input_changed(&self.focus_handle);
        ctx.notify();
    }
}

impl EntityInputHandler for SpikeTextInput {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _ctx: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_from_utf16(&range_utf16);
        actual_range.replace(self.range_to_utf16(&range));
        Some(self.content[range].to_string())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _ctx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_utf16(&self.selected_range),
            reversed: self.selection_reversed,
        })
    }

    fn set_selected_text_range(
        &mut self,
        range_utf16: Range<usize>,
        window: &mut Window,
        ctx: &mut Context<Self>,
    ) {
        self.selected_range = self.range_from_utf16(&range_utf16);
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        ctx.notify();
    }

    fn text_length_utf16(
        &mut self,
        _window: &mut Window,
        _ctx: &mut Context<Self>,
    ) -> Option<usize> {
        Some(self.content.encode_utf16().count())
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _ctx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.marked_range
            .as_ref()
            .map(|range| self.range_to_utf16(range))
    }

    fn unmark_text(&mut self, window: &mut Window, ctx: &mut Context<Self>) {
        self.marked_range = None;
        window.notify_text_input_changed(&self.focus_handle);
        ctx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        window: &mut Window,
        ctx: &mut Context<Self>,
    ) {
        let range = self.resolve_replacement_range(range_utf16);
        let updated_content = replace_range_content(&self.content, &range, new_text);
        let cursor = range.start + new_text.len();
        self.apply_replacement(updated_content, cursor..cursor, None, window, ctx);
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        window: &mut Window,
        ctx: &mut Context<Self>,
    ) {
        let range = self.resolve_replacement_range(range_utf16);
        let updated_content = replace_range_content(&self.content, &range, new_text);
        let selected_range = selected_range_after_replacement(
            &updated_content,
            range.start,
            new_text,
            new_selected_range_utf16,
        );
        let marked_range = if new_text.is_empty() {
            None
        } else {
            Some(range.start..range.start + new_text.len())
        };
        self.apply_replacement(updated_content, selected_range, marked_range, window, ctx);
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        _window: &mut Window,
        _ctx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let last_layout = self.last_layout.as_ref()?;
        if last_layout.text != self.content {
            return None;
        }
        let range = self.range_from_utf16(&range_utf16);
        Some(Bounds::from_corners(
            point(
                bounds.left() + last_layout.x_for_index(range.start),
                bounds.top(),
            ),
            point(
                bounds.left() + last_layout.x_for_index(range.end),
                bounds.bottom(),
            ),
        ))
    }

    fn selection_bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        window: &mut Window,
        ctx: &mut Context<Self>,
    ) -> Vec<Bounds<Pixels>> {
        self.bounds_for_range(range_utf16, bounds, window, ctx)
            .into_iter()
            .collect()
    }

    fn character_index_for_point(
        &mut self,
        point: Point<Pixels>,
        _window: &mut Window,
        _ctx: &mut Context<Self>,
    ) -> Option<usize> {
        let line_point = self.last_bounds?.localize(&point)?;
        let last_layout = self.last_layout.as_ref()?;
        if last_layout.text != self.content {
            return None;
        }
        let utf8_index = last_layout.closest_index_for_x(line_point.x);
        Some(self.offset_to_utf16(utf8_index))
    }

    fn text_input_configuration(
        &mut self,
        _window: &mut Window,
        _ctx: &mut Context<Self>,
    ) -> gpui::TextInputConfiguration {
        gpui::TextInputConfiguration {
            autocorrect: false,
            suggestions: false,
            ..Default::default()
        }
    }
}

struct TextElement {
    input: Entity<SpikeTextInput>,
}

struct PrepaintState {
    line: Option<ShapedLine>,
    cursor: Option<PaintQuad>,
    selection: Option<PaintQuad>,
}

impl Element for TextElement {
    type RequestLayoutState = ();
    type PrepaintState = PrepaintState;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        window: &mut Window,
        ctx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = relative(1.).into();
        style.size.height = window.line_height().into();
        (window.request_layout(style, [], ctx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        ctx: &mut App,
    ) -> Self::PrepaintState {
        let input = self.input.read(ctx);
        let content = input.content.clone();
        let selected_range = input.selected_range.clone();
        let cursor = input.cursor_offset();
        let style = window.text_style();

        let (display_text, text_color) = if content.is_empty() {
            (input.placeholder.clone(), hsla(0., 0., 0., 0.4))
        } else {
            (content, style.color)
        };

        let run = TextRun {
            len: display_text.len(),
            font: style.font(),
            color: text_color,
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let runs = if let Some(marked_range) = input.marked_range.as_ref() {
            vec![
                TextRun {
                    len: marked_range.start,
                    ..run.clone()
                },
                TextRun {
                    len: marked_range.end - marked_range.start,
                    underline: Some(UnderlineStyle {
                        color: Some(run.color),
                        thickness: px(1.0),
                        wavy: false,
                    }),
                    ..run.clone()
                },
                TextRun {
                    len: display_text.len() - marked_range.end,
                    ..run
                },
            ]
            .into_iter()
            .filter(|run| run.len > 0)
            .collect()
        } else {
            vec![run]
        };

        let font_size = style.font_size.to_pixels(window.rem_size());
        let line = window
            .text_system()
            .shape_line(display_text, font_size, &runs, None);

        let cursor_pos = line.x_for_index(cursor);
        let (selection, cursor) = if selected_range.is_empty() {
            (
                None,
                Some(fill(
                    Bounds::new(
                        point(bounds.left() + cursor_pos, bounds.top()),
                        size(px(2.), bounds.bottom() - bounds.top()),
                    ),
                    rgb(0x2563eb),
                )),
            )
        } else {
            (
                Some(fill(
                    Bounds::from_corners(
                        point(
                            bounds.left() + line.x_for_index(selected_range.start),
                            bounds.top(),
                        ),
                        point(
                            bounds.left() + line.x_for_index(selected_range.end),
                            bounds.bottom(),
                        ),
                    ),
                    rgba(0x3311ff30),
                )),
                None,
            )
        };
        PrepaintState {
            line: Some(line),
            cursor,
            selection,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        ctx: &mut App,
    ) {
        let focus_handle = self.input.read(ctx).focus_handle.clone();
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.input.clone()),
            ctx,
        );
        if let Some(selection) = prepaint.selection.take() {
            window.paint_quad(selection);
        }
        if let Some(line) = prepaint.line.as_ref() {
            let _ = line.paint(
                bounds.origin,
                window.line_height(),
                gpui::TextAlign::Left,
                None,
                window,
                ctx,
            );
        }

        if focus_handle.is_focused(window)
            && let Some(cursor) = prepaint.cursor.take()
        {
            window.paint_quad(cursor);
        }

        let line = prepaint.line.take();
        self.input.update(ctx, |input, _ctx| {
            input.last_layout = line;
            input.last_bounds = Some(bounds);
        });
    }
}

impl Render for SpikeTextInput {
    fn render(&mut self, _window: &mut Window, ctx: &mut Context<Self>) -> impl IntoElement {
        div()
            .id("spike-input")
            .role(gpui::Role::TextInput)
            .aria_label("Spike text input")
            .aria_description("Cyrillic, IME and clipboard probe field")
            .accessibility_id("spike.input")
            .tab_index(2)
            .tab_stop(true)
            .track_focus(&self.focus_handle)
            .focus(|style| style.border_2().border_color(rgb(0x2563eb)))
            .key_context("SpikeTextInput")
            .cursor(CursorStyle::IBeam)
            .on_action(ctx.listener(Self::backspace))
            .on_action(ctx.listener(Self::delete))
            .on_action(ctx.listener(Self::left))
            .on_action(ctx.listener(Self::right))
            .on_action(ctx.listener(Self::select_left))
            .on_action(ctx.listener(Self::select_right))
            .on_action(ctx.listener(Self::select_all))
            .on_action(ctx.listener(Self::home))
            .on_action(ctx.listener(Self::end))
            .on_action(ctx.listener(Self::paste))
            .on_action(ctx.listener(Self::cut))
            .on_action(ctx.listener(Self::copy))
            .on_mouse_down(MouseButton::Left, ctx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, ctx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, ctx.listener(Self::on_mouse_up))
            .on_mouse_move(ctx.listener(Self::on_mouse_move))
            .w_full()
            .h(px(38.))
            .border_1()
            .border_color(rgb(0x9ca3af))
            .rounded_md()
            .bg(white())
            .line_height(px(30.))
            .text_size(px(18.))
            .child(div().h(px(30.)).w_full().p(px(4.)).child(TextElement {
                input: ctx.entity(),
            }))
    }
}

impl Focusable for SpikeTextInput {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl SpikeTextInput {
    pub(crate) fn reset_from_parent(&mut self, window: &mut Window, ctx: &mut Context<Self>) {
        self.reset(window, ctx);
    }
}

fn offset_from_utf16_in(content: &str, offset: usize) -> usize {
    let mut utf8_offset = 0;
    let mut utf16_count = 0;
    for ch in content.chars() {
        if utf16_count >= offset {
            break;
        }
        utf16_count += ch.len_utf16();
        utf8_offset += ch.len_utf8();
    }
    utf8_offset
}

fn offset_to_utf16_in(content: &str, offset: usize) -> usize {
    let mut utf16_offset = 0;
    let mut utf8_count = 0;
    for ch in content.chars() {
        if utf8_count >= offset {
            break;
        }
        utf8_count += ch.len_utf8();
        utf16_offset += ch.len_utf16();
    }
    utf16_offset
}

fn range_from_utf16_in(content: &str, range_utf16: &Range<usize>) -> Range<usize> {
    offset_from_utf16_in(content, range_utf16.start)..offset_from_utf16_in(content, range_utf16.end)
}

fn replace_range_content(content: &str, range: &Range<usize>, new_text: &str) -> String {
    content[0..range.start].to_owned() + new_text + &content[range.end..]
}

fn selected_range_after_replacement(
    updated_content: &str,
    range_start: usize,
    new_text: &str,
    new_selected_range_utf16: Option<Range<usize>>,
) -> Range<usize> {
    let insertion_start_utf16 = offset_to_utf16_in(updated_content, range_start);
    let inserted_length_utf16 = new_text.encode_utf16().count();
    new_selected_range_utf16
        .map(|selected| {
            range_from_utf16_in(
                updated_content,
                &(insertion_start_utf16 + selected.start.min(inserted_length_utf16)
                    ..insertion_start_utf16 + selected.end.min(inserted_length_utf16)),
            )
        })
        .unwrap_or_else(|| range_start + new_text.len()..range_start + new_text.len())
}

#[cfg(test)]
mod tests {
    use super::{range_from_utf16_in, replace_range_content, selected_range_after_replacement};

    #[test]
    fn replacement_selection_maps_utf16_against_updated_content() {
        let content = "A🙂Z";
        let range = range_from_utf16_in(content, &(1..3));
        assert_eq!(range, 1..5);
        let updated = replace_range_content(content, &range, "é🙂");
        assert_eq!(updated, "Aé🙂Z");
        let selected = selected_range_after_replacement(&updated, range.start, "é🙂", Some(1..3));
        assert_eq!(selected, 3..7);
        assert_eq!(&updated[selected], "🙂");
    }
}
