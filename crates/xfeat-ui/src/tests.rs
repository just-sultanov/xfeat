use crate::adapter::screen::test_support::open_spike_window;
use crate::model::{FocusSlot, SpikeModel, SpikeSnapshot, snapshot_json};

fn current_snapshot() -> SpikeSnapshot {
    match serde_json::from_str(&snapshot_json()) {
        Ok(snapshot) => snapshot,
        Err(error) => panic!("snapshot JSON should decode: {error}"),
    }
}

fn redraw(ctx: &mut gpui::VisualTestContext) {
    ctx.update(|window, ctx| {
        window.draw(ctx).clear(ctx);
    });
}

#[test]
fn model_transitions_cover_500_rows_and_keyboard_slots() {
    let mut model = SpikeModel::default();
    assert_eq!(model.selected_row(), 0);
    model.move_selection(1);
    assert_eq!(model.selected_row(), 1);
    model.select_row(usize::MAX);
    assert_eq!(model.selected_row(), 499);
    model.activate_selected();
    assert_eq!(model.activated_row(), Some(499));
    model.reset();
    assert_eq!(model.selected_row(), 0);
    assert_eq!(model.activated_row(), None);
    assert_eq!(model.reset_count(), 1);
    model.cancel();
    assert_eq!(model.status(), "escape: cleared activation");

    assert_eq!(FocusSlot::List.next(), FocusSlot::Input);
    assert_eq!(FocusSlot::Input.next(), FocusSlot::ResetButton);
    assert_eq!(FocusSlot::ResetButton.next(), FocusSlot::List);
    assert_eq!(FocusSlot::List.previous(), FocusSlot::ResetButton);
}

#[test]
fn model_selection_clamps_and_reports_exact_status() {
    let mut model = SpikeModel::default();
    assert_eq!(model.status(), "ready");

    model.move_selection(-1);
    assert_eq!(model.selected_row(), 0);
    assert_eq!(model.status(), "selected row 1");

    model.select_row(42);
    assert_eq!(model.selected_row(), 42);
    assert_eq!(model.status(), "selected row 43");

    model.select_row(usize::MAX);
    assert_eq!(model.selected_row(), 499);
    assert_eq!(model.status(), "selected row 500");

    model.move_selection(isize::MAX);
    assert_eq!(model.selected_row(), 499);
    assert_eq!(model.status(), "selected row 500");

    model.move_selection(isize::MIN);
    assert_eq!(model.selected_row(), 0);
    assert_eq!(model.status(), "selected row 1");

    model.select_row(44);
    model.move_selection(3);
    assert_eq!(model.selected_row(), 47);
    assert_eq!(model.status(), "selected row 48");
    model.move_selection(-4);
    assert_eq!(model.selected_row(), 43);
    assert_eq!(model.status(), "selected row 44");
}

#[gpui::test]
fn shared_screen_keyboard_focus_a11y_and_clipboard(ctx: &mut gpui::TestAppContext) {
    let window = open_spike_window(ctx);
    let mut ctx = gpui::VisualTestContext::from_window(window.into(), &*ctx);
    ctx.update(|_, _| {});
    ctx.run_until_parked();

    let initial = current_snapshot();
    assert_eq!(initial.row_count, 500);
    assert_eq!(initial.focus, "list");
    assert_eq!(initial.selected_row, 0);

    ctx.simulate_keystrokes("tab");
    assert_eq!(current_snapshot().focus, "input");

    ctx.simulate_keystrokes("tab");
    assert_eq!(current_snapshot().focus, "reset_button");

    ctx.simulate_keystrokes("shift-tab");
    assert_eq!(current_snapshot().focus, "input");

    ctx.simulate_keystrokes("escape");
    assert_eq!(current_snapshot().status, "escape: cleared activation");

    ctx.simulate_keystrokes("shift-tab");
    assert_eq!(current_snapshot().focus, "list");
    ctx.simulate_keystrokes("down down enter");
    let activated = current_snapshot();
    assert_eq!(activated.selected_row, 2);
    assert_eq!(activated.activated_row, Some(2));

    ctx.simulate_keystrokes("escape");
    let cleared = current_snapshot();
    assert_eq!(cleared.activated_row, None);
    assert_eq!(cleared.selected_row, 0);

    let clipboard_text = "Привет, XFeat";
    ctx.update(|_, ctx| {
        ctx.write_to_clipboard(gpui::ClipboardItem::new_string(clipboard_text.to_owned()));
    });
    ctx.simulate_keystrokes("tab");
    redraw(&mut ctx);
    ctx.update(|_, ctx| {
        let item = ctx.read_from_clipboard();
        assert_eq!(
            item.and_then(|item| item.text()),
            Some(clipboard_text.to_owned())
        );
    });
    ctx.simulate_keystrokes("b");
    redraw(&mut ctx);
    assert_eq!(current_snapshot().input_text, "b");
    ctx.simulate_keystrokes("cmd-v");
    redraw(&mut ctx);
    assert_eq!(current_snapshot().input_text, format!("b{clipboard_text}"));

    ctx.simulate_accessibility_activation();
    redraw(&mut ctx);
    let tree = ctx
        .update(|window, _| window.debug_a11y_tree_json())
        .unwrap_or_default();
    assert!(
        tree.contains("Application"),
        "tree lacks Application: {tree}"
    );
    assert!(tree.contains("List"), "tree lacks List: {tree}");
    assert!(tree.contains("ListItem"), "tree lacks ListItem: {tree}");
    assert!(tree.contains("TextInput"), "tree lacks TextInput: {tree}");
    assert!(tree.contains("Button"), "tree lacks Button: {tree}");
    assert!(
        tree.contains("Name(\\\"spike-input\\\")"),
        "tree lacks input element id: {tree}"
    );
    assert!(
        tree.contains("Name(\\\"spike-list\\\")"),
        "tree lacks list element id: {tree}"
    );
    assert!(
        tree.contains("500 row virtualized list"),
        "tree lacks list label: {tree}"
    );
    assert!(
        tree.contains("TextInput"),
        "tree lacks TextInput role: {tree}"
    );
    assert!(
        tree.contains(r#""selected": true"#),
        "tree lacks selected row: {tree}"
    );
    if std::env::var_os("XFEAT_XF10_PRINT_A11Y").is_some() {
        println!("XF10_A11Y_TREE {tree}");
    }
}
