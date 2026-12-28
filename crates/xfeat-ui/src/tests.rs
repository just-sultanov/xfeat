use crate::adapter::screen::test_support::open_spike_window;
use crate::model::{FocusSlot, SpikeModel, SpikeSnapshot, snapshot_json};

fn current_snapshot() -> SpikeSnapshot {
    serde_json::from_str(&snapshot_json()).unwrap_or_default()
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

#[gpui::test]
fn shared_screen_keyboard_focus_a11y_and_clipboard(cx: &mut gpui::TestAppContext) {
    let window = open_spike_window(cx);
    let mut cx = gpui::VisualTestContext::from_window(window.into(), &*cx);
    cx.update(|_, _| {});
    cx.run_until_parked();

    let initial = current_snapshot();
    assert_eq!(initial.row_count, 500);
    assert_eq!(initial.focus, "list");
    assert_eq!(initial.selected_row, 0);

    cx.simulate_keystrokes("tab");
    assert_eq!(current_snapshot().focus, "input");

    cx.simulate_keystrokes("tab");
    assert_eq!(current_snapshot().focus, "reset_button");

    cx.simulate_keystrokes("shift-tab");
    assert_eq!(current_snapshot().focus, "input");

    cx.simulate_keystrokes("escape");
    assert_eq!(current_snapshot().status, "escape: cleared activation");

    cx.simulate_keystrokes("shift-tab");
    assert_eq!(current_snapshot().focus, "list");
    cx.simulate_keystrokes("down down enter");
    let activated = current_snapshot();
    assert_eq!(activated.selected_row, 2);
    assert_eq!(activated.activated_row, Some(2));

    cx.simulate_keystrokes("escape");
    let cleared = current_snapshot();
    assert_eq!(cleared.activated_row, None);
    assert_eq!(cleared.selected_row, 0);

    let clipboard_text = "Привет, XFeat";
    cx.update(|_, cx| {
        cx.write_to_clipboard(gpui::ClipboardItem::new_string(clipboard_text.to_owned()));
    });
    cx.simulate_keystrokes("tab");
    cx.update(|window, cx| {
        window.draw(cx).clear(cx);
    });
    cx.update(|_, cx| {
        let item = cx.read_from_clipboard();
        assert_eq!(
            item.and_then(|item| item.text()),
            Some(clipboard_text.to_owned())
        );
    });
    cx.simulate_keystrokes("b");
    cx.update(|window, cx| {
        window.draw(cx).clear(cx);
    });
    assert_eq!(current_snapshot().input_text, "b");
    cx.simulate_keystrokes("cmd-v");
    cx.update(|window, cx| {
        window.draw(cx).clear(cx);
    });
    assert_eq!(current_snapshot().input_text, format!("b{clipboard_text}"));

    cx.simulate_accessibility_activation();
    cx.update(|window, cx| {
        window.draw(cx).clear(cx);
    });
    let tree = cx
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
