#![forbid(unsafe_code)]

fn main() {
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "target/xf10-desktop/screenshot.png".to_owned());
    if let Err(error) = xfeat_ui::render_desktop_screenshot(&path) {
        eprintln!("desktop_visual: {error}");
        std::process::exit(1);
    }
    println!("{}", xfeat_ui::current_snapshot_json());
}
