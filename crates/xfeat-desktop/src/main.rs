#![forbid(unsafe_code)]

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let benchmark = arguments.iter().any(|argument| argument == "--benchmark");
    let keep_running = arguments
        .iter()
        .any(|argument| argument == "--keep-running");
    xfeat_ui::run(xfeat_ui::RunOptions {
        benchmark,
        exit_after_benchmark: benchmark && !keep_running,
    });
    if benchmark {
        println!("{}", xfeat_ui::current_snapshot_json());
    }
}
