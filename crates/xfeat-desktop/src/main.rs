//! Thin desktop entrypoint that parses `--benchmark` and `--keep-running` flags
//! and launches the shared `xfeat-ui` application.

#![forbid(unsafe_code)]

fn run_options_from_arguments(arguments: &[String]) -> xfeat_ui::RunOptions {
    let benchmark = arguments.iter().any(|argument| argument == "--benchmark");
    let keep_running = arguments
        .iter()
        .any(|argument| argument == "--keep-running");
    xfeat_ui::RunOptions {
        benchmark,
        exit_after_benchmark: benchmark && !keep_running,
    }
}

fn main() {
    let arguments: Vec<String> = std::env::args().collect();
    let options = run_options_from_arguments(&arguments);
    let benchmark = options.benchmark;
    xfeat_ui::run(options);
    if benchmark {
        println!("{}", xfeat_ui::current_snapshot_json());
    }
}

#[cfg(test)]
mod tests {
    use super::run_options_from_arguments;

    fn arguments(flags: &[&str]) -> Vec<String> {
        flags.iter().map(|flag| (*flag).to_owned()).collect()
    }

    #[test]
    fn no_flags_disables_benchmark_and_exit() {
        let options = run_options_from_arguments(&arguments(&[]));
        assert!(!options.benchmark);
        assert!(!options.exit_after_benchmark);
    }

    #[test]
    fn benchmark_enables_benchmark_and_exit() {
        let options = run_options_from_arguments(&arguments(&["--benchmark"]));
        assert!(options.benchmark);
        assert!(options.exit_after_benchmark);
    }

    #[test]
    fn keep_running_alone_disables_benchmark_and_exit() {
        let options = run_options_from_arguments(&arguments(&["--keep-running"]));
        assert!(!options.benchmark);
        assert!(!options.exit_after_benchmark);
    }

    #[test]
    fn benchmark_with_keep_running_enables_benchmark_without_exit() {
        let options = run_options_from_arguments(&arguments(&["--benchmark", "--keep-running"]));
        assert!(options.benchmark);
        assert!(!options.exit_after_benchmark);
    }
}
