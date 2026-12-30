//! UI-agnostic state for the XF-10 spike screen.
//!
//! Nothing in this module depends on GPUI, so the state machine and snapshot can
//! be tested without a GPU or a browser.

use serde::{Deserialize, Serialize};
use std::sync::{Mutex, MutexGuard, OnceLock};

const DEFAULT_STATUS: &str = "ready";
const LAST_ROW_INDEX: usize = ROW_COUNT - 1;

/// Number of rows in the shared virtualized list.
pub const ROW_COUNT: usize = 500;
/// Duration of the scripted 500-row list benchmark.
pub const BENCHMARK_DURATION_MS: u64 = 3_000;
/// Required minimum frame rate from the XF-10 definition of done.
pub const BENCHMARK_MIN_FPS: f64 = 30.0;

/// Keyboard-focus stop rendered by the shared component.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FocusSlot {
    List,
    Input,
    ResetButton,
}

impl FocusSlot {
    pub const ALL: [Self; 3] = [Self::List, Self::Input, Self::ResetButton];

    pub fn next(self) -> Self {
        match self {
            Self::List => Self::Input,
            Self::Input => Self::ResetButton,
            Self::ResetButton => Self::List,
        }
    }

    pub fn previous(self) -> Self {
        match self {
            Self::List => Self::ResetButton,
            Self::Input => Self::List,
            Self::ResetButton => Self::Input,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Input => "input",
            Self::ResetButton => "reset_button",
        }
    }
}

/// Result of the scripted 500-row list benchmark.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkSnapshot {
    pub active: bool,
    pub done: bool,
    pub frames: u64,
    pub elapsed_ms: u64,
    pub fps: f64,
    pub last_index: usize,
    pub row_count: usize,
    pub min_fps: f64,
    pub passed: bool,
}

impl Default for BenchmarkSnapshot {
    fn default() -> Self {
        Self {
            active: false,
            done: false,
            frames: 0,
            elapsed_ms: 0,
            fps: 0.0,
            last_index: 0,
            row_count: ROW_COUNT,
            min_fps: BENCHMARK_MIN_FPS,
            passed: false,
        }
    }
}

/// Snapshot exposed to Desktop stdout and the Web JavaScript integration probe.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SpikeSnapshot {
    pub focus: String,
    pub selected_row: usize,
    pub activated_row: Option<usize>,
    pub status: String,
    pub input_text: String,
    pub reset_count: u64,
    pub row_count: usize,
    pub render_count: u64,
    pub benchmark: BenchmarkSnapshot,
}

impl Default for SpikeSnapshot {
    fn default() -> Self {
        Self {
            focus: FocusSlot::List.as_str().to_owned(),
            selected_row: 0,
            activated_row: None,
            status: DEFAULT_STATUS.to_owned(),
            input_text: String::new(),
            reset_count: 0,
            row_count: ROW_COUNT,
            render_count: 0,
            benchmark: BenchmarkSnapshot::default(),
        }
    }
}

/// State transitions shared by the Desktop and Web screens.
#[derive(Clone, Debug)]
pub struct SpikeModel {
    selected_row: usize,
    activated_row: Option<usize>,
    status: String,
    reset_count: u64,
}

impl Default for SpikeModel {
    fn default() -> Self {
        Self {
            selected_row: 0,
            activated_row: None,
            status: DEFAULT_STATUS.to_owned(),
            reset_count: 0,
        }
    }
}

impl SpikeModel {
    pub fn selected_row(&self) -> usize {
        self.selected_row
    }

    pub fn activated_row(&self) -> Option<usize> {
        self.activated_row
    }

    pub fn status(&self) -> &str {
        &self.status
    }

    pub fn reset_count(&self) -> u64 {
        self.reset_count
    }

    pub fn set_status(&mut self, status: impl Into<String>) {
        self.status = status.into();
    }

    pub fn select_row(&mut self, index: usize) {
        self.set_selected_row(index);
    }

    pub fn move_selection(&mut self, delta: isize) {
        let next = if delta.is_negative() {
            self.selected_row.saturating_sub(delta.unsigned_abs())
        } else {
            self.selected_row
                .saturating_add(delta as usize)
                .min(LAST_ROW_INDEX)
        };
        self.set_selected_row(next);
    }

    fn set_selected_row(&mut self, index: usize) {
        self.selected_row = index.min(LAST_ROW_INDEX);
        self.status = format!("selected row {}", self.selected_row + 1);
    }

    pub fn activate_selected(&mut self) {
        self.activated_row = Some(self.selected_row);
        self.status = format!("activated row {}", self.selected_row + 1);
    }

    pub fn cancel(&mut self) {
        self.activated_row = None;
        self.selected_row = 0;
        self.status = "escape: cleared activation".to_owned();
    }

    pub fn reset(&mut self) {
        self.selected_row = 0;
        self.activated_row = None;
        self.reset_count = self.reset_count.saturating_add(1);
        self.status = format!("reset count {}", self.reset_count);
    }

    pub fn snapshot(
        &self,
        focus: FocusSlot,
        input_text: &str,
        render_count: u64,
        benchmark: &BenchmarkSnapshot,
    ) -> SpikeSnapshot {
        SpikeSnapshot {
            focus: focus.as_str().to_owned(),
            selected_row: self.selected_row,
            activated_row: self.activated_row,
            status: self.status.clone(),
            input_text: input_text.to_owned(),
            reset_count: self.reset_count,
            row_count: ROW_COUNT,
            render_count,
            benchmark: benchmark.clone(),
        }
    }
}

/// Stable label rendered for a row.
pub fn row_label(index: usize) -> String {
    format!("Row {:04} - XFeat spike item", index + 1)
}

static SNAPSHOT: OnceLock<Mutex<SpikeSnapshot>> = OnceLock::new();

fn snapshot_cell() -> &'static Mutex<SpikeSnapshot> {
    SNAPSHOT.get_or_init(|| Mutex::new(SpikeSnapshot::default()))
}

fn lock_snapshot() -> MutexGuard<'static, SpikeSnapshot> {
    snapshot_cell()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub fn publish_snapshot(snapshot: SpikeSnapshot) {
    let mut guard = lock_snapshot();
    *guard = snapshot;
}

pub fn snapshot() -> SpikeSnapshot {
    lock_snapshot().clone()
}

pub fn snapshot_json() -> String {
    serde_json::to_string(&snapshot()).unwrap_or_else(|_| "{}".to_owned())
}
