pub mod collector;
pub mod desktop_probe_shm;
pub mod detector;
pub mod live_shm;
pub mod logger;
pub mod power;
pub mod resource_history;
pub mod resource_store;
pub mod resource_track;
pub mod resource_trend;
pub mod investigate;
pub mod software_root_cause;
// C7: 系统资源诊断引擎（内核池归因、System 句柄基线、可执行处置建议），供 GUI 与 CLI 共用
pub mod resource_diag;
pub mod stack_sampler;
pub use stack_sampler::{SampleStats, StackSampler};
pub mod net_tracer;
pub use net_tracer::{NetRate, NetTracer, PidBytes};
pub mod types;
pub mod win32;


pub mod analytics;
pub mod compare;

pub mod elevate;
pub mod process_control;
pub mod security;
pub mod migration;
pub mod service_check;
pub mod service_data;

pub use types::*;
pub use logger::Logger;
pub use collector::Collector;
pub use detector::Detector;
