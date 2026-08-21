use std::time::Instant;

pub fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

pub fn print_timing(stage: &str, value_ms: f64) {
    eprintln!("[timing] {stage}: {value_ms:.3} ms");
}
