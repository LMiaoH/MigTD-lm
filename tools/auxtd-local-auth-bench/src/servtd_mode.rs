use crate::protocol::{
    bytes_to_u64_words, issue_token, make_context, make_report, u64_words_to_bytes, u64s_for_len,
    verify_report, verify_secret, Challenge,
};
use crate::stats::{elapsed_ms, print_timing};
use crate::SyncMode;
use anyhow::{anyhow, bail, Result};
use std::collections::VecDeque;
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tdx_tdcall_emu::tdx::{tdcall_servtd_rd, tdcall_servtd_wr};

const BINDING_HANDLE: u64 = 0x4155_5854_4442_4844;
const AUXTEE_ID: u64 = 0x4155_5854_4545_3031;
const TARGET_TD_UUID: [u64; 4] = [
    0x1111_2222_3333_4444,
    0x5555_6666_7777_8888,
    0x9999_aaaa_bbbb_cccc,
    0xdddd_eeee_ffff_0001,
];

const FIELD_EVENT: u64 = 0x0f00;
const FIELD_SESSION_ID: u64 = 0x1001;
const FIELD_WORKFLOW_ID_HASH: u64 = 0x1002;
const FIELD_KEY_ID: u64 = 0x1003;
const FIELD_NONCE_BASE: u64 = 0x1100;
const FIELD_REPORT_BASE: u64 = 0x2000;
const FIELD_TOKEN_BASE: u64 = 0x3000;
const FIELD_SECRET_BASE: u64 = 0x4000;

const TOKEN_BYTES: usize = 128;
const SERVTD_TEE_PUBKEY: &[u8] = b"servtd-worktee-mock-public-key";

#[derive(Clone, Debug)]
struct Binding {
    handle: u64,
    worktee_id: [u64; 4],
    auxtee_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CallerRole {
    AuxTee,
    WorkTee,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AccessKind {
    Read,
    Write,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NotifyEvent {
    RequestAuth = 1,
    ChallengeReady = 2,
    ReportReady = 3,
    TokenReady = 4,
    KeyRequest = 5,
    SecretReady = 6,
    Rejected = 7,
}

impl NotifyEvent {
    fn from_u64(value: u64) -> Result<Self> {
        match value {
            1 => Ok(Self::RequestAuth),
            2 => Ok(Self::ChallengeReady),
            3 => Ok(Self::ReportReady),
            4 => Ok(Self::TokenReady),
            5 => Ok(Self::KeyRequest),
            6 => Ok(Self::SecretReady),
            7 => Ok(Self::Rejected),
            _ => bail!("unknown protected notify event {value}"),
        }
    }
}

#[derive(Default)]
struct Doorbell {
    event: (Mutex<Option<NotifyEvent>>, Condvar),
}

struct BufferJob {
    bytes: usize,
    enqueued_at: Instant,
}

#[derive(Default)]
struct BufferQueueState {
    queue: VecDeque<BufferJob>,
    used_bytes: usize,
    producer_done: bool,
    max_occupancy_bytes: usize,
}

#[derive(Default)]
struct BufferBenchStats {
    generated: usize,
    completed: usize,
    producer_block_count: usize,
    producer_blocked_ms: f64,
    max_occupancy_bytes: usize,
    latencies_ms: Vec<f64>,
}

#[derive(Default)]
struct RoundTimings {
    request_notify_ms: f64,
    challenge_write_ms: f64,
    challenge_read_ms: f64,
    tdreport_ms: f64,
    report_write_ms: f64,
    report_read_ms: f64,
    verify_ms: f64,
    token_write_ms: f64,
    token_read_ms: f64,
    key_request_notify_ms: f64,
    secret_write_ms: f64,
    secret_read_ms: f64,
    total_ms: f64,
}

pub fn run_servtd_mode(
    report_bytes: usize,
    secret_bytes: usize,
    sync: SyncMode,
    buffer_bytes: Option<usize>,
    duration_sec: u64,
    arrival_rate: Option<f64>,
) -> Result<()> {
    if let Some(buffer_bytes) = buffer_bytes {
        return run_servtd_buffer_bench(
            report_bytes,
            secret_bytes,
            sync,
            buffer_bytes,
            duration_sec,
            arrival_rate.ok_or_else(|| anyhow!("missing arrival rate"))?,
        );
    }

    let timings = run_servtd_round(report_bytes, secret_bytes, sync)?;
    print_timing("request_notify", timings.request_notify_ms);
    print_timing("challenge_write", timings.challenge_write_ms);
    print_timing("challenge_read", timings.challenge_read_ms);
    print_timing("tdreport", timings.tdreport_ms);
    print_timing("report_write", timings.report_write_ms);
    print_timing("report_read", timings.report_read_ms);
    print_timing("verify", timings.verify_ms);
    print_timing("token_write", timings.token_write_ms);
    print_timing("token_read", timings.token_read_ms);
    print_timing("key_request_notify", timings.key_request_notify_ms);
    print_timing("secret_write", timings.secret_write_ms);
    print_timing("secret_read", timings.secret_read_ms);
    print_timing("total", timings.total_ms);
    Ok(())
}

fn run_servtd_buffer_bench(
    report_bytes: usize,
    secret_bytes: usize,
    sync: SyncMode,
    buffer_bytes: usize,
    duration_sec: u64,
    arrival_rate: f64,
) -> Result<()> {
    let request_bytes = protected_exchange_bytes(report_bytes, secret_bytes);
    if buffer_bytes < request_bytes {
        bail!(
            "--buffer-bytes ({}) is smaller than one protected exchange footprint ({})",
            buffer_bytes,
            request_bytes
        );
    }

    let state = Arc::new((Mutex::new(BufferQueueState::default()), Condvar::new()));
    let stats = Arc::new(Mutex::new(BufferBenchStats::default()));
    let bench_start = Instant::now();
    let bench_end = bench_start + Duration::from_secs(duration_sec);
    let interval = Duration::from_secs_f64(1.0 / arrival_rate);

    let producer_state = Arc::clone(&state);
    let producer_stats = Arc::clone(&stats);
    let producer = thread::spawn(move || -> Result<()> {
        let mut next_arrival = bench_start;
        loop {
            let now = Instant::now();
            if now >= bench_end {
                break;
            }
            if now < next_arrival {
                thread::sleep(next_arrival - now);
            }
            next_arrival += interval;

            let block_start = Instant::now();
            let (lock, cvar) = &*producer_state;
            let mut guard = lock
                .lock()
                .map_err(|_| anyhow!("buffer queue mutex poisoned"))?;
            let mut blocked = false;
            while guard.used_bytes + request_bytes > buffer_bytes {
                blocked = true;
                guard = cvar
                    .wait(guard)
                    .map_err(|_| anyhow!("buffer queue condvar poisoned"))?;
            }
            let blocked_ms = elapsed_ms(block_start);
            guard.used_bytes += request_bytes;
            guard.max_occupancy_bytes = guard.max_occupancy_bytes.max(guard.used_bytes);
            guard.queue.push_back(BufferJob {
                bytes: request_bytes,
                enqueued_at: Instant::now(),
            });
            cvar.notify_one();
            drop(guard);

            let mut stats = producer_stats
                .lock()
                .map_err(|_| anyhow!("buffer stats mutex poisoned"))?;
            stats.generated += 1;
            if blocked {
                stats.producer_block_count += 1;
                stats.producer_blocked_ms += blocked_ms;
            }
        }
        let (lock, cvar) = &*producer_state;
        let mut guard = lock
            .lock()
            .map_err(|_| anyhow!("buffer queue mutex poisoned"))?;
        guard.producer_done = true;
        cvar.notify_all();
        Ok(())
    });

    let consumer_state = Arc::clone(&state);
    let consumer_stats = Arc::clone(&stats);
    let consumer = thread::spawn(move || -> Result<()> {
        loop {
            let job = {
                let (lock, cvar) = &*consumer_state;
                let mut guard = lock
                    .lock()
                    .map_err(|_| anyhow!("buffer queue mutex poisoned"))?;
                while guard.queue.is_empty() && !guard.producer_done {
                    guard = cvar
                        .wait(guard)
                        .map_err(|_| anyhow!("buffer queue condvar poisoned"))?;
                }
                if guard.queue.is_empty() && guard.producer_done {
                    break;
                }
                let job = guard
                    .queue
                    .pop_front()
                    .ok_or_else(|| anyhow!("buffer queue unexpectedly empty"))?;
                guard.used_bytes -= job.bytes;
                cvar.notify_all();
                job
            };

            run_servtd_round(report_bytes, secret_bytes, sync)?;
            let latency_ms = elapsed_ms(job.enqueued_at);
            let mut stats = consumer_stats
                .lock()
                .map_err(|_| anyhow!("buffer stats mutex poisoned"))?;
            stats.completed += 1;
            stats.latencies_ms.push(latency_ms);
        }
        Ok(())
    });

    producer
        .join()
        .map_err(|_| anyhow!("buffer producer thread panicked"))??;
    consumer
        .join()
        .map_err(|_| anyhow!("buffer consumer thread panicked"))??;

    let max_occupancy_bytes = {
        let (lock, _) = &*state;
        lock.lock()
            .map_err(|_| anyhow!("buffer queue mutex poisoned"))?
            .max_occupancy_bytes
    };
    let mut stats = Arc::try_unwrap(stats)
        .map_err(|_| anyhow!("buffer stats still shared"))?
        .into_inner()
        .map_err(|_| anyhow!("buffer stats mutex poisoned"))?;
    stats.max_occupancy_bytes = max_occupancy_bytes;
    print_buffer_summary(
        report_bytes,
        secret_bytes,
        request_bytes,
        buffer_bytes,
        duration_sec,
        arrival_rate,
        &mut stats,
    );
    Ok(())
}

fn protected_exchange_bytes(report_bytes: usize, secret_bytes: usize) -> usize {
    // Conservative footprint for one in-flight local authentication exchange:
    // event/session/workflow/key fields, nonce, TDREPORT, pass token, and key response.
    4 * 8 + crate::protocol::REPORTDATA_BYTES + report_bytes + TOKEN_BYTES + secret_bytes
}

fn print_buffer_summary(
    report_bytes: usize,
    secret_bytes: usize,
    exchange_bytes: usize,
    buffer_bytes: usize,
    duration_sec: u64,
    arrival_rate: f64,
    stats: &mut BufferBenchStats,
) {
    stats
        .latencies_ms
        .sort_by(|left, right| left.partial_cmp(right).unwrap_or(std::cmp::Ordering::Equal));
    let throughput = stats.completed as f64 / duration_sec as f64;
    let p50 = percentile(&stats.latencies_ms, 50.0);
    let p95 = percentile(&stats.latencies_ms, 95.0);
    let p99 = percentile(&stats.latencies_ms, 99.0);
    let max_latency = stats.latencies_ms.last().copied().unwrap_or(0.0);
    println!(
        "buffer_bytes,exchange_bytes,report_bytes,secret_bytes,duration_s,arrival_rate,target_requests,generated,completed,throughput_per_s,producer_block_count,producer_blocked_ms,max_occupancy_bytes,p50_ms,p95_ms,p99_ms,max_ms"
    );
    println!(
        "{},{},{},{},{},{:.2},{},{},{},{:.2},{},{:.3},{},{:.3},{:.3},{:.3},{:.3}",
        buffer_bytes,
        exchange_bytes,
        report_bytes,
        secret_bytes,
        duration_sec,
        arrival_rate,
        (arrival_rate * duration_sec as f64).round() as usize,
        stats.generated,
        stats.completed,
        throughput,
        stats.producer_block_count,
        stats.producer_blocked_ms,
        stats.max_occupancy_bytes,
        p50,
        p95,
        p99,
        max_latency
    );
}

fn percentile(values: &[f64], pct: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let rank = ((pct / 100.0) * values.len() as f64).ceil() as usize;
    values[rank.saturating_sub(1).min(values.len() - 1)]
}

fn run_servtd_round(
    report_bytes: usize,
    secret_bytes: usize,
    sync: SyncMode,
) -> Result<RoundTimings> {
    let binding = bind_aux(TARGET_TD_UUID, AUXTEE_ID);
    clear_round_fields(&binding, report_bytes, secret_bytes)?;

    let context = make_context(0, secret_bytes);
    let barrier = Arc::new(Barrier::new(3));
    let doorbell = Arc::new(Doorbell::default());
    let timings = Arc::new(Mutex::new(RoundTimings::default()));

    let auxtd_binding = binding.clone();
    let auxtd_barrier = Arc::clone(&barrier);
    let auxtd_doorbell = Arc::clone(&doorbell);
    let auxtd_timings = Arc::clone(&timings);
    let auxtd_context = context.clone();
    let auxtd = thread::spawn(move || -> Result<()> {
        auxtd_barrier.wait();
        let total_start = Instant::now();

        wait_for_event(
            &auxtd_binding,
            CallerRole::AuxTee,
            NotifyEvent::RequestAuth,
            sync,
            &auxtd_doorbell,
        )?;

        let start = Instant::now();
        write_challenge(&auxtd_binding, &auxtd_context.challenge)?;
        prot_notify(
            &auxtd_binding,
            CallerRole::AuxTee,
            &TARGET_TD_UUID,
            NotifyEvent::ChallengeReady,
            sync,
            &auxtd_doorbell,
        )?;
        auxtd_timings.lock().unwrap().challenge_write_ms = elapsed_ms(start);

        wait_for_event(
            &auxtd_binding,
            CallerRole::AuxTee,
            NotifyEvent::ReportReady,
            sync,
            &auxtd_doorbell,
        )?;

        let start = Instant::now();
        let report = read_bytes(
            &auxtd_binding,
            CallerRole::AuxTee,
            FIELD_REPORT_BASE,
            report_bytes,
        )?;
        auxtd_timings.lock().unwrap().report_read_ms = elapsed_ms(start);

        let start = Instant::now();
        verify_report(&auxtd_context.challenge, SERVTD_TEE_PUBKEY, &report)?;
        auxtd_timings.lock().unwrap().verify_ms = elapsed_ms(start);

        let token = issue_token(&auxtd_context.challenge, SERVTD_TEE_PUBKEY);
        let start = Instant::now();
        write_fixed_ascii(
            &auxtd_binding,
            CallerRole::AuxTee,
            FIELD_TOKEN_BASE,
            &token,
            TOKEN_BYTES,
        )?;
        prot_notify(
            &auxtd_binding,
            CallerRole::AuxTee,
            &TARGET_TD_UUID,
            NotifyEvent::TokenReady,
            sync,
            &auxtd_doorbell,
        )?;
        auxtd_timings.lock().unwrap().token_write_ms = elapsed_ms(start);

        wait_for_event(
            &auxtd_binding,
            CallerRole::AuxTee,
            NotifyEvent::KeyRequest,
            sync,
            &auxtd_doorbell,
        )?;
        if token != issue_token(&auxtd_context.challenge, SERVTD_TEE_PUBKEY) {
            prot_notify(
                &auxtd_binding,
                CallerRole::AuxTee,
                &TARGET_TD_UUID,
                NotifyEvent::Rejected,
                sync,
                &auxtd_doorbell,
            )?;
            bail!("token no longer matches current session");
        }

        let start = Instant::now();
        write_bytes(
            &auxtd_binding,
            CallerRole::AuxTee,
            FIELD_SECRET_BASE,
            &auxtd_context.secret,
        )?;
        prot_notify(
            &auxtd_binding,
            CallerRole::AuxTee,
            &TARGET_TD_UUID,
            NotifyEvent::SecretReady,
            sync,
            &auxtd_doorbell,
        )?;
        auxtd_timings.lock().unwrap().secret_write_ms = elapsed_ms(start);

        auxtd_timings.lock().unwrap().total_ms = elapsed_ms(total_start);
        Ok(())
    });

    let worktd_binding = binding.clone();
    let worktd_barrier = Arc::clone(&barrier);
    let worktd_doorbell = Arc::clone(&doorbell);
    let worktd_timings = Arc::clone(&timings);
    let worktd_secret = context.secret.clone();
    let worktd = thread::spawn(move || -> Result<()> {
        worktd_barrier.wait();

        let start = Instant::now();
        prot_notify(
            &worktd_binding,
            CallerRole::WorkTee,
            &TARGET_TD_UUID,
            NotifyEvent::RequestAuth,
            sync,
            &worktd_doorbell,
        )?;
        worktd_timings.lock().unwrap().request_notify_ms = elapsed_ms(start);

        wait_for_event(
            &worktd_binding,
            CallerRole::WorkTee,
            NotifyEvent::ChallengeReady,
            sync,
            &worktd_doorbell,
        )?;

        let start = Instant::now();
        let challenge = read_challenge(&worktd_binding)?;
        worktd_timings.lock().unwrap().challenge_read_ms = elapsed_ms(start);

        let start = Instant::now();
        let report = make_report(&challenge, SERVTD_TEE_PUBKEY, report_bytes);
        worktd_timings.lock().unwrap().tdreport_ms = elapsed_ms(start);

        let start = Instant::now();
        write_bytes(
            &worktd_binding,
            CallerRole::WorkTee,
            FIELD_REPORT_BASE,
            &report,
        )?;
        prot_notify(
            &worktd_binding,
            CallerRole::WorkTee,
            &TARGET_TD_UUID,
            NotifyEvent::ReportReady,
            sync,
            &worktd_doorbell,
        )?;
        worktd_timings.lock().unwrap().report_write_ms = elapsed_ms(start);

        wait_for_event(
            &worktd_binding,
            CallerRole::WorkTee,
            NotifyEvent::TokenReady,
            sync,
            &worktd_doorbell,
        )?;

        let start = Instant::now();
        let token = read_fixed_ascii(
            &worktd_binding,
            CallerRole::WorkTee,
            FIELD_TOKEN_BASE,
            TOKEN_BYTES,
        )?;
        let expected_token = issue_token(&challenge, SERVTD_TEE_PUBKEY);
        if token != expected_token {
            bail!("pass token does not match current session");
        }
        worktd_timings.lock().unwrap().token_read_ms = elapsed_ms(start);

        let start = Instant::now();
        prot_notify(
            &worktd_binding,
            CallerRole::WorkTee,
            &TARGET_TD_UUID,
            NotifyEvent::KeyRequest,
            sync,
            &worktd_doorbell,
        )?;
        worktd_timings.lock().unwrap().key_request_notify_ms = elapsed_ms(start);

        wait_for_event(
            &worktd_binding,
            CallerRole::WorkTee,
            NotifyEvent::SecretReady,
            sync,
            &worktd_doorbell,
        )?;

        let start = Instant::now();
        let secret = read_bytes(
            &worktd_binding,
            CallerRole::WorkTee,
            FIELD_SECRET_BASE,
            worktd_secret.len(),
        )?;
        verify_secret(&worktd_secret, &secret)?;
        worktd_timings.lock().unwrap().secret_read_ms = elapsed_ms(start);
        Ok(())
    });

    barrier.wait();
    auxtd
        .join()
        .map_err(|_| anyhow!("AuxTEE thread panicked"))??;
    worktd
        .join()
        .map_err(|_| anyhow!("WorkTEE thread panicked"))??;

    let timings = Arc::try_unwrap(timings)
        .map_err(|_| anyhow!("timings still shared"))?
        .into_inner()
        .map_err(|_| anyhow!("timings mutex poisoned"))?;
    Ok(timings)
}

fn bind_aux(worktee_id: [u64; 4], auxtee_id: u64) -> Binding {
    Binding {
        handle: BINDING_HANDLE,
        worktee_id,
        auxtee_id,
    }
}

fn clear_round_fields(binding: &Binding, report_bytes: usize, secret_bytes: usize) -> Result<()> {
    for field in [
        FIELD_EVENT,
        FIELD_SESSION_ID,
        FIELD_WORKFLOW_ID_HASH,
        FIELD_KEY_ID,
    ] {
        raw_write_field(binding, field, 0)?;
    }
    for idx in 0..u64s_for_len(crate::protocol::REPORTDATA_BYTES) {
        raw_write_field(binding, FIELD_NONCE_BASE + idx as u64, 0)?;
    }
    for idx in 0..u64s_for_len(report_bytes) {
        raw_write_field(binding, FIELD_REPORT_BASE + idx as u64, 0)?;
    }
    for idx in 0..u64s_for_len(TOKEN_BYTES) {
        raw_write_field(binding, FIELD_TOKEN_BASE + idx as u64, 0)?;
    }
    for idx in 0..u64s_for_len(secret_bytes) {
        raw_write_field(binding, FIELD_SECRET_BASE + idx as u64, 0)?;
    }
    Ok(())
}

fn write_challenge(binding: &Binding, challenge: &Challenge) -> Result<()> {
    prot_wr(
        binding,
        CallerRole::AuxTee,
        &TARGET_TD_UUID,
        FIELD_SESSION_ID,
        challenge.session_id,
    )?;
    prot_wr(
        binding,
        CallerRole::AuxTee,
        &TARGET_TD_UUID,
        FIELD_WORKFLOW_ID_HASH,
        challenge.workflow_id_hash,
    )?;
    prot_wr(
        binding,
        CallerRole::AuxTee,
        &TARGET_TD_UUID,
        FIELD_KEY_ID,
        challenge.key_id,
    )?;
    write_bytes(
        binding,
        CallerRole::AuxTee,
        FIELD_NONCE_BASE,
        &challenge.nonce,
    )
}

fn read_challenge(binding: &Binding) -> Result<Challenge> {
    Ok(Challenge {
        session_id: prot_rd(
            binding,
            CallerRole::WorkTee,
            &TARGET_TD_UUID,
            FIELD_SESSION_ID,
        )?,
        workflow_id_hash: prot_rd(
            binding,
            CallerRole::WorkTee,
            &TARGET_TD_UUID,
            FIELD_WORKFLOW_ID_HASH,
        )?,
        key_id: prot_rd(binding, CallerRole::WorkTee, &TARGET_TD_UUID, FIELD_KEY_ID)?,
        nonce: read_bytes(
            binding,
            CallerRole::WorkTee,
            FIELD_NONCE_BASE,
            crate::protocol::REPORTDATA_BYTES,
        )?,
    })
}

fn write_fixed_ascii(
    binding: &Binding,
    caller: CallerRole,
    base_field: u64,
    value: &str,
    byte_len: usize,
) -> Result<()> {
    if value.len() > byte_len {
        bail!("fixed ascii value too long");
    }
    let mut bytes = vec![0u8; byte_len];
    bytes[..value.len()].copy_from_slice(value.as_bytes());
    write_bytes(binding, caller, base_field, &bytes)
}

fn read_fixed_ascii(
    binding: &Binding,
    caller: CallerRole,
    base_field: u64,
    byte_len: usize,
) -> Result<String> {
    let bytes = read_bytes(binding, caller, base_field, byte_len)?;
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    Ok(std::str::from_utf8(&bytes[..end])?.to_string())
}

fn write_bytes(binding: &Binding, caller: CallerRole, base_field: u64, bytes: &[u8]) -> Result<()> {
    for (idx, word) in bytes_to_u64_words(bytes).iter().enumerate() {
        prot_wr(
            binding,
            caller,
            &TARGET_TD_UUID,
            base_field + idx as u64,
            *word,
        )?;
    }
    Ok(())
}

fn read_bytes(
    binding: &Binding,
    caller: CallerRole,
    base_field: u64,
    byte_len: usize,
) -> Result<Vec<u8>> {
    let mut words = Vec::with_capacity(u64s_for_len(byte_len));
    for idx in 0..u64s_for_len(byte_len) {
        words.push(prot_rd(
            binding,
            caller,
            &TARGET_TD_UUID,
            base_field + idx as u64,
        )?);
    }
    Ok(u64_words_to_bytes(&words, byte_len))
}

fn wait_for_event(
    binding: &Binding,
    caller: CallerRole,
    expected: NotifyEvent,
    sync: SyncMode,
    doorbell: &Doorbell,
) -> Result<()> {
    match sync {
        SyncMode::Doorbell => {
            let (lock, cvar) = &doorbell.event;
            let mut current = lock
                .lock()
                .map_err(|_| anyhow!("doorbell mutex poisoned"))?;
            while *current != Some(expected) {
                let result = cvar
                    .wait_timeout(current, Duration::from_millis(100))
                    .map_err(|_| anyhow!("doorbell condvar poisoned"))?;
                current = result.0;
                if *current == Some(NotifyEvent::Rejected) {
                    bail!("received rejected event");
                }
            }
            *current = None;
        }
        SyncMode::Polling => loop {
            let raw_event = prot_rd(binding, caller, &TARGET_TD_UUID, FIELD_EVENT)?;
            if raw_event == 0 {
                std::hint::spin_loop();
                thread::yield_now();
                continue;
            }
            let event = NotifyEvent::from_u64(raw_event)?;
            if event == expected {
                break;
            }
            if event == NotifyEvent::Rejected {
                bail!("received rejected event");
            }
            std::hint::spin_loop();
            thread::yield_now();
        },
    }
    Ok(())
}

fn prot_notify(
    binding: &Binding,
    caller: CallerRole,
    target_worktee_id: &[u64; 4],
    event: NotifyEvent,
    sync: SyncMode,
    doorbell: &Doorbell,
) -> Result<()> {
    check_notify(binding, target_worktee_id, caller, event)?;
    raw_write_field(binding, FIELD_EVENT, event as u64)?;
    if matches!(sync, SyncMode::Doorbell) {
        let (lock, cvar) = &doorbell.event;
        let mut current = lock
            .lock()
            .map_err(|_| anyhow!("doorbell mutex poisoned"))?;
        *current = Some(event);
        cvar.notify_all();
    }
    Ok(())
}

fn prot_wr(
    binding: &Binding,
    caller: CallerRole,
    target_worktee_id: &[u64; 4],
    field: u64,
    value: u64,
) -> Result<()> {
    check_access(binding, target_worktee_id, caller, AccessKind::Write, field)?;
    raw_write_field(binding, field, value)
}

fn prot_rd(
    binding: &Binding,
    caller: CallerRole,
    target_worktee_id: &[u64; 4],
    field: u64,
) -> Result<u64> {
    check_access(binding, target_worktee_id, caller, AccessKind::Read, field)?;
    raw_read_field(binding, field)
}

fn check_binding(
    binding: &Binding,
    target_worktee_id: &[u64; 4],
    caller: CallerRole,
) -> Result<()> {
    if binding.handle != BINDING_HANDLE {
        bail!("invalid binding handle");
    }
    if binding.worktee_id != *target_worktee_id {
        bail!("target WorkTEE does not match binding");
    }
    if binding.auxtee_id != AUXTEE_ID {
        bail!("AuxTEE identity does not match binding");
    }
    match caller {
        CallerRole::AuxTee | CallerRole::WorkTee => Ok(()),
    }
}

fn check_access(
    binding: &Binding,
    target_worktee_id: &[u64; 4],
    caller: CallerRole,
    access: AccessKind,
    field: u64,
) -> Result<()> {
    check_binding(binding, target_worktee_id, caller)?;
    if !is_known_field(field) {
        bail!("field 0x{field:x} is not part of protected channel policy");
    }
    if !is_allowed(caller, access, field) {
        bail!("{caller:?} is not allowed to {access:?} field 0x{field:x}");
    }
    Ok(())
}

fn check_notify(
    binding: &Binding,
    target_worktee_id: &[u64; 4],
    caller: CallerRole,
    event: NotifyEvent,
) -> Result<()> {
    check_binding(binding, target_worktee_id, caller)?;
    let allowed = match caller {
        CallerRole::WorkTee => matches!(
            event,
            NotifyEvent::RequestAuth | NotifyEvent::ReportReady | NotifyEvent::KeyRequest
        ),
        CallerRole::AuxTee => matches!(
            event,
            NotifyEvent::ChallengeReady
                | NotifyEvent::TokenReady
                | NotifyEvent::SecretReady
                | NotifyEvent::Rejected
        ),
    };
    if !allowed {
        bail!("{caller:?} is not allowed to send {event:?}");
    }
    Ok(())
}

fn is_known_field(field: u64) -> bool {
    matches!(
        field,
        FIELD_EVENT | FIELD_SESSION_ID | FIELD_WORKFLOW_ID_HASH | FIELD_KEY_ID
    ) || in_range(field, FIELD_NONCE_BASE, crate::protocol::REPORTDATA_BYTES)
        || in_range(field, FIELD_REPORT_BASE, crate::protocol::MAX_REPORT_BYTES)
        || in_range(field, FIELD_TOKEN_BASE, TOKEN_BYTES)
        || in_range(field, FIELD_SECRET_BASE, crate::protocol::MAX_SECRET_BYTES)
}

fn is_allowed(caller: CallerRole, access: AccessKind, field: u64) -> bool {
    match (caller, access) {
        (CallerRole::AuxTee, AccessKind::Write) => {
            field == FIELD_SESSION_ID
                || field == FIELD_WORKFLOW_ID_HASH
                || field == FIELD_KEY_ID
                || in_range(field, FIELD_NONCE_BASE, crate::protocol::REPORTDATA_BYTES)
                || in_range(field, FIELD_TOKEN_BASE, TOKEN_BYTES)
                || in_range(field, FIELD_SECRET_BASE, crate::protocol::MAX_SECRET_BYTES)
        }
        (CallerRole::AuxTee, AccessKind::Read) => {
            field == FIELD_EVENT
                || in_range(field, FIELD_REPORT_BASE, crate::protocol::MAX_REPORT_BYTES)
        }
        (CallerRole::WorkTee, AccessKind::Write) => {
            in_range(field, FIELD_REPORT_BASE, crate::protocol::MAX_REPORT_BYTES)
        }
        (CallerRole::WorkTee, AccessKind::Read) => {
            field == FIELD_EVENT
                || field == FIELD_SESSION_ID
                || field == FIELD_WORKFLOW_ID_HASH
                || field == FIELD_KEY_ID
                || in_range(field, FIELD_NONCE_BASE, crate::protocol::REPORTDATA_BYTES)
                || in_range(field, FIELD_TOKEN_BASE, TOKEN_BYTES)
                || in_range(field, FIELD_SECRET_BASE, crate::protocol::MAX_SECRET_BYTES)
        }
    }
}

fn in_range(field: u64, base: u64, byte_len: usize) -> bool {
    let words = u64s_for_len(byte_len) as u64;
    field >= base && field < base + words
}

fn raw_write_field(binding: &Binding, field: u64, value: u64) -> Result<()> {
    tdcall_servtd_wr(binding.handle, field, value, &binding.worktee_id)
        .map(|_| ())
        .map_err(|err| anyhow!("tdcall_servtd_wr field=0x{field:x} failed: {err:?}"))
}

fn raw_read_field(binding: &Binding, field: u64) -> Result<u64> {
    tdcall_servtd_rd(binding.handle, field, &binding.worktee_id)
        .map(|ret| ret.content)
        .map_err(|err| anyhow!("tdcall_servtd_rd field=0x{field:x} failed: {err:?}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> Binding {
        bind_aux(TARGET_TD_UUID, AUXTEE_ID)
    }

    #[test]
    fn rejects_invalid_binding_handle() {
        let mut binding = binding();
        binding.handle = 0;
        assert!(check_access(
            &binding,
            &TARGET_TD_UUID,
            CallerRole::AuxTee,
            AccessKind::Write,
            FIELD_SESSION_ID,
        )
        .is_err());
    }

    #[test]
    fn rejects_invalid_target_worktee() {
        let bad_target = [0u64; 4];
        assert!(check_access(
            &binding(),
            &bad_target,
            CallerRole::AuxTee,
            AccessKind::Write,
            FIELD_SESSION_ID,
        )
        .is_err());
    }

    #[test]
    fn rejects_unknown_field() {
        assert!(check_access(
            &binding(),
            &TARGET_TD_UUID,
            CallerRole::AuxTee,
            AccessKind::Write,
            0xdead,
        )
        .is_err());
    }

    #[test]
    fn rejects_wrong_direction() {
        assert!(check_access(
            &binding(),
            &TARGET_TD_UUID,
            CallerRole::WorkTee,
            AccessKind::Write,
            FIELD_SECRET_BASE,
        )
        .is_err());
        assert!(check_access(
            &binding(),
            &TARGET_TD_UUID,
            CallerRole::AuxTee,
            AccessKind::Write,
            FIELD_REPORT_BASE,
        )
        .is_err());
    }

    #[test]
    fn rejects_unsupported_notify_event() {
        assert!(check_notify(
            &binding(),
            &TARGET_TD_UUID,
            CallerRole::WorkTee,
            NotifyEvent::ChallengeReady,
        )
        .is_err());
        assert!(check_notify(
            &binding(),
            &TARGET_TD_UUID,
            CallerRole::AuxTee,
            NotifyEvent::KeyRequest,
        )
        .is_err());
    }
}
