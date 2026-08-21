# AuxTD Local Auth Single-Shot Emulator

This tool executes one complete AuxTD verification and key-delivery flow in the AzCVMEmu/MigTD workspace.
It is intentionally single-shot: repeat/warmup/statistics are handled by external scripts so the measurement
style can match the real TDX remote and local-network experiments.

## Modes

- `http`: WorkTEE client talks to an AuxTEE-like verifier over local HTTP/JSON. The flow is KBS/RCAR-like:
  `POST /kbs/v0/auth`, `POST /kbs/v0/attest`, and `GET /kbs/v0/resource/default/key/workflow-a`.
  The mock TDREPORT binds nonce/session/workflow/key and `tee_pubkey`; the resource key is encrypted with
  RSA-OAEP to the WorkTEE public key and decrypted by the WorkTEE client.
- `servtd`: WorkTEE and AuxTEE are two threads using AzCVMEmu `tdcall_servtd_rd()` / `tdcall_servtd_wr()`
  through `prot_rd()` / `prot_wr()` wrappers plus explicit `bind_aux()` and `prot_notify()` events.
  The single-shot flow is `RequestAuth -> ChallengeReady -> ReportReady -> TokenReady -> KeyRequest -> SecretReady`.
  The wrappers check binding handle, target WorkTEE, field policy, caller, notify event ownership, and read/write direction.
  The secret is not encrypted in this mode because the path models a protected state channel rather than HTTP transport.

The TDREPORT is a mock report: its first 64 bytes model `REPORTDATA`; the rest models report transfer size.
This is a software protocol/communication-path emulator, not a real TDX hardware validation.

## Run

```sh
cd Benchmarks/CVM_eval/benchmarks/sebs/MigTD
cargo run -p auxtd-local-auth-bench --release -- --mode http --report-bytes 1024 --secret-bytes 32
cargo run -p auxtd-local-auth-bench --release -- --mode servtd --sync doorbell --report-bytes 1024 --secret-bytes 32
cargo run -p auxtd-local-auth-bench --release -- --mode servtd --sync polling --report-bytes 1024 --secret-bytes 32
```

Each successful run exits with status `0` and prints `[timing]` lines to stderr.


## Protected buffer sizing

`servtd` mode can also run a bounded protected-buffer sizing experiment. This mode uses the
AzCVMEmu protected-state flow as the consumer and injects requests at a target arrival rate. The
buffer model reserves a conservative per-request footprint containing the event/session fields,
nonce, mock TDREPORT, pass token, and key response.

Example target-load run, calibrated from the measured real-TDX AuxTEE throughput of about
270 requests/s:

```sh
cargo run -p auxtd-local-auth-bench --release --   --mode servtd   --sync doorbell   --buffer-bytes 65536   --report-bytes 4096   --secret-bytes 1024   --duration-sec 60   --arrival-rate 270
```

Sweep buffer sizes:

```sh
for b in 4096 8192 16384 32768 65536; do
  cargo run -p auxtd-local-auth-bench --release --     --mode servtd     --sync doorbell     --buffer-bytes "$b"     --report-bytes 4096     --secret-bytes 1024     --duration-sec 60     --arrival-rate 270
done
```

The output is CSV with `producer_block_count`, `producer_blocked_ms`, and latency percentiles. A
buffer is considered sufficient for the target load when it completes the target request count with
zero failures and negligible producer-side blocking.
