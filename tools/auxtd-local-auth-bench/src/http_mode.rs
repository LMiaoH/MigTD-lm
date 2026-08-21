use crate::protocol::{
    expected_secret_for_challenge, issue_token, make_context, make_report, verify_report,
    verify_secret, AttestationPayload, Challenge, EncryptedSecretPayload, RoundContext,
    TokenPayload, KEY_ID, WORKFLOW_ID_HASH,
};
use crate::stats::{elapsed_ms, print_timing};
use anyhow::{anyhow, bail, Context, Result};
use openssl::pkey::{Private, Public};
use openssl::rsa::{Padding, Rsa};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

const SESSION_COOKIE: &str = "kbs-session-id";

#[derive(Clone)]
struct ServerState {
    report_bytes: usize,
    secret_bytes: usize,
    sessions: HashMap<u64, SessionState>,
}

#[derive(Clone)]
struct SessionState {
    context: RoundContext,
    authenticated: bool,
    tee_pubkey: Option<Vec<u8>>,
    token: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct AuthRequest {
    version: String,
    tee: String,
    workflow_id_hash: u64,
    key_id: u64,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

struct HttpResponse<R> {
    headers: HashMap<String, String>,
    body: R,
}

pub fn run_http_mode(report_bytes: usize, secret_bytes: usize) -> Result<()> {
    let total_start = Instant::now();
    let state = Arc::new(Mutex::new(ServerState {
        report_bytes,
        secret_bytes,
        sessions: HashMap::new(),
    }));
    let listener = TcpListener::bind("127.0.0.1:0").context("bind local HTTP AuxTEE server")?;
    let addr = listener
        .local_addr()
        .context("read local HTTP server addr")?;
    let server_state = Arc::clone(&state);
    let server = thread::spawn(move || serve_http(listener, server_state));

    let keygen_start = Instant::now();
    let tee_key = Rsa::generate(2048).context("generate WorkTEE RSA key")?;
    let tee_pubkey = tee_key.public_key_to_der()?;
    print_timing("keygen", elapsed_ms(keygen_start));

    let auth_start = Instant::now();
    let auth_response: HttpResponse<Challenge> = http_json(
        &addr.to_string(),
        "POST",
        "/kbs/v0/auth",
        &[Header::content_json()],
        Some(&AuthRequest {
            version: "0.1.0".to_string(),
            tee: "tdx".to_string(),
            workflow_id_hash: WORKFLOW_ID_HASH,
            key_id: KEY_ID,
        }),
    )?;
    let challenge = auth_response.body;
    let cookie = auth_response
        .headers
        .get("set-cookie")
        .ok_or_else(|| anyhow!("auth response missing Set-Cookie"))?
        .clone();
    print_timing("auth", elapsed_ms(auth_start));

    let report_start = Instant::now();
    let report = make_report(&challenge, &tee_pubkey, report_bytes);
    print_timing("tdreport", elapsed_ms(report_start));

    let attest_start = Instant::now();
    let attest_response: HttpResponse<TokenPayload> = http_json(
        &addr.to_string(),
        "POST",
        "/kbs/v0/attest",
        &[Header::content_json(), Header::cookie(&cookie)],
        Some(&AttestationPayload {
            session_id: challenge.session_id,
            tee_pubkey: tee_pubkey.clone(),
            report,
        }),
    )?;
    let token = attest_response.body.token;
    print_timing("attest", elapsed_ms(attest_start));

    let resource_start = Instant::now();
    let encrypted: HttpResponse<EncryptedSecretPayload> = http_json(
        &addr.to_string(),
        "GET",
        "/kbs/v0/resource/default/key/workflow-a",
        &[Header::cookie(&cookie), Header::bearer(&token)],
        Option::<&()>::None,
    )?;
    print_timing("resource", elapsed_ms(resource_start));

    let decrypt_start = Instant::now();
    let secret = decrypt_secret(&tee_key, &encrypted.body)?;
    print_timing("decrypt", elapsed_ms(decrypt_start));

    let expected = expected_secret_for_challenge(&challenge, secret_bytes);
    verify_secret(&expected, &secret)?;

    server
        .join()
        .map_err(|_| anyhow!("HTTP AuxTEE server thread panicked"))??;
    print_timing("total", elapsed_ms(total_start));
    Ok(())
}

fn serve_http(listener: TcpListener, state: Arc<Mutex<ServerState>>) -> Result<()> {
    for stream in listener.incoming().take(3) {
        let mut stream = stream.context("accept HTTP benchmark connection")?;
        if let Err(err) = handle_connection(&mut stream, &state) {
            let _ = write_json_response(
                &mut stream,
                500,
                &[],
                &ErrorResponse {
                    error: err.to_string(),
                },
            );
        }
        let _ = stream.shutdown(Shutdown::Both);
    }
    Ok(())
}

fn handle_connection(stream: &mut TcpStream, state: &Arc<Mutex<ServerState>>) -> Result<()> {
    let request = read_request(stream)?;
    match (request.method.as_str(), request.path.as_str()) {
        ("POST", "/kbs/v0/auth") => {
            let payload: AuthRequest = serde_json::from_slice(&request.body)?;
            if payload.version.is_empty() || payload.tee != "tdx" {
                bail!("unsupported auth request version/tee");
            }
            if payload.workflow_id_hash != WORKFLOW_ID_HASH || payload.key_id != KEY_ID {
                bail!("unexpected workflow/key in auth request");
            }
            let challenge = {
                let mut guard = state.lock().map_err(|_| anyhow!("HTTP state poisoned"))?;
                let context = make_context(0, guard.secret_bytes);
                let challenge = context.challenge.clone();
                guard.sessions.insert(
                    challenge.session_id,
                    SessionState {
                        context,
                        authenticated: false,
                        tee_pubkey: None,
                        token: None,
                    },
                );
                challenge
            };
            let cookie = format!("{SESSION_COOKIE}={}; HttpOnly", challenge.session_id);
            write_json_response(stream, 200, &[Header::set_cookie(&cookie)], &challenge)?;
        }
        ("POST", "/kbs/v0/attest") => {
            let session_id = session_id_from_cookie(&request)?;
            let payload: AttestationPayload = serde_json::from_slice(&request.body)?;
            if payload.session_id != session_id {
                bail!("attest session does not match cookie");
            }
            let mut guard = state.lock().map_err(|_| anyhow!("HTTP state poisoned"))?;
            let report_bytes = guard.report_bytes;
            let session = guard
                .sessions
                .get_mut(&session_id)
                .ok_or_else(|| anyhow!("unknown session"))?;
            if payload.report.len() != report_bytes {
                bail!("unexpected report size");
            }
            let verify_start = Instant::now();
            verify_report(
                &session.context.challenge,
                &payload.tee_pubkey,
                &payload.report,
            )?;
            print_timing("server_verify_tdreport", elapsed_ms(verify_start));
            let token = issue_token(&session.context.challenge, &payload.tee_pubkey);
            session.authenticated = true;
            session.tee_pubkey = Some(payload.tee_pubkey);
            session.token = Some(token.clone());
            write_json_response(stream, 200, &[], &TokenPayload { token })?;
        }
        ("GET", "/kbs/v0/resource/default/key/workflow-a") => {
            let session_id = session_id_from_cookie(&request)?;
            let bearer = bearer_from_request(&request)?;
            let guard = state.lock().map_err(|_| anyhow!("HTTP state poisoned"))?;
            let session = guard
                .sessions
                .get(&session_id)
                .ok_or_else(|| anyhow!("unknown session"))?;
            if !session.authenticated {
                bail!("session is not authenticated");
            }
            if session.token.as_deref() != Some(&bearer) {
                bail!("attestation token mismatch");
            }
            let tee_pubkey = session
                .tee_pubkey
                .as_deref()
                .ok_or_else(|| anyhow!("session missing tee pubkey"))?;
            let encrypted = encrypt_secret(tee_pubkey, &session.context.secret)?;
            write_json_response(stream, 200, &[], &encrypted)?;
        }
        _ => bail!("unsupported route {} {}", request.method, request.path),
    }
    Ok(())
}

fn encrypt_secret(tee_pubkey_der: &[u8], secret: &[u8]) -> Result<EncryptedSecretPayload> {
    let public = Rsa::<Public>::public_key_from_der(tee_pubkey_der)?;
    let mut encrypted = vec![0u8; public.size() as usize];
    let len = public.public_encrypt(secret, &mut encrypted, Padding::PKCS1_OAEP)?;
    encrypted.truncate(len);
    Ok(EncryptedSecretPayload {
        alg: "RSA-OAEP".to_string(),
        encrypted_key: encrypted,
    })
}

fn decrypt_secret(tee_key: &Rsa<Private>, payload: &EncryptedSecretPayload) -> Result<Vec<u8>> {
    if payload.alg != "RSA-OAEP" {
        bail!("unsupported encrypted resource algorithm {}", payload.alg);
    }
    let mut secret = vec![0u8; tee_key.size() as usize];
    let len = tee_key.private_decrypt(&payload.encrypted_key, &mut secret, Padding::PKCS1_OAEP)?;
    secret.truncate(len);
    Ok(secret)
}

fn session_id_from_cookie(request: &Request) -> Result<u64> {
    let cookie = request
        .headers
        .get("cookie")
        .ok_or_else(|| anyhow!("missing Cookie header"))?;
    for part in cookie.split(';') {
        let trimmed = part.trim();
        if let Some(value) = trimmed.strip_prefix(&format!("{SESSION_COOKIE}=")) {
            return value.parse().context("parse session cookie");
        }
    }
    bail!("missing kbs-session-id cookie")
}

fn bearer_from_request(request: &Request) -> Result<String> {
    let auth = request
        .headers
        .get("authorization")
        .ok_or_else(|| anyhow!("missing Authorization header"))?;
    let token = auth
        .strip_prefix("Bearer ")
        .ok_or_else(|| anyhow!("Authorization is not Bearer"))?;
    Ok(token.to_string())
}

#[derive(Clone)]
struct Header {
    name: String,
    value: String,
}

impl Header {
    fn content_json() -> Self {
        Self::new("Content-Type", "application/json")
    }

    fn cookie(value: &str) -> Self {
        Self::new("Cookie", value)
    }

    fn set_cookie(value: &str) -> Self {
        Self::new("Set-Cookie", value)
    }

    fn bearer(value: &str) -> Self {
        Self::new("Authorization", &format!("Bearer {value}"))
    }

    fn new(name: &str, value: &str) -> Self {
        Self {
            name: name.to_string(),
            value: value.to_string(),
        }
    }
}

struct Request {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_request(stream: &mut TcpStream) -> Result<Request> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).context("read HTTP request")?;
        if n == 0 {
            bail!("connection closed before HTTP headers");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            header_end = pos;
            break;
        }
    }
    let header = std::str::from_utf8(&buf[..header_end]).context("HTTP header is not UTF-8")?;
    let mut lines = header.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| anyhow!("missing request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| anyhow!("missing method"))?
        .to_string();
    let path = parts
        .next()
        .ok_or_else(|| anyhow!("missing path"))?
        .to_string();
    let mut content_length = 0usize;
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            if key == "content-length" {
                content_length = value.parse().context("parse content length")?;
            }
            headers.insert(key, value);
        }
    }
    let body_start = header_end + 4;
    while buf.len() < body_start + content_length {
        let n = stream.read(&mut tmp).context("read HTTP body")?;
        if n == 0 {
            bail!("connection closed before full HTTP body");
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(Request {
        method,
        path,
        headers,
        body: buf[body_start..body_start + content_length].to_vec(),
    })
}

fn http_json<T, R>(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[Header],
    payload: Option<&T>,
) -> Result<HttpResponse<R>>
where
    T: Serialize + ?Sized,
    R: DeserializeOwned,
{
    let body = match payload {
        Some(value) => serde_json::to_vec(value)?,
        None => Vec::new(),
    };
    let mut stream = TcpStream::connect(addr).context("connect HTTP AuxTEE server")?;
    write!(
        stream,
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
        method,
        path,
        addr,
        body.len()
    )?;
    for header in headers {
        write!(stream, "{}: {}\r\n", header.name, header.value)?;
    }
    write!(stream, "\r\n")?;
    stream.write_all(&body)?;
    stream.flush()?;

    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    parse_response(&response)
}

fn write_json_response<T: Serialize>(
    stream: &mut TcpStream,
    status: u16,
    headers: &[Header],
    payload: &T,
) -> Result<()> {
    let body = serde_json::to_vec(payload)?;
    let reason = if status == 200 { "OK" } else { "ERROR" };
    write!(
        stream,
        "HTTP/1.1 {} {}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        status,
        reason,
        body.len()
    )?;
    for header in headers {
        write!(stream, "{}: {}\r\n", header.name, header.value)?;
    }
    write!(stream, "\r\n")?;
    stream.write_all(&body)?;
    stream.flush()?;
    Ok(())
}

fn parse_response<R: DeserializeOwned>(response: &[u8]) -> Result<HttpResponse<R>> {
    let header_end =
        find_header_end(response).ok_or_else(|| anyhow!("missing HTTP response header"))?;
    let header = std::str::from_utf8(&response[..header_end])?;
    let mut lines = header.lines();
    let status_line = lines.next().ok_or_else(|| anyhow!("missing status line"))?;
    if !status_line.contains(" 200 ") {
        bail!("HTTP request failed: {}", status_line);
    }
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        }
    }
    Ok(HttpResponse {
        headers,
        body: serde_json::from_slice(&response[header_end + 4..])?,
    })
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}
