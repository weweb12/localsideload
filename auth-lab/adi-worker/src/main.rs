// SPDX-License-Identifier: GPL-2.0-only
// Independently executed, local stdio-only worker. No sockets, host Apple
// state, credentials, downloads, filesystem state exports, or native DLL loading.
use adi_windows::{Binary, Runtime};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, BufRead, IsTerminal, Read, Write},
    path::Path,
    process::ExitCode,
};

const MAX_LINE: usize = 256 * 1024;
const MAX_FIELD: usize = 64 * 1024;
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Start { spim: String },
    Finish { ptm: String, tk: String, routing: u64 },
    Otp,
    Quit,
}

fn decode(s: &str) -> Result<Vec<u8>> {
    if s.len() > MAX_FIELD.div_ceil(3) * 4 {
        return Err("field_size");
    }
    let bytes = STANDARD.decode(s).map_err(|_| "field_encoding")?;
    if bytes.is_empty() || bytes.len() > MAX_FIELD {
        return Err("field_size");
    }
    Ok(bytes)
}

fn encode(bytes: &[u8]) -> Result<String> {
    if bytes.is_empty() || bytes.len() > MAX_FIELD {
        return Err("field_size");
    }
    Ok(STANDARD.encode(bytes))
}

fn read_command(reader: &mut impl BufRead) -> Result<Option<Command>> {
    let mut line = Vec::new();
    let n = (&mut *reader).take((MAX_LINE + 1) as u64)
        .read_until(b'\n', &mut line).map_err(|_| "read")?;
    if n == 0 { return Ok(None); }
    if n > MAX_LINE || line.last() != Some(&b'\n') { return Err("frame_size"); }
    serde_json::from_slice(&line).map(Some).map_err(|_| "frame_format")
}

fn send(out: &mut impl Write, value: Value) -> Result<()> {
    serde_json::to_writer(&mut *out, &value).map_err(|_| "write")?;
    out.write_all(b"\n").and_then(|_| out.flush()).map_err(|_| "write")
}

#[derive(PartialEq)]
enum Stage { Fresh, Started, Ready }

fn run(path: &Path, input: &mut impl BufRead, out: &mut impl Write) -> Result<()> {
    // Binary::open verifies the exact pinned Apple DLL digest before parsing.
    let binary = Binary::open(path).map_err(|_| "binary")?;
    let mut runtime = Runtime::new(&binary).map_err(|_| "vm_attach")?;
    if runtime.initialize().map_err(|_| "vm_initialize")? < 0 {
        return Err("vm_initialize");
    }
    if runtime.is_provisioned().map_err(|_| "vm_status")? {
        return Err("unexpected_state");
    }
    let mut stage = Stage::Fresh;
    let mut pending = None;
    send(out, json!({"ok": true, "stage": "fresh"}))?;
    let result = (|| {
        while let Some(cmd) = read_command(input)? {
            let response = match cmd {
                Command::Start { spim } if stage == Stage::Fresh => {
                    let (cpim, session) = runtime.start_provisioning(&decode(&spim)?)
                        .map_err(|_| "adi_start")?;
                    pending = Some(session);
                    stage = Stage::Started;
                    json!({"ok": true, "cpim": encode(&cpim)?})
                }
                Command::Finish { ptm, tk, routing } if stage == Stage::Started => {
                    if routing == 0 { return Err("routing"); }
                    let ptm = decode(&ptm)?;
                    let tk = decode(&tk)?;
                    let session = pending.ok_or("stage")?;
                    runtime.finish_provisioning(session, &ptm, &tk)
                        .map_err(|_| "adi_finish")?;
                    pending = None;
                    runtime.set_routing(routing).map_err(|_| "routing")?;
                    if !runtime.is_provisioned().map_err(|_| "vm_status")?
                        || runtime.routing().map_err(|_| "routing")? != routing {
                        return Err("not_provisioned");
                    }
                    stage = Stage::Ready;
                    json!({"ok": true, "stage": "ready"})
                }
                Command::Otp if stage == Stage::Ready => {
                    let (mid, otp) = runtime.request_otp().map_err(|_| "adi_otp")?;
                    let routing = runtime.routing().map_err(|_| "routing")?;
                    if routing == 0 { return Err("routing"); }
                    json!({"ok": true, "mid": encode(&mid)?, "otp": encode(&otp)?,
                           "routing": routing})
                }
                Command::Quit => return Ok(()),
                _ => return Err("stage"),
            };
            send(out, response)?;
        }
        Ok(())
    })();
    if let Some(handle) = pending {
        let _ = runtime.cancel_provisioning(handle);
    }
    result
}

fn main() -> ExitCode {
    // Avoid accidental display of machine authentication material in a console.
    if io::stdin().is_terminal() || io::stdout().is_terminal() {
        return ExitCode::FAILURE;
    }
    let mut args = std::env::args_os().skip(1);
    let Some(path) = args.next() else { return ExitCode::FAILURE; };
    if args.next().is_some() { return ExitCode::FAILURE; }
    let mut input = io::stdin().lock();
    let mut out = io::stdout().lock();
    match run(Path::new(&path), &mut input, &mut out) {
        Ok(()) => ExitCode::SUCCESS,
        Err(stage) => {
            let _ = send(&mut out, json!({"ok": false, "error": stage}));
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_frames() {
        assert!(matches!(read_command(&mut &b"{\"op\":\"quit\"}\n"[..]), Ok(Some(Command::Quit))));
        assert!(read_command(&mut &b"{\"op\":\"quit\"}"[..]).is_err());
        assert!(read_command(&mut &b"{\"op\":\"quit\",\"extra\":1}\n"[..]).is_err());
        assert!(read_command(&mut &vec![b'x'; MAX_LINE + 1][..]).is_err());
        assert!(matches!(read_command(&mut &b""[..]), Ok(None)));
    }
    #[test]
    fn binary_fields() {
        assert_eq!(decode("AQI=").unwrap(), vec![1, 2]);
        assert!(decode("").is_err());
        assert!(decode("???").is_err());
        assert!(decode(&"A".repeat(MAX_LINE)).is_err());
    }
}
