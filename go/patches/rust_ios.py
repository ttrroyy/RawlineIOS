"""Make a Rust transport client that Rawline runs as a child process into an iOS dynamic library whose C entry
point runs it in the Network Extension's own process.

usage: rust_ios.py csqtt <rust-client dir> <symbol> <framework name>   (after Rawline's prepare_csqtt*.py)
       rust_ios.py slipstream <slipstream-rust checkout>

CSQTT clients keep their I/O: the Go bridge (qwdtt csqtt_bridge.go, patched by patch_upstream_ios.py's csqtt
step) points file descriptors 0, 1 and 2 at its pipes for the run, sets CSQTT_EVENTS / CSQTT_CONFIG_FILE and
calls <symbol>(). What a process does once and a library must not:
- std::process::exit ends the extension: main() becomes rlios_main() -> i32 and every exit a return (or a panic
  caught at the entry point, inside helpers);
- clap's parse_from exits on a bad argument: try_parse_from returns 2;
- logging::shutdown stops the logger's writer thread for good (a LazyLock static): the next connection in the
  same process would print nothing, so the run only flushes it.
Each client is its own dylib (framework) because three copies of Rust std, ring and aws-lc in one image clash.
"""
import re
import sys
from pathlib import Path


def once(s: str, before: str, after: str, what: str) -> str:
    assert s.count(before) == 1, f"{what}: {before!r} changed upstream"
    return s.replace(before, after, 1)


def main_body(s: str) -> tuple[int, int]:
    start = s.index("\nfn main() {\n") + 1
    end = s.index("\n}\n", start) + 3
    return start, end


def csqtt(client: Path, symbol: str, framework: str):
    # Packets waiting for the direct route's own stack: 10000 of them are 15 MB of the extension's 50.
    relay = client / "direct_relay.rs"
    if relay.exists():
        relay.write_text(once(relay.read_text(encoding="utf-8"), "mpsc::channel::<Vec<u8>>(10000)",
                              "mpsc::channel::<Vec<u8>>(1024)", "csqtt direct relay"), encoding="utf-8", newline="\n")
    # 2.5.0 wakes the writer of the answers only while its queue is short. A server that sends first (what is left of
    # the connections of an earlier run) fills it before the app has asked anything, the writer waits for the app's
    # address and takes the wakes with it, and no answer ever leaves: connected, and nothing loads. After every
    # packet, as 2.5.3 and 2.6.0 do.
    dispatcher = client / "dispatcher.rs"
    text = dispatcher.read_text(encoding="utf-8")
    if "let wake = self.inbound.len()" in text:
        text = once(text, "        let wake = self.inbound.len() <= 2;\n", "", "csqtt downlink wake")
        text = once(text, "        if wake {\n            self.tun_wake.notify_one();\n        }\n",
                    "        self.tun_wake.notify_one();\n", "csqtt downlink wake")
        dispatcher.write_text(text, encoding="utf-8", newline="\n")
    # The pool of packets: sized for a hundred workers where the extension runs ten, and it kept up to 8 MB of
    # them after a burst. Now what the workers of this run can have in their queues, and 512 KB kept.
    packet = client / "packet.rs"
    text, count = re.subn(r"const PACKET_POOL_RETAINED_MAX: usize = \d+;", "const PACKET_POOL_RETAINED_MAX: usize = 256;",
                          packet.read_text(encoding="utf-8"))
    assert count == 1, "csqtt packet pool changed upstream"
    packet.write_text(text, encoding="utf-8", newline="\n")
    main = client / "main.rs"
    s = main.read_text(encoding="utf-8")
    if "packet_pool_size(MAX_WORKERS)" in s:
        s = once(s, "packet_pool_size(MAX_WORKERS)", "packet_pool_size(arguments.workers.clamp(1, MAX_WORKERS))", "csqtt packet pool")
    else:
        assert re.search(r"packet_pool_size\((configured_)?workers\)", s), "csqtt packet pool changed upstream"
    start, end = main_body(s)
    body = s[start:end]
    body = body.replace("fn main() {\n", "pub fn rlios_main() -> i32 {\n", 1)
    body = re.sub(r"std::process::exit\(([A-Za-z_0-9]+)\);", r"return \1;", body)
    assert "process::exit" not in body
    # csqttr 3.0 has no clap: Rawline's own rawline_config reads the run and returns its errors.
    if "match rawline_config(" not in body:
        body = once(body, "Arguments::parse_from(normalized_arguments())",
                    "match Arguments::try_parse_from(normalized_arguments()) {\n"
                    "        Ok(arguments) => arguments,\n"
                    "        Err(error) => {\n            eprintln!(\"{error}\");\n            return 2;\n        }\n    }",
                    "csqtt main")
    body = body.replace("logging::shutdown(", "logging::rlios_flush(")
    # main() of the 2.1.9 client ends without a value.
    if not re.search(r"return [A-Za-z_0-9]+;\n}\n$", body):
        body = body[:-2] + "    0\n}\n"
    s = s[:start] + body + s[end:]
    s = s.replace("logging::shutdown(", "logging::rlios_flush(")
    # The host process's argv is the extension's or the app's, never the client's: the arguments come from
    # CSQTT_RLIOS_ARGS (one per line) when it is set, e.g. --validate-vk-hashes for the app's hash check.
    assert s.count("std::env::args()") >= 1, "csqtt arguments source changed"
    s = s.replace("std::env::args()", "rlios_args()")
    s += """

fn rlios_args() -> std::vec::IntoIter<String> {
    let mut args: Vec<String> = vec!["csqtt-client".to_owned()];
    if let Ok(extra) = std::env::var("CSQTT_RLIOS_ARGS") {
        args.extend(extra.split('\\n').filter(|arg| !arg.is_empty()).map(str::to_owned));
    }
    args.into_iter()
}
"""
    # mobile_config (prepare_csqtt*.py) exits on a bad private file: a panic, caught at the entry point.
    s = re.sub(r'eprintln!\("([^"]+)"\); std::process::exit\(2\)', r'panic!("\1")', s)
    leftover = [line for line in s.splitlines() if "process::exit(" in line and not line.strip().startswith("//")]
    assert not leftover, leftover
    s += f'''

// RawlineIOS: the Network Extension calls this instead of running a process (go/patches/rust_ios.py).
#[unsafe(no_mangle)]
pub extern "C" fn {symbol}() -> i32 {{
    match std::panic::catch_unwind(rlios_main) {{
        Ok(code) => code,
        Err(_) => {{
            let _ = logging::rlios_flush(std::time::Duration::from_secs(1));
            70
        }}
    }}
}}
'''
    main.write_text(s, encoding="utf-8", newline="\n")

    logging = client / "logging.rs"
    text = logging.read_text(encoding="utf-8")
    # Logger::flush exists for the tests only; the library flushes where the program shut the logger down.
    text = once(text, "    #[cfg(test)]\n    fn flush(&self, timeout: Duration) -> bool {",
                "    fn flush(&self, timeout: Duration) -> bool {", "csqtt logging flush")
    text = once(text, "pub fn shutdown(timeout: Duration) -> bool {",
                "pub fn rlios_flush(timeout: Duration) -> bool {\n    LOGGER.flush(timeout)\n}\n\n"
                "pub fn shutdown(timeout: Duration) -> bool {", "csqtt logging")
    logging.write_text(text, encoding="utf-8", newline="\n")

    cargo = client / "Cargo.toml"
    text = cargo.read_text(encoding="utf-8")
    text = re.sub(r'\[\[bin\]\]\nname = "client"\npath = "main.rs"\n', "", text)
    assert "[[bin]]" not in text and "[lib]" not in text, "csqtt Cargo.toml targets changed"
    lib = framework.lower()
    text = text.replace("[dependencies]", f'[lib]\nname = "{lib}"\npath = "main.rs"\ncrate-type = ["cdylib"]\n\n[dependencies]', 1)
    cargo.write_text(text, encoding="utf-8", newline="\n")


def slipstream(root: Path):
    src = root / "crates" / "slipstream-client" / "src"

    def patch(path: Path, pairs):
        text = path.read_text(encoding="utf-8")
        for old, new in pairs:
            assert text.count(old) == 1, f"{path.name}: {old!r} changed upstream"
            text = text.replace(old, new, 1)
        path.write_text(text, encoding="utf-8", newline="\n")

    # As RawlineMobile's scripts/prepare_mobile_slipstream.py: the client listens on a Unix socket in the
    # extension's private directory, not on a loopback port other apps could reach.
    patch(src / "runtime" / "setup.rs", [
        ("use tokio::net::{TcpListener as TokioTcpListener, UdpSocket as TokioUdpSocket};",
         "use tokio::net::{UnixListener as TokioTcpListener, UdpSocket as TokioUdpSocket};"),
        ('    bind_first_resolved_with_ipv4_fallback(host, port, bind_tcp_listener_addr, "TCP listener").await\n',
         "    let _ = (port, bind_tcp_listener_addr);\n    let _ = std::fs::remove_file(host);\n"
         "    let listener = TokioTcpListener::bind(host)?;\n    Ok((listener, host.to_owned()))\n"),
    ])
    patch(src / "streams" / "acceptor.rs", [("use tokio::net::TcpListener as TokioTcpListener;",
                                             "use tokio::net::UnixListener as TokioTcpListener;")])
    patch(src / "streams" / "state.rs", [("use tokio::net::TcpStream as TokioTcpStream;",
                                          "use tokio::net::UnixStream as TokioTcpStream;")])
    patch(src / "streams" / "io_tasks.rs", [("tokio::net::tcp::OwnedReadHalf", "tokio::net::unix::OwnedReadHalf"),
                                            ("tokio::net::tcp::OwnedWriteHalf", "tokio::net::unix::OwnedWriteHalf")])
    patch(src / "streams" / "command_dispatch.rs", [("            let _ = stream.set_nodelay(true);\n", "")])

    # Memory of the extension (50 MB for everything). Upstream takes every byte the apps upload into picoquic's send
    # queue at once, whatever the tunnel carries, and lets the server send 2 MB for each download its app has
    # paused, then ends that download. Here the peers wait instead: an upload is read while its stream has
    # little unsent, and the server may send a stream only so much past what its app has taken. Both shares
    # shrink as streams multiply. The connection's own credit is given at once, so a paused stream stops no other.
    patch(src / "streams" / "command_dispatch.rs", [
        ("        slipstream_core::drain_stream_data!(state.streams, data_rx, pending, closed_streams);\n",
         """        let unsent_max = rlios_share(state.streams.len(), 64 * 1024, 512 * 1024);
        for (key, stream) in state.streams.iter_mut() {
            let Some(rx) = stream.data_rx.as_mut() else {
                continue;
            };
            let sent = unsafe { slipstream_stream_sent_offset(cnx, *key) };
            let mut unsent = stream.tx_bytes.saturating_sub(sent);
            while unsent < unsent_max {
                match rx.try_recv() {
                    Ok(data) => {
                        unsent += data.len() as u64;
                        pending.push((*key, data));
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        stream.data_rx = None;
                        closed_streams.push(*key);
                        break;
                    }
                }
            }
        }
"""),
        ("pub(crate) fn drain_commands(\n",
         """/// One stream's part of the 4 MB all of them may hold in one direction.
fn rlios_share(streams: usize, least: u64, most: u64) -> u64 {
    (4 * 1024 * 1024 / streams.max(1) as u64).clamp(least, most)
}

pub(crate) fn drain_commands(\n"""),
        ("            let mut remove_stream = false;\n            if let Some(stream) = state.streams.get_mut(&stream_id) {\n"
         "                if stream.flow.discarding {\n",
         "            let mut remove_stream = false;\n            let window = rlios_share(state.streams.len(), 64 * 1024, 1024 * 1024);\n"
         "            if let Some(stream) = state.streams.get_mut(&stream_id) {\n                if stream.flow.discarding {\n"),
        ("                stream.flow.queued_bytes = stream.flow.queued_bytes.saturating_sub(bytes);\n",
         "                stream.flow.queued_bytes = stream.flow.queued_bytes.saturating_sub(bytes);\n"
         "                let taken = stream.flow.rx_bytes.saturating_sub(stream.flow.queued_bytes as u64);\n"
         "                unsafe { slipstream_set_stream_limit(cnx, stream_id, taken + window, window / 4) };\n"),
        ("    picoquic_get_next_local_stream_id, picoquic_mark_active_stream, picoquic_stream_data_consumed,\n",
         "    picoquic_get_next_local_stream_id, picoquic_mark_active_stream, picoquic_stream_data_consumed,\n"
         "    slipstream_set_stream_limit, slipstream_stream_sent_offset,\n"),
    ])
    ffi = root / "crates" / "slipstream-ffi"
    patch(ffi / "src" / "picoquic.rs", [
        ("    pub fn slipstream_request_poll(cnx: *mut picoquic_cnx_t);\n",
         "    pub fn slipstream_request_poll(cnx: *mut picoquic_cnx_t);\n"
         "    pub fn slipstream_stream_sent_offset(cnx: *mut picoquic_cnx_t, stream_id: u64) -> u64;\n"
         "    pub fn slipstream_set_stream_limit(cnx: *mut picoquic_cnx_t, stream_id: u64, limit: u64, step: u64);\n")])
    poll = ffi / "cc" / "slipstream_poll.c"
    poll.write_text(poll.read_text(encoding="utf-8") + """
/* What of a stream has left for the network; everything when the stream is gone. */
uint64_t slipstream_stream_sent_offset(picoquic_cnx_t *cnx, uint64_t stream_id) {
    picoquic_stream_head_t *stream = cnx == NULL ? NULL : picoquic_find_stream(cnx, stream_id);
    return stream == NULL ? UINT64_MAX : stream->sent_offset;
}

/* Lets the peer send the stream up to limit; steps smaller than step wait. */
void slipstream_set_stream_limit(picoquic_cnx_t *cnx, uint64_t stream_id, uint64_t limit, uint64_t step) {
    picoquic_stream_head_t *stream = cnx == NULL ? NULL : picoquic_find_stream(cnx, stream_id);
    if (stream == NULL || stream->fin_received || stream->reset_received || limit < stream->maxdata_local + step) {
        return;
    }
    stream->app_limit = limit;
    cnx->max_stream_data_needed = 1;
}
""", encoding="utf-8", newline="\n")
    pico = root / "vendor" / "picoquic" / "picoquic"
    patch(pico / "picoquic_internal.h", [
        ("    uint64_t maxdata_local; /* flow control limit of how much the peer is authorized to send */\n",
         "    uint64_t maxdata_local; /* flow control limit of how much the peer is authorized to send */\n"
         "    uint64_t app_limit; /* RawlineIOS: what the application allows the peer to send, the only source of maxdata_local */\n")])
    patch(pico / "quicctx.c", [
        ("    tp->initial_max_stream_data_bidi_local = 0x200000;\n", "    tp->initial_max_stream_data_bidi_local = 0x20000;\n"),
        ("    if (!stream->fin_received && !stream->reset_received && 2 * stream->consumed_offset > stream->maxdata_local) {\n",
         "    if (!stream->fin_received && !stream->reset_received && stream->app_limit > stream->maxdata_local) {\n")])
    patch(pico / "frames.c", [
        ("                if (!stream->fin_received && !stream->reset_received && 2 * stream->consumed_offset > stream->maxdata_local) {\n",
         "                if (!stream->fin_received && !stream->reset_received && stream->app_limit > stream->maxdata_local) {\n"),
        ("            uint64_t new_window = picoquic_cc_increased_window(cnx, stream->maxdata_local);\n\n"
         "            if (!stream->reset_received && 2 * stream->consumed_offset > stream->maxdata_local) {\n",
         "            if (!stream->reset_received && stream->app_limit > stream->maxdata_local) {\n"),
        ("is_pure_ack, stream->maxdata_local + new_window)) == bytes0) {\n", "is_pure_ack, stream->app_limit)) == bytes0) {\n")])
    patch(root / "crates" / "slipstream-core" / "src" / "tcp.rs", [
        ("STREAM_READ_BUFFER_MIN_BYTES: usize = 4 * 1024 * 1024;", "STREAM_READ_BUFFER_MIN_BYTES: usize = 64 * 1024;"),
        ("STREAM_READ_BUFFER_MAX_BYTES: usize = 16 * 1024 * 1024;", "STREAM_READ_BUFFER_MAX_BYTES: usize = 64 * 1024;"),
    ])

    # picoquic and picotls through CMake for iOS (device or simulator by Cargo's TARGET); the vendored
    # OpenSSL lies outside the SDK's sysroot.
    patch(root / "scripts" / "build_picoquic.sh", [(
        'if [[ -n "${OPENSSL_ROOT_DIR:-}" ]]; then\n',
        'if [[ "${TARGET:-}" == *apple-ios* ]]; then\n'
        '  CMAKE_ARGS+=("-DCMAKE_SYSTEM_NAME=iOS" "-DCMAKE_OSX_ARCHITECTURES=arm64"\n'
        '    "-DCMAKE_OSX_DEPLOYMENT_TARGET=${IPHONEOS_DEPLOYMENT_TARGET:-17.0}" "-DPTLS_WITH_FUSION=OFF" "-DWITH_FUSION=OFF"\n'
        '    "-DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=BOTH" "-DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=BOTH"\n'
        '    "-DCMAKE_FIND_ROOT_PATH_MODE_PACKAGE=BOTH")\n'
        '  if [[ "${TARGET}" == *-sim ]]; then CMAKE_ARGS+=("-DCMAKE_OSX_SYSROOT=iphonesimulator")\n'
        '  else CMAKE_ARGS+=("-DCMAKE_OSX_SYSROOT=iphoneos"); fi\n'
        'fi\n\n'
        'if [[ -n "${OPENSSL_ROOT_DIR:-}" ]]; then\n')])

    # slipstream-core: exit_with_error / exit_with_message end the process; a panic carries the code instead.
    cli = root / "crates" / "slipstream-core" / "src" / "cli.rs"
    text = cli.read_text(encoding="utf-8")
    assert text.count("    std::process::exit(code);\n") == 2, "slipstream cli.rs changed"
    text = text.replace("    std::process::exit(code);\n", "    std::panic::panic_any(RliosExit(code));\n")
    text += "\n/// RawlineIOS: an exit code carried by a panic up to the library's entry point.\npub struct RliosExit(pub i32);\n"
    cli.write_text(text, encoding="utf-8", newline="\n")

    main = src / "main.rs"
    s = main.read_text(encoding="utf-8")
    start, end = main_body(s)
    body = s[start:end]
    body = body.replace("fn main() {\n", "pub fn rlios_main(argv: Vec<String>) -> i32 {\n", 1)
    body = once(body, "Args::command().get_matches()", "Args::command().try_get_matches_from(argv)\n"
                "        .unwrap_or_else(|err| exit_with_error(\"Arguments\", err, 2))", "slipstream main")
    body = once(body, "Args::from_arg_matches(&matches).unwrap_or_else(|err| err.exit())",
                "Args::from_arg_matches(&matches).unwrap_or_else(|err| exit_with_error(\"Arguments\", err, 2))",
                "slipstream main")
    body = once(body, "    match runtime.block_on(run_client(&config)) {\n        Ok(code) => std::process::exit(code),\n",
                "    let stop = rlios_stop_requested();\n"
                "    let run = runtime.block_on(async {\n"
                "        tokio::select! {\n"
                "            result = run_client(&config) => result,\n"
                "            _ = stop.notified() => Ok(0),\n"
                "        }\n"
                "    });\n"
                "    match run {\n        Ok(code) => code,\n", "slipstream main")
    assert "process::exit" not in body and "err.exit()" not in body, "slipstream main exits elsewhere"
    s = s[:start] + body + s[end:]
    assert "exit_with_error" in s[:start], "slipstream main no longer imports exit_with_error"
    s += r"""

// RawlineIOS: the Network Extension calls this with the arguments slipstream-client takes on the command
// line (the program name first); rlios_slipstream_stop() ends the run (go/patches/rust_ios.py).
static RLIOS_STOP: std::sync::Mutex<Option<std::sync::Arc<tokio::sync::Notify>>> = std::sync::Mutex::new(None);
// A stop counts only while a run is on: one that comes after its run ended must not leave a permit
// (Notify keeps one) that ends the next run at once.
static RLIOS_RUNNING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn rlios_stop_requested() -> std::sync::Arc<tokio::sync::Notify> {
    RLIOS_STOP.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(Default::default).clone()
}

#[unsafe(no_mangle)]
pub extern "C" fn rlios_slipstream_stop() {
    let stop = RLIOS_STOP.lock().unwrap_or_else(|e| e.into_inner());
    if RLIOS_RUNNING.load(std::sync::atomic::Ordering::SeqCst) {
        if let Some(notify) = stop.as_ref() {
            notify.notify_one();
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn rlios_slipstream_main(argc: i32, argv: *const *const std::ffi::c_char) -> i32 {
    let args: Vec<String> = (0..argc.max(0) as usize)
        .map(|i| unsafe { std::ffi::CStr::from_ptr(*argv.add(i)) }.to_string_lossy().into_owned())
        .collect();
    {
        let mut stop = RLIOS_STOP.lock().unwrap_or_else(|e| e.into_inner());
        *stop = Some(Default::default());
        RLIOS_RUNNING.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    let code = match std::panic::catch_unwind(move || rlios_main(args)) {
        Ok(code) => code,
        Err(payload) => payload.downcast_ref::<slipstream_core::cli::RliosExit>().map_or(70, |exit| exit.0),
    };
    // A stop that came for this run must not end the next one.
    {
        let mut stop = RLIOS_STOP.lock().unwrap_or_else(|e| e.into_inner());
        RLIOS_RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
        *stop = None;
    }
    code
}
"""
    main.write_text(s, encoding="utf-8", newline="\n")

    cargo = root / "crates" / "slipstream-client" / "Cargo.toml"
    text = cargo.read_text(encoding="utf-8")
    assert "[lib]" not in text
    text = text.replace("[dependencies]", '[lib]\nname = "rlslipstream"\npath = "src/main.rs"\ncrate-type = ["cdylib"]\n\n'
                        "[dependencies]", 1)
    cargo.write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    if sys.argv[1] == "csqtt":
        csqtt(Path(sys.argv[2]), sys.argv[3], sys.argv[4])
    elif sys.argv[1] == "slipstream":
        slipstream(Path(sys.argv[2]))
    else:
        sys.exit("usage: rust_ios.py csqtt|slipstream ...")
