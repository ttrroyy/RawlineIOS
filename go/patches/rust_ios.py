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
    main = client / "main.rs"
    s = main.read_text(encoding="utf-8")
    start, end = main_body(s)
    body = s[start:end]
    body = body.replace("fn main() {\n", "pub fn rlios_main() -> i32 {\n", 1)
    body = re.sub(r"std::process::exit\(([A-Za-z_0-9]+)\);", r"return \1;", body)
    assert "process::exit" not in body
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

    # Memory of the extension (50 MB for everything). A stream may hold 2 MB its reader has not taken and is
    # stopped past that; 25 paused downloads would be the whole limit. While all streams hold over 8 MB
    # together, one of them may hold 256 KB. An upload reads 256 KB ahead of the tunnel, not 4 MB.
    patch(src / "streams" / "callback.rs", [
        ("    {\n        let Some(stream) = state.streams.get_mut(&stream_id) else {\n            warn!(\n"
         "                \"stream {}: data for unknown stream",
         "    let held: usize = state.streams.values().map(|s| s.flow.queued_bytes).sum();\n"
         "    let mut receive = StreamReceiveConfig::new(multi_stream, reserve_bytes);\n"
         "    if held > 8 * 1024 * 1024 {\n        receive.max_queue = receive.max_queue.min(256 * 1024);\n    }\n\n"
         "    {\n        let Some(stream) = state.streams.get_mut(&stream_id) else {\n            warn!(\n"
         "                \"stream {}: data for unknown stream"),
        ("            StreamReceiveConfig::new(multi_stream, reserve_bytes),\n", "            receive,\n"),
    ])
    patch(root / "crates" / "slipstream-core" / "src" / "tcp.rs", [
        ("STREAM_READ_BUFFER_MIN_BYTES: usize = 4 * 1024 * 1024;", "STREAM_READ_BUFFER_MIN_BYTES: usize = 256 * 1024;"),
        ("STREAM_READ_BUFFER_MAX_BYTES: usize = 16 * 1024 * 1024;", "STREAM_READ_BUFFER_MAX_BYTES: usize = 256 * 1024;"),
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
