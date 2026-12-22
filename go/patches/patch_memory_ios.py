"""Buffers sized for the extension: iOS ends a VPN process that passes 50 MB, and the transports the core links
take a computer's or a server's sizes. What a transport holds for one connection is what it lets the server send
ahead of the app that reads it, and a phone keeps dozens of connections nobody reads (paused videos, apps in the
background): XHTTP's HTTP/2 with 4 MB for each of 40 of them, and 512 KB more for its upload, held 200 MB, QUIC up to 20 MB a connection, OpenFlux
4-64 MB, the netstacks of the TURN transports 1-8 MB, SSH 2 MB (go/memcheck measures it).

Two limits go together. The window of one stream is what a paused download can hold; the window of the connection
is shared, so it must be many times a stream's, or a few paused downloads stop every other one (Hysteria2, TUIC and
HTTP/3 at 6-8 MB of 15-20 MB stopped after three).

usage: patch_memory_ios.py <RawlineCore dir>   (last step of prepare_core_ios.sh: it needs the final versions)
"""
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

KB, MB = 1 << 10, 1 << 20

STREAM = 128 * KB       # what a download starts with, and all that one nobody reads can hold
STREAM_FAST = 768 * KB  # what it grows to while its reader keeps up: 60 Mbit/s at 100 ms
FAST_TOTAL = 4 * MB     # how much of that growth there is at once, for each library
CONNECTION = 12 * MB    # every download of one connection: 90 paused ones do not stop it
SCRATCH = 32 * KB       # HTTP/2: the buffer of a running upload, 512 KB by default
UPLOAD_POST = 256 * KB  # XHTTP packet-up: one POST, and what waits for the next one

# A netstack inside the process (gVisor): it offers the server half of what is free.
STACK_DEFAULT, STACK_RECEIVE, STACK_SEND = 256 * KB, 1 * MB, 512 * KB


def replace(path: Path, before: str, after: str, count: int = 1):
    text = path.read_text(encoding="utf-8")
    if text.count(before) != count:
        raise ValueError(f"Pinned source changed; review {path}: {before!r} x{text.count(before)}")
    path.write_text(text.replace(before, after), encoding="utf-8", newline="\n")


def run(core: Path, *args: str) -> str:
    return subprocess.run(["go", *args], cwd=core, check=True, capture_output=True, text=True).stdout.strip()


def own_copy(core: Path, module: str) -> Path:
    """The module as a directory of ours, as reality_overlay.py keeps the ones it patches."""
    source = Path(run(core, "list", "-m", "-f", "{{.Dir}}", module))
    root = core / ".rawline"
    if root.resolve() in source.resolve().parents:
        return source
    name = module.replace("/", "-")
    target = root / name
    if target.exists():
        shutil.rmtree(target)
    shutil.copytree(source, target, ignore=shutil.ignore_patterns("testdata", "*_test.go", "docs", "example"))
    for path in [target, *target.rglob("*")]:
        path.chmod(path.stat().st_mode | stat.S_IWUSR)
    run(core, "mod", "edit", f"-replace={module}=./.rawline/{name}")
    return target


GROWTH = """package %(package)s

import (
	"runtime"
	"sync/atomic"
	"time"
)

// RawlineIOS (patch_memory_ios.py). A stream starts with a small window, which is all that a download nobody reads
// can hold. One whose reader keeps up gets a larger one, out of a budget the whole process shares.
const (
	growthBase   = %(base)d
	growthMost   = %(most)d // over the base
	growthBudget = %(budget)d
	growthPace   = time.Second // a window read faster than this is worth a larger one
)

var growthUsed atomic.Int64

// growthToken is a part of the budget: it returns when the stream that holds it is gone.
type growthToken struct {
	size int
	next *growthToken
}

func takeGrowth(size int, held *growthToken) (*growthToken, bool) {
	if growthUsed.Add(int64(size)) > growthBudget {
		growthUsed.Add(-int64(size))
		return held, false
	}
	token := &growthToken{size: size, next: held}
	runtime.AddCleanup(token, func(size int) { growthUsed.Add(-int64(size)) }, size)
	return token, true
}
"""

# For the HTTP/2 clients, whose windows never grow by themselves (quic-go has its own rule).
GROWTH_PACE = """
type streamGrowth struct {
	extra, consumed int
	since           time.Time
	held            *growthToken
}

// read notes n bytes the reader took (drained: it left none) and returns how much to add to the window.
func (g *streamGrowth) read(n int, drained bool) int {
	if g.extra >= growthMost {
		return 0
	}
	if g.since.IsZero() {
		g.since = time.Now()
	}
	g.consumed += n
	window := growthBase + g.extra
	if g.consumed < window {
		return 0
	}
	fast := drained && time.Since(g.since) < growthPace
	g.consumed, g.since = 0, time.Now()
	if !fast {
		return 0
	}
	more := min(window, growthMost-g.extra)
	held, ok := takeGrowth(more, g.held)
	if !ok {
		return 0
	}
	g.held = held
	g.extra += more
	return more
}
"""


def growth(package: Path, name: str, paced: bool = True):
    text = GROWTH % {"package": name, "base": STREAM, "most": STREAM_FAST - STREAM, "budget": FAST_TOTAL}
    if paced:
        text += GROWTH_PACE
    else:
        text = re.sub(r"\tgrowth(Base|Most|Pace) .*\n", "", text).replace("\t\"time\"\n", "")
    (package / "growth.go").write_text(text, encoding="utf-8", newline="\n")


def http2(core: Path):
    """Every HTTP/2 client: XHTTP, sing-box's HTTP and gRPC transports, MASQUE, TrustTunnel, DNS over HTTPS.

    On Go 1.27 x/net only wraps net/http's client, whose upload buffer (512 KB for each XHTTP stream) and windows
    are the standard library's constants. x/net keeps its own client behind the http2legacy tag: ours is that one."""
    package = own_copy(core, "golang.org/x/net") / "http2"
    flipped = 0
    for path in package.glob("*.go"):
        text = path.read_text(encoding="utf-8")
        if "&& !http2legacy" in text.split("package ", 1)[0]:
            path.write_text(text.replace("&& !http2legacy", "&& http2wrapped", 1), encoding="utf-8", newline="\n")
            flipped += 1
    if flipped != 11:
        raise ValueError(f"Pinned source changed; review {package}: {flipped} files choose the HTTP/2 implementation")
    transport = package / "transport.go"
    replace(transport, "transportDefaultConnFlow = 1 << 30", f"transportDefaultConnFlow = {CONNECTION}")
    replace(transport, "transportDefaultStreamFlow = 4 << 20", f"transportDefaultStreamFlow = {STREAM}")
    replace(transport, "\tconst max = 512 << 10\n", f"\tconst max = {SCRATCH}\n")
    replace(transport, "type clientStream struct {\n\tcc *ClientConn\n",
            "type clientStream struct {\n\tcc *ClientConn\n\n\tgrowth streamGrowth // RawlineIOS (growth.go), guarded by cc.mu\n")
    replace(transport, "\t\tstreamAdd = cs.inflow.add(n)\n", "\t\tstreamAdd = cs.inflow.add(n + cs.growth.read(n, cs.bufPipe.Len() == 0))\n")
    growth(package, "http2")
    client = core / ".rawline/sing-box/common/httpclient/http2_config.go"
    replace(client, "int(options.StreamReceiveWindow.Value())", f"window(options.StreamReceiveWindow.Value(), {STREAM_FAST})")
    replace(client, "int(options.ConnectionReceiveWindow.Value())", f"window(options.ConnectionReceiveWindow.Value(), {CONNECTION})")
    client.write_text(client.read_text(encoding="utf-8") + """
// window is the configured one, at most what a VPN extension can hold (0: that much).
func window(configured uint64, most int) int {
	if configured == 0 || configured > uint64(most) {
		return most
	}
	return int(configured)
}
""", encoding="utf-8", newline="\n")

    # sing-box's own one: VLESS, VMess and Trojan over gRPC and HTTP, the HTTP proxy.
    own = core / ".rawline/sing-box/transport/http2client"
    replace(own / "client_conn.go", "defaultStreamWindow     = 4 << 20", f"defaultStreamWindow     = {STREAM}")
    replace(own / "client_conn.go", "defaultConnectionWindow = 16 << 20", f"defaultConnectionWindow = {CONNECTION}")
    replace(own / "client.go", "min(config.StreamReceiveWindow, math.MaxInt32)", "min(config.StreamReceiveWindow, defaultStreamWindow)")
    replace(own / "client.go", "min(config.ConnectionReceiveWindow, math.MaxInt32)", "min(config.ConnectionReceiveWindow, defaultConnectionWindow)")
    replace(own / "client.go", '\t"math"\n', "")
    replace(own / "conn.go", "\treceiveWindow receiveWindow\n", "\treceiveWindow receiveWindow\n\tgrowth        streamGrowth // RawlineIOS (growth.go)\n")
    replace(own / "read.go", "cc.updateWindow(s.id, s.receiveWindow.refund(size))",
            "cc.updateWindow(s.id, s.receiveWindow.refund(size+s.growth.read(size, len(s.queue) == 0)))")
    growth(own, "http2client")


def copying(core: Path):
    """sing's copy loop moves on to eight 64 KB buffers for each direction after the first 500 KB: 16 KB ones do."""
    replace(core / ".rawline/sing/common/bufio/copy.go", "DefaultIncreaseBufferAfter = 512 * 1000", "DefaultIncreaseBufferAfter = 0")


def quic(core: Path):
    """Hysteria, Hysteria2, TUIC, Juicity, HTTP/3 (XHTTP, MASQUE, DNS): every client asks quic-go for its windows."""
    for module in ("github.com/sagernet/quic-go", "github.com/apernet/quic-go", "github.com/quic-go/quic-go"):
        package = own_copy(core, module)
        # The connection's window is whole from the start: quic-go grows it only while the application reads, so
        # three paused downloads that fill the first 768 KB would stop the connection for good.
        replace(package / "config.go",
                "\treturn &Config{\n\t\tGetConfigForClient:",
                "\t// RawlineIOS: the 50 MB of a VPN extension (patch_memory_ios.py).\n"
                f"\tmaxStreamReceiveWindow = min(maxStreamReceiveWindow, {STREAM_FAST})\n"
                f"\tinitialStreamReceiveWindow = min(initialStreamReceiveWindow, {STREAM})\n"
                f"\tmaxConnectionReceiveWindow = {CONNECTION}\n"
                "\tinitialConnectionReceiveWindow = maxConnectionReceiveWindow\n"
                "\treturn &Config{\n\t\tGetConfigForClient:")
        if module == "github.com/sagernet/quic-go":
            # Hysteria2's imitation of Chrome announces Chrome's 6 MB for a stream after the limits above, and three
            # paused downloads then stopped the whole tunnel. The connection's 15 MB stays what Chrome announces.
            replace(package / "chrome_parrot.go", "chromeInitialMaxStreamData  = 6291456", f"chromeInitialMaxStreamData  = {STREAM}")
        base = package / "flow_controller_base.go"
        text = base.read_text(encoding="utf-8")
        text, grown = re.subn(r"(\t\tnewSize := min\(2\*c\.receiveWindowSize, c\.maxReceiveWindowSize\)\n\t\tif newSize > c\.receiveWindowSize) &&",
                              r"\1 && c.takeGrowth(newSize-c.receiveWindowSize) &&", text)
        text, field = re.subn(r"(type (?:receive|base)FlowController struct \{\n)", r"\1\tgrown *growthToken // RawlineIOS (growth.go)\n\n", text)
        if (grown, field) != (1, 1):
            raise ValueError(f"Pinned source changed; review {base}: {grown} {field}")
        text += """
func (c *%s) takeGrowth(size protocol.ByteCount) (ok bool) {
	c.grown, ok = takeGrowth(int(size), c.grown)
	return ok
}
""" % re.search(r"type ((?:receive|base)FlowController) struct", text)[1]
        base.write_text(text, encoding="utf-8", newline="\n")
        growth(package, "quic", paced=False)


def xray(core: Path):
    transport = core / ".rawline/xray-core/transport/internet"
    # gRPC grows its windows to 16 MB by itself unless they are set.
    replace(transport / "grpc/dial.go",
            "\tif grpcSettings.InitialWindowsSize > 0 {\n"
            "\t\tdialOptions = append(dialOptions, grpc.WithInitialWindowSize(grpcSettings.InitialWindowsSize))\n"
            "\t}\n",
            f"\twindow := int32({STREAM})\n"
            "\tif grpcSettings.InitialWindowsSize > 0 {\n"
            "\t\twindow = min(window, grpcSettings.InitialWindowsSize)\n"
            "\t}\n"
            f"\tdialOptions = append(dialOptions, grpc.WithInitialWindowSize(window), grpc.WithInitialConnWindowSize({CONNECTION}))\n")
    # packet-up holds a whole POST for each upload and as much again for the next one. The server's
    # scMaxEachPostBytes is an upper limit: smaller posts are always taken.
    config = transport / "splithttp/config.go"
    replace(config,
            "\t\treturn &RangeConfig{\n\t\t\tFrom: 1000000,\n\t\t\tTo:   1000000,\n\t\t}\n\t}\n\n\treturn c.ScMaxEachPostBytes\n",
            f"\t\treturn &RangeConfig{{\n\t\t\tFrom: {UPLOAD_POST},\n\t\t\tTo:   {UPLOAD_POST},\n\t\t}}\n\t}}\n\n"
            "\treturn &RangeConfig{\n"
            f"\t\tFrom: min(c.ScMaxEachPostBytes.From, {UPLOAD_POST}),\n"
            f"\t\tTo:   min(c.ScMaxEachPostBytes.To, {UPLOAD_POST}),\n\t}}\n")
    # mKCP: 512 KB of packets either way for each connection.
    kcp = transport / "kcp/config.go"
    packets = 2 * STREAM // 1350
    replace(kcp, "\treturn c.MaxSendingWindow / c.Mtu\n", f"\treturn min(c.MaxSendingWindow/c.Mtu, {packets})\n")
    replace(kcp, "\tsize := c.DownlinkCapacity * 1024 * 1024 / c.Mtu / (1000 / c.Tti)\n",
            f"\tsize := min(c.DownlinkCapacity*1024*1024/c.Mtu/(1000/c.Tti), {packets})\n")


def netstacks(core: Path):
    """gVisor in the process: qWDTT, CSQTT, MRTT, WDTT Plus, FreeTurn, OpenFlux, WireGuard through Xray, OpenVPN's helper."""
    tcp = own_copy(core, "gvisor.dev/gvisor") / "pkg/tcpip/transport/tcp/protocol.go"
    replace(tcp, "DefaultSendBufferSize = 1 << 20", f"DefaultSendBufferSize = {STACK_DEFAULT}")
    replace(tcp, "DefaultReceiveBufferSize = 1 << 20", f"DefaultReceiveBufferSize = {STACK_DEFAULT}")
    replace(tcp, "MaxBufferSize = 4 << 20", f"MaxBufferSize = {STACK_RECEIVE}")
    carriers = core / "carriers"
    for name in ("qwdtt", "mrtt", "wdttplus"):
        tuning = carriers / name / "netstack_tuning.go"
        replace(tuning, "receive := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 8 << 20}",
                f"receive := tcpip.TCPReceiveBufferSizeRangeOption{{Min: 4 << 10, Default: {STACK_DEFAULT}, Max: {STACK_RECEIVE}}}")
        replace(tuning, "send := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 8 << 20}",
                f"send := tcpip.TCPSendBufferSizeRangeOption{{Min: 4 << 10, Default: {STACK_DEFAULT}, Max: {STACK_SEND}}}")
    for name in ("openflux", "openfluxkey"):
        tunnel = carriers / name / "tunnel"
        replace(tunnel / "tunnel.go", "TCPBufMin     = 4 * 1024 * 1024", f"TCPBufMin     = {64 * KB}")
        replace(tunnel / "tunnel.go", "TCPBufDefault = 16 * 1024 * 1024", f"TCPBufDefault = {STACK_DEFAULT}")
        replace(tunnel / "tunnel.go", "TCPBufMax     = 64 * 1024 * 1024", f"TCPBufMax     = {STACK_RECEIVE}")
        replace(tunnel / "streamnet.go", "Default: 256 << 10, Max: 4 << 20", f"Default: 256 << 10, Max: {STACK_RECEIVE}", 2)
    # A carrier's own window hint, which may only grow while it runs: bounded where it is read.
    replace(carriers / "openflux/tunnel/tunnel.go", "\t\treturn w.InflightBytes()\n", f"\t\treturn min(w.InflightBytes(), {STACK_SEND})\n")
    node = carriers / "openfluxkey/nodetunnel/tunnel.go"
    replace(node, "Default: 262144, Max: 8 * 1024 * 1024", f"Default: 262144, Max: {STACK_RECEIVE}", 2)
    replace(node, "\tif bytes < 32768 {\n\t\tbytes = 32768\n\t}\n", f"\tbytes = max(min(bytes, {STACK_RECEIVE}), 32768)\n")


def others(core: Path):
    # SSH: 2 MB for each channel.
    replace(own_copy(core, "golang.org/x/crypto") / "ssh/channel.go",
            "channelWindowSize = 64 * channelMaxPacket", f"channelWindowSize = {STREAM // (32 * KB)} * channelMaxPacket")
    # Mieru: 4096 segments of up to 32 KB for each session. Over TCP a full queue stops the connection it came
    # by, which is this session's own one (groups.go turns multiplexing off).
    session = own_copy(core, "github.com/enfein/mieru/v3") / "pkg/protocol/session.go"
    replace(session, "\tsegmentTreeCapacity = 4096\n", "\tsegmentTreeCapacity = 512\n")
    replace(session, "\tsegmentSendQueueTreeCapacity = 1024\n", "\tsegmentSendQueueTreeCapacity = 256\n")
    replace(session, "\tsegmentChanCapacity = 256\n", "\tsegmentChanCapacity = 32\n")
    replace(session, "\t\tif s.recvQueue.Remaining() > 0 {\n\t\t\treturn true\n\t\t}\n",
            "\t\tif s.transportProtocol == common.StreamTransport {\n"
            "\t\t\t// 1 MB of the largest segments.\n"
            "\t\t\tif s.recvQueue.Len() < 32 {\n\t\t\t\treturn true\n\t\t\t}\n"
            "\t\t} else if s.recvQueue.Remaining() > 0 {\n\t\t\treturn true\n\t\t}\n")
    # It polls: 10000 times a second for each paused download is battery spent on nothing.
    replace(session, "\t\t\treturn false\n\t\tcase <-time.After(backPressureDelay):\n\t\t}\n\t}\n}\n\nfunc (s *Session) moveRecvBufToRecvQueue",
            "\t\t\treturn false\n\t\tcase <-time.After(5 * time.Millisecond):\n\t\t}\n\t}\n}\n\nfunc (s *Session) moveRecvBufToRecvQueue")
    carriers = core / "carriers"
    # dnstun: 1 MB for a stream of 4 MB for all of them, so four paused streams stopped the tunnel.
    replace(carriers / "dnstun/client/client.go", "smuxConfig.MaxStreamBuffer = 1 * 1024 * 1024", f"smuxConfig.MaxStreamBuffer = {128 * KB}", 2)
    # CottenDNS: two queues of 32768 slots, about 6 MB before the first packet.
    config = carriers / "cottendns/internal/config/client.go"
    text = config.read_text(encoding="utf-8")
    text, changed = re.subn(r"(ChannelSize:\s+|ChannelSize, 1, )32768", r"\g<1>2048", text)
    text, clamped = re.subn(r"(ChannelSize = clampInt\(.*, 64, )262144\)", r"\g<1>4096)", text)
    if (changed, clamped) != (4, 2):
        raise ValueError(f"Pinned source changed; review {config}: {changed} {clamped}")
    config.write_text(text, encoding="utf-8", newline="\n")
    # olcRTC has a profile for a packet tunnel extension; its command line client never turns it on.
    entry = carriers / "olcrtc/cmd/rawline-olcrtc/rlios_entry.go"
    replace(entry, "\trunMu.Lock()\n\tdefer runMu.Unlock()\n",
            "\trunMu.Lock()\n\tdefer runMu.Unlock()\n\tphone.UseConstrainedBuffers()\n")
    replace(entry, "\t\"sync\"\n)\n", "\t\"sync\"\n\n\tphone \"RawlineCore/carriers/olcrtc/pkg/olcrtc/client\"\n)\n")


if __name__ == "__main__":
    root = Path(sys.argv[1]).resolve()
    for step in (http2, copying, quic, xray, netstacks, others):
        step(root)
