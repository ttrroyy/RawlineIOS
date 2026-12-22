package rlios

import (
	"fmt"
	"math"
	"path"
	"runtime"
	"sort"
	"strings"
	"time"
)

// memoryJournal decides which moments of the extension's memory are worth a line of the log, and says what holds
// it. jetsam kills the extension without a word: the last of these lines is all that tells why.
type memoryJournal struct {
	log     func(level int32, message string)
	now     func() time.Time
	started bool
	level   int    // of memoryLevels, 0 below the first
	logged  uint64 // the footprint of the last line
	at      time.Time
	peak    uint64
	holders time.Time // when they were last listed
}

const (
	journalLimit   = 50 << 20
	journalStep    = 4 << 20          // a change worth a line
	journalGap     = 10 * time.Second // between two lines about the same level
	journalRegular = 10 * time.Minute // a line even when nothing changes
	journalHolders = 30 * time.Second // between two lists of what holds the memory
)

// memoryLevels: the relief's two, and the one at which sing-box closes every connection (its oom-killer).
var memoryLevels = []uint64{34 << 20, 42 << 20, 45 << 20}

func newMemoryJournal(log func(int32, string)) *memoryJournal {
	return &memoryJournal{log: log, now: time.Now}
}

// observe is called every couple of seconds with the memory iOS counts against the extension.
func (j *memoryJournal) observe(footprint uint64) {
	if footprint == 0 {
		return
	}
	j.peak = max(j.peak, footprint)
	level := 0
	for i, from := range memoryLevels {
		if footprint >= from {
			level = i + 1
		}
	}
	// Two megabytes below a level before it counts as left: no line for each step back and forth.
	if level < j.level && footprint+2<<20 > memoryLevels[j.level-1] {
		level = j.level
	}
	now := j.now()
	quiet := now.Sub(j.at)
	what := ""
	switch {
	case !j.started:
		what = "на старте"
	case level > j.level:
		what = "много"
	case level < j.level && quiet >= journalGap:
		what = "снизилась"
	case footprint >= j.logged+journalStep && quiet >= journalGap:
		what = "растёт"
	case quiet >= journalRegular:
		what = "сейчас"
	default:
		return
	}
	severity := int32(4)
	if level > 0 && level >= j.level {
		severity = 3
	}
	j.started, j.level, j.logged, j.at = true, level, footprint, now
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	j.log(severity, fmt.Sprintf("память: %s МБ из %d, %s (пик %s; куча Go %s, стеки %s, свободно в куче %s, горутин %d)",
		megabytes(footprint), journalLimit>>20, what, megabytes(j.peak), megabytes(stats.HeapAlloc),
		megabytes(stats.StackInuse), megabytes(stats.HeapIdle-stats.HeapReleased), runtime.NumGoroutine()))
	if level > 0 && now.Sub(j.holders) >= journalHolders {
		j.holders = now
		if holders := memoryHolders(6); holders != "" {
			j.log(severity, "память, что её держит: "+holders)
		}
	}
}

// closing is the last line of a session that ended by itself.
func (j *memoryJournal) closing(footprint uint64) {
	j.log(4, fmt.Sprintf("память: %s МБ при остановке, пик за сеанс %s МБ", megabytes(footprint), megabytes(j.peak)))
}

func megabytes(n uint64) string { return fmt.Sprintf("%.1f", float64(n)/(1<<20)) }

// memoryHolders lists the code that allocated most of what is in use now, from the runtime's own sampled heap
// profile (one allocation in 512 KB, always on): "splithttp.dial 12.1 МБ, bufio.copy 4.0 МБ".
func memoryHolders(most int) string {
	records := make([]runtime.MemProfileRecord, 512)
	n, ok := runtime.MemProfile(records, false)
	if !ok {
		records = make([]runtime.MemProfileRecord, n+128)
		if n, ok = runtime.MemProfile(records, false); !ok {
			return ""
		}
	}
	held := map[string]int64{}
	for i := range records[:n] {
		record := &records[i]
		size := record.InUseBytes()
		if objects := record.InUseObjects(); objects > 0 {
			// What pprof does: a sampled allocation stands for the ones like it that were not sampled.
			average := float64(size) / float64(objects)
			size = int64(float64(size) / (1 - math.Exp(-average/float64(runtime.MemProfileRate))))
		}
		if size > 0 {
			held[holderName(record.Stack())] += size
		}
	}
	names := make([]string, 0, len(held))
	for name := range held {
		names = append(names, name)
	}
	sort.Slice(names, func(a, b int) bool {
		if held[names[a]] != held[names[b]] {
			return held[names[a]] > held[names[b]]
		}
		return names[a] < names[b]
	})
	var out []string
	for _, name := range names[:min(most, len(names))] {
		if held[name] < 512<<10 {
			break
		}
		out = append(out, name+" "+megabytes(uint64(held[name]))+" МБ")
	}
	return strings.Join(out, ", ")
}

// holderName is where an allocation came from: the allocating function without its path, and the first one of
// another package that led to it (a buffer pool alone says nothing).
func holderName(stack []uintptr) string {
	frames := runtime.CallersFrames(stack)
	first, firstPackage := "", ""
	for {
		frame, more := frames.Next()
		name := frame.Function
		dir, base := path.Split(name)
		pkg, _, _ := strings.Cut(base, ".")
		plumbing := name == "" || dir == "" && (pkg == "runtime" || pkg == "sync" || pkg == "bytes" || pkg == "slices" || pkg == "io")
		switch {
		case plumbing:
		case first == "":
			first, firstPackage = base, dir+pkg
		case dir+pkg != firstPackage && !strings.HasSuffix(dir+pkg, "/buf") && !strings.HasSuffix(dir+pkg, "/bytespool"):
			return first + " ← " + base
		}
		if !more {
			break
		}
	}
	if first == "" {
		return "runtime"
	}
	return first
}
