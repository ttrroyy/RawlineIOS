//go:build rlios_core && darwin

package rlios

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"RawlineCore/carriers/qwdtt"
)

var hashCheck struct {
	sync.Mutex
	stop func()
	id   int
}

// registerHashStop makes stop what StopHashCheck calls; the result takes it back when the check is over.
func registerHashStop(stop func()) func() {
	hashCheck.Lock()
	defer hashCheck.Unlock()
	hashCheck.id++
	id := hashCheck.id
	hashCheck.stop = stop
	return func() {
		hashCheck.Lock()
		defer hashCheck.Unlock()
		if hashCheck.id == id {
			hashCheck.stop = nil
		}
	}
}

// CheckHashes checks comma-separated VK hashes with qWDTT's -check-hashes in the app process (90 s at most
// per hash); StopHashCheck ends it.
func CheckHashes(hashesCSV string, cb HashCheckCallback) {
	hashes := strings.Split(hashesCSV, ",")
	if err := validHashes(hashes); err != nil {
		cb.OnDone(err.Error())
		return
	}
	cfg, _ := json.Marshal(map[string]any{"hashes": hashes, "captcha_mode": "auto", "vk_anon_path": "vkcalls"})
	f, err := os.CreateTemp("", "hashcheck-*.json")
	if err != nil {
		cb.OnDone(err.Error())
		return
	}
	_, _ = f.Write(cfg)
	_ = f.Close()
	stdinR, stdinW := io.Pipe()
	outR, outW := io.Pipe()
	over := registerHashStop(func() { stopHashProgram(stdinW) })
	go func() {
		defer over()
		defer os.Remove(f.Name())
		done := make(chan error, 1)
		go func() {
			done <- qwdtt.Run([]string{"-hash-check-config", f.Name()}, stdinR, outW)
			_ = outW.Close()
		}()
		reader := bufio.NewReaderSize(outR, 64<<10)
		for {
			line, err := reader.ReadString('\n')
			if i, status, message, finished, ok := hashCheckLine(line, hashes); ok {
				cb.OnResult(int32(i), status, message, finished)
			}
			if err != nil {
				break
			}
		}
		runErr := <-done
		_ = stdinW.Close()
		if runErr != nil {
			cb.OnDone("проверка прервана")
			return
		}
		cb.OnDone("")
	}()
}

// StopHashCheck ends a running check.
func StopHashCheck() {
	hashCheck.Lock()
	stop := hashCheck.stop
	hashCheck.Unlock()
	if stop != nil {
		stop()
	}
}

func stopHashProgram(stop *io.PipeWriter) {
	// An io.Pipe write waits for a reader: a check that no longer reads its input must not hold the stop.
	go func() {
		wrote := make(chan struct{})
		go func() {
			_, _ = io.WriteString(stop, "STOP\n")
			close(wrote)
		}()
		select {
		case <-wrote:
		case <-time.After(2 * time.Second):
		}
		_ = stop.Close()
	}()
}

// CheckProfileHashes checks the VK hashes of a qWDTT, WDTT Plus or CSQTT profile (CSQTT with its own client).
func CheckProfileHashes(profileJSON string, cb HashCheckCallback) {
	client := csqttClient(profileJSON)
	if client == "" {
		CheckHashes(ProfileHashes(profileJSON), cb)
		return
	}
	hashes := strings.Split(ProfileHashes(profileJSON), ",")
	for _, h := range hashes {
		if !csqttHashRe.MatchString(h) {
			cb.OnDone("некорректный хеш VK")
			return
		}
	}
	outR, outW := io.Pipe()
	stopped := make(chan struct{})
	var once sync.Once
	// The client's check has no stop of its own and takes up to 75 s. It ends in the background, its output dropped;
	// the screen does not wait for it.
	over := registerHashStop(func() {
		once.Do(func() {
			close(stopped)
			_ = outR.Close()
		})
	})
	go func() {
		defer over()
		done := make(chan error, 1)
		go func() {
			done <- qwdtt.ValidateCSQTTHashes(client, hashes, outW)
			_ = outW.Close()
		}()
		for i := range hashes {
			cb.OnResult(int32(i), "checking", "Проверяется…", false)
		}
		finished := map[int]bool{}
		// Not a Scanner: it gives up on a line that is too long, and the client would then wait for a reader forever.
		reader := bufio.NewReaderSize(outR, 64<<10)
		for {
			line, err := reader.ReadString('\n')
			slots, status, message := csqttHashLine(strings.TrimRight(line, "\r\n"), hashes)
			for _, i := range slots {
				finished[i] = true
				cb.OnResult(int32(i), status, message, true)
			}
			if err != nil {
				break
			}
		}
		var err error
		select {
		case <-stopped:
			cb.OnDone("проверка прервана")
			return
		case err = <-done:
		}
		for i := range hashes {
			if !finished[i] {
				cb.OnResult(int32(i), "error", "Нет ответа проверки", true)
			}
		}
		if err != nil && len(finished) == 0 {
			cb.OnDone("проверка прервана")
			return
		}
		cb.OnDone("")
	}()
}
