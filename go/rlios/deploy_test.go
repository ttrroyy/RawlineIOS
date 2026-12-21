package rlios

import (
	"strings"
	"testing"
)

func TestDeployServerRules(t *testing.T) {
	s := newDeployServer("csqtt")
	s["host"], s["sshPassword"], s["webUser"], s["webPassword"] = "1.2.3.4", "pw", "admin", "secret1"
	if err := s.validate(true); err != nil {
		t.Fatal(err)
	}
	link := deployLink(s)
	p, err := ParseLink(link)
	if err != nil || p.Type != "csqtt" || p.Carrier["peer"] != "1.2.3.4:46000" || p.Carrier["password"] != s["password"] {
		t.Fatalf("%s %+v %v", link, p, err)
	}
	q := newDeployServer("qwdtt")
	q["host"], q["sshPassword"], q["password"], q["name"] = "5.6.7.8", "pw", "tunnelpw", "Мой сервер"
	if err := q.validate(true); err != nil {
		t.Fatal(err)
	}
	// The admin link carries no calls, as the original app's: hashes are added to the profile.
	if l := deployLink(q); !strings.HasPrefix(l, "qwdtt://config?name=%D0%9C") || !strings.Contains(l, "peer=5.6.7.8%3A56000") ||
		!strings.Contains(l, "pass=tunnelpw") {
		t.Fatal(l)
	}
	// A second service on the same VPS moves up by ten.
	q["installed"] = "true"
	m := newDeployServer("mrtt")
	m["host"] = "5.6.7.8"
	other := newDeployServer("qwdtt")
	other["host"] = "5.6.7.8"
	chooseAutoPorts(other, []deployServer{q})
	if other["peerPort"] != "56010" {
		t.Fatal(other["peerPort"])
	}
	chooseAutoPorts(m, []deployServer{q})
	if m["peerPort"] != "46010" { // its API port 56002 is qWDTT's
		t.Fatal(m["peerPort"])
	}
	if p, step, ok := deployProgress("mrtt", "MRTT_PROGRESS|0.5|Шаг"); !ok || p != 50 || step != "Шаг" {
		t.Fatal(p, step)
	}
	if !deploySuccessful("qwdtt", 0, "WDTT_DEPLOY_OK\nWDTT_ADMIN_PIN|sha256/abc=\n") || deploySuccessful("csqtt", 1, "CSQTT_DEPLOY_OK") {
		t.Fatal("success contract")
	}
	if !strings.Contains(csqttDeployFailure(30, "CSQTT_DEPLOY_ERROR|x|порт занят"), "порт занят") {
		t.Fatal("csqtt failure detail")
	}
	cmd, input, err := rootStdinPlan("echo hi", "sudo", "", "bash")
	if err != nil || !strings.Contains(cmd, "sudo -S -p ''") || !strings.HasPrefix(input, "sudo\n"+stdinFrameStart) {
		t.Fatal(cmd, input, err)
	}
	if _, _, err := rootStdinPlan("x", "a\nb", "", "bash"); err == nil {
		t.Fatal("newline in sudo password accepted")
	}
	f := newDeployServer("freeturn")
	f["host"], f["sshPassword"], f["ftBackend"], f["ftConnect"] = "h.example", "pw", "external", "[::1]:51820"
	if err := f.validate(true); err != nil {
		t.Fatal(err)
	}
	if args := freeturnApplyArguments(f); args[len(args)-1] != "--version="+freeturnVersion || !strings.Contains(strings.Join(args, " "), "--connect=[::1]:51820") {
		t.Fatal(args)
	}
	if _, err := freeturnData(`{"proto":1,"result":"error","msg":"нет docker"}`); err == nil || err.Error() != "нет docker" {
		t.Fatal(err)
	}
	if env := mrttEnvironment(m, "/tmp/d"); !strings.Contains(env, "MRTT_DTLS_PORT=46010") || !strings.Contains(env, "MRTT_DNS_SERVERS='1.1.1.1,1.0.0.1'") {
		t.Fatal(env)
	}
	if teamsRoom("abc_D-1") != "https://calls.myteam.mail.ru/join/abc_D-1" || teamsRoom("https://evil/x") != "" {
		t.Fatal("teams room")
	}
}

// Secrets for the shared installers go through a file of mktemp's own, renamed onto the fixed /tmp path.
func TestUploadCommandTmp(t *testing.T) {
	c := uploadCommand("/tmp/wdtt-main.password", 0o600)
	if !strings.Contains(c, "mktemp /tmp/.rawline-upload.") || !strings.Contains(c, `mv -f "$t" '/tmp/wdtt-main.password'`) || !strings.Contains(c, "chmod 600") {
		t.Fatal(c)
	}
	if c := uploadCommand("/opt/x", 0o700); !strings.HasPrefix(c, "umask 077; cat > '/opt/x'") {
		t.Fatal(c)
	}
}
