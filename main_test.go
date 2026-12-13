package main

import "testing"

func TestNestedAuthentication(t *testing.T) {
	r, err := parseRecord(`type=USER_AUTH msg=audit(1700000000.123:42): uid=0 msg='op=PAM:authentication acct="root" res=failed'`, "fixture", 1, false)
	if err != nil || r.Fields["res"] != "failed" {
		t.Fatalf("parse: %v %+v", err, r.Fields)
	}
	e := buildEvents([]Record{r}, 0)
	if len(analyze(e, "authentication", "")) == 0 {
		t.Fatal("missing authentication finding")
	}
}
func TestAVCWithoutRaw(t *testing.T) {
	r, err := parseRecord(`type=AVC msg=audit(1700000000.123:42): avc: denied { read } for comm="test"`, "fixture", 1, false)
	if err != nil || !matchRule(r, auditRules[0]) {
		t.Fatal("missing AVC denial")
	}
}
func TestCorrelationAndFilter(t *testing.T) {
	a, _ := parseRecord(`type=SYSCALL msg=audit(1700000000.123:42): uid=0 exe="/usr/bin/test"`, "fixture", 1, false)
	b, _ := parseRecord(`type=PATH msg=audit(1700000000.123:42): name="/etc/passwd"`, "fixture", 2, false)
	c, _ := parseRecord(`type=PATH msg=audit(1700000000.124:42): name="/etc/passwd"`, "fixture", 3, false)
	e, r := filterEvents(buildEvents([]Record{a, b, c}, 0), Options{Executable: "/usr/bin/test"})
	if len(e) != 1 || len(r) != 2 {
		t.Fatalf("events=%d records=%d", len(e), len(r))
	}
}
func TestQuotedHex(t *testing.T) {
	f := parseFields(`comm="4142" name=2F6574632F706173737764 uid=4142`)
	if f["comm"] != "4142" || f["name"] != "/etc/passwd" || f["uid"] != "4142" {
		t.Fatal(f)
	}
}
