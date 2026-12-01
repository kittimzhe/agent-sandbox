package otel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kittimzhe/agent-sandbox/internal/event"
)

func sampleEvents() []*event.Event {
	return []*event.Event{
		{
			Kind: event.KindExec, Decision: event.DecisionDeny, Rule: "exec.allow[0]",
			PID: 42, CgroupID: 7, KTimeNS: 1000,
			Exec: &event.Exec{Binary: "/bin/sh", Argv: []string{"sh"}},
		},
		{
			Kind: event.KindNet, Decision: event.DecisionAllow, Rule: "net.allow[0]",
			PID: 43, CgroupID: 7, KTimeNS: 2000,
			Net: &event.Net{Proto: "tcp", Addr: "1.1.1.1", Port: 443},
		},
	}
}

func TestNewBatchWireForm(t *testing.T) {
	b, err := NewBatch("agent-web", sampleEvents())
	if err != nil {
		t.Fatalf("NewBatch() error = %v", err)
	}
	var req map[string]any
	if err := json.Unmarshal(b.Body(), &req); err != nil {
		t.Fatalf("the body is not valid OTLP JSON: %v", err)
	}
	rl, _ := req["resourceLogs"].([]any)
	if len(rl) != 1 {
		t.Fatalf("resourceLogs: got %d, want 1", len(rl))
	}
	first, _ := rl[0].(map[string]any)
	if first["schemaUrl"] != SchemaURL {
		t.Errorf("schemaUrl = %v", first["schemaUrl"])
	}
	res, _ := first["resource"].(map[string]any)
	attrs, _ := res["attributes"].([]any)
	if len(attrs) != 1 {
		t.Fatalf("resource attributes: got %d", len(attrs))
	}
	a, _ := attrs[0].(map[string]any)
	if a["key"] != "sandbox.name" {
		t.Errorf("attribute key = %v", a["key"])
	}
	sl, _ := first["scopeLogs"].([]any)
	scope, _ := sl[0].(map[string]any)
	recs, _ := scope["logRecords"].([]any)
	if len(recs) != 2 {
		t.Fatalf("logRecords: got %d, want 2", len(recs))
	}
	r0, _ := recs[0].(map[string]any)
	if r0["timeUnixNano"].(float64) != 1000 {
		t.Errorf("timeUnixNano = %v, want 1000", r0["timeUnixNano"])
	}
	body, _ := r0["body"].(map[string]any)
	if body["binary"] != "/bin/sh" || body["decision"] != "deny" {
		t.Errorf("body = %v", body)
	}
	r1, _ := recs[1].(map[string]any)
	body1, _ := r1["body"].(map[string]any)
	if body1["addr"] != "1.1.1.1" || body1["kind"] != "net" {
		t.Errorf("body = %v", body1)
	}
}

func TestEmptyBatchIsValid(t *testing.T) {
	b, err := NewBatch("x", nil)
	if err != nil {
		t.Fatalf("NewBatch(nil) error = %v", err)
	}
	if len(b.Body()) == 0 {
		t.Fatal("an empty batch should still be a well-formed request")
	}
	var req map[string]any
	if err := json.Unmarshal(b.Body(), &req); err != nil {
		t.Fatalf("empty batch is not JSON: %v", err)
	}
}

func TestExportPostsAndSucceeds(t *testing.T) {
	var seen struct {
		contentType string
		count       int
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.contentType = r.Header.Get("Content-Type")
		seen.count++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	b, err := NewBatch("agent-web", sampleEvents())
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Export(srv.URL, 2*time.Second); err != nil {
		t.Fatalf("Export() error = %v", err)
	}
	if seen.count != 1 {
		t.Errorf("POSTs: got %d, want 1", seen.count)
	}
	if seen.contentType != "application/json" {
		t.Errorf("Content-Type = %q", seen.contentType)
	}
}

func TestExportRefusedStatusIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer srv.Close()
	b, _ := NewBatch("x", sampleEvents())
	err := b.Export(srv.URL, 2*time.Second)
	if err == nil {
		t.Fatal("Export() accepted a 500")
	}
}

func TestExportTimeoutIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
	}))
	defer srv.Close()
	b, _ := NewBatch("x", sampleEvents())
	if err := b.Export(srv.URL, 50*time.Millisecond); err == nil {
		t.Fatal("Export() survived a timeout")
	}
}
