// Package otel turns the sandbox's events into OTLP records and
// ships them to a collector.
//
// The wire form is OTLP over HTTP with JSON encoding: one POST of a
// logs ExportRequest per batch, the transport OpenTelemetry documents
// and the shirudo map exporter uses. No SDK is linked -- the request
// body is built by hand from the event package's NDJSON lines, the
// way the policy parser is: a dependency that would own the request's
// shape is a dependency that can change what a collector receives.
//
// What the records carry: the sandbox's name as one attribute, the
// event's own fields as the record's body, and the ktime as a
// timestamp in nanoseconds -- the monotonic clock the kernel reports
// and the events are ordered by. The schema URL pins the semantic
// conventions the body claims.
package otel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/kittimzhe/agent-sandbox/internal/event"
)

// SchemaURL pins the meaning of the record bodies.
const SchemaURL = "https://kittimzhe.github.io/agent-sandbox/schemas/exec-event/v1"

// otlpLogRecord is one record of the OTLP logs signal, the fields the
// collector reads spelled out so a renamed Go field cannot change the
// wire form.
type otlpLogRecord struct {
	TimeUnixNano uint64         `json:"timeUnixNano"`
	Body         map[string]any `json:"body"`
	Attributes   []attribute    `json:"attributes"`
	TraceID      string         `json:"traceId"`
	SpanID       string         `json:"spanId"`
}

type attribute struct {
	Key   string `json:"key"`
	Value value  `json:"value"`
}

type value struct {
	StringValue string `json:"stringValue"`
}

// otlpRequest is the ExportRequest of the OTLP logs protocol.
type otlpRequest struct {
	ResourceLogs []resourceLogs `json:"resourceLogs"`
}

type resourceLogs struct {
	Resource  resource   `json:"resource"`
	ScopeLogs []scopeLog `json:"scopeLogs"`
	SchemaURL string     `json:"schemaUrl"`
}

type resource struct {
	Attributes []attribute `json:"attributes"`
}

type scopeLog struct {
	LogRecords []otlpLogRecord `json:"logRecords"`
}

// Batch is the export request for a run's events, built once and
// shipped wherever the endpoint says.
type Batch struct {
	body []byte
}

// NewBatch turns events into one OTLP logs ExportRequest. The sandbox
// name rides as the resource attribute `sandbox.name`, so a collector
// fan-in can tell one sandbox's stream from another's.
func NewBatch(sandbox string, events []*event.Event) (*Batch, error) {
	records := make([]otlpLogRecord, 0, len(events))
	for _, e := range events {
		body := map[string]any{
			"kind":      e.Kind.String(),
			"decision":  e.Decision.String(),
			"rule":      e.Rule,
			"pid":       e.PID,
			"cgroup_id": e.CgroupID,
		}
		switch e.Kind {
		case event.KindExec:
			if e.Exec != nil {
				body["binary"] = e.Exec.Binary
			}
		case event.KindFile:
			if e.File != nil {
				body["path"] = e.File.Path
				body["write"] = e.File.Write
			}
		case event.KindNet:
			if e.Net != nil {
				body["proto"] = e.Net.Proto
				body["addr"] = e.Net.Addr
				body["port"] = e.Net.Port
			}
		}
		records = append(records, otlpLogRecord{
			TimeUnixNano: e.KTimeNS,
			Body:         body,
			Attributes: []attribute{{
				Key:   "sandbox.name",
				Value: value{StringValue: sandbox},
			}},
			// OTLP requires these present and 16/8 hex or absent;
			// absent is valid and ours have no trace context.
			TraceID: "",
			SpanID:  "",
		})
	}
	req := otlpRequest{ResourceLogs: []resourceLogs{{
		Resource: resource{Attributes: []attribute{{
			Key:   "sandbox.name",
			Value: value{StringValue: sandbox},
		}}},
		ScopeLogs: []scopeLog{{LogRecords: records}},
		SchemaURL: SchemaURL,
	}}}
	b, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal OTLP request: %w", err)
	}
	return &Batch{body: b}, nil
}

// Body returns the request bytes, for the caller that logs or asserts
// what ships.
func (b *Batch) Body() []byte { return b.body }

// Export ships the batch to an OTLP HTTP endpoint with a timeout. It
// reports the status the collector answered with; anything but 200
// and the documented partial-success codes is an error.
func (b *Batch) Export(endpoint string, timeout time.Duration) error {
	client := &http.Client{Timeout: timeout}
	resp, err := client.Post(endpoint, "application/json", bytes.NewReader(b.body))
	if err != nil {
		return fmt.Errorf("export: %w", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK, http.StatusAccepted, http.StatusPartialContent, http.StatusMultiStatus:
		return nil
	}
	return fmt.Errorf("export: collector answered %s", resp.Status)
}
