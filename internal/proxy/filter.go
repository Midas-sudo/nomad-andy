package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strconv"

	"github.com/nomad-andy/nomad-andy/internal/rules"
)

const maxFilterBytes = 256 << 20

// readJSONArray reads and decodes a JSON array response body.
func readJSONArray(resp *http.Response) ([]json.RawMessage, error) {
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxFilterBytes))
	if err != nil {
		return nil, err
	}
	var items []json.RawMessage
	if err := json.Unmarshal(body, &items); err != nil {
		return nil, err
	}
	return items, nil
}

func replaceBody(resp *http.Response, items []json.RawMessage) error {
	if items == nil {
		items = []json.RawMessage{}
	}
	out, err := json.Marshal(items)
	if err != nil {
		return err
	}
	resp.Body = io.NopCloser(bytes.NewReader(out))
	resp.ContentLength = int64(len(out))
	resp.Header.Set("Content-Length", strconv.Itoa(len(out)))
	resp.Header.Del("Content-Encoding")
	return nil
}

// filterList keeps only list items whose job the caller may access with c.
// jobField names the JSON field holding the job ID; parentField, when set,
// names the field holding the parent job ID.
func (h *Handler) filterList(id rules.Identity, c rules.Capability, jobField, parentField string) func(*http.Response) error {
	return func(resp *http.Response) error {
		items, err := readJSONArray(resp)
		if err != nil {
			return err
		}
		kept := make([]json.RawMessage, 0, len(items))
		for _, raw := range items {
			var m map[string]json.RawMessage
			if err := json.Unmarshal(raw, &m); err != nil {
				continue
			}
			job := str(m[jobField])
			parent := ""
			if parentField != "" {
				parent = str(m[parentField])
			}
			ns := str(m["Namespace"])
			if ns == "" {
				ns = "default"
			}
			if job != "" && h.engine.Check(id, ns, job, parent, c).Allow {
				kept = append(kept, raw)
			}
		}
		return replaceBody(resp, kept)
	}
}

func (h *Handler) filterNamespaces(id rules.Identity) func(*http.Response) error {
	return func(resp *http.Response) error {
		items, err := readJSONArray(resp)
		if err != nil {
			return err
		}
		kept := make([]json.RawMessage, 0, len(items))
		for _, raw := range items {
			var m map[string]json.RawMessage
			if json.Unmarshal(raw, &m) != nil {
				continue
			}
			if h.engine.NamespaceVisible(id, str(m["Name"])) {
				kept = append(kept, raw)
			}
		}
		return replaceBody(resp, kept)
	}
}

func str(raw json.RawMessage) string {
	var s string
	if len(raw) == 0 {
		return ""
	}
	_ = json.Unmarshal(raw, &s)
	return s
}

// filterEvents rewrites the NDJSON event stream, dropping events that belong
// to jobs the caller may not read.
func (h *Handler) filterEvents(id rules.Identity) func(*http.Response) error {
	return func(resp *http.Response) error {
		src := resp.Body
		pr, pw := io.Pipe()
		go func() {
			rd := bufio.NewReaderSize(src, 64<<10)
			for {
				line, err := rd.ReadBytes('\n')
				if len(bytes.TrimSpace(line)) > 0 {
					if out, ok := h.filterFrame(id, bytes.TrimSpace(line)); ok {
						if _, werr := pw.Write(append(out, '\n')); werr != nil {
							src.Close()
							return
						}
					}
				}
				if err != nil {
					pw.CloseWithError(err)
					src.Close()
					return
				}
			}
		}()
		resp.Body = &pipeBody{PipeReader: pr, src: src}
		resp.ContentLength = -1
		resp.Header.Del("Content-Length")
		return nil
	}
}

type pipeBody struct {
	*io.PipeReader
	src io.Closer
}

func (p *pipeBody) Close() error {
	p.src.Close()
	return p.PipeReader.Close()
}

type eventFrame struct {
	Index  uint64            `json:"Index"`
	Events []json.RawMessage `json:"Events"`
}

// filterFrame returns the filtered frame, or ok=false if nothing remains.
func (h *Handler) filterFrame(id rules.Identity, line []byte) ([]byte, bool) {
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(line, &probe); err != nil {
		return nil, false
	}
	if len(probe) == 0 {
		return line, true // heartbeat
	}
	rawEvents, has := probe["Events"]
	if !has {
		return nil, false // unknown frame shape: fail closed (e.g. error frames carry no job data)
	}
	var events []json.RawMessage
	if err := json.Unmarshal(rawEvents, &events); err != nil {
		return nil, false
	}
	kept := make([]json.RawMessage, 0, len(events))
	for _, ev := range events {
		if h.eventAllowed(id, ev) {
			kept = append(kept, ev)
		}
	}
	if len(kept) == 0 {
		return nil, false
	}
	b, err := json.Marshal(kept)
	if err != nil {
		return nil, false
	}
	probe["Events"] = b
	out, err := json.Marshal(probe)
	if err != nil {
		return nil, false
	}
	return out, true
}

func (h *Handler) eventAllowed(id rules.Identity, ev json.RawMessage) bool {
	var e struct {
		Topic     string
		Key       string
		Namespace string
		Payload   map[string]json.RawMessage
	}
	if json.Unmarshal(ev, &e) != nil {
		return false
	}
	var jobID, parent, ns string
	ns = e.Namespace
	nested := func(key string) map[string]json.RawMessage {
		var m map[string]json.RawMessage
		_ = json.Unmarshal(e.Payload[key], &m)
		return m
	}
	switch e.Topic {
	case "Job":
		jobID = e.Key
		if m := nested("Job"); m != nil {
			if v := str(m["ID"]); v != "" {
				jobID = v
			}
			parent = str(m["ParentID"])
			if ns == "" {
				ns = str(m["Namespace"])
			}
		}
	case "Evaluation", "Allocation", "Deployment":
		m := nested(e.Topic)
		if m == nil {
			return false
		}
		jobID = str(m["JobID"])
		if ns == "" {
			ns = str(m["Namespace"])
		}
		if e.Topic == "Allocation" {
			var j map[string]json.RawMessage
			_ = json.Unmarshal(m["Job"], &j)
			parent = str(j["ParentID"])
		}
	default:
		return false // node, ACL, service and other topics are not job-scoped
	}
	if jobID == "" {
		return false
	}
	if ns == "" {
		ns = "default"
	}
	return h.engine.Check(id, ns, jobID, parent, rules.CapReadJob).Allow
}
