package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

const OpBrowserRead = "browser_read"

type BrowserWorkflow struct {
	ID          string             `json:"id"`
	Revision    uint64             `json:"revision"`
	TemplateID  string             `json:"template_id"`
	TemplateRev uint64             `json:"template_rev"`
	ResultURL   string             `json:"result_url"`
	Fields      []BrowserReadField `json:"fields"`
}
type BrowserReadField struct {
	Key       string   `json:"key"`
	ElementID string   `json:"element_id"`
	Kind      string   `json:"kind"`
	Enum      []string `json:"enum,omitempty"`
}
type BrowserReadRunner interface {
	RunRead(ctx context.Context, req BrowserRunRequest, revalidate func() error) (BrowserRunResult, error)
}

const maxBrowserWorkflows = 64
const maxBrowserReadResult = 4096

var workflowName = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_]{0,31}$")
var workflowEnum = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_-]{0,31}$")

func browserOperation(op string) bool { return op == OpBrowserFormLogin || op == OpBrowserRead }
func cloneWorkflow(w BrowserWorkflow) BrowserWorkflow {
	w.Fields = slices.Clone(w.Fields)
	for i := range w.Fields {
		w.Fields[i].Enum = slices.Clone(w.Fields[i].Enum)
	}
	return w
}
func validateWorkflow(w BrowserWorkflow) error {
	if safeID(w.ID) == "" || w.Revision == 0 || safeID(w.TemplateID) == "" || w.TemplateRev == 0 || len(w.Fields) < 1 || len(w.Fields) > 8 {
		return ErrInvalid
	}
	if _, _, _, err := canonicalBrowserHTTPSURL(w.ResultURL); err != nil {
		return ErrInvalid
	}
	keys, ids := map[string]bool{}, map[string]bool{}
	for _, f := range w.Fields {
		if !workflowName.MatchString(f.Key) || !workflowName.MatchString(f.ElementID) || keys[f.Key] || ids[f.ElementID] {
			return ErrInvalid
		}
		keys[f.Key] = true
		ids[f.ElementID] = true
		switch f.Kind {
		case "boolean":
			if len(f.Enum) != 0 {
				return ErrInvalid
			}
		case "enum":
			if len(f.Enum) < 1 || len(f.Enum) > 16 {
				return ErrInvalid
			}
			seen := map[string]bool{}
			for _, v := range f.Enum {
				if !workflowEnum.MatchString(v) || seen[v] {
					return ErrInvalid
				}
				seen[v] = true
			}
		default:
			return ErrInvalid
		}
	}
	return nil
}
func (s *Session) workflowByID(id string) (BrowserWorkflow, bool) {
	for _, w := range s.browserWorkflows {
		if w.ID == id {
			return cloneWorkflow(w), true
		}
	}
	return BrowserWorkflow{}, false
}
func workflowMatchesTemplate(w BrowserWorkflow, t BrowserLoginTemplate) bool {
	_, _, a, e := canonicalBrowserHTTPSURL(w.ResultURL)
	_, _, b, f := canonicalBrowserHTTPSURL(t.LoginURL)
	return e == nil && f == nil && a == b && w.TemplateID == t.ID && w.TemplateRev == t.Revision
}
func (s *Session) SetBrowserReadEnabled(enabled bool) error {
	if err := s.begin(); err != nil {
		return err
	}
	defer s.end()
	if enabled {
		if runtime.GOOS != "linux" || s.org != nil || s.witness == "" || s.browserRunner == nil {
			return ErrBrowserUnsupported
		}
		if _, ok := s.browserRunner.(BrowserReadRunner); !ok {
			return ErrBrowserUnsupported
		}
	}
	s.browserReadEnabled = enabled
	return nil
}
func (s *Session) browserReadAvailable() bool {
	return runtime.GOOS == "linux" && s.org == nil && s.witness != "" && s.browserReadEnabled && s.browserRunner != nil
}
func (s *Session) SaveBrowserWorkflow(id string, w BrowserWorkflow) (BrowserWorkflow, error) {
	if err := s.begin(); err != nil {
		return BrowserWorkflow{}, err
	}
	defer s.end()
	action := actionBrowserWorkflowCreate
	if id != "" {
		action = actionBrowserWorkflowUpdate
	}
	deny := func(e error) (BrowserWorkflow, error) { return BrowserWorkflow{}, s.denyAction(action, e) }
	if s.org != nil || s.witness == "" {
		return deny(ErrBrowserUnsupported)
	}
	if w.ID != "" || w.Revision != 0 {
		return deny(ErrInvalid)
	}
	tpl, ok := s.browserTemplateByID(w.TemplateID)
	if !ok || !workflowMatchesTemplate(w, tpl) {
		return deny(ErrInvalid)
	}
	next := slices.Clone(s.browserWorkflows)
	if id == "" {
		if len(next) >= maxBrowserWorkflows {
			return deny(ErrInvalid)
		}
		newID, err := newID()
		if err != nil {
			return BrowserWorkflow{}, err
		}
		w.ID = newID
		w.Revision = 1
	} else {
		current, ok := s.workflowByID(id)
		if !ok || current.Revision == ^uint64(0) {
			return deny(ErrInvalid)
		}
		w.ID = id
		w.Revision = current.Revision + 1
	}
	if validateWorkflow(w) != nil {
		return deny(ErrInvalid)
	}
	raw, e := json.Marshal(w)
	if e != nil || s.redactor.Redact(string(raw)) != string(raw) {
		return deny(ErrInvalid)
	}
	w = cloneWorkflow(w)
	if id == "" {
		next = append(next, w)
	} else {
		for i := range next {
			if next[i].ID == id {
				next[i] = w
			}
		}
	}
	ev, err := nextEvent(s.audit, action, s.id, "", "", resultAllowed)
	if err != nil {
		return BrowserWorkflow{}, err
	}
	if err = s.commitWorkflows(ev, next); err != nil {
		return BrowserWorkflow{}, err
	}
	return cloneWorkflow(w), nil
}
func (s *Session) ListBrowserWorkflows() ([]BrowserWorkflow, error) {
	if err := s.begin(); err != nil {
		return nil, err
	}
	defer s.end()
	if s.org != nil {
		return nil, ErrBrowserUnsupported
	}
	out := make([]BrowserWorkflow, 0, len(s.browserWorkflows))
	for _, w := range s.browserWorkflows {
		out = append(out, cloneWorkflow(w))
	}
	slices.SortFunc(out, func(a, b BrowserWorkflow) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}
func (s *Session) DeleteBrowserWorkflow(id string) error {
	if err := s.begin(); err != nil {
		return err
	}
	defer s.end()
	if s.org != nil || s.witness == "" {
		return s.denyAction(actionBrowserWorkflowDelete, ErrBrowserUnsupported)
	}
	next := slices.Clone(s.browserWorkflows)
	next = slices.DeleteFunc(next, func(w BrowserWorkflow) bool { return w.ID == id })
	if len(next) == len(s.browserWorkflows) {
		return s.denyAction(actionBrowserWorkflowDelete, ErrInvalid)
	}
	ev, err := nextEvent(s.audit, actionBrowserWorkflowDelete, s.id, "", "", resultAllowed)
	if err != nil {
		return err
	}
	return s.commitWorkflows(ev, next)
}
func validateWorkflowsStored(doc document) error {
	if len(doc.BrowserWorkflows) > maxBrowserWorkflows || (doc.OrgCustody != nil || !doc.WitnessRequired) && len(doc.BrowserWorkflows) > 0 {
		return ErrCorrupt
	}
	seen := map[string]bool{}
	for _, w := range doc.BrowserWorkflows {
		if validateWorkflow(w) != nil || seen[w.ID] {
			return ErrCorrupt
		}
		seen[w.ID] = true
		for _, tpl := range doc.BrowserTemplates {
			if tpl.ID == w.TemplateID && (w.TemplateRev > tpl.Revision || w.TemplateRev == tpl.Revision && !workflowMatchesTemplate(w, tpl)) {
				return ErrCorrupt
			}
		}
	}
	return nil
}

type BrowserReadReceipt struct {
	Outcome     string         `json:"outcome"`
	WorkflowID  string         `json:"workflow_id"`
	WorkflowRev uint64         `json:"workflow_rev"`
	TemplateID  string         `json:"template_id"`
	TemplateRev uint64         `json:"template_rev"`
	Fields      map[string]any `json:"fields"`
}

func projectWorkflow(w BrowserWorkflow, fields map[string]any, secret []byte) ([]byte, error) {
	if len(fields) != len(w.Fields) {
		return nil, ErrBrowserUpstream
	}
	out := make(map[string]any, len(fields))
	for _, f := range w.Fields {
		v, ok := fields[f.Key]
		if !ok {
			return nil, ErrBrowserUpstream
		}
		if f.Kind == "boolean" {
			x, ok := v.(bool)
			if !ok {
				return nil, ErrBrowserUpstream
			}
			out[f.Key] = x
			continue
		}
		x, ok := v.(string)
		if !ok {
			return nil, ErrBrowserUpstream
		}
		i := slices.Index(f.Enum, x)
		if i < 0 {
			return nil, ErrBrowserUpstream
		}
		out[f.Key] = f.Enum[i]
	}
	receipt := BrowserReadReceipt{Outcome: "read", WorkflowID: w.ID, WorkflowRev: w.Revision, TemplateID: w.TemplateID, TemplateRev: w.TemplateRev, Fields: out}
	raw, err := json.Marshal(receipt)
	if err != nil || len(raw) > maxBrowserReadResult || len(secret) > 0 && bytes.Contains(raw, secret) {
		return nil, ErrBrowserUpstream
	}
	return raw, nil
}

func validateReadGrantStored(doc document, g grantRecord) error {
	if !slices.Contains(g.Operations, OpBrowserRead) {
		if g.WorkflowID != "" || g.WorkflowRev != 0 || g.BrowserCredGen != 0 {
			return ErrCorrupt
		}
		return nil
	}
	if doc.OrgCustody != nil || !doc.WitnessRequired || safeID(g.WorkflowID) == "" || g.WorkflowRev == 0 || g.BrowserCredGen == 0 {
		return ErrCorrupt
	}
	for _, c := range doc.Credentials {
		if c.ID == g.CredentialID && g.BrowserCredGen > c.Gen {
			return ErrCorrupt
		}
	}
	for _, w := range doc.BrowserWorkflows {
		if w.ID == g.WorkflowID && (g.WorkflowRev > w.Revision || g.WorkflowRev == w.Revision && (g.TemplateID != w.TemplateID || g.TemplateRev != w.TemplateRev)) {
			return ErrCorrupt
		}
	}
	return nil
}
func (s *Session) boundWorkflow(g grantRecord) (BrowserWorkflow, bool) {
	w, ok := s.workflowByID(g.WorkflowID)
	if !ok || w.Revision != g.WorkflowRev || w.TemplateID != g.TemplateID || w.TemplateRev != g.TemplateRev {
		return BrowserWorkflow{}, false
	}
	t, ok := s.browserTemplateByID(g.TemplateID)
	if !ok || !workflowMatchesTemplate(w, t) {
		return BrowserWorkflow{}, false
	}
	return w, true
}

func decodeBrowserReadReceipt(raw []byte) (BrowserReadReceipt, error) {
	var out BrowserReadReceipt
	if checkJSONNoDuplicateKeys(raw) != nil || unmarshalStrict(raw, &out) != nil || out.Outcome != "read" || safeID(out.WorkflowID) == "" || safeID(out.TemplateID) == "" || out.WorkflowRev == 0 || out.TemplateRev == 0 || len(out.Fields) < 1 || len(out.Fields) > 8 {
		return BrowserReadReceipt{}, ErrInvalid
	}
	for k, v := range out.Fields {
		if !workflowName.MatchString(k) {
			return BrowserReadReceipt{}, ErrInvalid
		}
		switch x := v.(type) {
		case bool:
		case string:
			if !workflowEnum.MatchString(x) {
				return BrowserReadReceipt{}, ErrInvalid
			}
		default:
			return BrowserReadReceipt{}, ErrInvalid
		}
	}
	return out, nil
}

func ParseBrowserWorkflowDefinition(raw []byte) (BrowserWorkflow, error) {
	var w BrowserWorkflow
	if len(raw) == 0 || len(raw) > 16384 || checkJSONNoDuplicateKeys(raw) != nil {
		return w, ErrInvalid
	}
	// encoding/json matches struct keys case-insensitively; explicitly check
	// the exact enrollment grammar before the typed decode.
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil || len(keys) != 4 {
		return w, ErrInvalid
	}
	for _, key := range []string{"template_id", "template_rev", "result_url", "fields"} {
		if _, ok := keys[key]; !ok {
			return w, ErrInvalid
		}
	}
	var fields []map[string]json.RawMessage
	if json.Unmarshal(keys["fields"], &fields) != nil || len(fields) < 1 || len(fields) > 8 {
		return w, ErrInvalid
	}
	for _, f := range fields {
		if len(f) < 3 || len(f) > 4 {
			return w, ErrInvalid
		}
		for _, key := range []string{"key", "element_id", "kind"} {
			if _, ok := f[key]; !ok {
				return w, ErrInvalid
			}
		}
		if len(f) == 4 {
			if _, ok := f["enum"]; !ok {
				return w, ErrInvalid
			}
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&w) != nil || dec.Decode(new(any)) != io.EOF {
		return BrowserWorkflow{}, ErrInvalid
	}
	return w, nil
}

func (s *Session) RejectBrowserWorkflowChange(op string) error {
	if err := s.begin(); err != nil {
		return err
	}
	defer s.end()
	switch op {
	case "create":
		return s.denyAction(actionBrowserWorkflowCreate, ErrInvalid)
	case "update":
		return s.denyAction(actionBrowserWorkflowUpdate, ErrInvalid)
	case "delete":
		return s.denyAction(actionBrowserWorkflowDelete, ErrInvalid)
	default:
		return ErrInvalid
	}
}
