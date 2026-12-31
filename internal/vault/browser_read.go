package vault

import "context"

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
