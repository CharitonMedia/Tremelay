//go:build linux

package browsercdp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/CharitonMedia/Tremelay/internal/vault"
)

func workflowFrameMatches(ctx context.Context, cdp *cdpPipeClient, sid, frameID, loaderID, targetURL string) bool {
	var tree struct {
		FrameTree struct {
			Frame struct {
				ID       string `json:"id"`
				LoaderID string `json:"loaderId"`
				URL      string `json:"url"`
			} `json:"frame"`
			ChildFrames []json.RawMessage `json:"childFrames"`
		} `json:"frameTree"`
	}
	return cdp.call(ctx, sid, "Page.getFrameTree", nil, &tree) == nil &&
		tree.FrameTree.Frame.ID == frameID && tree.FrameTree.Frame.LoaderID == loaderID &&
		tree.FrameTree.Frame.URL == targetURL && len(tree.FrameTree.ChildFrames) == 0
}

// extractWorkflowFields returns only pre-enrolled typed constants. No raw DOM
// strings, HTML, cookies, storage, console data, or credential bytes cross CDP.
func extractWorkflowFields(ctx context.Context, cdp *cdpPipeClient, sid, frameID, loaderID string, workflow vault.BrowserWorkflow, beforeConfirm func(*cdpPipeClient, string)) (map[string]any, error) {
	if !workflowFrameMatches(ctx, cdp, sid, frameID, loaderID, workflow.ResultURL) {
		return nil, errors.New("workflow document mismatch")
	}
	var world struct {
		ExecutionContextID int `json:"executionContextId"`
	}
	if err := cdp.call(ctx, sid, "Page.createIsolatedWorld", map[string]any{"frameId": frameID, "worldName": "tremelay-read-workflow", "grantUniveralAccess": false}, &world); err != nil || world.ExecutionContextID == 0 {
		return nil, errors.New("workflow isolated world unavailable")
	}
	config, _ := json.Marshal(struct {
		URL    string                   `json:"url"`
		Fields []vault.BrowserReadField `json:"fields"`
	}{workflow.ResultURL, workflow.Fields})
	expr := fmt.Sprintf(`(() => {
		const cfg = %s;
		const fail = () => "";
		const doc = document;
		const exactDoc = () => document === doc && window.top === window &&
			window.frameElement === null && location.href === cfg.url &&
			doc.baseURI === cfg.url && doc.readyState === "complete" &&
			doc.querySelectorAll("iframe,frame,object,embed,portal,base").length === 0;
		if (!exactDoc()) return fail();
		let mutated=false, keepObserver=false;
		const observer = new MutationObserver(() => {mutated=true;});
		observer.observe(doc,{subtree:true,childList:true,attributes:true,characterData:true});
		try {
			const unique = (id) => Array.from(doc.querySelectorAll("[id]")).filter(e=>e.id===id);
			const visible = (el) => {
				if (!el || !el.isConnected || el.ownerDocument !== doc ||
					el.childElementCount !== 0 ||
					/^(INPUT|TEXTAREA|SELECT|OPTION|SCRIPT|STYLE|TEMPLATE|NOSCRIPT|META|LINK)$/i.test(el.tagName)) return false;
				for (let cur=el; cur; cur=cur.parentElement) {
					const style = getComputedStyle(cur);
					if (cur.hidden || cur.getAttribute("aria-hidden")==="true" ||
						style.display==="none" || style.visibility!=="visible" || Number(style.opacity)<=0 ||
						style.contentVisibility==="hidden" || style.filter!=="none" ||
						style.clipPath!=="none" || (style.maskImage && style.maskImage!=="none")) return false;
				}
				const textStyle=getComputedStyle(el);
				if (Number.parseFloat(textStyle.fontSize)<=0 || textStyle.color==="transparent" ||
					/^rgba\([^)]*,\s*0(?:\.0+)?\)$/.test(textStyle.color)) return false;
				const range = doc.createRange();
				range.selectNodeContents(el);
				const r=range.getBoundingClientRect();
				if (r.width<=0 || r.height<=0 || r.left<0 || r.top<0 ||
					r.right>innerWidth || r.bottom>innerHeight) return false;
				const pts = [[(r.left+r.right)/2,(r.top+r.bottom)/2],
					[r.left+Math.min(1,r.width/4),r.top+Math.min(1,r.height/4)],
					[r.right-Math.min(1,r.width/4),r.bottom-Math.min(1,r.height/4)]];
				return pts.every(([x,y])=>doc.elementFromPoint(x,y)===el);
			};
			const result=Object.create(null), pinned=[];
			for (const field of cfg.fields) {
				const matches=unique(field.element_id);
				if (matches.length!==1 || !visible(matches[0])) return fail();
				const el=matches[0], text=el.textContent;
				if (typeof text!=="string" || text.length<1 || text.length>32 || !/^[\x20-\x7e]+$/.test(text)) return fail();
				if (field.kind==="boolean") {
					if (text!=="true" && text!=="false") return fail();
					result[field.key]=text==="true";
				} else if (field.kind==="enum" && Array.isArray(field.enum)) {
					const index=field.enum.findIndex(v=>v===text);
					if (index<0) return fail();
					result[field.key]=field.enum[index]; // enrolled constant, not DOM bytes
				} else return fail();
				pinned.push([field,el,text]);
			}
			// Persistent guard spans the CDP result and final document check.
			// The isolated world is not reachable from page JavaScript.
			const stable = () => {
				if (!exactDoc() || mutated || observer.takeRecords().length!==0) return false;
				for (const [field,el,text] of pinned) {
					const matches=unique(field.element_id);
					if (matches.length!==1 || matches[0]!==el || !visible(el) || el.textContent!==text) return false;
				}
				return exactDoc() && !mutated && observer.takeRecords().length===0;
			};
			if (!stable()) return fail();
			globalThis.__tremelayReadConfirm=()=>{
				try {return stable();}
				finally {observer.disconnect();delete globalThis.__tremelayReadConfirm;}
			};
			keepObserver=true;
			return JSON.stringify(result);
		} finally { if (!keepObserver) observer.disconnect(); }
	})()`, string(config))
	var projected struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
		ExceptionDetails any `json:"exceptionDetails"`
	}
	if err := cdp.call(ctx, sid, "Runtime.evaluate", map[string]any{
		"contextId": world.ExecutionContextID, "expression": expr, "returnByValue": true,
	}, &projected); err != nil || projected.ExceptionDetails != nil || len(projected.Result.Value) == 0 || len(projected.Result.Value) > 4096 ||
		!workflowFrameMatches(ctx, cdp, sid, frameID, loaderID, workflow.ResultURL) {
		return nil, errors.New("workflow projection refused")
	}
	if beforeConfirm != nil {
		beforeConfirm(cdp, sid)
	}
	var confirmed struct {
		Result struct {
			Value bool `json:"value"`
		} `json:"result"`
		ExceptionDetails any `json:"exceptionDetails"`
	}
	if err := cdp.call(ctx, sid, "Runtime.evaluate", map[string]any{"contextId": world.ExecutionContextID, "expression": "typeof globalThis.__tremelayReadConfirm === 'function' && globalThis.__tremelayReadConfirm()", "returnByValue": true}, &confirmed); err != nil || confirmed.ExceptionDetails != nil || !confirmed.Result.Value || !workflowFrameMatches(ctx, cdp, sid, frameID, loaderID, workflow.ResultURL) {
		return nil, errors.New("workflow projection changed")
	}
	return decodeWorkflowProjection(projected.Result.Value, workflow.Fields)
}

func decodeWorkflowProjection(raw string, schema []vault.BrowserReadField) (map[string]any, error) {
	if len(raw) == 0 || len(raw) > 4096 {
		return nil, errors.New("workflow projection invalid")
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	start, err := dec.Token()
	if err != nil || start != json.Delim('{') {
		return nil, errors.New("workflow projection invalid")
	}
	fields := make(map[string]any, len(schema))
	for dec.More() {
		keyToken, err := dec.Token()
		key, ok := keyToken.(string)
		if err != nil || !ok {
			return nil, errors.New("workflow field invalid")
		}
		if _, exists := fields[key]; exists {
			return nil, errors.New("workflow field invalid")
		}
		if len(fields) >= len(schema) {
			return nil, errors.New("workflow projection invalid")
		}
		var value any
		if err := dec.Decode(&value); err != nil {
			return nil, errors.New("workflow field invalid")
		}
		fields[key] = value
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') || len(fields) != len(schema) {
		return nil, errors.New("workflow projection invalid")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("workflow projection invalid")
	}
	// Independently validate every field against the enrolled schema.
	for _, field := range schema {
		value, ok := fields[field.Key]
		if !ok {
			return nil, errors.New("workflow field missing")
		}
		switch field.Kind {
		case "boolean":
			if _, ok := value.(bool); !ok {
				return nil, errors.New("workflow field invalid")
			}
		case "enum":
			want, ok := value.(string)
			if !ok {
				return nil, errors.New("workflow field invalid")
			}
			found := false
			for _, v := range field.Enum {
				if v == want {
					found = true
					break
				}
			}
			if !found {
				return nil, errors.New("workflow field invalid")
			}
		default:
			return nil, errors.New("workflow field invalid")
		}
	}
	return fields, nil
}
