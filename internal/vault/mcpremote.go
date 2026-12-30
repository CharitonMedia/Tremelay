package vault

import (
	"encoding/json"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// RemoteMCPProtocolVersion is the single MCP Streamable HTTP protocol
	// revision supported by ADR 0039 remote MCP transport.
	RemoteMCPProtocolVersion = mcpStdio20251125
	// MaxRemoteMCPFrame is the exact maximum request/response body size
	// (128 KiB) enforced by ADR 0039 remote MCP transport.
	MaxRemoteMCPFrame = maxMCPFrame
)

// BindRemoteMCPEndpoint binds the single-revision (2025-11-25) remote
// Streamable HTTP MCP profile to an already-bound AgentCapability (ADR 0039).
// It shares MCPEndpoint's strict duplicate-key-rejecting raw scanner, 128 KiB
// framing, 4 KiB metadata bound, single in-flight call admission, fixed
// closed-set errors, three fixed tools, and capSSHEpoch lifecycle.
func BindRemoteMCPEndpoint(cap *AgentCapability) (*MCPEndpoint, error) {
	return bindMCPEndpoint(cap, false, true)
}

// FatalErr returns the first stored host/audit/auth error observed by Serve, if any.
func (e *MCPEndpoint) FatalErr() error {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.auditErr
}

// RemoteMCPFrameInfo summarizes a raw HTTP POST body scanned with Tremelay's
// strict duplicate-key-rejecting JSON parser before handing it to MCPEndpoint.
type RemoteMCPFrameInfo struct {
	ValidJSON      bool
	IsNotification bool
	Method         string
	IDRaw          json.RawMessage
	IDValid        bool
	DiscoverVer    string
}

// InspectRemoteMCPFrame classifies a raw HTTP POST body without mutating
// vault state or exposing raw caller text. It rejects duplicate keys, arrays,
// invalid UTF-8, and depth/key violations using the same parser as admitConn.
func InspectRemoteMCPFrame(raw []byte) RemoteMCPFrameInfo {
	v, err := parseJSONValue(raw)
	if err != nil {
		if rejectedNotificationEnvelope(raw) {
			return RemoteMCPFrameInfo{IsNotification: true}
		}
		return RemoteMCPFrameInfo{IDRaw: []byte("null")}
	}
	info := RemoteMCPFrameInfo{ValidJSON: true, IDRaw: []byte("null")}
	if v.kind != 'o' {
		return info
	}
	ver, vok := v.field("jsonrpc")
	method, mok := v.field("method")
	params, hasParams := v.field("params")
	id, hasID := v.field("id")
	if !vok || ver.kind != 's' || ver.s != "2.0" || !mok || method.kind != 's' || method.s == "" || (hasParams && params.kind != 'o') {
		return info
	}
	info.Method = method.s
	if !hasID {
		info.IsNotification = true
		return info
	}
	if idRaw, _, ok := correlationID(id); ok {
		info.IDRaw = idRaw
		info.IDValid = true
	}
	if method.s == "server/discover" && hasParams {
		if meta, ok := params.field("_meta"); ok && meta.kind == 'o' {
			if pv, ok := meta.field(metaProtocolVersion); ok && pv.kind == 's' && safeVersionToken(pv.s) {
				info.DiscoverVer = pv.s
			}
		}
	}
	return info
}

// RemoteMCPErrorJSON returns one closed-set JSON-RPC error object (without
// trailing newline) for ADR 0039 HTTP-layer protocol rejections.
func RemoteMCPErrorJSON(id json.RawMessage, code int64, requested string) []byte {
	if len(id) == 0 {
		id = []byte("null")
	}
	if code == mcp.CodeUnsupportedProtocolVersion {
		if !safeVersionToken(requested) {
			requested = "invalid"
		}
		return []byte(fmt.Sprintf(
			"{\"jsonrpc\":\"2.0\",\"id\":%s,\"error\":{\"code\":%d,\"message\":\"unsupported protocol version\",\"data\":{\"supported\":[%q],\"requested\":%q}}}",
			id, code, RemoteMCPProtocolVersion, requested,
		))
	}
	frame := encodeRPCError(id, code, requested)
	if len(frame) > 0 && frame[len(frame)-1] == '\n' {
		frame = frame[:len(frame)-1]
	}
	return frame
}

// RemoteMCPBusyCode is the fixed JSON-RPC application code (-31010) returned
// when a second concurrent call arrives while one call is already in flight.
const RemoteMCPBusyCode = mcpCodeBusy

// RemoteMCPCodeUnsupportedVersion is the MCP unsupported protocol version code.
const RemoteMCPCodeUnsupportedVersion = mcp.CodeUnsupportedProtocolVersion

// RemoteMCPCodeInvalidRequest is JSON-RPC invalid request (-32600).
const RemoteMCPCodeInvalidRequest = jsonrpc.CodeInvalidRequest

// RemoteMCPCodeInvalidParams is JSON-RPC invalid params (-32602).
const RemoteMCPCodeInvalidParams = jsonrpc.CodeInvalidParams

// RemoteMCPCodeMethodNotFound is JSON-RPC method not found (-32601).
const RemoteMCPCodeMethodNotFound = jsonrpc.CodeMethodNotFound

// RemoteMCPCodeParseError is JSON-RPC parse error (-32700).
const RemoteMCPCodeParseError = jsonrpc.CodeParseError

// RemoteMCPCodeInternalError is JSON-RPC internal error (-32603).
const RemoteMCPCodeInternalError = jsonrpc.CodeInternalError

// RemoteMCPCancelFrame encodes one notifications/cancelled NDJSON frame for a
// validated correlation ID so an interrupted HTTP POST can cancel its in-flight
// handler cleanly without blocking.
func RemoteMCPCancelFrame(id json.RawMessage) []byte {
	if len(id) == 0 {
		return nil
	}
	return []byte(fmt.Sprintf("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":%s}}\n", id))
}

// classifyRemoteFrame enforces the exact ADR 0039 single-revision (2025-11-25)
// profile using the same strict raw scanner as ADR 0020.
func classifyRemoteFrame(frame []byte) frameDecision {
	d := classifyStdioFrame(frame)
	if d.op == opForward && d.method == "initialize" {
		v, err := parseJSONValue(frame)
		if err != nil {
			return frameDecision{op: opReject, code: jsonrpc.CodeParseError, idRaw: []byte("null")}
		}
		if params, ok := v.field("params"); ok {
			if pv, ok := params.field("protocolVersion"); ok && pv.kind == 's' && pv.s != RemoteMCPProtocolVersion {
				d.op = opReject
				d.code = mcp.CodeUnsupportedProtocolVersion
				d.requested = pv.s
				return d
			}
		}
	}
	return d
}
