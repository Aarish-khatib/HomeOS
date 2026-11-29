package assistant

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const testOpenAIKey = "api-key-that-must-never-leak"

func TestOpenAIClientValidatesBaseURLKeyAndModel(t *testing.T) {
	invalidURLs := []string{
		"",
		" https://provider.example/v1",
		"https://provider.example/v1 ",
		"http://provider.example/v1",
		"https://provider.example",
		"https://provider.example/",
		"https://provider.example/v1/",
		"https://user:password@provider.example/v1",
		"https://provider.example/v1?key=secret",
		"https://provider.example/v1#fragment",
		"https://provider.example/v1/../admin",
		"https://provider.example/v1/%2e%2e/admin",
		"https://provider.example/v1//models",
		"https://provider.example/v1\\admin",
		"https://127.0.0.1/v1",
		"https://10.0.0.1/v1",
		"https://[::1]/v1",
		"https://[fe80::1]/v1",
		"https://[fd00::1]/v1",
		"https://[::ffff:127.0.0.1]/v1",
		"https://provider.example:65536/v1",
		"https://provider.example:0/v1",
		"https://provider.example./v1",
		"https://täst.example/v1",
	}
	for _, rawURL := range invalidURLs {
		t.Run(rawURL, func(t *testing.T) {
			if _, err := NewOpenAIClient(rawURL, testOpenAIKey, "model-1"); err == nil {
				t.Fatalf("NewOpenAIClient accepted unsafe URL %q", rawURL)
			}
		})
	}
	for _, test := range []struct {
		name, key, model string
	}{
		{name: "empty key", model: "model-1"},
		{name: "newline key", key: "key\r\nAuthorization: Bearer other", model: "model-1"},
		{name: "space key", key: "has space", model: "model-1"},
		{name: "oversized key", key: strings.Repeat("k", maxOpenAIAPIKeyBytes+1), model: "model-1"},
		{name: "empty model", key: testOpenAIKey},
		{name: "unsafe model", key: testOpenAIKey, model: "../admin"},
		{name: "oversized model", key: testOpenAIKey, model: strings.Repeat("m", maxOpenAIModelIDBytes+1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewOpenAIClient("https://provider.example/v1", test.key, test.model); err == nil {
				t.Fatal("NewOpenAIClient accepted invalid key or model")
			}
		})
	}
	if _, err := NewOpenAIClient("https://provider.example/v1", testOpenAIKey, "org/model:latest"); err != nil {
		t.Fatalf("valid base URL, key, and model rejected: %v", err)
	}
}

func TestOpenAIEndpointKeepsConfiguredBasePath(t *testing.T) {
	base, err := parseOpenAIBaseURL("https://provider.example/api/v1")
	if err != nil {
		t.Fatal(err)
	}
	for endpoint, want := range map[string]string{
		"models":           "/api/v1/models",
		"chat/completions": "/api/v1/chat/completions",
	} {
		got, err := openAIEndpointURL(base, endpoint)
		if err != nil || got.Path != want || got.Host != "provider.example" || got.Scheme != "https" {
			t.Fatalf("endpoint %q = %#v, %v; want path %q", endpoint, got, err, want)
		}
	}
	base, err = parseOpenAIBaseURL("https://provider.example/v1/")
	if err == nil {
		t.Fatal("provider parser accepted a trailing slash that settings validation rejects")
	}
}

func TestOpenAIAddressesMustBePublicUnicast(t *testing.T) {
	for _, test := range []struct {
		address string
		want    bool
	}{
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"2606:4700:4700::1111", true},
		{"2001:4860:4860::8888", true},
		{"0.1.2.3", false},
		{"10.1.2.3", false},
		{"100.64.0.1", false},
		{"127.0.0.1", false},
		{"169.254.1.2", false},
		{"172.31.1.2", false},
		{"192.0.2.1", false},
		{"192.168.1.1", false},
		{"198.18.0.1", false},
		{"198.51.100.1", false},
		{"203.0.113.1", false},
		{"224.0.0.1", false},
		{"240.0.0.1", false},
		{"::", false},
		{"::1", false},
		{"::ffff:192.168.1.1", false},
		{"64:ff9b::a00:1", false},
		{"100::1", false},
		{"2001:db8::1", false},
		{"2002::1", false},
		{"3fff::1", false},
		{"fd00::1", false},
		{"fe80::1", false},
		{"ff02::1", false},
	} {
		t.Run(test.address, func(t *testing.T) {
			address := netip.MustParseAddr(test.address)
			if got := isPublicOpenAIIP(address); got != test.want {
				t.Fatalf("isPublicOpenAIIP(%s) = %v, want %v", address, got, test.want)
			}
		})
	}
}

func TestSafeOpenAIDialerChecksEveryResolvedAddressBeforeDial(t *testing.T) {
	unsafeSets := [][]netip.Addr{
		{netip.MustParseAddr("127.0.0.1")},
		{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.0.0.2")},
		{},
	}
	for _, addresses := range unsafeSets {
		dialCalls := 0
		dialer := &safeOpenAIDialer{
			host:     "provider.example",
			port:     "443",
			resolver: fixedOpenAIResolver(addresses),
			dialContext: func(context.Context, string, string) (net.Conn, error) {
				dialCalls++
				return nil, errors.New("unexpected dial")
			},
		}
		if _, err := dialer.DialContext(context.Background(), "tcp", "provider.example:443"); err == nil {
			t.Fatalf("unsafe resolver results %#v were accepted", addresses)
		}
		if dialCalls != 0 {
			t.Fatalf("dialed before rejecting resolver results %#v", addresses)
		}
	}

	var dialAddress string
	dialer := &safeOpenAIDialer{
		host:     "provider.example",
		port:     "443",
		resolver: fixedOpenAIResolver([]netip.Addr{netip.MustParseAddr("8.8.8.8")}),
		dialContext: func(_ context.Context, network, address string) (net.Conn, error) {
			dialAddress = network + ":" + address
			return nil, errors.New("stop after approved address")
		},
	}
	if _, err := dialer.DialContext(context.Background(), "tcp", "provider.example:443"); err == nil {
		t.Fatal("expected injected dial to fail")
	}
	if dialAddress != "tcp:8.8.8.8:443" {
		t.Fatalf("dial destination = %q; DNS hostname was not pinned to its validated address", dialAddress)
	}
	if _, err := dialer.DialContext(context.Background(), "tcp", "attacker.example:443"); err == nil {
		t.Fatal("dialer accepted a host different from the credential-bound host")
	}
}

type fixedOpenAIResolver []netip.Addr

func (r fixedOpenAIResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return append([]netip.Addr(nil), r...), nil
}

func TestListOpenAIModelsUsesBearerKeyAndRejectsMalformedResponses(t *testing.T) {
	var body = `{"data":[{"id":"model-a","object":"model","provider_extra":{"ok":true}},{"id":"org/model:2"}]}`
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/models" {
			t.Errorf("model discovery request = %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer "+testOpenAIKey {
			t.Errorf("model discovery Authorization = %q", r.Header.Get("Authorization"))
		}
		_, _ = io.WriteString(w, body)
	}))
	defer server.Close()
	base, err := parseOpenAIBaseURL("https://provider.example/api/v1")
	if err != nil {
		t.Fatal(err)
	}
	models, err := listOpenAIModelsWithClient(context.Background(), base, testOpenAIKey, openAITestHTTPClient(t, server))
	if err != nil || len(models) != 2 || models[0].ID != "model-a" || models[1].ID != "org/model:2" {
		t.Fatalf("ListOpenAIModels() = %#v, %v", models, err)
	}

	invalidBodies := map[string]string{
		"malformed json":        `{"data":[`,
		"duplicate json key":    `{"data":[],"data":[]}`,
		"missing data":          `{"models":[]}`,
		"null data":             `{"data":null}`,
		"duplicate model ID":    `{"data":[{"id":"same"},{"id":"same"}]}`,
		"invalid model ID":      `{"data":[{"id":"bad model"}]}`,
		"oversized model ID":    `{"data":[{"id":"` + strings.Repeat("m", maxOpenAIModelIDBytes+1) + `"}]}`,
		"trailing JSON value":   `{"data":[]} {}`,
		"invalid model element": `{"data":[null]}`,
	}
	for name, invalidBody := range invalidBodies {
		t.Run(name, func(t *testing.T) {
			body = invalidBody
			if _, err := listOpenAIModelsWithClient(context.Background(), base, testOpenAIKey, openAITestHTTPClient(t, server)); !errors.Is(err, ErrProviderUnavailable) {
				t.Fatalf("malformed model listing error = %v", err)
			}
		})
	}
	body = `{"data":` + strings.Repeat(" ", maxOpenAIModelResponseBytes) + `[]}`
	if _, err := listOpenAIModelsWithClient(context.Background(), base, testOpenAIKey, openAITestHTTPClient(t, server)); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("oversized listing error = %v", err)
	}
	entries := make([]string, maxOpenAIModelCount+1)
	for index := range entries {
		entries[index] = fmt.Sprintf(`{"id":"m-%d"}`, index)
	}
	body = `{"data":[` + strings.Join(entries, ",") + `]}`
	if _, err := listOpenAIModelsWithClient(context.Background(), base, testOpenAIKey, openAITestHTTPClient(t, server)); !errors.Is(err, ErrProviderUnavailable) {
		t.Fatalf("too many models error = %v", err)
	}
}

func TestOpenAIClientSendsMultipleToolRoundsWithCallIDs(t *testing.T) {
	var requests int
	toolRuns := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if r.Method != http.MethodPost || r.URL.Path != "/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer "+testOpenAIKey {
			t.Errorf("chat request = %s %s auth=%q", r.Method, r.URL.Path, r.Header.Get("Authorization"))
		}
		var request openAIRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		if request.Model != "test-model" || request.Stream || request.Temperature != 0 || request.MaxTokens != 256 || len(request.Tools) != 2 {
			t.Errorf("chat settings/tools = %#v", request)
		}
		switch requests {
		case 1:
			if len(request.Messages) != 2 || request.Messages[0].Role != "system" || request.Messages[1].Content == nil || *request.Messages[1].Content != "inspect both" || request.ToolChoice != "auto" {
				t.Errorf("initial messages/tool choice = %#v, %q", request.Messages, request.ToolChoice)
			}
			_, _ = io.WriteString(w, `{"id":"response-1","object":"chat.completion","model":"test-model","choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"call-first","type":"function","function":{"name":"inspect_a","arguments":"{\"item\":\"a\"}"}}]}}],"usage":{"prompt_tokens":10,"completion_tokens":2}}`)
		case 2:
			if len(request.Messages) != 4 || request.Messages[2].ToolCalls[0].ID != "call-first" || request.Messages[3].Role != "tool" || request.Messages[3].ToolCallID != "call-first" || request.Messages[3].Content == nil || *request.Messages[3].Content != `{"result":"a"}` {
				t.Errorf("first tool result was not correlated: %#v", request.Messages)
			}
			writeOpenAIToolCallResponse(t, w, "call-second", "inspect_b", `{"item":"b"}`)
		case 3:
			if len(request.Messages) != 6 || request.Messages[4].ToolCalls[0].ID != "call-second" || request.Messages[5].Role != "tool" || request.Messages[5].ToolCallID != "call-second" {
				t.Errorf("second tool result was not correlated: %#v", request.Messages)
			}
			writeOpenAIFinalResponse(t, w, "all good")
		default:
			t.Errorf("unexpected chat request %d", requests)
		}
	}))
	defer server.Close()
	client := newOpenAITestClient(t, server)
	tools := []Tool{
		{Name: "inspect_a", Description: "Inspect A", Parameters: json.RawMessage(`{"type":"object","properties":{"item":{"type":"string"}},"required":["item"],"additionalProperties":false}`), Run: func(_ context.Context, args json.RawMessage) (any, error) {
			toolRuns++
			if string(args) != `{"item":"a"}` {
				t.Errorf("inspect_a arguments = %s", args)
			}
			return map[string]string{"result": "a"}, nil
		}},
		{Name: "inspect_b", Description: "Inspect B", Parameters: json.RawMessage(`{"type":"object"}`), Run: func(_ context.Context, args json.RawMessage) (any, error) {
			toolRuns++
			if string(args) != `{"item":"b"}` {
				t.Errorf("inspect_b arguments = %s", args)
			}
			return map[string]string{"result": "b"}, nil
		}},
	}
	result, err := client.Turn(context.Background(), "inspect both", tools)
	if err != nil || result.Reply != "all good" || requests != 3 || toolRuns != 2 || len(result.ToolsUsed) != 2 || result.ToolsUsed[0] != "inspect_a" || result.ToolsUsed[1] != "inspect_b" {
		t.Fatalf("Turn() = %#v, %v; requests=%d toolRuns=%d", result, err, requests, toolRuns)
	}
}

func TestOpenAIClientRejectsUnknownMalformedDuplicateAndExcessiveToolCalls(t *testing.T) {
	oversizedArguments := `{"value":"` + strings.Repeat("x", MaxToolArgumentBytes) + `"}`
	tests := []struct {
		name        string
		calls       []openAIToolCall
		wantInvokes int
	}{
		{name: "unknown tool", calls: []openAIToolCall{{ID: "unknown-1", Type: "function", Function: openAIToolCallFunction{Name: "unknown", Arguments: `{}`}}}},
		{name: "invalid call ID", calls: []openAIToolCall{{ID: "bad id", Type: "function", Function: openAIToolCallFunction{Name: "known", Arguments: `{}`}}}},
		{name: "invalid arguments", calls: []openAIToolCall{{ID: "call-bad-args", Type: "function", Function: openAIToolCallFunction{Name: "known", Arguments: `{broken`}}}},
		{name: "oversized arguments", calls: []openAIToolCall{{ID: "call-large-args", Type: "function", Function: openAIToolCallFunction{Name: "known", Arguments: oversizedArguments}}}},
		{name: "duplicate call IDs", calls: []openAIToolCall{
			{ID: "call-duplicate", Type: "function", Function: openAIToolCallFunction{Name: "known", Arguments: `{}`}},
			{ID: "call-duplicate", Type: "function", Function: openAIToolCallFunction{Name: "known", Arguments: `{}`}},
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var invokes int
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				writeOpenAIToolCallsResponse(t, w, test.calls...)
			}))
			defer server.Close()
			client := newOpenAITestClient(t, server)
			tool := Tool{Name: "known", Description: "Known", Parameters: json.RawMessage(`{"type":"object"}`), Run: func(context.Context, json.RawMessage) (any, error) {
				invokes++
				return map[string]string{"ok": "yes"}, nil
			}}
			if _, err := client.Turn(context.Background(), "run", []Tool{tool}); !errors.Is(err, ErrProviderUnavailable) {
				t.Fatalf("Turn error = %v", err)
			}
			if invokes != test.wantInvokes {
				t.Fatalf("invoked %d tools, want %d", invokes, test.wantInvokes)
			}
		})
	}

	tooManyCalls := make([]openAIToolCall, MaxToolCalls+1)
	for index := range tooManyCalls {
		tooManyCalls[index] = openAIToolCall{ID: fmt.Sprintf("call-%d", index), Type: "function", Function: openAIToolCallFunction{Name: "known", Arguments: `{}`}}
	}
	var invoked int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeOpenAIToolCallsResponse(t, w, tooManyCalls...)
	}))
	defer server.Close()
	client := newOpenAITestClient(t, server)
	tool := Tool{Name: "known", Description: "Known", Parameters: json.RawMessage(`{"type":"object"}`), Run: func(context.Context, json.RawMessage) (any, error) {
		invoked++
		return nil, nil
	}}
	if _, err := client.Turn(context.Background(), "run", []Tool{tool}); !errors.Is(err, ErrProviderUnavailable) || invoked != 0 {
		t.Fatalf("excess call response = err %v, invoked %d; want rejection before invocation", err, invoked)
	}
}

func TestOpenAIClientUsesMinecraftControlGuidanceAndReturnsTypedHostAction(t *testing.T) {
	var requests int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		var request openAIRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(*request.Messages[0].Content, "HomeOS household assistant") ||
			!strings.Contains(*request.Messages[0].Content, "directly and unambiguously") ||
			!strings.Contains(*request.Messages[0].Content, "server readiness or reachability") ||
			strings.Contains(*request.Messages[0].Content, "You are the read-only") {
			t.Fatalf("Minecraft control system guidance is missing or read-only (base=%v direct=%v readiness=%v readOnly=%v): %s",
				strings.Contains(*request.Messages[0].Content, "HomeOS household assistant"), strings.Contains(*request.Messages[0].Content, "directly and unambiguously"),
				strings.Contains(*request.Messages[0].Content, "server readiness or reachability"), strings.Contains(*request.Messages[0].Content, "You are the read-only"), *request.Messages[0].Content)
		}
		if requests == 1 {
			writeOpenAIToolCallResponse(t, w, "call-minecraft", "control_minecraft_server", `{"operation":"restart"}`)
			return
		}
		if len(request.Messages) != 4 || request.Messages[3].Role != "tool" || request.Messages[3].ToolCallID != "call-minecraft" ||
			request.Messages[3].Content == nil || !strings.Contains(*request.Messages[3].Content, `"confirmation":"host-command-succeeded"`) {
			t.Fatalf("Minecraft result was not correlated to its tool call: %#v", request.Messages)
		}
		writeOpenAIFinalResponse(t, w, "Restart accepted by host.")
	}))
	defer server.Close()
	client := newOpenAITestClient(t, server)
	tool := Tool{Name: "control_minecraft_server", Description: "Run one fixed Minecraft server lifecycle command", Parameters: json.RawMessage(`{"type":"object","properties":{"operation":{"type":"string","enum":["start","stop","restart"]}},"required":["operation"],"additionalProperties":false}`), Run: func(context.Context, json.RawMessage) (any, error) {
		return map[string]string{"operation": "restart", "state": "accepted", "confirmation": "host-command-succeeded"}, nil
	}}
	result, err := client.Turn(context.Background(), "Restart the Minecraft server", []Tool{tool})
	expected := Action{Type: "minecraft_server_control", Operation: "restart", State: "accepted"}
	if err != nil || result.Reply != "Restart accepted by host." || len(result.Actions) != 1 || result.Actions[0] != expected ||
		len(result.ToolsUsed) != 1 || result.ToolsUsed[0] != "control_minecraft_server" || requests != 2 || !isOpenAIMutatingTool("control_minecraft_server") {
		t.Fatalf("Turn() = %#v, %v; requests=%d", result, err, requests)
	}
	if _, ok := parseOpenAIAction("control_minecraft_server", []byte(`{"operation":"start","state":"accepted","confirmation":"false"}`)); ok {
		t.Fatal("accepted a Minecraft action without host-command confirmation")
	}
}

func TestOpenAIClientSharesMutationLimitBetweenAppAndMinecraft(t *testing.T) {
	var requests, appInvoked, minecraftInvoked int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests == 1 {
			writeOpenAIToolCallsResponse(t, w,
				openAIToolCall{ID: "call-app", Type: "function", Function: openAIToolCallFunction{Name: "request_app_action", Arguments: `{"appId":"memos","operation":"start"}`}},
				openAIToolCall{ID: "call-minecraft", Type: "function", Function: openAIToolCallFunction{Name: "control_minecraft_server", Arguments: `{"operation":"start"}`}},
			)
			return
		}
		var request openAIRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		if len(request.Messages) != 5 || request.Messages[4].ToolCallID != "call-minecraft" || request.Messages[4].Role != "tool" ||
			request.Messages[4].Content == nil || !strings.Contains(*request.Messages[4].Content, "unavailable") {
			t.Fatalf("Minecraft action was not denied after app action: %#v", request.Messages)
		}
		writeOpenAIFinalResponse(t, w, "The app request was queued.")
	}))
	defer server.Close()
	client := newOpenAITestClient(t, server)
	tools := []Tool{
		{Name: "request_app_action", Description: "Queue app lifecycle action", Parameters: json.RawMessage(`{"type":"object"}`), Run: func(context.Context, json.RawMessage) (any, error) {
			appInvoked++
			return map[string]string{"appId": "memos", "operation": "start", "jobId": "0123456789abcdef0123456789abcdef", "state": "queued"}, nil
		}},
		{Name: "control_minecraft_server", Description: "Control Minecraft server lifecycle", Parameters: json.RawMessage(`{"type":"object"}`), Run: func(context.Context, json.RawMessage) (any, error) {
			minecraftInvoked++
			return map[string]string{"operation": "start", "state": "accepted", "confirmation": "host-command-succeeded"}, nil
		}},
	}
	result, err := client.Turn(context.Background(), "Start the Memos app and Minecraft server", tools)
	if err != nil || requests != 2 || appInvoked != 1 || minecraftInvoked != 0 || len(result.Actions) != 1 || result.Actions[0].Type != "app_lifecycle" {
		t.Fatalf("cross-feature mutation limit failed: result=%#v err=%v requests=%d app=%d Minecraft=%d", result, err, requests, appInvoked, minecraftInvoked)
	}
}

func TestOpenAIMutatingToolsAreLimitedToOneActionPerTurn(t *testing.T) {
	appAction := `{"appId":"memos","operation":"start"}`
	calls := []openAIToolCall{
		{ID: "call-one", Type: "function", Function: openAIToolCallFunction{Name: "request_app_action", Arguments: appAction}},
		{ID: "call-two", Type: "function", Function: openAIToolCallFunction{Name: "request_app_action", Arguments: appAction}},
	}
	var requests int
	var invoked int
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		if requests == 1 {
			writeOpenAIToolCallsResponse(t, w, calls...)
			return
		}
		var request openAIRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Fatal(err)
		}
		if len(request.Messages) != 5 || request.Messages[3].ToolCallID != "call-one" || request.Messages[4].ToolCallID != "call-two" || request.Messages[4].Content == nil || !strings.Contains(*request.Messages[4].Content, "unavailable") {
			t.Errorf("second action was not returned as unavailable: %#v", request.Messages)
		}
		writeOpenAIFinalResponse(t, w, "one action queued")
	}))
	defer server.Close()
	client := newOpenAITestClient(t, server)
	tool := Tool{Name: "request_app_action", Description: "Queue app action", Parameters: json.RawMessage(`{"type":"object"}`), Run: func(context.Context, json.RawMessage) (any, error) {
		invoked++
		return map[string]string{"appId": "memos", "operation": "start", "jobId": "0123456789abcdef0123456789abcdef", "state": "queued"}, nil
	}}
	result, err := client.Turn(context.Background(), "start Memos", []Tool{tool})
	if err != nil || result.Reply != "one action queued" || len(result.Actions) != 1 || result.Actions[0].AppID != "memos" || invoked != 1 {
		t.Fatalf("Turn() = %#v, %v; invoked=%d", result, err, invoked)
	}
}

func TestOpenAIClientRejectsInputLimitsAndResponseLimits(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		writeOpenAIFinalResponse(t, w, "ok")
	}))
	defer server.Close()
	client := newOpenAITestClient(t, server)
	if _, err := client.Turn(context.Background(), strings.Repeat("x", MaxPromptBytes+1), nil); !errors.Is(err, ErrInvalidTurn) {
		t.Fatalf("oversized prompt error = %v", err)
	}
	tooManyTools := make([]Tool, MaxTools+1)
	for index := range tooManyTools {
		tooManyTools[index] = Tool{Name: fmt.Sprintf("tool%d", index), Description: "bounded", Parameters: json.RawMessage(`{"type":"object"}`), Run: func(context.Context, json.RawMessage) (any, error) { return nil, nil }}
	}
	if _, err := client.Turn(context.Background(), "status", tooManyTools); !errors.Is(err, ErrInvalidTurn) {
		t.Fatalf("too many tool definitions error = %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("invalid local input reached provider %d times", calls.Load())
	}

	for _, test := range []struct {
		name string
		body string
	}{
		{name: "oversized reply", body: `{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"` + strings.Repeat("x", MaxReplyBytes+1) + `"}}]}`},
		{name: "oversized response", body: strings.Repeat(" ", maxOpenAIResponseBytes+1)},
	} {
		t.Run(test.name, func(t *testing.T) {
			responseServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, test.body) }))
			defer responseServer.Close()
			responseClient := newOpenAITestClient(t, responseServer)
			if _, err := responseClient.Turn(context.Background(), "status", nil); !errors.Is(err, ErrProviderUnavailable) {
				t.Fatalf("oversized response error = %v", err)
			}
		})
	}
}

func TestOpenAIProviderErrorsRedirectsAndTimeoutsNeverLeakKey(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests, http.StatusBadGateway, http.StatusInternalServerError} {
		t.Run(fmt.Sprintf("status-%d", status), func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "provider response leaked "+testOpenAIKey, status)
			}))
			defer server.Close()
			client := newOpenAITestClient(t, server)
			_, err := client.Turn(context.Background(), "status", nil)
			if !errors.Is(err, ErrProviderUnavailable) || strings.Contains(err.Error(), testOpenAIKey) {
				t.Fatalf("provider failure error = %v", err)
			}
		})
	}

	var redirectTargetCalls atomic.Int32
	redirectTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { redirectTargetCalls.Add(1) }))
	defer redirectTarget.Close()
	redirectSource := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Redirect(w, &http.Request{Header: make(http.Header)}, redirectTarget.URL+"/collect?key="+url.QueryEscape(testOpenAIKey), http.StatusFound)
	}))
	defer redirectSource.Close()
	redirectClient := newOpenAITestClient(t, redirectSource)
	if _, err := redirectClient.Turn(context.Background(), "status", nil); !errors.Is(err, ErrProviderUnavailable) || strings.Contains(err.Error(), testOpenAIKey) {
		t.Fatalf("redirect error = %v", err)
	}
	if redirectTargetCalls.Load() != 0 {
		t.Fatalf("redirect target received %d requests", redirectTargetCalls.Load())
	}

	timeoutServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(100 * time.Millisecond)
		writeOpenAIFinalResponse(t, w, "late")
	}))
	defer timeoutServer.Close()
	timeoutClient := newOpenAITestClient(t, timeoutServer)
	timeoutClient.http.Timeout = 10 * time.Millisecond
	if _, err := timeoutClient.Turn(context.Background(), "status", nil); !errors.Is(err, ErrProviderUnavailable) || strings.Contains(err.Error(), testOpenAIKey) {
		t.Fatalf("timeout error = %v", err)
	}
}

func TestOpenAIHTTPClientIgnoresEnvironmentProxy(t *testing.T) {
	var proxyCalls atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { proxyCalls.Add(1) }))
	defer proxy.Close()
	t.Setenv("HTTP_PROXY", proxy.URL)
	t.Setenv("http_proxy", proxy.URL)
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("https_proxy", proxy.URL)
	t.Setenv("ALL_PROXY", proxy.URL)
	t.Setenv("all_proxy", proxy.URL)

	var providerCalls atomic.Int32
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		providerCalls.Add(1)
		writeOpenAIFinalResponse(t, w, "direct")
	}))
	defer provider.Close()
	client := newOpenAITestClient(t, provider)
	if _, err := client.Turn(context.Background(), "status", nil); err != nil {
		t.Fatalf("direct provider request failed: %v", err)
	}
	if providerCalls.Load() != 1 || proxyCalls.Load() != 0 {
		t.Fatalf("provider calls=%d proxy calls=%d", providerCalls.Load(), proxyCalls.Load())
	}
}

func TestOpenAIProductionHTTPClientKeepsTransportSecurityPolicy(t *testing.T) {
	base, err := parseOpenAIBaseURL("https://provider.example/v1")
	if err != nil {
		t.Fatal(err)
	}
	client, err := newOpenAIHTTPClient(base)
	if err != nil {
		t.Fatal(err)
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("production transport type = %T", client.Transport)
	}
	defer transport.CloseIdleConnections()
	if transport.Proxy != nil {
		t.Fatal("production transport must not read or use environment proxies")
	}
	if transport.TLSClientConfig == nil || transport.TLSClientConfig.MinVersion < tls.VersionTLS12 || transport.TLSClientConfig.InsecureSkipVerify {
		t.Fatalf("production TLS policy is not certificate-verifying TLS 1.2+: %#v", transport.TLSClientConfig)
	}
	if client.Timeout != openAIClientTimeout || client.CheckRedirect == nil {
		t.Fatalf("production timeout or redirect policy is missing: timeout=%s redirectConfigured=%v", client.Timeout, client.CheckRedirect != nil)
	}
	if err := client.CheckRedirect(&http.Request{}, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("production redirect policy returned %v", err)
	}
}

func TestOpenAIClientRejectsIncompatibleCompletionAndToolArguments(t *testing.T) {
	for _, body := range []string{
		`{"choices":[{"index":0,"finish_reason":"length","message":{"role":"assistant","content":"partial"}}]}`,
		`{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"ok","unexpected":true}}],"choices":[]}`,
		`{"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":"not empty","tool_calls":[]}}]}`,
		`{"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"call-1","type":"function","function":{"name":"known","arguments":"{}"}}]}}],"choices":[{"index":0}]}`,
	} {
		t.Run(fmt.Sprintf("body-%d", len(body)), func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) }))
			defer server.Close()
			client := newOpenAITestClient(t, server)
			tool := Tool{Name: "known", Description: "Known", Parameters: json.RawMessage(`{"type":"object"}`), Run: func(context.Context, json.RawMessage) (any, error) { return nil, nil }}
			if _, err := client.Turn(context.Background(), "status", []Tool{tool}); !errors.Is(err, ErrProviderUnavailable) {
				t.Fatalf("incompatible response error = %v", err)
			}
		})
	}
}

func newOpenAITestClient(t *testing.T, server *httptest.Server) *OpenAIClient {
	t.Helper()
	client, err := NewOpenAIClient("https://provider.example/v1", testOpenAIKey, "test-model")
	if err != nil {
		t.Fatalf("NewOpenAIClient() = %v", err)
	}
	client.http = openAITestHTTPClient(t, server)
	return client
}

func openAITestHTTPClient(t *testing.T, server *httptest.Server) *http.Client {
	t.Helper()
	if server == nil || server.Certificate() == nil {
		t.Fatal("TLS test server certificate is required")
	}
	transport := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // The test-only peer verifier below pins the exact httptest certificate.
			VerifyConnection: func(connection tls.ConnectionState) error {
				if len(connection.PeerCertificates) != 1 || !bytes.Equal(connection.PeerCertificates[0].Raw, server.Certificate().Raw) {
					return errors.New("unexpected test server certificate")
				}
				return nil
			},
		},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil || host != "provider.example" || port != "443" {
				return nil, errors.New("unexpected test provider host")
			}
			return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, network, server.Listener.Addr().String())
		},
	}
	return &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func writeOpenAIToolCallResponse(t *testing.T, w http.ResponseWriter, id, name, arguments string) {
	t.Helper()
	writeOpenAIToolCallsResponse(t, w, openAIToolCall{ID: id, Type: "function", Function: openAIToolCallFunction{Name: name, Arguments: arguments}})
}

func writeOpenAIToolCallsResponse(t *testing.T, w http.ResponseWriter, calls ...openAIToolCall) {
	t.Helper()
	writeOpenAIResponse(t, w, openAIResponse{Choices: []openAIChoice{{Index: 0, FinishReason: stringPointer("tool_calls"), Message: openAIMessage{Role: "assistant", ToolCalls: calls}}}})
}

func writeOpenAIFinalResponse(t *testing.T, w http.ResponseWriter, reply string) {
	t.Helper()
	writeOpenAIResponse(t, w, openAIResponse{Choices: []openAIChoice{{Index: 0, FinishReason: stringPointer("stop"), Message: openAIMessage{Role: "assistant", Content: stringPointer(reply)}}}})
}

func writeOpenAIResponse(t *testing.T, w http.ResponseWriter, response openAIResponse) {
	t.Helper()
	data, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(data)
}
