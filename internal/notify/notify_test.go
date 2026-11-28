package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBuildDigestHTML_RedesignedLayout(t *testing.T) {
	findings := []DigestFinding{
		{
			Package:   "lodash",
			Advisory:  "GHSA-35jh-r3h4-6jhm",
			Severity:  "HIGH",
			Priority:  "P0",
			State:     "VERIFIED",
			Reachable: true,
			Evidence:  "src/index.js:15",
			Snippet:   "_.template(str, { variable: req.query.v })",
			PRURL:     "https://github.com/owner/repo/pull/6",
			CIStatus:  "passed",
			Status:    "CI passed",
		},
		{
			Package:   "axios",
			Advisory:  "GHSA-cph5-m8f7-6c5x",
			Severity:  "HIGH",
			Priority:  "P2",
			State:     "VERIFIED",
			Reachable: true,
			Evidence:  "src/index.js:26",
			Snippet:   "axios.get(req.query.url)",
			PRURL:     "https://github.com/owner/repo/pull/5",
			CIStatus:  "passed",
			Status:    "CI passed",
		},
		{
			Package:   "qs",
			Advisory:  "GHSA-4mjr-xmp4-gh2g",
			Severity:  "HIGH",
			Priority:  "P3",
			State:     "INVESTIGATED",
			Reachable: false,
			Evidence:  "",
			PRURL:     "",
			CIStatus:  "",
		},
	}

	summary := DigestSummary{
		AdvisoriesDetected: 34,
		ReachableCount:     2,
		PRsOpened:          2,
		CIPassing:          2,
		UnreachableCount:   32,
	}

	html := BuildDigestHTML("owner", "repo", findings, summary)

	// Verify funnel cards
	if !strings.Contains(html, `<div class="funnel-val">34</div><div class="funnel-lbl">Advisories Detected</div>`) {
		t.Errorf("digest HTML missing Advisories Detected funnel card")
	}
	if !strings.Contains(html, `<div class="funnel-val" style="color: #dc2626;">2</div><div class="funnel-lbl">Reachable</div>`) {
		t.Errorf("digest HTML missing Reachable funnel card")
	}
	if !strings.Contains(html, `<div class="funnel-val" style="color: #2563eb;">2</div><div class="funnel-lbl">PRs Opened</div>`) {
		t.Errorf("digest HTML missing PRs Opened funnel card")
	}
	if !strings.Contains(html, `<div class="funnel-val" style="color: #16a34a;">2</div><div class="funnel-lbl">CI Passing</div>`) {
		t.Errorf("digest HTML missing CI Passing funnel card")
	}

	// Verify table has reachable findings
	if !strings.Contains(html, "lodash") || !strings.Contains(html, "GHSA-35jh-r3h4-6jhm") {
		t.Errorf("digest HTML missing reachable lodash finding")
	}
	if !strings.Contains(html, "axios") || !strings.Contains(html, "GHSA-cph5-m8f7-6c5x") {
		t.Errorf("digest HTML missing reachable axios finding")
	}

	// Verify table does NOT include unreachable findings
	if strings.Contains(html, "GHSA-4mjr-xmp4-gh2g") {
		t.Errorf("digest HTML table should not contain unreachable finding GHSA-4mjr-xmp4-gh2g")
	}

	// Verify unreachable summary line
	if !strings.Contains(html, "32 findings were evaluated with no reachable vulnerability paths found in this repository.") {
		t.Errorf("digest HTML missing unreachable count summary line")
	}
}

func TestFormatDiscordText_Escaping(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "code identifier _.template wrapped in backticks",
			input:    "Calls _.template with user input",
			expected: "Calls `_.template` with user input",
		},
		{
			name:     "code identifier JSON5.parse wrapped in backticks",
			input:    "Vulnerable JSON5.parse method called",
			expected: "Vulnerable `JSON5.parse` method called",
		},
		{
			name:     "escape unescaped underscore and asterisk outside backticks",
			input:    "some_variable * other_val",
			expected: "some\\_variable \\* other\\_val",
		},
		{
			name:     "already backticked identifier preserved without double escaping",
			input:    "Calls `_.template` and *wildcard*",
			expected: "Calls `_.template` and \\*wildcard\\*",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := FormatDiscordText(tc.input)
			if got != tc.expected {
				t.Errorf("FormatDiscordText(%q) = %q; want %q", tc.input, got, tc.expected)
			}
		})
	}
}

func TestDiscord_SendFindingAlert(t *testing.T) {
	var receivedPayload map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&receivedPayload)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	d := NewDiscord(server.URL)
	err := d.SendFindingAlert(context.Background(), "lodash", "4.17.19", "GHSA-35jh-r3h4-6jhm", "P0", "HIGH", "`src/index.js:16`", "PROPOSED", "Command injection via _.template options.variable.")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	embeds := receivedPayload["embeds"].([]interface{})
	e := embeds[0].(map[string]interface{})
	if !strings.Contains(e["title"].(string), "P0 vulnerability in lodash") {
		t.Errorf("title unexpected: %v", e["title"])
	}
	// Description must be single sentence summary with backticked code, not 3-part reasoning
	if !strings.Contains(e["description"].(string), "`_.template`") {
		t.Errorf("description should have code identifier wrapped: %v", e["description"])
	}

	fields := e["fields"].([]interface{})
	if len(fields) != 6 {
		t.Fatalf("expected 6 fields, got %d", len(fields))
	}
}

func TestDiscord_SendPRAlert(t *testing.T) {
	var receivedPayload map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&receivedPayload)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	d := NewDiscord(server.URL)
	err := d.SendPRAlert(context.Background(), "lodash", "4.17.19", "4.17.21", "patch", "P0", "https://github.com/owner/repo/pull/13", 13)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	embeds := receivedPayload["embeds"].([]interface{})
	e := embeds[0].(map[string]interface{})
	if !strings.Contains(e["title"].(string), "PR opened for lodash") {
		t.Errorf("title unexpected: %v", e["title"])
	}
}

func TestDiscord_SendCIAlert(t *testing.T) {
	var receivedPayload map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&receivedPayload)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	d := NewDiscord(server.URL)

	// Test passed with Actions run URL
	err := d.SendCIAlert(context.Background(), "axios", "https://github.com/owner/repo/pull/5", "https://github.com/owner/repo/actions/runs/12345", "CI passed ✅", true)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	embeds, _ := receivedPayload["embeds"].([]interface{})
	e0 := embeds[0].(map[string]interface{})
	if !strings.Contains(e0["title"].(string), "CI passed for axios") {
		t.Errorf("expected title to contain 'CI passed for axios', got %v", e0["title"])
	}
	if !strings.Contains(e0["description"].(string), "actions/runs/12345") {
		t.Errorf("description should contain actions run link")
	}

	// Test failed
	err = d.SendCIAlert(context.Background(), "axios", "https://github.com/owner/repo/pull/5", "https://github.com/owner/repo/actions/runs/12345", "CI failed ❌", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	embeds, _ = receivedPayload["embeds"].([]interface{})
	e1 := embeds[0].(map[string]interface{})
	if !strings.Contains(e1["title"].(string), "CI failed for axios") {
		t.Errorf("expected title to contain 'CI failed for axios', got %v", e1["title"])
	}
	if int(e1["color"].(float64)) != 0xFF0000 {
		t.Errorf("expected red color 0xFF0000 for failure, got %v", e1["color"])
	}
}

func TestDiscord_SendRevertAlert(t *testing.T) {
	var receivedPayload map[string]interface{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&receivedPayload)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	d := NewDiscord(server.URL)
	err := d.SendRevertAlert(context.Background(), "json5", "https://github.com/owner/repo/pull/14")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	embeds := receivedPayload["embeds"].([]interface{})
	e := embeds[0].(map[string]interface{})
	if !strings.Contains(e["title"].(string), "PR reverted by user for json5") {
		t.Errorf("title unexpected: %v", e["title"])
	}
}
