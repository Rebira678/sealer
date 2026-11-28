package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

// Email sends digest emails via Resend.
type Email struct {
	APIKey     string
	FromEmail  string
	ToEmail    string
	HTTPClient *http.Client
}

// NewEmail creates a new Email notifier. Returns nil if not configured.
func NewEmail(apiKey, from, to string) *Email {
	if apiKey == "" || from == "" || to == "" {
		return nil
	}
	return &Email{
		APIKey:     apiKey,
		FromEmail:  from,
		ToEmail:    to,
		HTTPClient: &http.Client{Timeout: 10 * time.Second},
	}
}

// SendResponse is the JSON body returned by Resend on success.
type SendResponse struct {
	ID string `json:"id"`
}

// Send sends an email via Resend and returns the message ID.
func (e *Email) Send(ctx context.Context, subject, htmlBody string) (string, error) {
	if e == nil {
		return "", nil
	}

	payload := map[string]interface{}{
		"from":    e.FromEmail,
		"to":      []string{e.ToEmail},
		"subject": subject,
		"html":    htmlBody,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal email payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", "https://api.resend.com/emails", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("create email request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+e.APIKey)

	resp, err := e.HTTPClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("resend request: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("resend error %d: %s", resp.StatusCode, string(respBody))
	}

	var sendResp SendResponse
	if err := json.Unmarshal(respBody, &sendResp); err != nil {
		// Not fatal — message was sent
		log.Printf("[EMAIL] Digest sent to %s (could not parse id)", e.ToEmail)
		return "", nil
	}

	log.Printf("[EMAIL] Digest sent to %s (id=%s)", e.ToEmail, sendResp.ID)
	return sendResp.ID, nil
}

// DigestFinding is a summary of one finding for the weekly digest.
type DigestFinding struct {
	Package   string
	Advisory  string
	Severity  string
	Priority  string
	State     string
	Reachable bool
	Evidence  string // file:line
	Snippet   string // code snippet to render in <code>
	PRURL     string
	CIStatus  string
	Status    string // PR open, CI passed, CI failed, awaiting approval, PR reverted
}

// DigestSummary holds funnel metrics for the digest.
type DigestSummary struct {
	AdvisoriesDetected int
	ReachableCount     int
	PRsOpened          int
	CIPassing          int
	UnreachableCount   int
	PendingCount       int
}

// SendWeeklyDigest builds and sends the weekly HTML digest email.
func (e *Email) SendWeeklyDigest(ctx context.Context, repoOwner, repoName string, findings []DigestFinding, summary DigestSummary) (string, error) {
	if e == nil {
		return "", nil
	}

	subject := fmt.Sprintf("🔒 Sealer weekly digest — %s/%s", repoOwner, repoName)
	html := BuildDigestHTML(repoOwner, repoName, findings, summary)
	return e.Send(ctx, subject, html)
}

// BuildDigestHTML renders a redesigned HTML digest with funnel, reachable findings, and unreachable summary.
func BuildDigestHTML(owner, repo string, findings []DigestFinding, summary DigestSummary) string {
	prLabel := "PRs Opened"
	if summary.PRsOpened == 1 {
		prLabel = "PR Opened"
	}
	advLabel := "Advisories Detected"
	if summary.AdvisoriesDetected == 1 {
		advLabel = "Advisory Detected"
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf(`<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><style>
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; color: #1e293b; background: #f8fafc; padding: 20px; }
.container { max-width: 800px; margin: 0 auto; background: #ffffff; border-radius: 8px; border: 1px solid #e2e8f0; padding: 24px; }
h2 { color: #0f172a; margin-top: 0; }
.funnel { display: flex; gap: 12px; margin: 20px 0; }
.funnel-card { flex: 1; background: #f1f5f9; border-radius: 6px; padding: 14px; text-align: center; }
.funnel-val { font-size: 24px; font-weight: bold; color: #0f172a; }
.funnel-lbl { font-size: 12px; color: #64748b; text-transform: uppercase; margin-top: 4px; }
table { border-collapse: collapse; width: 100%%; margin-top: 16px; font-size: 14px; }
th, td { border: 1px solid #e2e8f0; padding: 10px 12px; text-align: left; vertical-align: top; }
th { background: #0f172a; color: #ffffff; }
.P0 { color: #dc2626; font-weight: bold; background: #fee2e2; padding: 2px 6px; border-radius: 4px; display: inline-block; }
.P1 { color: #ea580c; font-weight: bold; background: #ffedd5; padding: 2px 6px; border-radius: 4px; display: inline-block; }
.P2 { color: #d97706; font-weight: bold; background: #fef3c7; padding: 2px 6px; border-radius: 4px; display: inline-block; }
.P3 { color: #64748b; }
.snippet { font-family: monospace; background: #f1f5f9; padding: 2px 4px; border-radius: 3px; font-size: 12px; }
.unreachable-note { margin-top: 20px; padding: 12px; background: #f0fdf4; border: 1px solid #bbf7d0; border-radius: 6px; color: #166534; font-size: 13px; }
.footer { margin-top: 24px; border-top: 1px solid #e2e8f0; padding-top: 12px; color: #94a3b8; font-size: 12px; }
</style></head>
<body>
<div class="container">
<h2>🔒 Sealer: Security Digest</h2>
<p>Repository: <strong>%s/%s</strong> &nbsp;·&nbsp; Generated: %s</p>

<!-- Funnel Metrics -->
<div class="funnel">
  <div class="funnel-card"><div class="funnel-val">%d</div><div class="funnel-lbl">%s</div></div>
  <div class="funnel-card"><div class="funnel-val" style="color: #dc2626;">%d</div><div class="funnel-lbl">Reachable</div></div>
  <div class="funnel-card"><div class="funnel-val" style="color: #2563eb;">%d</div><div class="funnel-lbl">%s</div></div>
  <div class="funnel-card"><div class="funnel-val" style="color: #16a34a;">%d</div><div class="funnel-lbl">CI Passing</div></div>
</div>

<h3>Reachable Vulnerabilities</h3>
`, owner, repo, time.Now().UTC().Format("2006-01-02 15:04 UTC"),
		summary.AdvisoriesDetected, advLabel, summary.ReachableCount, summary.PRsOpened, prLabel, summary.CIPassing))

	// Filter reachable findings only
	var reachable []DigestFinding
	for _, f := range findings {
		if f.Reachable {
			reachable = append(reachable, f)
		}
	}

	if len(reachable) == 0 {
		sb.WriteString("<p>✅ Zero reachable vulnerabilities detected.</p>")
	} else {
		sb.WriteString(`<table>
<tr><th>Package</th><th>Advisory</th><th>Priority</th><th>Evidence</th><th>Status</th><th>PR Link</th></tr>
`)
		for _, f := range reachable {
			prLink := "—"
			if f.PRURL != "" {
				prLink = fmt.Sprintf(`<a href="%s" target="_blank" style="color: #2563eb; text-decoration: none; font-weight: 500;">View PR &rarr;</a>`, f.PRURL)
			}
			statusLabel := f.Status
			if statusLabel == "" {
				if f.CIStatus == "passed" {
					statusLabel = "CI passed"
				} else if f.CIStatus == "failed" {
					statusLabel = "CI failed"
				} else if f.PRURL != "" {
					statusLabel = "PR open"
				} else {
					statusLabel = "awaiting approval"
				}
			}
			statusBadge := statusLabel
			switch statusLabel {
			case "CI passed":
				statusBadge = `<span style="color: #16a34a; font-weight: 500;">CI passed ✅</span>`
			case "CI failed":
				statusBadge = `<span style="color: #dc2626; font-weight: 500;">CI failed ❌</span>`
			case "PR open":
				statusBadge = `<span style="color: #2563eb; font-weight: 500;">PR open ⏳</span>`
			case "PR reverted":
				statusBadge = `<span style="color: #64748b; font-weight: 500;">PR reverted ↩️</span>`
			case "awaiting approval":
				statusBadge = `<span style="color: #d97706; font-weight: 500;">awaiting approval ⚠️</span>`
			}

			evidenceHTML := "—"
			if f.Evidence != "" {
				if f.Snippet != "" {
					evidenceHTML = fmt.Sprintf(`<span style="color:#64748b; font-size:12px;">%s</span><br><code>%s</code>`, f.Evidence, f.Snippet)
				} else {
					evidenceHTML = fmt.Sprintf(`<code>%s</code>`, f.Evidence)
				}
			}

			sb.WriteString(fmt.Sprintf(
				`<tr><td><strong>%s</strong></td><td>%s</td><td><span class="%s">%s</span></td><td>%s</td><td>%s</td><td>%s</td></tr>`,
				f.Package, f.Advisory, f.Priority, f.Priority, evidenceHTML, statusBadge, prLink,
			))
			sb.WriteString("\n")
		}
		sb.WriteString("</table>\n")
	}

	findWord := fmt.Sprintf("%d findings were", summary.UnreachableCount)
	if summary.UnreachableCount == 1 {
		findWord = "1 finding was"
	}

	if summary.PendingCount > 0 {
		pendingWord := fmt.Sprintf("%d findings awaiting investigation", summary.PendingCount)
		if summary.PendingCount == 1 {
			pendingWord = "1 finding awaiting investigation"
		}
		sb.WriteString(fmt.Sprintf(`
<div class="unreachable-note" style="background: #fffbeb; border-color: #fef3c7; color: #b45309; margin-top: 12px;">
  <strong>Pending analysis:</strong> %s (kept pending due to rate limits or retries exhausted).
</div>
`, pendingWord))
	}

	sb.WriteString(fmt.Sprintf(`
<div class="unreachable-note">
  <strong>Unreachable findings:</strong> %s evaluated with no reachable vulnerability paths found in this repository.
</div>

<div class="footer">
  Sent by <strong>Sealer</strong> — Autonomous Application Security Agent. Sealer never merges code. Any opened PR can be reviewed or closed from the dashboard.
</div>
</div>
</body></html>`, findWord))

	return sb.String()
}
