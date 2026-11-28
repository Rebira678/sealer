// Package notify provides notification dispatchers for Discord and email.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Discord sends alerts to a Discord webhook.
type Discord struct {
	WebhookURL string
	HTTPClient *http.Client
}

// NewDiscord creates a new Discord notifier. Returns nil if webhook URL is empty.
func NewDiscord(webhookURL string) *Discord {
	if webhookURL == "" {
		return nil
	}
	return &Discord{
		WebhookURL: webhookURL,
		HTTPClient: &http.Client{Timeout: 10 * time.Second},
	}
}

// DiscordEmbed represents a Discord embed object.
type DiscordEmbed struct {
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Color       int            `json:"color"`
	Fields      []DiscordField `json:"fields,omitempty"`
	Timestamp   string         `json:"timestamp,omitempty"`
}

// DiscordField represents a field in a Discord embed.
type DiscordField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline"`
}

// FormatDiscordText wraps code identifiers (e.g. _.template, JSON5.parse) in backticks
// and escapes unescaped '_' and '*' outside backticks so Discord does not render accidental italics.
func FormatDiscordText(input string) string {
	if input == "" {
		return ""
	}

	// Split by backticks to separate text inside vs outside code spans
	parts := strings.Split(input, "`")
	var result strings.Builder

	// Regex to identify code identifiers outside backticks:
	// Matches patterns like _.template, JSON5.parse, req.query.v, etc.
	identRegex := regexp.MustCompile(`\b([a-zA-Z0-9_$]+(?:\.[a-zA-Z0-9_$]+)+(?:\(\))?)\b`)

	for i, part := range parts {
		if i%2 == 1 {
			// Inside backticks: preserve exactly as-is
			result.WriteString("`")
			result.WriteString(part)
			result.WriteString("`")
		} else {
			// Outside backticks:
			// 1. Wrap known multi-part code identifiers in backticks
			wrapped := identRegex.ReplaceAllStringFunc(part, func(match string) string {
				return "`" + match + "`"
			})

			// 2. Escape any remaining unescaped '_' and '*'
			// Note: if wrapped by step 1, split again to only escape outside the newly created backticks
			subParts := strings.Split(wrapped, "`")
			for j, subPart := range subParts {
				if j%2 == 1 {
					result.WriteString("`")
					result.WriteString(subPart)
					result.WriteString("`")
				} else {
					escaped := strings.ReplaceAll(subPart, `\_`, `_`) // normalize
					escaped = strings.ReplaceAll(escaped, `\*`, `*`)
					escaped = strings.ReplaceAll(escaped, `_`, `\_`)
					escaped = strings.ReplaceAll(escaped, `*`, `\*`)
					result.WriteString(escaped)
				}
			}
		}
	}

	return result.String()
}

// Send sends a message with embeds to Discord.
func (d *Discord) Send(ctx context.Context, content string, embeds []DiscordEmbed) error {
	if d == nil {
		return nil
	}

	payload := map[string]interface{}{
		"content": content,
	}
	if len(embeds) > 0 {
		payload["embeds"] = embeds
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal discord payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", d.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create discord request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := d.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("discord webhook request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return fmt.Errorf("discord webhook error %d", resp.StatusCode)
	}

	log.Printf("[DISCORD] Alert sent successfully")
	return nil
}

// SendFindingAlert sends a formatted alert for a new reachable finding.
// Format: one-sentence summary, then fields: Package and version, Advisory, Priority, Severity, Evidence (file:line in code span), Status.
func (d *Discord) SendFindingAlert(ctx context.Context, pkg, version, advisory, priority, severity, evidence, status, summary string) error {
	colorMap := map[string]int{
		"P0": 0xFF0000, // Red
		"P1": 0xFF8C00, // Orange
		"P2": 0xFFBF00, // Amber
		"P3": 0x808080, // Grey
	}

	color := colorMap[priority]
	if color == 0 {
		color = 0x808080
	}

	desc := FormatDiscordText(summary)
	pkgVer := fmt.Sprintf("%s@%s", pkg, version)
	if version == "" {
		pkgVer = pkg
	}

	embed := DiscordEmbed{
		Title:       fmt.Sprintf("🔒 Sealer: %s vulnerability in %s", priority, pkg),
		Description: desc,
		Color:       color,
		Fields: []DiscordField{
			{Name: "Package & Version", Value: FormatDiscordText(pkgVer), Inline: true},
			{Name: "Advisory", Value: advisory, Inline: true},
			{Name: "Priority", Value: priority, Inline: true},
			{Name: "Severity", Value: severity, Inline: true},
			{Name: "Evidence", Value: evidence, Inline: true},
			{Name: "Status", Value: status, Inline: true},
		},
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}

	return d.Send(ctx, "", []DiscordEmbed{embed})
}

// SendPRAlert sends a formatted alert when a PR is opened.
// Format: package, "from -> to" versions, upgrade type, priority, PR link.
func (d *Discord) SendPRAlert(ctx context.Context, pkg, fromVer, toVer, upgradeType, priority, prURL string, prNumber int) error {
	embed := DiscordEmbed{
		Title:       fmt.Sprintf("🔧 Sealer: PR opened for %s", pkg),
		Description: fmt.Sprintf("[View Pull Request #%d on GitHub](%s)", prNumber, prURL),
		Color:       0x3498DB,
		Fields: []DiscordField{
			{Name: "Package", Value: FormatDiscordText(pkg), Inline: true},
			{Name: "Version Bump", Value: fmt.Sprintf("`%s` → `%s`", fromVer, toVer), Inline: true},
			{Name: "Upgrade Type", Value: upgradeType, Inline: true},
			{Name: "Priority", Value: priority, Inline: true},
			{Name: "Pull Request", Value: fmt.Sprintf("[#%d](%s)", prNumber, prURL), Inline: true},
		},
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}

	return d.Send(ctx, "", []DiscordEmbed{embed})
}

// SendCIAlert sends a formatted alert for CI pass or fail, including PR link and Actions run link.
func (d *Discord) SendCIAlert(ctx context.Context, pkg, prURL, actionsRunURL, ciResult string, passed bool) error {
	color := 0x00AA00
	icon := "✅"
	titleStatus := "CI passed"
	if !passed {
		color = 0xFF0000
		icon = "❌"
		titleStatus = "CI failed"
	}

	desc := fmt.Sprintf("[View Pull Request](%s)", prURL)
	if actionsRunURL != "" {
		desc = fmt.Sprintf("[View Pull Request](%s) · [View Actions Workflow Run](%s)", prURL, actionsRunURL)
	}

	fields := []DiscordField{
		{Name: "Package", Value: FormatDiscordText(pkg), Inline: true},
		{Name: "CI Status", Value: ciResult, Inline: true},
	}
	if prURL != "" {
		fields = append(fields, DiscordField{Name: "PR Link", Value: fmt.Sprintf("[Pull Request](%s)", prURL), Inline: true})
	}
	if actionsRunURL != "" {
		fields = append(fields, DiscordField{Name: "Actions Run", Value: fmt.Sprintf("[Workflow Run](%s)", actionsRunURL), Inline: true})
	}

	embed := DiscordEmbed{
		Title:       fmt.Sprintf("%s Sealer: %s for %s", icon, titleStatus, pkg),
		Description: desc,
		Color:       color,
		Fields:      fields,
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
	}

	return d.Send(ctx, "", []DiscordEmbed{embed})
}

// SendRevertAlert sends an alert when a PR is reverted by a user.
func (d *Discord) SendRevertAlert(ctx context.Context, pkg, prURL string) error {
	embed := DiscordEmbed{
		Title:       fmt.Sprintf("↩️ Sealer: PR reverted by user for %s", pkg),
		Description: fmt.Sprintf("Pull request was closed and remediation branch deleted for %s.", FormatDiscordText(pkg)),
		Color:       0x95A5A6, // Grey
		Fields: []DiscordField{
			{Name: "Package", Value: FormatDiscordText(pkg), Inline: true},
			{Name: "Status", Value: "PR reverted by user", Inline: true},
			{Name: "PR Link", Value: fmt.Sprintf("[Closed PR](%s)", prURL), Inline: true},
		},
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}

	return d.Send(ctx, "", []DiscordEmbed{embed})
}
