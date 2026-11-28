package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/rebira/sealer/internal/audit"
	"github.com/rebira/sealer/internal/models"
	"github.com/rebira/sealer/internal/policy"
)

// Agent runs bounded tool-calling loops against the Gemini API.
type Agent struct {
	GeminiAPIKey     string
	Model            string
	StepLimit        int
	TimeoutSecs      int
	AuditLogger      *audit.Logger
	RepoDir          string
	HTTPClient       *http.Client
	BackoffFunc      func(attempt int) time.Duration
	OnLLMCall        func(findingID *int64, step int, model, status string)
	currentFindingID *int64
	currentStep      int
	usageCache       map[string]string
	usageMu          sync.RWMutex
}

// New creates a new Agent.
func New(apiKey, model string, stepLimit, timeoutSecs int, auditLogger *audit.Logger) *Agent {
	if model == "" {
		model = "gemini-3.5-flash-lite"
	}
	return &Agent{
		GeminiAPIKey: apiKey,
		Model:        model,
		StepLimit:    stepLimit,
		TimeoutSecs:  timeoutSecs,
		AuditLogger:  auditLogger,
		HTTPClient: &http.Client{
			Timeout: 60 * time.Second,
		},
		usageCache: make(map[string]string),
	}
}

// SetRepoDir sets the local directory where the repo tarball was extracted and resets usage cache.
func (a *Agent) SetRepoDir(dir string) {
	a.RepoDir = dir
	a.usageMu.Lock()
	a.usageCache = make(map[string]string)
	a.usageMu.Unlock()
}

// GetPackageUsageSummary analyzes how a package is used in the repository once and caches the result.
func (a *Agent) GetPackageUsageSummary(pkgName string) string {
	a.usageMu.RLock()
	if summary, ok := a.usageCache[pkgName]; ok {
		a.usageMu.RUnlock()
		return summary
	}
	a.usageMu.RUnlock()

	a.usageMu.Lock()
	defer a.usageMu.Unlock()
	if summary, ok := a.usageCache[pkgName]; ok {
		return summary
	}

	depRes := a.toolListDependents(pkgName)
	dependents, _ := depRes["dependents"].([]map[string]interface{})
	if len(dependents) == 0 {
		summary := fmt.Sprintf("Package %s is not imported or used anywhere in the repository.", pkgName)
		a.usageCache[pkgName] = summary
		return summary
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Package %s usage in repository:\n", pkgName))
	for _, dep := range dependents {
		file, _ := dep["file"].(string)
		line, _ := dep["line"].(int)
		content, _ := dep["content"].(string)
		sb.WriteString(fmt.Sprintf("- %s:%d: %s\n", file, line, strings.TrimSpace(content)))

		// Also extract calls to package identifier in the same file
		fullFile := a.toolReadFile(file, 0, 0)
		if fileContent, ok := fullFile["content"].(string); ok {
			fileLines := strings.Split(fileContent, "\n")
			for idx, l := range fileLines {
				lineNum := idx + 1
				if lineNum == line {
					continue // already included import line
				}
				trimmed := strings.TrimSpace(l)
				// Look for usages (case-insensitive package name or lodash `_` alias)
				if strings.Contains(strings.ToLower(trimmed), strings.ToLower(pkgName)) || (pkgName == "lodash" && strings.Contains(trimmed, "_.")) {
					sb.WriteString(fmt.Sprintf("  Line %d: %s\n", lineNum, trimmed))
				}
			}
		}
	}

	summary := sb.String()
	a.usageCache[pkgName] = summary
	return summary
}

// systemPrompt is the prompt for the Gemini reachability investigation.
const systemPrompt = `You are a careful Application Security Engineer investigating whether a vulnerable npm package is actually used (reachable) in a codebase.

## Your task
Determine whether the vulnerable code path from the advisory is reachable in this project.

## Method
1. First, use search_repo to find all imports/requires of the vulnerable package (e.g. require('lodash'), import _ from 'lodash').
2. If found, use read_file to inspect the code around each match — look for the specific vulnerable function or pattern mentioned in the advisory.
3. Use get_advisory to understand exactly which functions or patterns are vulnerable.
4. Use list_dependents to check whether the dependency is direct or transitive.
5. If the package is imported, check whether the specific vulnerable function/method is actually called.

## Rules
- Precise vulnerability matching: Do NOT mark reachable simply because the package or a related function is imported. You must match the advisory's SPECIFIC vulnerable function, parameter, configuration option, or code path.
  * For lodash _.template (GHSA-35jh-r3h4-6jhm / CVE-2021-23337): The command injection vulnerability specifically occurs via the 'variable' option passed to _.template(text, options). Check if options.variable is actually specified with user input in the call (e.g. { variable: req.query.v }). If options.variable is present and controllable, mark reachable: true with high confidence. If options.variable is NOT passed, mark reachable: false.
  * For axios ReDoS (GHSA-cph5-m8f7-6c5x / CVE-2021-3749): The advisory concerns regex complexity in axios URL handling. In application code, observe whether untrusted input (e.g. req.query.url) is passed directly to axios.get(). State only what the repository code demonstrates: untrusted user query input is passed directly to axios.get() without sanitization. Do not cite internal library files (like buildURL) that are not present in repository source. Set confidence to 'medium' and priority to 'P2'.
- If the package is imported or a base function is called, but the specific vulnerable option/feature described in the advisory is NOT configured or used, you MUST mark reachable: false!
- Never cite the same file and line across multiple advisories unless that line demonstrably triggers the distinct vulnerable mechanism of each advisory.
- Say "reachable" only when you can cite a specific file and line where the exact vulnerable mechanism is invoked.
- Say "not reachable" when the package is never imported, OR when the package is imported but the specific vulnerable feature/option is not used.
- Distinguish between: the package being imported vs. the specific vulnerable feature being exercised.
- Keep reasoning on a single line; do not include unescaped raw newlines in JSON strings.
- Be decisive and efficient: 2 to 4 tool calls are usually enough to verify reachability. Once you see whether the specific vulnerable function/option is called, immediately emit your JSON verdict. Do not call redundant tools.

## Priority rubric
- P0: Reachable AND (critical or high severity) with a likely exploit path
- P1: Reachable AND high severity
- P2: Reachable AND medium severity, OR unreachable but critical severity
- P3: Unreachable AND low or medium severity

## Output
You MUST end with a JSON verdict and nothing else after it. The JSON must conform to this exact schema:
{
  "reachable": boolean,
  "confidence": "high" | "medium" | "low",
  "evidence": [{"file": "path/to/file.js", "line": 42, "snippet": "relevant code"}],
  "priority": "P0" | "P1" | "P2" | "P3",
  "fix_version": "version string",
  "upgrade_type": "patch" | "minor" | "major",
  "breaking_risk": "low" | "medium" | "high",
  "reasoning": "one paragraph explanation"
}

If not reachable, evidence should be an empty array [].
`

// geminiRequest represents a request to the Gemini API.
type geminiRequest struct {
	Contents          []geminiContent        `json:"contents"`
	Tools             []geminiToolDef        `json:"tools,omitempty"`
	SystemInstruction *geminiContent         `json:"systemInstruction,omitempty"`
	GenerationConfig  map[string]interface{} `json:"generationConfig,omitempty"`
}

type geminiContent struct {
	Role  string       `json:"role"`
	Parts []geminiPart `json:"parts"`
}

type geminiPart struct {
	Text             string                  `json:"text,omitempty"`
	ThoughtSignature string                  `json:"thoughtSignature,omitempty"`
	FunctionCall     *geminiFunctionCall     `json:"functionCall,omitempty"`
	FunctionResponse *geminiFunctionResponse `json:"functionResponse,omitempty"`
}

type geminiFunctionCall struct {
	ID   string                 `json:"id,omitempty"`
	Name string                 `json:"name"`
	Args map[string]interface{} `json:"args"`
}

type geminiFunctionResponse struct {
	ID       string                 `json:"id,omitempty"`
	Name     string                 `json:"name"`
	Response map[string]interface{} `json:"response"`
}

type geminiToolDef struct {
	FunctionDeclarations []geminiFunctionDecl `json:"functionDeclarations"`
}

type geminiFunctionDecl struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description"`
	Parameters  map[string]interface{} `json:"parameters"`
}

type geminiResponse struct {
	Candidates []struct {
		Content struct {
			Parts []geminiPart `json:"parts"`
			Role  string       `json:"role"`
		} `json:"content"`
		FinishReason string `json:"finishReason"`
	} `json:"candidates"`
	PromptFeedback *struct {
		BlockReason string `json:"blockReason"`
	} `json:"promptFeedback,omitempty"`
}

func isSafetyBlocked(resp *geminiResponse) bool {
	if resp == nil {
		return false
	}
	if resp.PromptFeedback != nil && resp.PromptFeedback.BlockReason != "" {
		return true
	}
	if len(resp.Candidates) == 0 {
		return true
	}
	if len(resp.Candidates) > 0 && resp.Candidates[0].FinishReason == "SAFETY" {
		return true
	}
	return false
}

// InvestigatePackage investigates all advisories for a single (package, version) in one pass,
// InvestigatePackage evaluates reachability for a batch of advisories affecting a package,
// collecting repository usage evidence once and issuing LLM calls in bounded chunks.
func (a *Agent) InvestigatePackage(ctx context.Context, findings []*models.Finding) (map[int64]*models.Verdict, error) {
	if len(findings) == 0 {
		return map[int64]*models.Verdict{}, nil
	}

	const chunkSize = 6
	if len(findings) > chunkSize {
		allVerdicts := make(map[int64]*models.Verdict, len(findings))
		for i := 0; i < len(findings); i += chunkSize {
			end := i + chunkSize
			if end > len(findings) {
				end = len(findings)
			}
			chunk := findings[i:end]
			chunkVerdicts, err := a.investigateFindingChunk(ctx, chunk)
			if err != nil {
				return nil, err
			}
			for k, v := range chunkVerdicts {
				allVerdicts[k] = v
			}
		}
		return allVerdicts, nil
	}

	return a.investigateFindingChunk(ctx, findings)
}

func (a *Agent) investigateFindingChunk(ctx context.Context, findings []*models.Finding) (map[int64]*models.Verdict, error) {
	if len(findings) == 0 {
		return map[int64]*models.Verdict{}, nil
	}
	if a.RepoDir == "" {
		return nil, fmt.Errorf("repo directory not set — call SetRepoDir first")
	}

	if a.TimeoutSecs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(a.TimeoutSecs)*time.Second)
		defer cancel()
	}

	first := findings[0]
	a.currentFindingID = &first.ID
	a.currentStep = 1

	// Collect codebase usage evidence once for this package
	usageSummary := a.GetPackageUsageSummary(first.Package)

	var advList strings.Builder
	for _, f := range findings {
		advList.WriteString(fmt.Sprintf("- Advisory %s (severity=%s, fix_version=%s): %s\n", f.AdvisoryID, f.Severity, f.FixVersion, f.Summary))
	}

	prompt := fmt.Sprintf(
		"Analyze all advisories affecting package %s@%s using this repository usage evidence:\n\n"+
			"**Repository Codebase Usage for %s:**\n%s\n\n"+
			"**Advisories to evaluate:**\n%s\n"+
			"For EVERY advisory, your 'reasoning' MUST strictly follow this three-part structure:\n"+
			"1. State the advisory's specific trigger condition in one clear sentence.\n"+
			"2. State whether the repository's code usage shows that specific trigger condition, explicitly citing file and line numbers (e.g. noting if a required configuration such as baseURL or a specific vulnerable method is present or absent).\n"+
			"3. State the final reachability verdict derived directly from that comparison.\n\n"+
			"Advisory trigger rules:\n"+
			"- For advisories involving baseURL or absolute URL bypass (e.g. GHSA-jr5f-v2jv-69x6), the trigger condition requires an axios instance with a configured baseURL. If there is no baseURL configured anywhere in the repository, the absolute-URL bypass does not apply and the advisory is not reachable.\n"+
			"- For advisories requiring specific functions (e.g. lodash _.template with variable option or JSON5.parse), cite the exact line and snippet.\n\n"+
			"Respond with ONLY a valid JSON object mapping each advisory ID to a verdict object matching the standard schema (reachable, confidence, evidence, priority, fix_version, upgrade_type, breaking_risk, reasoning).\n"+
			"Remember: for reachable=true, cite the exact file, line number, and code snippet from the usage above. For reachable=false, explain why the trigger condition is not met in the usage.",
		first.Package, first.CurrentVersion, first.Package, usageSummary, advList.String(),
	)

	contents := []geminiContent{{Role: "user", Parts: []geminiPart{{Text: prompt}}}}
	resp, err := a.callGemini(ctx, contents, nil)
	if err != nil {
		return nil, err
	}
	if isSafetyBlocked(resp) || len(resp.Candidates) == 0 {
		return nil, fmt.Errorf("model safety block")
	}

	parseBatch := func(r *geminiResponse) (map[string]json.RawMessage, error) {
		var texts []string
		for _, p := range r.Candidates[0].Content.Parts {
			if p.Text != "" {
				texts = append(texts, p.Text)
			}
		}
		rawJSON := extractJSON(strings.Join(texts, "\n"))
		if rawJSON == "" {
			return nil, fmt.Errorf("no JSON found in batch response")
		}
		var rawMap map[string]json.RawMessage
		if err := json.Unmarshal([]byte(sanitizeJSONStrings(rawJSON)), &rawMap); err != nil {
			return nil, fmt.Errorf("invalid batch verdict JSON: %w", err)
		}
		return rawMap, nil
	}

	rawMap, parseErr := parseBatch(resp)
	if parseErr != nil {
		// One retry on invalid JSON before failing to NEEDS_REVIEW
		log.Printf("   Batch JSON validation failed for %s@%s: %v. Retrying once...", first.Package, first.CurrentVersion, parseErr)
		a.currentStep = 2
		retryContents := append(contents,
			geminiContent{Role: "model", Parts: resp.Candidates[0].Content.Parts},
			geminiContent{Role: "user", Parts: []geminiPart{{Text: fmt.Sprintf(
				"Your previous response could not be parsed as valid JSON (%v). Respond with ONLY a raw valid JSON object mapping each advisory ID to its verdict object. No markdown fences or extra prose.",
				parseErr,
			)}}},
		)
		retryResp, retryErr := a.callGemini(ctx, retryContents, nil)
		if retryErr != nil {
			return nil, fmt.Errorf("invalid batch verdict JSON after retry: %w", retryErr)
		}
		if isSafetyBlocked(retryResp) || len(retryResp.Candidates) == 0 {
			return nil, fmt.Errorf("model safety block on retry")
		}
		rawMap, parseErr = parseBatch(retryResp)
		if parseErr != nil {
			return nil, fmt.Errorf("invalid batch verdict JSON after retry: %w", parseErr)
		}
	}

	results := make(map[int64]*models.Verdict, len(findings))
	for _, f := range findings {
		entry, ok := rawMap[f.AdvisoryID]
		if !ok {
			log.Printf("   ⚠️ Advisory %s missing from batch response for %s@%s — keeping in DETECTED", f.AdvisoryID, f.Package, f.CurrentVersion)
			continue
		}
		v, err := extractAndValidateVerdict(string(entry), f, a.RepoDir)
		if err != nil {
			log.Printf("   ⚠️ Verdict validation failed for %s (%s): %v — marking for NEEDS_REVIEW", f.AdvisoryID, f.Package, err)
			results[f.ID] = &models.Verdict{
				NeedsReview: true,
				Reasoning:   err.Error(),
				Model:       a.Model,
			}
			continue
		}
		v.Model = a.Model
		results[f.ID] = v
	}

	return results, nil
}

// Investigate runs the reachability analysis for a single finding.
func (a *Agent) Investigate(ctx context.Context, finding *models.Finding) (*models.Verdict, error) {
	if a.RepoDir == "" {
		return nil, fmt.Errorf("repo directory not set — call SetRepoDir first")
	}

	if a.TimeoutSecs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(a.TimeoutSecs)*time.Second)
		defer cancel()
	}

	a.currentFindingID = &finding.ID
	a.currentStep = 0

	// Get package usage summary (computed once and cached across advisories for this package)
	usageSummary := a.GetPackageUsageSummary(finding.Package)

	// Build the initial user message with package usage summary
	userMsg := fmt.Sprintf(
		"Investigate this vulnerability:\n\n"+
			"**Package:** %s\n"+
			"**Current version:** %s\n"+
			"**Advisory:** %s\n"+
			"**Severity:** %s\n"+
			"**Summary:** %s\n"+
			"**Known fix version:** %s\n\n"+
			"**Repository Codebase Usage for %s:**\n%s\n\n"+
			"Analyze whether the specific vulnerable function, option, or code pattern described in the advisory is reached by the codebase usage above.\n"+
			"If the vulnerable feature is not used, conclude with reachable=false.\n"+
			"If the vulnerable feature is used, conclude with reachable=true and cite the file, line number, and code snippet as evidence.\n"+
			"You may call tools to read more code if needed, or provide your final verdict directly using the verdict schema.",
		finding.Package, finding.CurrentVersion, finding.AdvisoryID,
		finding.Severity, finding.Summary, finding.FixVersion,
		finding.Package, usageSummary,
	)

	// Build tool definitions
	tools := a.buildToolDefinitions()

	// Conversation history
	contents := []geminiContent{
		{Role: "user", Parts: []geminiPart{{Text: userMsg}}},
	}

	safetyRetried := false

	// Run the tool-calling loop
	for step := 0; step < a.StepLimit; step++ {
		a.currentStep = step + 1
		if step > 0 {
			time.Sleep(1 * time.Second)
		}
		log.Printf("   Agent step %d/%d for %s", step+1, a.StepLimit, finding.Package)

		// On the final step, do not provide tools so the model is forced to return text.
		var activeTools []geminiToolDef
		if step < a.StepLimit-1 {
			activeTools = tools
		} else {
			// Append an explicit prompt forcing JSON output on the final step
			contents = append(contents, geminiContent{
				Role: "user",
				Parts: []geminiPart{{Text: fmt.Sprintf(
					"You have reached the final step. Provide your final verdict now as ONLY a valid JSON object matching this schema:\n"+
						"{\n"+
						"  \"reachable\": false,\n"+
						"  \"confidence\": \"high\",\n"+
						"  \"priority\": \"P3\",\n"+
						"  \"reasoning\": \"string explaining reachability\",\n"+
						"  \"evidence\": [],\n"+
						"  \"fix_version\": \"%s\",\n"+
						"  \"upgrade_type\": \"patch\",\n"+
						"  \"breaking_risk\": \"low\"\n"+
						"}",
					finding.FixVersion)}},
			})
		}

		resp, err := a.callGemini(ctx, contents, activeTools)
		if err != nil {
			return nil, fmt.Errorf("gemini call at step %d: %w", step, err)
		}

		// Safety block check
		if isSafetyBlocked(resp) {
			if !safetyRetried {
				safetyRetried = true
				log.Printf("   ⚠️ Gemini safety block encountered for %s — retrying once with neutral phrasing", finding.Package)
				neutralMsg := fmt.Sprintf(
					"Analyze package usage in this codebase:\n\n"+
						"**Package:** %s\n"+
						"**Current version:** %s\n"+
						"**Reference:** %s\n"+
						"**Severity:** %s\n"+
						"**Note:** Code analysis for package usage and configuration.\n"+
						"**Known fix version:** %s\n\n"+
						"Check whether this package and its functions are imported or invoked in the project.",
					finding.Package, finding.CurrentVersion, finding.AdvisoryID,
					finding.Severity, finding.FixVersion,
				)
				contents = []geminiContent{
					{Role: "user", Parts: []geminiPart{{Text: neutralMsg}}},
				}
				resp, err = a.callGemini(ctx, contents, activeTools)
			}
			if err != nil || isSafetyBlocked(resp) {
				return nil, fmt.Errorf("model safety block")
			}
		}

		candidate := resp.Candidates[0]
		contents = append(contents, geminiContent{
			Role:  "model",
			Parts: candidate.Content.Parts,
		})

		// Check for function calls
		var functionCalls []geminiFunctionCall
		var textParts []string
		for _, part := range candidate.Content.Parts {
			if part.FunctionCall != nil {
				functionCalls = append(functionCalls, *part.FunctionCall)
			}
			if part.Text != "" {
				textParts = append(textParts, part.Text)
			}
		}

		if len(functionCalls) > 0 {
			// Execute tool calls
			var responseParts []geminiPart
			for _, fc := range functionCalls {
				result := a.executeTool(ctx, fc.Name, fc.Args, finding)
				if a.AuditLogger != nil {
					a.AuditLogger.LogAgentStep(ctx, finding.ID, step, fc.Name, fc.Args, result, a.Model)
				}

				responseParts = append(responseParts, geminiPart{
					FunctionResponse: &geminiFunctionResponse{
						ID:       fc.ID,
						Name:     fc.Name,
						Response: result,
					},
				})
			}
			contents = append(contents, geminiContent{
				Role:  "user",
				Parts: responseParts,
			})
			if step >= a.StepLimit-2 {
				contents = append(contents, geminiContent{
					Role:  "user",
					Parts: []geminiPart{{Text: "You have gathered sufficient evidence. Do not call any more tools. Output ONLY the final JSON verdict object now."}},
				})
			}
			continue
		}

		// No function calls — check for verdict in text
		fullText := strings.Join(textParts, "\n")
		verdict, verdictErr := extractAndValidateVerdict(fullText, finding, a.RepoDir)
		if verdictErr == nil {
			verdict.Model = a.Model
			return verdict, nil
		}

		// Schema/evidence validation failed: retry once for valid JSON without consuming tool step budget
		log.Printf("   Schema/evidence validation failed at step %d: %v. Retrying once (separate from step budget)...", step, verdictErr)
		if a.AuditLogger != nil {
			a.AuditLogger.LogAgentStep(ctx, finding.ID, step, "invalid_json_retry", map[string]interface{}{"error": verdictErr.Error()}, map[string]interface{}{"status": "retrying"}, a.Model)
		}
		retryContents := append(contents, geminiContent{
			Role: "user",
			Parts: []geminiPart{{Text: fmt.Sprintf(
				"Your previous response did not produce a valid verdict JSON. Error: %v\n\n"+
					"CRITICAL REQUIREMENT: Respond with ONLY a raw valid JSON object. Do not include markdown code fences, no explanations before or after. Return ONLY the JSON object matching this schema:\n"+
					"{\n"+
					"  \"reachable\": false,\n"+
					"  \"confidence\": \"high\",\n"+
					"  \"priority\": \"P3\",\n"+
					"  \"reasoning\": \"string explaining reachability\",\n"+
					"  \"evidence\": [],\n"+
					"  \"fix_version\": \"%s\",\n"+
					"  \"upgrade_type\": \"patch\",\n"+
					"  \"breaking_risk\": \"low\"\n"+
					"}",
				verdictErr, finding.FixVersion)}},
		})
		retryResp, retryErr := a.callGemini(ctx, retryContents, nil)
		if retryErr == nil && !isSafetyBlocked(retryResp) && len(retryResp.Candidates) > 0 {
			var retryTexts []string
			for _, part := range retryResp.Candidates[0].Content.Parts {
				if part.Text != "" {
					retryTexts = append(retryTexts, part.Text)
				}
			}
			retryFullText := strings.Join(retryTexts, "\n")
			retryVerdict, retryVerdictErr := extractAndValidateVerdict(retryFullText, finding, a.RepoDir)
			if retryVerdictErr == nil {
				retryVerdict.Model = a.Model
				return retryVerdict, nil
			}
			verdictErr = retryVerdictErr
		}
		return nil, fmt.Errorf("invalid verdict JSON after retry: %w", verdictErr)
	}

	return nil, fmt.Errorf("step cap exceeded without producing a valid verdict")
}

// buildToolDefinitions creates the Gemini function declarations.
func (a *Agent) buildToolDefinitions() []geminiToolDef {
	return []geminiToolDef{
		{
			FunctionDeclarations: []geminiFunctionDecl{
				{
					Name:        "search_repo",
					Description: "Search files in the repository for a text pattern. Returns matching file paths, line numbers, and surrounding context. Use this to find imports, requires, and usage of packages.",
					Parameters: map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"pattern": map[string]interface{}{
								"type":        "string",
								"description": "Text pattern to search for (e.g. \"require('lodash')\" or \"import.*lodash\")",
							},
						},
						"required": []string{"pattern"},
					},
				},
				{
					Name:        "read_file",
					Description: "Read the contents of a file in the repository. Optionally specify a line range.",
					Parameters: map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"path": map[string]interface{}{
								"type":        "string",
								"description": "File path relative to the repository root",
							},
							"start_line": map[string]interface{}{
								"type":        "integer",
								"description": "Start line number (1-based, optional)",
							},
							"end_line": map[string]interface{}{
								"type":        "integer",
								"description": "End line number (1-based, optional)",
							},
						},
						"required": []string{"path"},
					},
				},
				{
					Name:        "get_advisory",
					Description: "Get details about a security advisory, including affected functions, version ranges, and fix information.",
					Parameters: map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"advisory_id": map[string]interface{}{
								"type":        "string",
								"description": "The advisory ID (e.g. GHSA-xxxx or CVE-xxxx)",
							},
						},
						"required": []string{"advisory_id"},
					},
				},
				{
					Name:        "list_dependents",
					Description: "List files that import or require a given package, distinguishing between direct and transitive dependencies.",
					Parameters: map[string]interface{}{
						"type": "object",
						"properties": map[string]interface{}{
							"package_name": map[string]interface{}{
								"type":        "string",
								"description": "npm package name to find dependents of",
							},
						},
						"required": []string{"package_name"},
					},
				},
			},
		},
	}
}

// executeTool runs a tool and returns the result.
func (a *Agent) executeTool(ctx context.Context, name string, args map[string]interface{}, finding *models.Finding) map[string]interface{} {
	switch name {
	case "search_repo":
		pattern, _ := args["pattern"].(string)
		return a.toolSearchRepo(pattern)
	case "read_file":
		path, _ := args["path"].(string)
		startLine := intFromArgs(args, "start_line")
		endLine := intFromArgs(args, "end_line")
		return a.toolReadFile(path, startLine, endLine)
	case "get_advisory":
		advisoryID, _ := args["advisory_id"].(string)
		return a.toolGetAdvisory(ctx, advisoryID)
	case "list_dependents":
		pkgName, _ := args["package_name"].(string)
		return a.toolListDependents(pkgName)
	default:
		return map[string]interface{}{"error": fmt.Sprintf("unknown tool: %s", name)}
	}
}

// toolSearchRepo searches the repo for a pattern.
func (a *Agent) toolSearchRepo(pattern string) map[string]interface{} {
	if pattern == "" {
		return map[string]interface{}{"error": "empty pattern"}
	}

	var matches []map[string]interface{}
	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		re, err = regexp.Compile("(?i)" + regexp.QuoteMeta(pattern))
		if err != nil {
			re = nil
		}
	}

	maxResults := 20
	err = filepath.Walk(a.RepoDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			base := filepath.Base(path)
			if base == "node_modules" || base == ".git" || base == "dist" || base == "build" {
				return filepath.SkipDir
			}
			return nil
		}

		// Only search JS/TS/JSON files
		ext := filepath.Ext(path)
		if ext != ".js" && ext != ".ts" && ext != ".jsx" && ext != ".tsx" && ext != ".json" && ext != ".mjs" && ext != ".cjs" {
			return nil
		}

		// Skip large files
		if info.Size() > 1*1024*1024 {
			return nil
		}

		relPath, _ := filepath.Rel(a.RepoDir, path)
		content, err := os.ReadFile(path)
		if err != nil {
			return nil
		}

		lines := strings.Split(string(content), "\n")
		for lineNum, line := range lines {
			matched := false
			if re != nil && re.MatchString(line) {
				matched = true
			} else if strings.Contains(strings.ToLower(line), strings.ToLower(pattern)) {
				matched = true
			}

			if matched && len(matches) < maxResults {
				matches = append(matches, map[string]interface{}{
					"file":    relPath,
					"line":    lineNum + 1,
					"content": strings.TrimSpace(line),
				})
			}
		}
		return nil
	})

	if err != nil {
		return map[string]interface{}{"error": err.Error()}
	}

	return map[string]interface{}{
		"matches": matches,
		"count":   len(matches),
	}
}

// toolReadFile reads a file from the repo.
func (a *Agent) toolReadFile(path string, startLine, endLine int) map[string]interface{} {
	if path == "" {
		return map[string]interface{}{"error": "empty path"}
	}

	// Security: prevent path traversal and arbitrary absolute path access.
	if filepath.IsAbs(path) || strings.HasPrefix(filepath.Clean(path), "..") {
		return map[string]interface{}{"error": "path traversal not allowed"}
	}
	fullPath := filepath.Join(a.RepoDir, filepath.Clean(path))
	safePrefix := filepath.Clean(a.RepoDir) + string(os.PathSeparator)
	if fullPath != filepath.Clean(a.RepoDir) && !strings.HasPrefix(fullPath, safePrefix) {
		return map[string]interface{}{"error": "path traversal not allowed"}
	}

	file, err := os.Open(fullPath)
	if err != nil {
		return map[string]interface{}{"error": fmt.Sprintf("file not found: %s", path)}
	}
	defer file.Close()

	var lines []string
	scanner := bufio.NewScanner(file)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		if startLine > 0 && lineNum < startLine {
			continue
		}
		if endLine > 0 && lineNum > endLine {
			break
		}
		lines = append(lines, scanner.Text())
		// Limit output
		if len(lines) > 100 {
			lines = append(lines, "... (truncated)")
			break
		}
	}

	actualStart := startLine
	if actualStart <= 0 {
		actualStart = 1
	}

	return map[string]interface{}{
		"path":       path,
		"start_line": actualStart,
		"end_line":   actualStart + len(lines) - 1,
		"content":    strings.Join(lines, "\n"),
	}
}

// toolGetAdvisory fetches advisory details from OSV.dev.
func (a *Agent) toolGetAdvisory(ctx context.Context, advisoryID string) map[string]interface{} {
	if advisoryID == "" {
		return map[string]interface{}{"error": "empty advisory ID"}
	}

	url := fmt.Sprintf("https://api.osv.dev/v1/vulns/%s", advisoryID)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return map[string]interface{}{"error": err.Error()}
	}

	resp, err := a.HTTPClient.Do(req)
	if err != nil {
		return map[string]interface{}{"error": err.Error()}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 50*1024))
	if err != nil {
		return map[string]interface{}{"error": err.Error()}
	}

	var advisory map[string]interface{}
	if err := json.Unmarshal(body, &advisory); err != nil {
		return map[string]interface{}{"error": "failed to parse advisory", "raw": string(body)}
	}

	// Extract relevant fields
	result := map[string]interface{}{
		"id":      advisory["id"],
		"summary": advisory["summary"],
		"details": advisory["details"],
	}

	if affected, ok := advisory["affected"].([]interface{}); ok {
		result["affected"] = affected
	}
	if aliases, ok := advisory["aliases"].([]interface{}); ok {
		result["aliases"] = aliases
	}

	return result
}

// toolListDependents finds files that import a package.
func (a *Agent) toolListDependents(pkgName string) map[string]interface{} {
	if pkgName == "" {
		return map[string]interface{}{"error": "empty package name"}
	}

	// Search for literal require and import statements (quote regex meta chars like parentheses)
	patterns := []string{
		regexp.QuoteMeta(fmt.Sprintf("require('%s')", pkgName)),
		regexp.QuoteMeta(fmt.Sprintf(`require("%s")`, pkgName)),
		regexp.QuoteMeta(fmt.Sprintf("from '%s'", pkgName)),
		regexp.QuoteMeta(fmt.Sprintf(`from "%s"`, pkgName)),
	}

	var dependents []map[string]interface{}
	seen := make(map[string]bool)

	for _, pattern := range patterns {
		result := a.toolSearchRepo(pattern)
		// toolSearchRepo returns []map[string]interface{} which may be nil.
		// When stored as interface{}, a nil slice still has the correct concrete
		// type so the assertion succeeds, but we guard with a second check.
		rawMatches, hasMatches := result["matches"]
		if !hasMatches || rawMatches == nil {
			continue
		}
		matches, ok := rawMatches.([]map[string]interface{})
		if !ok {
			continue
		}
		for _, m := range matches {
			file, _ := m["file"].(string)
			if !seen[file] {
				seen[file] = true
				dependents = append(dependents, map[string]interface{}{
					"file":    file,
					"line":    m["line"],
					"content": m["content"],
				})
			}
		}
	}

	// Check if it's a direct dependency by reading package.json
	isDirect := false
	pkgContent := a.toolReadFile("package.json", 0, 0)
	if content, ok := pkgContent["content"].(string); ok {
		isDirect = strings.Contains(content, fmt.Sprintf(`"%s"`, pkgName))
	}

	return map[string]interface{}{
		"package":    pkgName,
		"is_direct":  isDirect,
		"dependents": dependents,
		"count":      len(dependents),
	}
}

// IsPackageImported returns true if the package is imported or required in the repo.
func (a *Agent) IsPackageImported(pkgName string) bool {
	res := a.toolListDependents(pkgName)
	if count, ok := res["count"].(int); ok && count > 0 {
		return true
	}
	return false
}

// callGemini makes a request to the Gemini API.
func (a *Agent) callGemini(ctx context.Context, contents []geminiContent, tools []geminiToolDef) (*geminiResponse, error) {
	reqBody := geminiRequest{
		Contents: contents,
		Tools:    tools,
		SystemInstruction: &geminiContent{
			Parts: []geminiPart{{Text: systemPrompt}},
		},
		GenerationConfig: map[string]interface{}{
			"temperature":     0.0,
			"topP":            0.95,
			"maxOutputTokens": 8192,
		},
	}

	payload, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("marshal gemini request: %w", err)
	}

	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(14+attempt*4) * time.Second
			if a.BackoffFunc != nil {
				backoff = a.BackoffFunc(attempt)
			}
			log.Printf("   Gemini retry %d (backoff %v)", attempt, backoff)
			time.Sleep(backoff)
		}

		modelName := a.Model
		url := fmt.Sprintf("https://generativelanguage.googleapis.com/v1beta/models/%s:generateContent?key=%s", modelName, a.GeminiAPIKey)

		req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(payload))
		if err != nil {
			return nil, fmt.Errorf("create gemini request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("x-goog-api-key", a.GeminiAPIKey)

		resp, err := a.HTTPClient.Do(req)
		if err != nil {
			if a.OnLLMCall != nil {
				a.OnLLMCall(a.currentFindingID, a.currentStep, modelName, "error")
			}
			lastErr = fmt.Errorf("gemini request: %w", err)
			continue
		}

		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode == 404 {
			if a.OnLLMCall != nil {
				a.OnLLMCall(a.currentFindingID, a.currentStep, modelName, "404")
			}
			log.Printf("   Gemini model %s returned 404 (not available), switching permanently to gemini-3.5-flash-lite", modelName)
			a.Model = "gemini-3.5-flash-lite"
			lastErr = fmt.Errorf("gemini API error 404: %s", string(body))
			continue
		}

		if resp.StatusCode == 429 || resp.StatusCode >= 500 {
			if a.OnLLMCall != nil {
				a.OnLLMCall(a.currentFindingID, a.currentStep, modelName, fmt.Sprintf("%d", resp.StatusCode))
			}
			// Daily quota exhaustion or high demand: fail over to gemini-3.5-flash-lite immediately
			bodyStr := string(body)
			if (strings.Contains(bodyStr, "limit exceeded") || strings.Contains(bodyStr, "exceeded your current quota") || resp.StatusCode == 503) && a.Model != "gemini-3.5-flash-lite" {
				log.Printf("   Gemini model %s quota exceeded or unavailable, switching permanently to gemini-3.5-flash-lite", modelName)
				a.Model = "gemini-3.5-flash-lite"
				continue
			}

			lastErr = fmt.Errorf("gemini API error %d: %s", resp.StatusCode, string(body))
			log.Printf("   Gemini %s attempt %d returned %d", modelName, attempt, resp.StatusCode)
			continue
		}

		if resp.StatusCode != 200 {
			if a.OnLLMCall != nil {
				a.OnLLMCall(a.currentFindingID, a.currentStep, modelName, fmt.Sprintf("%d", resp.StatusCode))
			}
			return nil, fmt.Errorf("gemini API error %d: %s", resp.StatusCode, string(body))
		}

		if a.OnLLMCall != nil {
			a.OnLLMCall(a.currentFindingID, a.currentStep, modelName, "success")
		}

		var geminiResp geminiResponse
		if err := json.Unmarshal(body, &geminiResp); err != nil {
			return nil, fmt.Errorf("decode gemini response: %w", err)
		}

		return &geminiResp, nil
	}

	return nil, fmt.Errorf("gemini request failed after retries: %w", lastErr)
}

// extractAndValidateVerdict extracts and validates a JSON verdict from text.
func extractAndValidateVerdict(text string, finding *models.Finding, repoDir string) (*models.Verdict, error) {
	// Find JSON in the text
	jsonStr := extractJSON(text)
	if jsonStr == "" {
		return nil, fmt.Errorf("no JSON found in response")
	}

	sanitized := sanitizeJSONStrings(jsonStr)
	verdict, err := ValidateVerdict([]byte(sanitized))
	if err != nil {
		return nil, fmt.Errorf("invalid verdict: %w", err)
	}

	// Requirement 2: fix_version: take it from OSV's fixed-version data, not from the model.
	// If the model's value differs, log it and use OSV's.
	if finding.FixVersion != "" {
		if verdict.FixVersion != "" && verdict.FixVersion != finding.FixVersion {
			log.Printf("   Fix version override: model suggested %q, using OSV verified fix %q", verdict.FixVersion, finding.FixVersion)
		}
		verdict.FixVersion = finding.FixVersion
	}

	// Requirement 1: upgrade_type: compute in Go by comparing current_version and fix_version
	// with real semver parsing. Never trust the model for it.
	computedUpgradeType := policy.ComputeUpgradeType(finding.CurrentVersion, verdict.FixVersion)
	if verdict.UpgradeType != computedUpgradeType {
		log.Printf("   Upgrade type override: model suggested %q, Go semver computed %q for %s -> %s",
			verdict.UpgradeType, computedUpgradeType, finding.CurrentVersion, verdict.FixVersion)
		verdict.UpgradeType = computedUpgradeType
	}

	// Validate evidence: check that files exist and lines are plausible
	if verdict.Reachable {
		validEvidence := make([]models.Evidence, 0, len(verdict.Evidence))
		for _, e := range verdict.Evidence {
			fullPath := filepath.Join(repoDir, e.File)
			if _, err := os.Stat(fullPath); err != nil {
				log.Printf("   Evidence validation: file %s does not exist, skipping", e.File)
				continue
			}

			// Check that the line exists and the snippet appears on it.
			content, err := os.ReadFile(fullPath)
			if err != nil {
				continue
			}
			lines := strings.Split(string(content), "\n")
			if e.Line <= 0 || e.Line > len(lines) {
				log.Printf("   Evidence validation: line %d out of range for %s (%d lines)", e.Line, e.File, len(lines))
				continue
			}
			// Snippet must appear on that line (normalised whitespace).
			if e.Snippet != "" {
				normalLine := strings.TrimSpace(lines[e.Line-1])
				normalSnippet := strings.TrimSpace(e.Snippet)
				if normalSnippet != "" && !strings.Contains(normalLine, normalSnippet) {
					log.Printf("   Evidence validation: snippet %q not found on line %d of %s (got: %q)", normalSnippet, e.Line, e.File, normalLine)
					continue
				}
			}
			validEvidence = append(validEvidence, e)
		}

		if len(validEvidence) == 0 {
			// All evidence was invalid — mark as NEEDS_REVIEW
			return nil, fmt.Errorf("all evidence entries failed validation — cannot confirm reachability")
		}
		verdict.Evidence = validEvidence
	} else {
		// Reachable is false: drop any evidence or fabricated entries
		verdict.Evidence = []models.Evidence{}
	}

	// Deterministic priority calculation: override model's suggested priority
	detPriority := models.ComputePriority(finding.Severity, verdict.Reachable, verdict.Confidence)
	if verdict.Priority != "" && verdict.Priority != detPriority {
		log.Printf("   ℹ️ Priority overridden by deterministic rubric for %s: model suggested %s, rubric assigned %s (severity=%s, reachable=%v, confidence=%s)",
			finding.AdvisoryID, verdict.Priority, detPriority, finding.Severity, verdict.Reachable, verdict.Confidence)
	}
	verdict.Priority = detPriority

	return verdict, nil
}

// extractJSON finds the first JSON object in a text string.
func extractJSON(text string) string {
	// Try to find a JSON block between code fences
	if idx := strings.Index(text, "```json"); idx >= 0 {
		start := idx + 7
		if end := strings.Index(text[start:], "```"); end >= 0 {
			return strings.TrimSpace(text[start : start+end])
		}
	}
	if idx := strings.Index(text, "```"); idx >= 0 {
		start := idx + 3
		// Skip language label if present
		if nl := strings.Index(text[start:], "\n"); nl >= 0 {
			start += nl + 1
		}
		if end := strings.Index(text[start:], "```"); end >= 0 {
			candidate := strings.TrimSpace(text[start : start+end])
			if strings.HasPrefix(candidate, "{") {
				return candidate
			}
		}
	}

	// Try to find a bare JSON object
	braceStart := strings.Index(text, "{")
	if braceStart < 0 {
		return ""
	}

	// Find the matching closing brace
	depth := 0
	for i := braceStart; i < len(text); i++ {
		switch text[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return text[braceStart : i+1]
			}
		}
	}

	return ""
}

// sanitizeJSONStrings escapes literal raw control characters inside JSON strings (e.g. newlines).
func sanitizeJSONStrings(s string) string {
	var buf strings.Builder
	buf.Grow(len(s))
	inString := false
	escaped := false
	for i := 0; i < len(s); i++ {
		b := s[i]
		if escaped {
			buf.WriteByte(b)
			escaped = false
			continue
		}
		if b == '\\' {
			buf.WriteByte(b)
			escaped = true
			continue
		}
		if b == '"' {
			inString = !inString
			buf.WriteByte(b)
			continue
		}
		if inString {
			switch b {
			case '\n':
				buf.WriteString("\\n")
				continue
			case '\r':
				buf.WriteString("\\r")
				continue
			case '\t':
				buf.WriteString("\\t")
				continue
			}
		}
		buf.WriteByte(b)
	}
	return buf.String()
}

// intFromArgs safely extracts an integer from args map.
func intFromArgs(args map[string]interface{}, key string) int {
	v, ok := args[key]
	if !ok {
		return 0
	}
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	default:
		return 0
	}
}
