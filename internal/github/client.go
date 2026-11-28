// Package ghclient provides a GitHub REST API client for Sealer.
package ghclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client is a GitHub REST API client.
type Client struct {
	Token      string
	Owner      string
	Repo       string
	HTTPClient *http.Client
}

// New creates a new GitHub client.
func New(token, owner, repo string) *Client {
	return &Client{
		Token: token,
		Owner: owner,
		Repo:  repo,
		HTTPClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

func (c *Client) apiURL(path string) string {
	return fmt.Sprintf("https://api.github.com/repos/%s/%s%s", c.Owner, c.Repo, path)
}

// doRequest performs an authenticated GitHub API request.
func (c *Client) doRequest(ctx context.Context, method, url string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return nil, fmt.Errorf("create github request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return c.HTTPClient.Do(req)
}

// GetFileContent retrieves the decoded content of a file from the repository.
func (c *Client) GetFileContent(ctx context.Context, path, ref string) ([]byte, string, error) {
	endpoint := c.apiURL("/contents/" + path)
	if ref != "" {
		endpoint += "?ref=" + ref
	}

	resp, err := c.doRequest(ctx, "GET", endpoint, nil)
	if err != nil {
		return nil, "", fmt.Errorf("get file content: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("github API error %d for %s", resp.StatusCode, path)
	}

	var result struct {
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
		SHA      string `json:"sha"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, "", fmt.Errorf("decode github response: %w", err)
	}

	if result.Encoding == "base64" {
		clean := strings.ReplaceAll(result.Content, "\n", "")
		decoded, err := base64.StdEncoding.DecodeString(clean)
		if err != nil {
			return nil, "", fmt.Errorf("decode base64 content: %w", err)
		}
		return decoded, result.SHA, nil
	}

	return []byte(result.Content), result.SHA, nil
}

// DownloadTarball downloads the repository as a tarball.
func (c *Client) DownloadTarball(ctx context.Context, ref string) (io.ReadCloser, error) {
	endpoint := c.apiURL("/tarball")
	if ref != "" {
		endpoint += "/" + ref
	}

	resp, err := c.doRequest(ctx, "GET", endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("download tarball: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("github tarball error %d", resp.StatusCode)
	}

	return resp.Body, nil
}

// GetDefaultBranch returns the default branch name and its HEAD SHA.
func (c *Client) GetDefaultBranch(ctx context.Context) (string, string, error) {
	resp, err := c.doRequest(ctx, "GET", c.apiURL(""), nil)
	if err != nil {
		return "", "", fmt.Errorf("get repo info: %w", err)
	}
	defer resp.Body.Close()

	var repoInfo struct {
		DefaultBranch string `json:"default_branch"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&repoInfo); err != nil {
		return "", "", fmt.Errorf("decode repo info: %w", err)
	}

	// Get the HEAD SHA of the default branch
	branchResp, err := c.doRequest(ctx, "GET",
		fmt.Sprintf("https://api.github.com/repos/%s/%s/git/ref/heads/%s", c.Owner, c.Repo, repoInfo.DefaultBranch), nil)
	if err != nil {
		return repoInfo.DefaultBranch, "", fmt.Errorf("get branch ref: %w", err)
	}
	defer branchResp.Body.Close()

	var refInfo struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := json.NewDecoder(branchResp.Body).Decode(&refInfo); err != nil {
		return repoInfo.DefaultBranch, "", fmt.Errorf("decode branch ref: %w", err)
	}

	return repoInfo.DefaultBranch, refInfo.Object.SHA, nil
}

// CreateBranch creates a new branch from a SHA.
func (c *Client) CreateBranch(ctx context.Context, branchName, fromSHA string) error {
	payload, _ := json.Marshal(map[string]string{
		"ref": "refs/heads/" + branchName,
		"sha": fromSHA,
	})

	resp, err := c.doRequest(ctx, "POST",
		fmt.Sprintf("https://api.github.com/repos/%s/%s/git/refs", c.Owner, c.Repo),
		bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("create branch: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("create branch error %d: %s", resp.StatusCode, string(body))
	}
	return nil
}

// UpdateFile updates a file on a branch.
func (c *Client) UpdateFile(ctx context.Context, path, branch, message string, content []byte, fileSHA string) error {
	encoded := base64.StdEncoding.EncodeToString(content)
	payload, _ := json.Marshal(map[string]string{
		"message": message,
		"content": encoded,
		"sha":     fileSHA,
		"branch":  branch,
	})

	resp, err := c.doRequest(ctx, "PUT", c.apiURL("/contents/"+path), bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("update file: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("update file error %d: %s", resp.StatusCode, string(body))
	}
	return nil
}

// PRRequest is the payload for creating a pull request.
type PRRequest struct {
	Title string `json:"title"`
	Body  string `json:"body"`
	Head  string `json:"head"`
	Base  string `json:"base"`
}

// PRResponse is the response from creating a pull request.
type PRResponse struct {
	Number  int    `json:"number"`
	HTMLURL string `json:"html_url"`
	State   string `json:"state"`
}

// CreatePR creates a pull request.
func (c *Client) CreatePR(ctx context.Context, pr PRRequest) (*PRResponse, error) {
	payload, _ := json.Marshal(pr)

	resp, err := c.doRequest(ctx, "POST",
		fmt.Sprintf("https://api.github.com/repos/%s/%s/pulls", c.Owner, c.Repo),
		bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("create PR: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode == http.StatusUnprocessableEntity {
			if existing, findErr := c.FindOpenPRByHead(ctx, pr.Head); findErr == nil && existing != nil {
				return existing, nil
			}
		}
		return nil, fmt.Errorf("create PR error %d: %s", resp.StatusCode, string(body))
	}

	var prResp PRResponse
	if err := json.NewDecoder(resp.Body).Decode(&prResp); err != nil {
		return nil, fmt.Errorf("decode PR response: %w", err)
	}
	return &prResp, nil
}

// FindOpenPRByHead finds an open pull request by head branch name.
func (c *Client) FindOpenPRByHead(ctx context.Context, headBranch string) (*PRResponse, error) {
	url := fmt.Sprintf("https://api.github.com/repos/%s/%s/pulls?head=%s:%s&state=open", c.Owner, c.Repo, c.Owner, headBranch)
	resp, err := c.doRequest(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("list pulls error %d", resp.StatusCode)
	}

	var pulls []PRResponse
	if err := json.NewDecoder(resp.Body).Decode(&pulls); err != nil {
		return nil, err
	}
	if len(pulls) > 0 {
		return &pulls[0], nil
	}
	return nil, nil
}

// PullRequestDetail represents a GitHub pull request with mergeability and head branch info.
type PullRequestDetail struct {
	Number         int    `json:"number"`
	HTMLURL        string `json:"html_url"`
	Title          string `json:"title"`
	Body           string `json:"body"`
	State          string `json:"state"`
	Mergeable      *bool  `json:"mergeable"`
	MergeableState string `json:"mergeable_state"`
	Head           struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
}

// ListOpenPRs returns open pull requests in the repository.
func (c *Client) ListOpenPRs(ctx context.Context) ([]PullRequestDetail, error) {
	resp, err := c.doRequest(ctx, "GET",
		fmt.Sprintf("https://api.github.com/repos/%s/%s/pulls?state=open&per_page=100", c.Owner, c.Repo), nil)
	if err != nil {
		return nil, fmt.Errorf("list open PRs: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("list open PRs error %d: %s", resp.StatusCode, string(body))
	}

	var prs []PullRequestDetail
	if err := json.NewDecoder(resp.Body).Decode(&prs); err != nil {
		return nil, fmt.Errorf("decode open PRs: %w", err)
	}
	return prs, nil
}

// GetPR fetches full details (including mergeability) for a single PR.
func (c *Client) GetPR(ctx context.Context, prNumber int) (*PullRequestDetail, error) {
	resp, err := c.doRequest(ctx, "GET",
		fmt.Sprintf("https://api.github.com/repos/%s/%s/pulls/%d", c.Owner, c.Repo, prNumber), nil)
	if err != nil {
		return nil, fmt.Errorf("get PR %d: %w", prNumber, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("get PR %d error %d: %s", prNumber, resp.StatusCode, string(body))
	}

	var pr PullRequestDetail
	if err := json.NewDecoder(resp.Body).Decode(&pr); err != nil {
		return nil, fmt.Errorf("decode PR %d: %w", prNumber, err)
	}
	return &pr, nil
}

// ClosePR closes a pull request.
func (c *Client) ClosePR(ctx context.Context, prNumber int) error {
	payload, _ := json.Marshal(map[string]string{"state": "closed"})

	resp, err := c.doRequest(ctx, "PATCH",
		fmt.Sprintf("https://api.github.com/repos/%s/%s/pulls/%d", c.Owner, c.Repo, prNumber),
		bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("close PR: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("close PR error %d: %s", resp.StatusCode, string(body))
	}
	return nil
}

// DeleteBranch deletes a branch.
func (c *Client) DeleteBranch(ctx context.Context, branchName string) error {
	resp, err := c.doRequest(ctx, "DELETE",
		fmt.Sprintf("https://api.github.com/repos/%s/%s/git/refs/heads/%s", c.Owner, c.Repo, branchName), nil)
	if err != nil {
		return fmt.Errorf("delete branch: %w", err)
	}
	defer resp.Body.Close()

	// 204 No Content or 422 (already deleted) are both fine
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != 422 {
		return fmt.Errorf("delete branch error %d", resp.StatusCode)
	}
	return nil
}

// GetCombinedStatus gets the combined CI status for a ref.
func (c *Client) GetCombinedStatus(ctx context.Context, ref string) (string, error) {
	resp, err := c.doRequest(ctx, "GET",
		fmt.Sprintf("https://api.github.com/repos/%s/%s/commits/%s/status", c.Owner, c.Repo, ref), nil)
	if err != nil {
		return "", fmt.Errorf("get combined status: %w", err)
	}
	defer resp.Body.Close()

	var result struct {
		State string `json:"state"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", fmt.Errorf("decode status response: %w", err)
	}
	return result.State, nil
}

// WorkflowRun represents a run of a GitHub Actions workflow.
type WorkflowRun struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	HeadSHA    string `json:"head_sha"`
	HTMLURL    string `json:"html_url"`
}

type workflowRunsResponse struct {
	TotalCount   int           `json:"total_count"`
	WorkflowRuns []WorkflowRun `json:"workflow_runs"`
}

// GetBranchSHA gets the commit SHA for a branch name.
func (c *Client) GetBranchSHA(ctx context.Context, branch string) (string, error) {
	if len(branch) == 40 {
		return branch, nil
	}
	resp, err := c.doRequest(ctx, "GET",
		fmt.Sprintf("https://api.github.com/repos/%s/%s/git/ref/heads/%s", c.Owner, c.Repo, branch), nil)
	if err != nil {
		return "", fmt.Errorf("get branch ref: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("get branch ref error %d: %s", resp.StatusCode, string(body))
	}

	var ref struct {
		Object struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&ref); err != nil {
		return "", fmt.Errorf("decode branch ref: %w", err)
	}
	return ref.Object.SHA, nil
}

// GetWorkflowRunStatus gets the CI status for a branch or commit SHA using the GitHub Actions API.
// It queries: GET /repos/{owner}/{repo}/actions/workflows/ci.yml/runs?head_sha={head_sha}&event=pull_request
// (and falls back to event=push if no pull_request run is found).
func (c *Client) GetWorkflowRunStatus(ctx context.Context, branchOrSHA string) (string, *WorkflowRun, error) {
	headSHA, err := c.GetBranchSHA(ctx, branchOrSHA)
	if err != nil {
		headSHA = branchOrSHA
	}

	// 1. Try pull_request event first
	runs, err := c.fetchWorkflowRuns(ctx, "ci.yml", fmt.Sprintf("head_sha=%s&event=pull_request", headSHA))
	if err != nil {
		return "", nil, err
	}

	// 2. If no run found for pull_request, try push event
	if len(runs) == 0 {
		runs, err = c.fetchWorkflowRuns(ctx, "ci.yml", fmt.Sprintf("head_sha=%s&event=push", headSHA))
		if err != nil {
			return "", nil, err
		}
	}

	// No run found yet -> ci_status=pending, state stays PR_OPENED
	if len(runs) == 0 {
		return "pending", nil, nil
	}

	latest := runs[0]

	// Run status queued or in_progress -> pending
	if latest.Status == "queued" || latest.Status == "in_progress" {
		return "pending", &latest, nil
	}

	// Run status completed
	if latest.Status == "completed" {
		switch latest.Conclusion {
		case "success":
			return "passed", &latest, nil
		case "failure", "cancelled", "timed_out", "action_required":
			return "failed", &latest, nil
		default:
			return "failed", &latest, nil
		}
	}

	return "pending", &latest, nil
}

func (c *Client) fetchWorkflowRuns(ctx context.Context, workflowFile, query string) ([]WorkflowRun, error) {
	url := fmt.Sprintf("https://api.github.com/repos/%s/%s/actions/workflows/%s/runs?%s", c.Owner, c.Repo, workflowFile, query)
	resp, err := c.doRequest(ctx, "GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("fetch workflow runs: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("fetch workflow runs error %d: %s", resp.StatusCode, string(body))
	}

	var result workflowRunsResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode workflow runs: %w", err)
	}
	return result.WorkflowRuns, nil
}

// GetCheckRuns delegates to GetWorkflowRunStatus for backward compatibility.
func (c *Client) GetCheckRuns(ctx context.Context, ref string) (string, error) {
	status, _, err := c.GetWorkflowRunStatus(ctx, ref)
	return status, err
}
