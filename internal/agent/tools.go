package agent

// Tools for the reachability investigation loop.
// Each tool will be registered with Gemini as a function declaration.
// Implementation in Phase 3.

// ToolDef describes a tool available to the agent.
type ToolDef struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// RegisteredTools returns the tool definitions for the agent.
func RegisteredTools() []ToolDef {
	return []ToolDef{
		{
			Name:        "search_repo",
			Description: "Search the repository for files containing a pattern (e.g. import or require statements). Returns matching file paths and line numbers.",
		},
		{
			Name:        "read_file",
			Description: "Read the contents of a file, optionally within a line range. Path is relative to the repo root.",
		},
		{
			Name:        "get_advisory",
			Description: "Get details about a security advisory including affected functions, ranges, and fixed versions.",
		},
		{
			Name:        "list_dependents",
			Description: "List files that depend on a given package, distinguishing direct from transitive dependencies.",
		},
	}
}
