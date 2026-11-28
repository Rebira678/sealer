package api

import (
	"crypto/subtle"
	"encoding/json"
	"io/fs"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
)

// NewRouter creates the chi router with all API routes and middleware.
func NewRouter(h *Handlers, frontendFS fs.FS, apiTokens ...string) chi.Router {
	r := chi.NewRouter()

	token := ""
	if len(apiTokens) > 0 {
		token = apiTokens[0]
	}

	// Middleware
	r.Use(middleware.Logger)
	r.Use(middleware.Recoverer)
	r.Use(middleware.RealIP)
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   []string{"http://localhost:*", "http://127.0.0.1:*"},
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Content-Type", "Authorization"},
		AllowCredentials: true,
		MaxAge:           300,
	}))

	// Bearer token auth on write endpoints if configured (constant-time comparison)
	if token != "" {
		expected := "Bearer " + token
		r.Use(func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/api") && r.URL.Path != "/api/webhooks/github" {
					if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete {
						auth := r.Header.Get("Authorization")
						if subtle.ConstantTimeCompare([]byte(auth), []byte(expected)) != 1 {
							w.Header().Set("Content-Type", "application/json")
							w.WriteHeader(http.StatusUnauthorized)
							json.NewEncoder(w).Encode(map[string]string{"error": "Unauthorized: invalid or missing API token"})
							return
						}
					}
				}
				next.ServeHTTP(w, r)
			})
		})
	}

	// API routes
	r.Get("/healthz", h.Health)
	r.Route("/api", func(r chi.Router) {
		r.Get("/health", h.Health)
		r.Get("/overview", h.GetOverview)
		r.Post("/scan", h.TriggerScan)
		r.Get("/findings", h.ListFindings)
		r.Get("/findings/{id}", h.GetFinding)
		r.Post("/findings/{id}/approve", h.ApproveFinding)
		r.Post("/findings/{id}/dismiss", h.DismissFinding)
		r.Post("/findings/{id}/revert", h.RevertFinding)
		r.Post("/findings/{id}/reset", h.ResetFinding)
		r.Post("/findings/{id}/reopen", h.ReopenFinding)
		r.Post("/digest", h.SendDigest)
		r.Post("/webhooks/github", h.GitHubWebhook)
		r.Get("/settings", h.GetSettings)
		r.Put("/settings", h.UpdateSettings)
		r.Get("/audit", h.GetAuditLog)
	})

	// Serve frontend static files
	if frontendFS != nil {
		fileServer := http.FileServer(http.FS(frontendFS))
		r.Handle("/*", frontendFallback(fileServer, frontendFS))
	}

	return r
}

// frontendFallback serves static files, falling back to index.html for SPA routing.
func frontendFallback(fileServer http.Handler, fsys fs.FS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Prevent SPA router from swallowing non-existent API routes
		if strings.HasPrefix(r.URL.Path, "/api") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]string{"error": "API route not found"})
			return
		}

		path := r.URL.Path
		if path == "/" {
			path = "index.html"
		} else if path[0] == '/' {
			path = path[1:]
		}

		// Try to open the file
		_, err := fs.Stat(fsys, path)
		if err != nil {
			// File not found — serve index.html for SPA routing
			r.URL.Path = "/"
		}
		fileServer.ServeHTTP(w, r)
	}
}
