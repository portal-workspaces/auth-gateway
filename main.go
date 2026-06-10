package main

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/go-chi/cors"
	_ "github.com/lib/pq"
	"github.com/redis/go-redis/v9"

	"github.com/portal-workspaces/auth-gateway/internal/auth"
	"github.com/portal-workspaces/auth-gateway/internal/handlers"
	"github.com/portal-workspaces/auth-gateway/internal/store"
)

var version = "dev"

// Config holds all configuration for the auth gateway.
type Config struct {
	ServerAddr           string
	DatabaseURL          string
	RedisURL             string
	JWTPrivateKeyPath    string
	JWTPublicKeyPath     string
	TokenIssuer          string
	AccessTokenTTL       time.Duration
	RefreshTokenTTL      time.Duration
	SessionTimeout       time.Duration
	MaxConcurrentSessions int
	MFAIssuer            string
}

func loadConfig() (*Config, error) {
	cfg := &Config{
		ServerAddr:           envOrDefault("SERVER_ADDR", ":8080"),
		DatabaseURL:          envOrDefault("DATABASE_URL", "postgres://medvault:secret@localhost:5432/authgateway?sslmode=disable"),
		RedisURL:             envOrDefault("REDIS_URL", "redis://localhost:6379/0"),
		JWTPrivateKeyPath:    envOrDefault("JWT_PRIVATE_KEY_PATH", "private.pem"),
		JWTPublicKeyPath:     envOrDefault("JWT_PUBLIC_KEY_PATH", "public.pem"),
		TokenIssuer:          envOrDefault("TOKEN_ISSUER", "https://auth.medvault.io"),
		MFAIssuer:            envOrDefault("MFA_ISSUER", "MedVault"),
		MaxConcurrentSessions: 3,
	}

	var err error
	cfg.AccessTokenTTL, err = time.ParseDuration(envOrDefault("ACCESS_TOKEN_TTL", "15m"))
	if err != nil {
		return nil, fmt.Errorf("invalid ACCESS_TOKEN_TTL: %w", err)
	}

	cfg.RefreshTokenTTL, err = time.ParseDuration(envOrDefault("REFRESH_TOKEN_TTL", "168h"))
	if err != nil {
		return nil, fmt.Errorf("invalid REFRESH_TOKEN_TTL: %w", err)
	}

	cfg.SessionTimeout, err = time.ParseDuration(envOrDefault("SESSION_TIMEOUT", "30m"))
	if err != nil {
		return nil, fmt.Errorf("invalid SESSION_TIMEOUT: %w", err)
	}

	return cfg, nil
}

func envOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func loadRSAPrivateKey(path string) (*rsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading private key file: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block from %s", path)
	}

	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		// Try PKCS8 format as fallback
		parsed, err2 := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err2 != nil {
			return nil, fmt.Errorf("parsing private key: %w (also tried PKCS8: %w)", err, err2)
		}
		rsaKey, ok := parsed.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("PKCS8 key is not RSA")
		}
		return rsaKey, nil
	}

	return key, nil
}

func loadRSAPublicKey(path string) (*rsa.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading public key file: %w", err)
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block from %s", path)
	}

	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing public key: %w", err)
	}

	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is not RSA")
	}

	return rsaPub, nil
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	slog.Info("starting MedVault Auth Gateway", "version", version)

	cfg, err := loadConfig()
	if err != nil {
		slog.Error("failed to load config", "error", err)
		os.Exit(1)
	}

	// Load RSA keys
	privateKey, err := loadRSAPrivateKey(cfg.JWTPrivateKeyPath)
	if err != nil {
		slog.Error("failed to load JWT private key", "error", err)
		os.Exit(1)
	}

	publicKey, err := loadRSAPublicKey(cfg.JWTPublicKeyPath)
	if err != nil {
		slog.Error("failed to load JWT public key", "error", err)
		os.Exit(1)
	}

	// Connect to PostgreSQL
	db, err := sql.Open("postgres", cfg.DatabaseURL)
	if err != nil {
		slog.Error("failed to open database", "error", err)
		os.Exit(1)
	}
	defer db.Close()

	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(5 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		slog.Error("failed to ping database", "error", err)
		os.Exit(1)
	}
	slog.Info("connected to PostgreSQL")

	// Connect to Redis
	redisOpts, err := redis.ParseURL(cfg.RedisURL)
	if err != nil {
		slog.Error("failed to parse Redis URL", "error", err)
		os.Exit(1)
	}

	rdb := redis.NewClient(redisOpts)
	defer rdb.Close()

	if err := rdb.Ping(ctx).Err(); err != nil {
		slog.Error("failed to ping Redis", "error", err)
		os.Exit(1)
	}
	slog.Info("connected to Redis")

	// Initialize stores and services
	userStore := store.NewPostgresUserStore(db)
	sessionManager := auth.NewSessionManager(rdb, cfg.SessionTimeout, cfg.MaxConcurrentSessions)
	oauthProvider := auth.NewOAuthProvider(privateKey, publicKey, cfg.TokenIssuer, cfg.AccessTokenTTL, cfg.RefreshTokenTTL)
	mfaService := auth.NewMFAService(cfg.MFAIssuer)
	rbacService := auth.NewRBACService()

	// Build handler
	authHandler := handlers.NewAuthHandler(userStore, sessionManager, oauthProvider, mfaService, rbacService)

	// Router setup
	r := chi.NewRouter()

	// Middleware stack
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(structuredLogger(logger))
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(30 * time.Second))
	r.Use(securityHeaders)
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins:   strings.Split(envOrDefault("CORS_ORIGINS", "https://app.medvault.io"), ","),
		AllowedMethods:   []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowedHeaders:   []string{"Accept", "Authorization", "Content-Type", "X-Request-ID"},
		ExposedHeaders:   []string{"X-Request-ID"},
		AllowCredentials: true,
		MaxAge:           300,
	}))

	// Health check
	r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `{"status":"healthy","version":"%s"}`, version)
	})

	// Public auth routes
	r.Route("/auth", func(r chi.Router) {
		r.Post("/register", authHandler.Register)
		r.Post("/login", authHandler.Login)
		r.Post("/password/reset", authHandler.PasswordReset)

		// Authenticated routes
		r.Group(func(r chi.Router) {
			r.Use(authHandler.AuthenticateMiddleware)
			r.Post("/logout", authHandler.Logout)
			r.Post("/refresh", authHandler.RefreshToken)
			r.Get("/userinfo", authHandler.UserInfo)
			r.Post("/mfa/enroll", authHandler.MFAEnroll)
			r.Post("/mfa/verify", authHandler.MFAVerify)
		})
	})

	// OAuth2 endpoints
	r.Route("/oauth", func(r chi.Router) {
		r.Post("/authorize", oauthProvider.HandleAuthorize)
		r.Post("/token", oauthProvider.HandleToken)
		r.Post("/introspect", oauthProvider.HandleIntrospect)
	})

	// Protected resource routes (example)
	r.Route("/api/v1", func(r chi.Router) {
		r.Use(authHandler.AuthenticateMiddleware)

		r.Route("/patients", func(r chi.Router) {
			r.With(rbacService.RequirePermission("patient:read")).Get("/", placeholder("list patients"))
			r.With(rbacService.RequirePermission("patient:read")).Get("/{id}", placeholder("get patient"))
			r.With(rbacService.RequirePermission("patient:write")).Post("/", placeholder("create patient"))
			r.With(rbacService.RequirePermission("patient:write")).Put("/{id}", placeholder("update patient"))
		})

		r.Route("/prescriptions", func(r chi.Router) {
			r.With(rbacService.RequirePermission("prescription:read")).Get("/", placeholder("list prescriptions"))
			r.With(rbacService.RequirePermission("prescription:write")).Post("/", placeholder("create prescription"))
		})

		r.Route("/labs", func(r chi.Router) {
			r.With(rbacService.RequirePermission("lab:read")).Get("/", placeholder("list labs"))
			r.With(rbacService.RequirePermission("lab:write")).Post("/", placeholder("create lab order"))
		})
	})

	// Start server
	srv := &http.Server{
		Addr:         cfg.ServerAddr,
		Handler:      r,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Graceful shutdown
	shutdown := make(chan os.Signal, 1)
	signal.Notify(shutdown, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		slog.Info("server listening", "addr", cfg.ServerAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("server error", "error", err)
			os.Exit(1)
		}
	}()

	sig := <-shutdown
	slog.Info("received shutdown signal", "signal", sig.String())

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer shutdownCancel()

	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("graceful shutdown failed", "error", err)
		os.Exit(1)
	}

	slog.Info("server stopped gracefully")
}

// structuredLogger returns a chi middleware that logs requests using slog.
func structuredLogger(logger *slog.Logger) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
			defer func() {
				logger.Info("request completed",
					"method", r.Method,
					"path", r.URL.Path,
					"status", ww.Status(),
					"bytes", ww.BytesWritten(),
					"duration_ms", time.Since(start).Milliseconds(),
					"remote_addr", r.RemoteAddr,
					"request_id", middleware.GetReqID(r.Context()),
				)
			}()
			next.ServeHTTP(ww, r)
		})
	}
}

// securityHeaders adds standard security headers to every response.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		next.ServeHTTP(w, r)
	})
}

// placeholder returns a simple handler that responds with a JSON message.
func placeholder(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"action":"%s","status":"not_implemented"}`, action)
	}
}
