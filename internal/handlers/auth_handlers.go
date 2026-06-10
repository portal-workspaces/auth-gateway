package handlers

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/portal-workspaces/auth-gateway/internal/auth"
	"github.com/portal-workspaces/auth-gateway/internal/models"
	"github.com/portal-workspaces/auth-gateway/internal/store"
)

// AuthHandler contains the HTTP handlers for authentication endpoints.
type AuthHandler struct {
	userStore      store.UserStore
	sessionManager *auth.SessionManager
	oauthProvider  *auth.OAuthProvider
	mfaService     *auth.MFAService
	rbacService    *auth.RBACService
}

// NewAuthHandler creates a new auth handler with all required dependencies.
func NewAuthHandler(
	userStore store.UserStore,
	sessionManager *auth.SessionManager,
	oauthProvider *auth.OAuthProvider,
	mfaService *auth.MFAService,
	rbacService *auth.RBACService,
) *AuthHandler {
	return &AuthHandler{
		userStore:      userStore,
		sessionManager: sessionManager,
		oauthProvider:  oauthProvider,
		mfaService:     mfaService,
		rbacService:    rbacService,
	}
}

// Register handles POST /auth/register.
func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	var req models.RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}

	if req.Email == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "email and password are required")
		return
	}

	if len(req.Password) < 12 {
		writeError(w, http.StatusBadRequest, "weak_password", "password must be at least 12 characters")
		return
	}

	user, err := h.userStore.CreateUser(r.Context(), &req)
	if err != nil {
		if strings.Contains(err.Error(), "already exists") {
			writeError(w, http.StatusConflict, "user_exists", "a user with this email already exists")
			return
		}
		slog.Error("failed to create user", "error", err)
		writeError(w, http.StatusInternalServerError, "server_error", "failed to create user")
		return
	}

	slog.Info("user registered",
		"user_id", user.ID.String(),
		"email", user.Email,
	)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"id":      user.ID,
		"email":   user.Email,
		"message": "registration successful",
	})
}

// Login handles POST /auth/login.
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req models.LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}

	if req.Email == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "email and password are required")
		return
	}

	user, err := h.userStore.VerifyPassword(r.Context(), req.Email, req.Password)
	if err != nil {
		slog.Warn("login failed", "email", req.Email, "error", err)
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "invalid email or password")
		return
	}

	// Create session
	session, err := h.sessionManager.CreateSession(
		r.Context(),
		user.ID,
		r.RemoteAddr,
		r.UserAgent(),
	)
	if err != nil {
		slog.Error("failed to create session", "error", err, "user_id", user.ID)
		writeError(w, http.StatusInternalServerError, "server_error", "failed to create session")
		return
	}

	// Issue tokens
	accessToken, err := h.oauthProvider.IssueAccessToken(user)
	if err != nil {
		slog.Error("failed to issue access token", "error", err, "user_id", user.ID)
		writeError(w, http.StatusInternalServerError, "server_error", "failed to issue token")
		return
	}

	refreshToken, err := h.oauthProvider.IssueRefreshToken(user.ID, "medvault-web", nil)
	if err != nil {
		slog.Error("failed to issue refresh token", "error", err, "user_id", user.ID)
		writeError(w, http.StatusInternalServerError, "server_error", "failed to issue token")
		return
	}

	slog.Info("user logged in",
		"user_id", user.ID.String(),
		"session_id", session.ID,
		"mfa_required", user.MFAEnabled,
	)

	response := map[string]interface{}{
		"access_token":  accessToken,
		"refresh_token": refreshToken,
		"token_type":    "Bearer",
		"expires_in":    900,
		"session_id":    session.ID,
	}

	if user.MFAEnabled {
		response["mfa_required"] = true
		response["mfa_challenge"] = "totp"
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// Logout handles POST /auth/logout.
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	sessionID, ok := r.Context().Value(auth.ContextKeySessionID()).(string)
	if !ok || sessionID == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "no active session")
		return
	}

	if err := h.sessionManager.RevokeSession(r.Context(), sessionID); err != nil {
		slog.Error("failed to revoke session", "error", err, "session_id", sessionID)
	}

	slog.Info("user logged out",
		"session_id", sessionID,
		"user_id", r.Context().Value(auth.ContextKeyUserID()),
	)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"message": "logged out successfully",
	})
}

// RefreshToken handles POST /auth/refresh.
func (h *AuthHandler) RefreshToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}

	if req.RefreshToken == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return
	}

	userIDVal := r.Context().Value(auth.ContextKeyUserID())
	if userIDVal == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	userID := userIDVal.(string)
	user, err := h.userStore.GetUserByID(r.Context(), uuidMustParse(userID))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to look up user")
		return
	}

	accessToken, err := h.oauthProvider.IssueAccessToken(user)
	if err != nil {
		slog.Error("failed to issue access token on refresh", "error", err)
		writeError(w, http.StatusInternalServerError, "server_error", "failed to issue token")
		return
	}

	newRefreshToken, err := h.oauthProvider.IssueRefreshToken(user.ID, "medvault-web", nil)
	if err != nil {
		slog.Error("failed to issue refresh token", "error", err)
		writeError(w, http.StatusInternalServerError, "server_error", "failed to issue token")
		return
	}

	sessionID, _ := r.Context().Value(auth.ContextKeySessionID()).(string)
	if sessionID != "" {
		if _, err := h.sessionManager.RefreshSession(r.Context(), sessionID); err != nil {
			slog.Warn("failed to refresh session", "error", err, "session_id", sessionID)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"access_token":  accessToken,
		"refresh_token": newRefreshToken,
		"token_type":    "Bearer",
		"expires_in":    900,
	})
}

// MFAEnroll handles POST /auth/mfa/enroll.
func (h *AuthHandler) MFAEnroll(w http.ResponseWriter, r *http.Request) {
	userIDVal := r.Context().Value(auth.ContextKeyUserID())
	if userIDVal == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	userID := userIDVal.(string)
	user, err := h.userStore.GetUserByID(r.Context(), uuidMustParse(userID))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to look up user")
		return
	}

	if user.MFAEnabled {
		writeError(w, http.StatusConflict, "mfa_already_enabled", "MFA is already enabled for this account")
		return
	}

	enrollment, err := h.mfaService.BeginEnrollment(user.Email)
	if err != nil {
		slog.Error("failed to begin MFA enrollment", "error", err, "user_id", userID)
		writeError(w, http.StatusInternalServerError, "server_error", "failed to generate MFA secret")
		return
	}

	if err := h.userStore.SetMFASecret(r.Context(), user.ID, enrollment.Secret, enrollment.HashedCodes); err != nil {
		slog.Error("failed to store MFA secret", "error", err, "user_id", userID)
		writeError(w, http.StatusInternalServerError, "server_error", "failed to save MFA configuration")
		return
	}

	slog.Info("MFA enrollment started", "user_id", userID)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(models.MFAEnrollResponse{
		Secret:      enrollment.Secret,
		QRCodeURI:   enrollment.ProvisioningURI,
		BackupCodes: enrollment.PlaintextCodes,
	})
}

// MFAVerify handles POST /auth/mfa/verify.
func (h *AuthHandler) MFAVerify(w http.ResponseWriter, r *http.Request) {
	var req models.MFAVerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}

	if req.Code == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "code is required")
		return
	}

	userIDVal := r.Context().Value(auth.ContextKeyUserID())
	if userIDVal == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	userID := userIDVal.(string)
	user, err := h.userStore.GetUserByID(r.Context(), uuidMustParse(userID))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to look up user")
		return
	}

	if user.MFASecret == "" {
		writeError(w, http.StatusBadRequest, "mfa_not_configured", "MFA has not been set up for this account")
		return
	}

	// Try TOTP code
	if h.mfaService.ValidateCode(user.MFASecret, req.Code) {
		if !user.MFAEnabled {
			if err := h.userStore.EnableMFA(r.Context(), user.ID); err != nil {
				slog.Error("failed to enable MFA", "error", err, "user_id", userID)
				writeError(w, http.StatusInternalServerError, "server_error", "failed to enable MFA")
				return
			}
			slog.Info("MFA enrollment confirmed", "user_id", userID)
		}

		sessionID, _ := r.Context().Value(auth.ContextKeySessionID()).(string)
		if sessionID != "" {
			if err := h.sessionManager.SetMFAVerified(r.Context(), sessionID); err != nil {
				slog.Warn("failed to set MFA verified on session", "error", err)
			}
		}

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"verified": true,
			"message":  "MFA verification successful",
		})
		return
	}

	// Try backup code
	codeIdx := h.mfaService.ValidateBackupCode(req.Code, user.BackupCodes)
	if codeIdx >= 0 {
		if err := h.userStore.ConsumeBackupCode(r.Context(), user.ID, codeIdx); err != nil {
			slog.Error("failed to consume backup code", "error", err, "user_id", userID)
		}

		sessionID, _ := r.Context().Value(auth.ContextKeySessionID()).(string)
		if sessionID != "" {
			if err := h.sessionManager.SetMFAVerified(r.Context(), sessionID); err != nil {
				slog.Warn("failed to set MFA verified on session", "error", err)
			}
		}

		slog.Warn("backup code used for MFA", "user_id", userID, "remaining_codes", len(user.BackupCodes)-1)

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"verified":         true,
			"message":          "MFA verification successful (backup code used)",
			"backup_code_used": true,
			"remaining_codes":  len(user.BackupCodes) - 1,
		})
		return
	}

	slog.Warn("MFA verification failed", "user_id", userID)
	writeError(w, http.StatusUnauthorized, "invalid_code", "the provided MFA code is invalid")
}

// UserInfo handles GET /auth/userinfo.
func (h *AuthHandler) UserInfo(w http.ResponseWriter, r *http.Request) {
	userIDVal := r.Context().Value(auth.ContextKeyUserID())
	if userIDVal == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		return
	}

	userID := userIDVal.(string)
	user, err := h.userStore.GetUserByID(r.Context(), uuidMustParse(userID))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to look up user")
		return
	}

	roleNames := make([]string, len(user.Roles))
	for i, role := range user.Roles {
		roleNames[i] = string(role.Name)
	}

	resp := models.UserInfoResponse{
		Sub:           user.ID.String(),
		Email:         user.Email,
		EmailVerified: user.EmailVerified,
		Name:          strings.TrimSpace(user.FirstName + " " + user.LastName),
		Roles:         roleNames,
		MFAEnabled:    user.MFAEnabled,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

// PasswordReset handles POST /auth/password/reset.
func (h *AuthHandler) PasswordReset(w http.ResponseWriter, r *http.Request) {
	var req models.PasswordResetRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed JSON body")
		return
	}

	if req.Email == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "email is required")
		return
	}

	slog.Info("password reset requested", "email", req.Email)

	// Look up user but always return success to prevent enumeration
	_, err := h.userStore.GetUserByEmail(r.Context(), req.Email)
	if err == nil {
		slog.Info("password reset email would be sent", "email", req.Email)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"message": "if an account exists with this email, a password reset link has been sent",
	})
}

// AuthenticateMiddleware extracts and validates the bearer token, populating the context.
func (h *AuthHandler) AuthenticateMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "Authorization header is required")
			return
		}

		parts := strings.SplitN(authHeader, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid Authorization header format")
			return
		}

		claims, err := h.oauthProvider.ValidateAccessToken(parts[1])
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid_token", "token is invalid or expired")
			return
		}

		var roleNames []models.RoleName
		for _, rn := range claims.Roles {
			roleNames = append(roleNames, models.RoleName(rn))
		}

		ctx := r.Context()
		ctx = context.WithValue(ctx, auth.ContextKeyUserID(), claims.Subject)
		ctx = context.WithValue(ctx, auth.ContextKeyEmail(), claims.Email)
		ctx = context.WithValue(ctx, auth.ContextKeyRoles(), roleNames)

		sessionID := r.Header.Get("X-Session-ID")
		if sessionID != "" {
			ctx = context.WithValue(ctx, auth.ContextKeySessionID(), sessionID)
		}

		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func writeError(w http.ResponseWriter, status int, errCode, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(models.ErrorResponse{
		Error:       errCode,
		Description: description,
	})
}

func uuidMustParse(s string) uuid.UUID {
	id, err := uuid.Parse(s)
	if err != nil {
		return uuid.UUID{}
	}
	return id
}
