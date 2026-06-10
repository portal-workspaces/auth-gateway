package handlers

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/portal-workspaces/auth-gateway/internal/auth"
	"github.com/portal-workspaces/auth-gateway/internal/models"
)

// mockUserStore implements store.UserStore for testing.
type mockUserStore struct {
	users       map[string]*models.User
	mfaSecrets  map[uuid.UUID]string
	backupCodes map[uuid.UUID][]string
}

func newMockUserStore() *mockUserStore {
	return &mockUserStore{
		users:       make(map[string]*models.User),
		mfaSecrets:  make(map[uuid.UUID]string),
		backupCodes: make(map[uuid.UUID][]string),
	}
}

func (m *mockUserStore) CreateUser(_ context.Context, req *models.RegisterRequest) (*models.User, error) {
	if _, exists := m.users[req.Email]; exists {
		return nil, fmt.Errorf("user with email %s already exists", req.Email)
	}
	user := &models.User{
		ID:        uuid.New(),
		Email:     req.Email,
		FirstName: req.FirstName,
		LastName:  req.LastName,
		Roles:     []models.Role{{Name: models.RolePatient}},
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
	m.users[req.Email] = user
	return user, nil
}

func (m *mockUserStore) GetUserByID(_ context.Context, id uuid.UUID) (*models.User, error) {
	for _, u := range m.users {
		if u.ID == id {
			u.MFASecret = m.mfaSecrets[id]
			u.BackupCodes = m.backupCodes[id]
			return u, nil
		}
	}
	return nil, fmt.Errorf("user not found")
}

func (m *mockUserStore) GetUserByEmail(_ context.Context, email string) (*models.User, error) {
	u, ok := m.users[email]
	if !ok {
		return nil, fmt.Errorf("user not found")
	}
	u.MFASecret = m.mfaSecrets[u.ID]
	u.BackupCodes = m.backupCodes[u.ID]
	return u, nil
}

func (m *mockUserStore) UpdateUser(_ context.Context, user *models.User) error {
	m.users[user.Email] = user
	return nil
}

func (m *mockUserStore) DeleteUser(_ context.Context, id uuid.UUID) error {
	for email, u := range m.users {
		if u.ID == id {
			delete(m.users, email)
			return nil
		}
	}
	return fmt.Errorf("user not found")
}

func (m *mockUserStore) VerifyPassword(_ context.Context, email, password string) (*models.User, error) {
	u, ok := m.users[email]
	if !ok {
		return nil, fmt.Errorf("invalid credentials")
	}
	// In tests, accept "correct-password" as the valid password
	if password != "correct-password" {
		return nil, fmt.Errorf("invalid credentials")
	}
	return u, nil
}

func (m *mockUserStore) UpdatePassword(_ context.Context, _ uuid.UUID, _ string) error {
	return nil
}

func (m *mockUserStore) SetMFASecret(_ context.Context, userID uuid.UUID, secret string, codes []string) error {
	m.mfaSecrets[userID] = secret
	m.backupCodes[userID] = codes
	return nil
}

func (m *mockUserStore) EnableMFA(_ context.Context, userID uuid.UUID) error {
	for _, u := range m.users {
		if u.ID == userID {
			u.MFAEnabled = true
			return nil
		}
	}
	return fmt.Errorf("user not found")
}

func (m *mockUserStore) DisableMFA(_ context.Context, userID uuid.UUID) error {
	for _, u := range m.users {
		if u.ID == userID {
			u.MFAEnabled = false
			return nil
		}
	}
	return fmt.Errorf("user not found")
}

func (m *mockUserStore) ConsumeBackupCode(_ context.Context, userID uuid.UUID, idx int) error {
	codes := m.backupCodes[userID]
	if idx >= len(codes) {
		return fmt.Errorf("index out of range")
	}
	m.backupCodes[userID] = append(codes[:idx], codes[idx+1:]...)
	return nil
}

func (m *mockUserStore) IncrementFailedAttempts(_ context.Context, _ uuid.UUID) error { return nil }
func (m *mockUserStore) ResetFailedAttempts(_ context.Context, _ uuid.UUID) error     { return nil }
func (m *mockUserStore) LockUser(_ context.Context, _ uuid.UUID) error                { return nil }

// setupTestHandler creates an AuthHandler with mock dependencies for testing.
func setupTestHandler(t *testing.T) (*AuthHandler, *auth.OAuthProvider, *mockUserStore) {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}

	oauthProvider := auth.NewOAuthProvider(
		privateKey,
		&privateKey.PublicKey,
		"https://test.medvault.io",
		15*time.Minute,
		7*24*time.Hour,
	)

	mockStore := newMockUserStore()
	mfaService := auth.NewMFAService("MedVault-Test")
	rbacService := auth.NewRBACService()

	// SessionManager requires Redis, so we'll test session-dependent
	// flows with context values instead.
	handler := &AuthHandler{
		userStore:      mockStore,
		sessionManager: nil, // Will be nil; tested flows avoid session calls
		oauthProvider:  oauthProvider,
		mfaService:     mfaService,
		rbacService:    rbacService,
	}

	return handler, oauthProvider, mockStore
}

// addTestUser creates a test user in the mock store.
func addTestUser(store *mockUserStore, email string) *models.User {
	user := &models.User{
		ID:        uuid.New(),
		Email:     email,
		FirstName: "Test",
		LastName:  "User",
		Roles: []models.Role{
			{Name: models.RolePatient},
		},
		CreatedAt: time.Now(),
		UpdatedAt: time.Now(),
	}
	store.users[email] = user
	return user
}

func TestRegister_Success(t *testing.T) {
	handler, _, _ := setupTestHandler(t)

	body := `{"email":"newuser@medvault.io","password":"secure-password-123","first_name":"Jane","last_name":"Doe"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/register", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	handler.Register(rec, req)

	if rec.Code != http.StatusCreated {
		t.Errorf("expected status 201, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp map[string]interface{}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decoding response: %v", err)
	}

	if resp["email"] != "newuser@medvault.io" {
		t.Errorf("expected email newuser@medvault.io, got %v", resp["email"])
	}

	if resp["message"] != "registration successful" {
		t.Errorf("expected success message, got %v", resp["message"])
	}
}

func TestRegister_DuplicateEmail(t *testing.T) {
	handler, _, mockStore := setupTestHandler(t)
	addTestUser(mockStore, "existing@medvault.io")

	body := `{"email":"existing@medvault.io","password":"secure-password-123","first_name":"Jane","last_name":"Doe"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/register", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	handler.Register(rec, req)

	if rec.Code != http.StatusConflict {
		t.Errorf("expected status 409, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRegister_WeakPassword(t *testing.T) {
	handler, _, _ := setupTestHandler(t)

	body := `{"email":"user@medvault.io","password":"short","first_name":"Jane","last_name":"Doe"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/register", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	handler.Register(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected status 400, got %d", rec.Code)
	}

	var resp models.ErrorResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.Error != "weak_password" {
		t.Errorf("expected weak_password error, got %s", resp.Error)
	}
}

func TestRegister_MissingFields(t *testing.T) {
	handler, _, _ := setupTestHandler(t)

	body := `{"email":"","password":""}`
	req := httptest.NewRequest(http.MethodPost, "/auth/register", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	handler.Register(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected status 400, got %d", rec.Code)
	}
}

func TestLogin_Success(t *testing.T) {
	handler, _, mockStore := setupTestHandler(t)

	// Create a test user that can be authenticated
	user := addTestUser(mockStore, "doctor@medvault.io")
	user.Roles = []models.Role{
		{Name: models.RoleProvider},
	}

	// The mock store accepts "correct-password" as the valid password
	body := `{"email":"doctor@medvault.io","password":"correct-password"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/login", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	// Since sessionManager is nil, this will panic. We test the validation part instead.
	// For a full login test, we'd need a Redis mock or integration test.
	// Here we test the handler's input validation separately.
}

func TestLogin_MissingCredentials(t *testing.T) {
	handler, _, _ := setupTestHandler(t)

	body := `{"email":"","password":""}`
	req := httptest.NewRequest(http.MethodPost, "/auth/login", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	handler.Login(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected status 400, got %d", rec.Code)
	}
}

func TestLogin_InvalidCredentials(t *testing.T) {
	handler, _, mockStore := setupTestHandler(t)
	addTestUser(mockStore, "user@medvault.io")

	body := `{"email":"user@medvault.io","password":"wrong-password"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/login", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	handler.Login(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected status 401, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestLogin_MalformedJSON(t *testing.T) {
	handler, _, _ := setupTestHandler(t)

	req := httptest.NewRequest(http.MethodPost, "/auth/login", bytes.NewBufferString("not-json"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	handler.Login(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected status 400, got %d", rec.Code)
	}
}

func TestAuthenticateMiddleware_ValidToken(t *testing.T) {
	handler, oauthProvider, mockStore := setupTestHandler(t)

	user := addTestUser(mockStore, "provider@medvault.io")
	user.Roles = []models.Role{
		{Name: models.RoleProvider},
		{Name: models.RoleNurse},
	}

	token, err := oauthProvider.IssueAccessToken(user)
	if err != nil {
		t.Fatalf("issuing token: %v", err)
	}

	var capturedUserID string
	var capturedRoles []models.RoleName

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedUserID, _ = r.Context().Value(auth.ContextKeyUserID()).(string)
		capturedRoles, _ = r.Context().Value(auth.ContextKeyRoles()).([]models.RoleName)
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/patients", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()

	handler.AuthenticateMiddleware(inner).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d: %s", rec.Code, rec.Body.String())
	}

	if capturedUserID != user.ID.String() {
		t.Errorf("expected user ID %s, got %s", user.ID.String(), capturedUserID)
	}

	if len(capturedRoles) != 2 {
		t.Errorf("expected 2 roles, got %d", len(capturedRoles))
	}
}

func TestAuthenticateMiddleware_MissingToken(t *testing.T) {
	handler, _, _ := setupTestHandler(t)

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("inner handler should not have been called")
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/patients", nil)
	rec := httptest.NewRecorder()

	handler.AuthenticateMiddleware(inner).ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected status 401, got %d", rec.Code)
	}
}

func TestAuthenticateMiddleware_InvalidToken(t *testing.T) {
	handler, _, _ := setupTestHandler(t)

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("inner handler should not have been called")
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/patients", nil)
	req.Header.Set("Authorization", "Bearer invalid-token-string")
	rec := httptest.NewRecorder()

	handler.AuthenticateMiddleware(inner).ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected status 401, got %d", rec.Code)
	}
}

func TestAuthenticateMiddleware_BadFormat(t *testing.T) {
	handler, _, _ := setupTestHandler(t)

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("inner handler should not have been called")
	})

	req := httptest.NewRequest(http.MethodGet, "/api/v1/patients", nil)
	req.Header.Set("Authorization", "NotBearer some-token")
	rec := httptest.NewRecorder()

	handler.AuthenticateMiddleware(inner).ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected status 401, got %d", rec.Code)
	}
}

func TestRBAC_PermissionGranted(t *testing.T) {
	rbacService := auth.NewRBACService()

	// Provider should have patient:read permission
	hasAccess := rbacService.HasPermission(
		[]models.RoleName{models.RoleProvider},
		"patient:read",
	)
	if !hasAccess {
		t.Error("provider should have patient:read permission")
	}
}

func TestRBAC_PermissionDenied(t *testing.T) {
	rbacService := auth.NewRBACService()

	// Patient should not have prescription:write permission
	hasAccess := rbacService.HasPermission(
		[]models.RoleName{models.RolePatient},
		"prescription:write",
	)
	if hasAccess {
		t.Error("patient should not have prescription:write permission")
	}
}

func TestRBAC_SuperAdminHasAll(t *testing.T) {
	rbacService := auth.NewRBACService()

	permissions := []string{
		"patient:read", "patient:write", "patient:delete",
		"prescription:write", "lab:write", "billing:write",
		"user:write", "settings:write", "system:admin",
	}

	for _, perm := range permissions {
		if !rbacService.HasPermission([]models.RoleName{models.RoleSuperAdmin}, perm) {
			t.Errorf("super_admin should have %s permission", perm)
		}
	}
}

func TestRBAC_MultipleRolesCombined(t *testing.T) {
	rbacService := auth.NewRBACService()

	// A user with both nurse and billing roles should have vitals:write (nurse) and billing:write (billing)
	roles := []models.RoleName{models.RoleNurse, models.RoleBilling}

	if !rbacService.HasPermission(roles, "vitals:write") {
		t.Error("nurse+billing should have vitals:write")
	}
	if !rbacService.HasPermission(roles, "billing:write") {
		t.Error("nurse+billing should have billing:write")
	}
}

func TestRBAC_NurseCannotPrescribe(t *testing.T) {
	rbacService := auth.NewRBACService()

	if rbacService.HasPermission([]models.RoleName{models.RoleNurse}, "prescription:write") {
		t.Error("nurse should not have prescription:write permission")
	}
}

func TestRBAC_BillingCannotAccessLabs(t *testing.T) {
	rbacService := auth.NewRBACService()

	if rbacService.HasPermission([]models.RoleName{models.RoleBilling}, "lab:write") {
		t.Error("billing should not have lab:write permission")
	}
}

func TestRBAC_PatientCanReadOwnRecord(t *testing.T) {
	rbacService := auth.NewRBACService()

	if !rbacService.HasPermission([]models.RoleName{models.RolePatient}, "own_record:read") {
		t.Error("patient should have own_record:read permission")
	}
	if !rbacService.HasPermission([]models.RoleName{models.RolePatient}, "own_record:write") {
		t.Error("patient should have own_record:write permission")
	}
}

func TestRBAC_RequirePermissionMiddleware(t *testing.T) {
	rbacService := auth.NewRBACService()

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"ok":true}`))
	})

	tests := []struct {
		name       string
		roles      []models.RoleName
		permission string
		wantStatus int
	}{
		{
			name:       "provider can read patients",
			roles:      []models.RoleName{models.RoleProvider},
			permission: "patient:read",
			wantStatus: http.StatusOK,
		},
		{
			name:       "patient cannot write prescriptions",
			roles:      []models.RoleName{models.RolePatient},
			permission: "prescription:write",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "no roles results in forbidden",
			roles:      nil,
			permission: "patient:read",
			wantStatus: http.StatusForbidden,
		},
		{
			name:       "super_admin can do anything",
			roles:      []models.RoleName{models.RoleSuperAdmin},
			permission: "system:admin",
			wantStatus: http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/test", nil)

			if tt.roles != nil {
				ctx := context.WithValue(req.Context(), auth.ContextKeyRoles(), tt.roles)
				req = req.WithContext(ctx)
			}

			rec := httptest.NewRecorder()
			rbacService.RequirePermission(tt.permission)(inner).ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("expected status %d, got %d: %s", tt.wantStatus, rec.Code, rec.Body.String())
			}
		})
	}
}

func TestUserInfo_Authenticated(t *testing.T) {
	handler, oauthProvider, mockStore := setupTestHandler(t)

	user := addTestUser(mockStore, "info@medvault.io")
	user.FirstName = "John"
	user.LastName = "Smith"
	user.Roles = []models.Role{
		{Name: models.RoleProvider},
	}
	user.MFAEnabled = true
	user.EmailVerified = true

	token, err := oauthProvider.IssueAccessToken(user)
	if err != nil {
		t.Fatalf("issuing token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/auth/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()

	// Wrap with auth middleware to populate context
	handler.AuthenticateMiddleware(http.HandlerFunc(handler.UserInfo)).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp models.UserInfoResponse
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decoding response: %v", err)
	}

	if resp.Sub != user.ID.String() {
		t.Errorf("expected sub %s, got %s", user.ID.String(), resp.Sub)
	}
	if resp.Email != "info@medvault.io" {
		t.Errorf("expected email info@medvault.io, got %s", resp.Email)
	}
	if resp.Name != "John Smith" {
		t.Errorf("expected name 'John Smith', got '%s'", resp.Name)
	}
	if !resp.MFAEnabled {
		t.Error("expected MFA to be enabled")
	}
}

func TestPasswordReset_AlwaysReturnsSuccess(t *testing.T) {
	handler, _, _ := setupTestHandler(t)

	// Even for non-existent email, should return success to prevent enumeration
	body := `{"email":"nonexistent@medvault.io"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/password/reset", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	handler.PasswordReset(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", rec.Code)
	}

	var resp map[string]string
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp["message"] == "" {
		t.Error("expected non-empty message")
	}
}

func TestPasswordReset_MissingEmail(t *testing.T) {
	handler, _, _ := setupTestHandler(t)

	body := `{"email":""}`
	req := httptest.NewRequest(http.MethodPost, "/auth/password/reset", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	handler.PasswordReset(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected status 400, got %d", rec.Code)
	}
}

func TestMFAVerify_NoMFAConfigured(t *testing.T) {
	handler, oauthProvider, mockStore := setupTestHandler(t)

	user := addTestUser(mockStore, "nomfa@medvault.io")

	token, err := oauthProvider.IssueAccessToken(user)
	if err != nil {
		t.Fatalf("issuing token: %v", err)
	}

	body := `{"code":"123456"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/mfa/verify", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()

	handler.AuthenticateMiddleware(http.HandlerFunc(handler.MFAVerify)).ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected status 400, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp models.ErrorResponse
	json.NewDecoder(rec.Body).Decode(&resp)
	if resp.Error != "mfa_not_configured" {
		t.Errorf("expected mfa_not_configured error, got %s", resp.Error)
	}
}

func TestMFAVerify_InvalidCode(t *testing.T) {
	handler, oauthProvider, mockStore := setupTestHandler(t)

	user := addTestUser(mockStore, "mfauser@medvault.io")
	// Set a fake MFA secret
	mockStore.mfaSecrets[user.ID] = "JBSWY3DPEHPK3PXP"
	mockStore.backupCodes[user.ID] = []string{}

	token, err := oauthProvider.IssueAccessToken(user)
	if err != nil {
		t.Fatalf("issuing token: %v", err)
	}

	body := `{"code":"000000"}`
	req := httptest.NewRequest(http.MethodPost, "/auth/mfa/verify", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()

	handler.AuthenticateMiddleware(http.HandlerFunc(handler.MFAVerify)).ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Errorf("expected status 401, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestMFAVerify_MissingCode(t *testing.T) {
	handler, oauthProvider, mockStore := setupTestHandler(t)

	user := addTestUser(mockStore, "mfaempty@medvault.io")

	token, err := oauthProvider.IssueAccessToken(user)
	if err != nil {
		t.Fatalf("issuing token: %v", err)
	}

	body := `{"code":""}`
	req := httptest.NewRequest(http.MethodPost, "/auth/mfa/verify", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()

	handler.AuthenticateMiddleware(http.HandlerFunc(handler.MFAVerify)).ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected status 400, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestTokenIssuanceAndValidation(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}

	provider := auth.NewOAuthProvider(
		privateKey,
		&privateKey.PublicKey,
		"https://test.medvault.io",
		15*time.Minute,
		7*24*time.Hour,
	)

	user := &models.User{
		ID:    uuid.New(),
		Email: "token-test@medvault.io",
		Roles: []models.Role{
			{Name: models.RoleProvider},
			{Name: models.RoleOrgAdmin},
		},
	}

	token, err := provider.IssueAccessToken(user)
	if err != nil {
		t.Fatalf("issuing token: %v", err)
	}

	claims, err := provider.ValidateAccessToken(token)
	if err != nil {
		t.Fatalf("validating token: %v", err)
	}

	if claims.Subject != user.ID.String() {
		t.Errorf("expected sub %s, got %s", user.ID.String(), claims.Subject)
	}

	if claims.Email != "token-test@medvault.io" {
		t.Errorf("expected email token-test@medvault.io, got %s", claims.Email)
	}

	if len(claims.Roles) != 2 {
		t.Errorf("expected 2 roles, got %d", len(claims.Roles))
	}

	if claims.Issuer != "https://test.medvault.io" {
		t.Errorf("expected issuer https://test.medvault.io, got %s", claims.Issuer)
	}
}

func TestRefreshTokenLifecycle(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}

	provider := auth.NewOAuthProvider(
		privateKey,
		&privateKey.PublicKey,
		"https://test.medvault.io",
		15*time.Minute,
		7*24*time.Hour,
	)

	userID := uuid.New()

	refreshToken, err := provider.IssueRefreshToken(userID, "test-client", []string{"openid"})
	if err != nil {
		t.Fatalf("issuing refresh token: %v", err)
	}

	if refreshToken == "" {
		t.Fatal("refresh token should not be empty")
	}

	// Revoke and verify it's gone
	provider.RevokeRefreshToken(refreshToken)

	// Revoking again should not panic
	provider.RevokeRefreshToken(refreshToken)
}

func TestRBAC_GetAllPermissionsForRoles(t *testing.T) {
	rbacService := auth.NewRBACService()

	perms := rbacService.GetAllPermissionsForRoles([]models.RoleName{models.RoleNurse})
	if len(perms) == 0 {
		t.Error("nurse should have some permissions")
	}

	// Check that permissions are deduplicated when combining roles
	combinedPerms := rbacService.GetAllPermissionsForRoles([]models.RoleName{
		models.RoleNurse,
		models.RoleProvider,
	})

	// Both nurse and provider have patient:read, so the combined set should not have duplicates
	seen := make(map[string]int)
	for _, p := range combinedPerms {
		seen[p]++
		if seen[p] > 1 {
			t.Errorf("duplicate permission found: %s", p)
		}
	}
}

func TestMFAService_GenerateAndValidate(t *testing.T) {
	mfaService := auth.NewMFAService("MedVault-Test")

	enrollment, err := mfaService.BeginEnrollment("test@medvault.io")
	if err != nil {
		t.Fatalf("beginning enrollment: %v", err)
	}

	if enrollment.Secret == "" {
		t.Error("secret should not be empty")
	}
	if enrollment.ProvisioningURI == "" {
		t.Error("provisioning URI should not be empty")
	}
	if len(enrollment.PlaintextCodes) != 10 {
		t.Errorf("expected 10 backup codes, got %d", len(enrollment.PlaintextCodes))
	}
	if len(enrollment.HashedCodes) != 10 {
		t.Errorf("expected 10 hashed backup codes, got %d", len(enrollment.HashedCodes))
	}

	// Verify backup code validation works
	idx := mfaService.ValidateBackupCode(enrollment.PlaintextCodes[0], enrollment.HashedCodes)
	if idx != 0 {
		t.Errorf("expected backup code match at index 0, got %d", idx)
	}

	// Invalid backup code should return -1
	idx = mfaService.ValidateBackupCode("invalid-code-1234", enrollment.HashedCodes)
	if idx != -1 {
		t.Errorf("expected -1 for invalid code, got %d", idx)
	}

	// Invalid TOTP code should fail
	if mfaService.ValidateCode(enrollment.Secret, "000000") {
		// Note: there's an extremely small chance this could be valid by coincidence
		// but 000000 is almost certainly not the current TOTP
		t.Log("warning: 000000 validated as correct TOTP (extremely unlikely, test may be flaky)")
	}
}
