package auth

import (
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/portal-workspaces/auth-gateway/internal/models"
)

// OAuthProvider handles OAuth2/OIDC token issuance and validation.
type OAuthProvider struct {
	privateKey      *rsa.PrivateKey
	publicKey       *rsa.PublicKey
	issuer          string
	accessTokenTTL  time.Duration
	refreshTokenTTL time.Duration
	keyID           string

	// In-memory stores for authorization codes and refresh tokens.
	// In production, these would be backed by Redis or a database.
	authCodes     map[string]*models.AuthorizationCode
	refreshTokens map[string]*refreshTokenEntry
	clients       map[string]*models.OAuthClient
	mu            sync.RWMutex
}

type refreshTokenEntry struct {
	UserID    uuid.UUID
	ClientID  string
	Scopes    []string
	ExpiresAt time.Time
}

// MedVaultClaims extends the standard JWT claims with MedVault-specific fields.
type MedVaultClaims struct {
	jwt.RegisteredClaims
	Email string   `json:"email,omitempty"`
	Roles []string `json:"roles,omitempty"`
	Scope string   `json:"scope,omitempty"`
}

// NewOAuthProvider creates a new OAuth2 provider.
func NewOAuthProvider(
	privateKey *rsa.PrivateKey,
	publicKey *rsa.PublicKey,
	issuer string,
	accessTTL, refreshTTL time.Duration,
) *OAuthProvider {
	return &OAuthProvider{
		privateKey:      privateKey,
		publicKey:       publicKey,
		issuer:          issuer,
		accessTokenTTL:  accessTTL,
		refreshTokenTTL: refreshTTL,
		keyID:           "medvault-rsa-1",
		authCodes:       make(map[string]*models.AuthorizationCode),
		refreshTokens:   make(map[string]*refreshTokenEntry),
		clients:         defaultClients(),
	}
}

func defaultClients() map[string]*models.OAuthClient {
	return map[string]*models.OAuthClient{
		"medvault-web": {
			ID:           "medvault-web",
			SecretHash:   "", // Public client
			Name:         "MedVault Web App",
			RedirectURIs: []string{"https://app.medvault.io/callback"},
			GrantTypes:   []string{"authorization_code", "refresh_token"},
			Scopes:       []string{"openid", "profile", "email"},
		},
	}
}

// IssueAccessToken creates a signed JWT access token for the given user.
func (p *OAuthProvider) IssueAccessToken(user *models.User) (string, error) {
	now := time.Now()
	roleNames := make([]string, len(user.Roles))
	for i, r := range user.Roles {
		roleNames[i] = string(r.Name)
	}

	claims := MedVaultClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    p.issuer,
			Subject:   user.ID.String(),
			Audience:  jwt.ClaimStrings{"medvault-api"},
			ExpiresAt: jwt.NewNumericDate(now.Add(p.accessTokenTTL)),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ID:        uuid.New().String(),
		},
		Email: user.Email,
		Roles: roleNames,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = p.keyID

	signed, err := token.SignedString(p.privateKey)
	if err != nil {
		return "", fmt.Errorf("signing access token: %w", err)
	}

	return signed, nil
}

// IssueRefreshToken creates an opaque refresh token and stores it.
func (p *OAuthProvider) IssueRefreshToken(userID uuid.UUID, clientID string, scopes []string) (string, error) {
	tokenID := uuid.New().String()

	p.mu.Lock()
	p.refreshTokens[tokenID] = &refreshTokenEntry{
		UserID:    userID,
		ClientID:  clientID,
		Scopes:    scopes,
		ExpiresAt: time.Now().Add(p.refreshTokenTTL),
	}
	p.mu.Unlock()

	return tokenID, nil
}

// ValidateAccessToken parses and validates a JWT access token.
func (p *OAuthProvider) ValidateAccessToken(tokenString string) (*MedVaultClaims, error) {
	token, err := jwt.ParseWithClaims(tokenString, &MedVaultClaims{}, func(token *jwt.Token) (interface{}, error) {
		if _, ok := token.Method.(*jwt.SigningMethodRSA); !ok {
			return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
		}
		return p.publicKey, nil
	})
	if err != nil {
		return nil, fmt.Errorf("parsing token: %w", err)
	}

	claims, ok := token.Claims.(*MedVaultClaims)
	if !ok || !token.Valid {
		return nil, fmt.Errorf("invalid token claims")
	}

	return claims, nil
}

// RevokeRefreshToken removes a refresh token from the store.
func (p *OAuthProvider) RevokeRefreshToken(tokenID string) {
	p.mu.Lock()
	delete(p.refreshTokens, tokenID)
	p.mu.Unlock()
}

// RevokeAllUserTokens removes all refresh tokens for a user.
func (p *OAuthProvider) RevokeAllUserTokens(userID uuid.UUID) {
	p.mu.Lock()
	for id, entry := range p.refreshTokens {
		if entry.UserID == userID {
			delete(p.refreshTokens, id)
		}
	}
	p.mu.Unlock()
}

// StoreAuthorizationCode saves an authorization code for later exchange.
func (p *OAuthProvider) StoreAuthorizationCode(code *models.AuthorizationCode) {
	p.mu.Lock()
	p.authCodes[code.Code] = code
	p.mu.Unlock()
}

// HandleAuthorize handles the OAuth2 authorization endpoint.
func (p *OAuthProvider) HandleAuthorize(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed request body")
		return
	}

	responseType := r.FormValue("response_type")
	clientID := r.FormValue("client_id")
	redirectURI := r.FormValue("redirect_uri")
	scope := r.FormValue("scope")
	state := r.FormValue("state")

	if responseType != "code" {
		writeOAuthError(w, http.StatusBadRequest, "unsupported_response_type", "only 'code' response type is supported")
		return
	}

	p.mu.RLock()
	client, exists := p.clients[clientID]
	p.mu.RUnlock()

	if !exists {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "unknown client_id")
		return
	}

	if !containsString(client.RedirectURIs, redirectURI) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "redirect_uri not registered")
		return
	}

	// Generate authorization code
	code := &models.AuthorizationCode{
		Code:        uuid.New().String(),
		ClientID:    clientID,
		RedirectURI: redirectURI,
		Scopes:      strings.Split(scope, " "),
		ExpiresAt:   time.Now().Add(10 * time.Minute),
	}

	p.StoreAuthorizationCode(code)

	response := map[string]string{
		"code":  code.Code,
		"state": state,
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(response)
}

// HandleToken handles the OAuth2 token endpoint.
func (p *OAuthProvider) HandleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed request body")
		return
	}

	grantType := r.FormValue("grant_type")

	switch grantType {
	case "authorization_code":
		p.handleAuthorizationCodeGrant(w, r)
	case "refresh_token":
		p.handleRefreshTokenGrant(w, r)
	case "client_credentials":
		p.handleClientCredentialsGrant(w, r)
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type",
			fmt.Sprintf("grant type '%s' is not supported", grantType))
	}
}

func (p *OAuthProvider) handleAuthorizationCodeGrant(w http.ResponseWriter, r *http.Request) {
	code := r.FormValue("code")
	clientID := r.FormValue("client_id")
	redirectURI := r.FormValue("redirect_uri")

	if code == "" || clientID == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code and client_id are required")
		return
	}

	p.mu.Lock()
	authCode, exists := p.authCodes[code]
	if exists {
		delete(p.authCodes, code) // Single-use
	}
	p.mu.Unlock()

	if !exists {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code not found")
		return
	}

	if authCode.Used {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code already used")
		return
	}

	if time.Now().After(authCode.ExpiresAt) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code expired")
		return
	}

	if authCode.ClientID != clientID {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "client_id mismatch")
		return
	}

	if redirectURI != "" && authCode.RedirectURI != redirectURI {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")
		return
	}

	// Issue tokens (using a minimal user for the code exchange)
	user := &models.User{
		ID:    authCode.UserID,
		Email: "user@medvault.io", // In production, look up the user
	}

	accessToken, err := p.IssueAccessToken(user)
	if err != nil {
		slog.Error("failed to issue access token", "error", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to issue token")
		return
	}

	refreshToken, err := p.IssueRefreshToken(authCode.UserID, clientID, authCode.Scopes)
	if err != nil {
		slog.Error("failed to issue refresh token", "error", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to issue token")
		return
	}

	resp := models.TokenResponse{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(p.accessTokenTTL.Seconds()),
		RefreshToken: refreshToken,
		Scope:        strings.Join(authCode.Scopes, " "),
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(resp)
}

func (p *OAuthProvider) handleRefreshTokenGrant(w http.ResponseWriter, r *http.Request) {
	tokenID := r.FormValue("refresh_token")
	if tokenID == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return
	}

	p.mu.Lock()
	entry, exists := p.refreshTokens[tokenID]
	if exists {
		delete(p.refreshTokens, tokenID) // Rotate: old token is consumed
	}
	p.mu.Unlock()

	if !exists {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token not found")
		return
	}

	if time.Now().After(entry.ExpiresAt) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token expired")
		return
	}

	// Issue new token pair
	user := &models.User{
		ID: entry.UserID,
	}

	accessToken, err := p.IssueAccessToken(user)
	if err != nil {
		slog.Error("failed to issue access token", "error", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to issue token")
		return
	}

	newRefreshToken, err := p.IssueRefreshToken(entry.UserID, entry.ClientID, entry.Scopes)
	if err != nil {
		slog.Error("failed to issue refresh token", "error", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to issue token")
		return
	}

	resp := models.TokenResponse{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		ExpiresIn:    int64(p.accessTokenTTL.Seconds()),
		RefreshToken: newRefreshToken,
		Scope:        strings.Join(entry.Scopes, " "),
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(resp)
}

func (p *OAuthProvider) handleClientCredentialsGrant(w http.ResponseWriter, r *http.Request) {
	clientID, clientSecret, ok := r.BasicAuth()
	if !ok {
		clientID = r.FormValue("client_id")
		clientSecret = r.FormValue("client_secret")
	}

	if clientID == "" || clientSecret == "" {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "client authentication required")
		return
	}

	p.mu.RLock()
	client, exists := p.clients[clientID]
	p.mu.RUnlock()

	if !exists {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", "unknown client")
		return
	}

	if !containsString(client.GrantTypes, "client_credentials") {
		writeOAuthError(w, http.StatusBadRequest, "unauthorized_client", "client not authorized for this grant type")
		return
	}

	scope := r.FormValue("scope")
	now := time.Now()

	claims := MedVaultClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    p.issuer,
			Subject:   clientID,
			Audience:  jwt.ClaimStrings{"medvault-api"},
			ExpiresAt: jwt.NewNumericDate(now.Add(p.accessTokenTTL)),
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ID:        uuid.New().String(),
		},
		Scope: scope,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = p.keyID

	signed, err := token.SignedString(p.privateKey)
	if err != nil {
		slog.Error("failed to sign client credentials token", "error", err)
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to issue token")
		return
	}

	resp := models.TokenResponse{
		AccessToken: signed,
		TokenType:   "Bearer",
		ExpiresIn:   int64(p.accessTokenTTL.Seconds()),
		Scope:       scope,
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(resp)
}

// HandleIntrospect implements RFC 7662 token introspection.
func (p *OAuthProvider) HandleIntrospect(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "malformed request body")
		return
	}

	tokenString := r.FormValue("token")
	if tokenString == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "token parameter is required")
		return
	}

	// Try to validate as a JWT access token
	claims, err := p.ValidateAccessToken(tokenString)
	if err != nil {
		// Token is invalid or expired - return active: false per RFC 7662
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(models.IntrospectionResponse{Active: false})
		return
	}

	exp, _ := claims.GetExpirationTime()
	iat, _ := claims.GetIssuedTime()

	resp := models.IntrospectionResponse{
		Active:    true,
		Scope:     claims.Scope,
		ClientID:  "medvault-api",
		Username:  claims.Email,
		TokenType: "Bearer",
		Sub:       claims.Subject,
		Iss:       claims.Issuer,
	}

	if exp != nil {
		resp.Exp = exp.Unix()
	}
	if iat != nil {
		resp.Iat = iat.Unix()
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func writeOAuthError(w http.ResponseWriter, status int, errCode, description string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": description,
	})
}

func containsString(slice []string, s string) bool {
	for _, v := range slice {
		if v == s {
			return true
		}
	}
	return false
}
