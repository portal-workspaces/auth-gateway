package models

import (
	"time"

	"github.com/google/uuid"
)

// User represents a registered user in the system.
type User struct {
	ID             uuid.UUID  `json:"id"`
	Email          string     `json:"email"`
	PasswordHash   string     `json:"-"`
	FirstName      string     `json:"first_name"`
	LastName       string     `json:"last_name"`
	Roles          []Role     `json:"roles"`
	MFAEnabled     bool       `json:"mfa_enabled"`
	MFASecret      string     `json:"-"`
	BackupCodes    []string   `json:"-"`
	EmailVerified  bool       `json:"email_verified"`
	Locked         bool       `json:"locked"`
	FailedAttempts int        `json:"-"`
	LastLoginAt    *time.Time `json:"last_login_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
}

// Role represents a named role with associated permissions.
type Role struct {
	ID          uuid.UUID    `json:"id"`
	Name        RoleName     `json:"name"`
	Description string       `json:"description"`
	Permissions []Permission `json:"permissions"`
	CreatedAt   time.Time    `json:"created_at"`
}

// RoleName is a typed string for role names.
type RoleName string

const (
	RoleSuperAdmin RoleName = "super_admin"
	RoleOrgAdmin   RoleName = "org_admin"
	RoleProvider   RoleName = "provider"
	RoleNurse      RoleName = "nurse"
	RolePatient    RoleName = "patient"
	RoleBilling    RoleName = "billing"
)

// ValidRoleNames returns all valid role names.
func ValidRoleNames() []RoleName {
	return []RoleName{
		RoleSuperAdmin,
		RoleOrgAdmin,
		RoleProvider,
		RoleNurse,
		RolePatient,
		RoleBilling,
	}
}

// Permission represents a granular permission.
type Permission struct {
	ID       uuid.UUID `json:"id"`
	Resource string    `json:"resource"`
	Action   string    `json:"action"`
}

// String returns the permission in "resource:action" format.
func (p Permission) String() string {
	return p.Resource + ":" + p.Action
}

// Session represents an active user session.
type Session struct {
	ID           string    `json:"id"`
	UserID       uuid.UUID `json:"user_id"`
	IPAddress    string    `json:"ip_address"`
	UserAgent    string    `json:"user_agent"`
	CreatedAt    time.Time `json:"created_at"`
	LastActiveAt time.Time `json:"last_active_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	MFAVerified  bool      `json:"mfa_verified"`
}

// OAuthClient represents a registered OAuth2 client application.
type OAuthClient struct {
	ID           string   `json:"client_id"`
	SecretHash   string   `json:"-"`
	Name         string   `json:"name"`
	RedirectURIs []string `json:"redirect_uris"`
	GrantTypes   []string `json:"grant_types"`
	Scopes       []string `json:"scopes"`
	CreatedAt    time.Time `json:"created_at"`
}

// AuthorizationCode represents an issued authorization code.
type AuthorizationCode struct {
	Code        string    `json:"code"`
	ClientID    string    `json:"client_id"`
	UserID      uuid.UUID `json:"user_id"`
	RedirectURI string    `json:"redirect_uri"`
	Scopes      []string  `json:"scopes"`
	ExpiresAt   time.Time `json:"expires_at"`
	Used        bool      `json:"used"`
}

// TokenResponse is the OAuth2 token endpoint response.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
}

// IntrospectionResponse is the RFC 7662 token introspection response.
type IntrospectionResponse struct {
	Active    bool   `json:"active"`
	Scope     string `json:"scope,omitempty"`
	ClientID  string `json:"client_id,omitempty"`
	Username  string `json:"username,omitempty"`
	TokenType string `json:"token_type,omitempty"`
	Exp       int64  `json:"exp,omitempty"`
	Iat       int64  `json:"iat,omitempty"`
	Sub       string `json:"sub,omitempty"`
	Iss       string `json:"iss,omitempty"`
}

// LoginRequest is the request body for POST /auth/login.
type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// RegisterRequest is the request body for POST /auth/register.
type RegisterRequest struct {
	Email     string `json:"email"`
	Password  string `json:"password"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
}

// MFAVerifyRequest is the request body for POST /auth/mfa/verify.
type MFAVerifyRequest struct {
	Code string `json:"code"`
}

// PasswordResetRequest is the request body for POST /auth/password/reset.
type PasswordResetRequest struct {
	Email string `json:"email"`
}

// UserInfoResponse is the response for GET /auth/userinfo.
type UserInfoResponse struct {
	Sub           string   `json:"sub"`
	Email         string   `json:"email"`
	EmailVerified bool     `json:"email_verified"`
	Name          string   `json:"name"`
	Roles         []string `json:"roles"`
	MFAEnabled    bool     `json:"mfa_enabled"`
}

// MFAEnrollResponse is the response for POST /auth/mfa/enroll.
type MFAEnrollResponse struct {
	Secret      string   `json:"secret"`
	QRCodeURI   string   `json:"qr_code_uri"`
	BackupCodes []string `json:"backup_codes"`
}

// ErrorResponse is a standard error response.
type ErrorResponse struct {
	Error       string `json:"error"`
	Description string `json:"error_description,omitempty"`
}
