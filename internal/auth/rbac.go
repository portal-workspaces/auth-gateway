package auth

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"

	"github.com/portal-workspaces/auth-gateway/internal/models"
)

// RBACService manages role-based access control.
type RBACService struct {
	rolePermissions map[models.RoleName][]string
}

// NewRBACService creates a new RBAC service with the default permission matrix.
func NewRBACService() *RBACService {
	return &RBACService{
		rolePermissions: defaultPermissionMatrix(),
	}
}

// defaultPermissionMatrix defines the complete RBAC permission matrix for MedVault.
func defaultPermissionMatrix() map[models.RoleName][]string {
	return map[models.RoleName][]string{
		models.RoleSuperAdmin: {
			// Super admin has unrestricted access
			"patient:read", "patient:write", "patient:delete",
			"prescription:read", "prescription:write", "prescription:delete",
			"lab:read", "lab:write", "lab:delete",
			"vitals:read", "vitals:write",
			"billing:read", "billing:write", "billing:delete",
			"insurance:read", "insurance:write",
			"appointment:read", "appointment:write", "appointment:delete",
			"user:read", "user:write", "user:delete",
			"audit:read",
			"settings:read", "settings:write",
			"role:read", "role:write",
			"own_record:read", "own_record:write",
			"report:read", "report:write",
			"system:admin",
		},
		models.RoleOrgAdmin: {
			"user:read", "user:write", "user:delete",
			"audit:read",
			"settings:read", "settings:write",
			"role:read", "role:write",
			"patient:read",
			"report:read", "report:write",
			"appointment:read",
			"billing:read",
		},
		models.RoleProvider: {
			// Physicians/clinicians
			"patient:read", "patient:write",
			"prescription:read", "prescription:write",
			"lab:read", "lab:write",
			"vitals:read", "vitals:write",
			"appointment:read", "appointment:write",
			"own_record:read",
			"report:read",
		},
		models.RoleNurse: {
			"patient:read",
			"vitals:read", "vitals:write",
			"lab:read",
			"appointment:read", "appointment:write",
			"prescription:read",
			"own_record:read",
		},
		models.RolePatient: {
			"own_record:read", "own_record:write",
			"appointment:read", "appointment:write",
			"prescription:read",
			"lab:read",
			"billing:read",
			"insurance:read",
		},
		models.RoleBilling: {
			"billing:read", "billing:write", "billing:delete",
			"patient:read",
			"insurance:read", "insurance:write",
			"appointment:read",
			"report:read",
		},
	}
}

// HasPermission checks if any of the given roles grant the specified permission.
func (s *RBACService) HasPermission(roles []models.RoleName, permission string) bool {
	for _, role := range roles {
		perms, exists := s.rolePermissions[role]
		if !exists {
			continue
		}
		for _, p := range perms {
			if p == permission {
				return true
			}
			// Check wildcard: "patient:*" matches "patient:read"
			parts := strings.SplitN(p, ":", 2)
			reqParts := strings.SplitN(permission, ":", 2)
			if len(parts) == 2 && len(reqParts) == 2 && parts[0] == reqParts[0] && parts[1] == "*" {
				return true
			}
		}
	}
	return false
}

// GetPermissionsForRole returns all permissions granted to a role.
func (s *RBACService) GetPermissionsForRole(role models.RoleName) []string {
	perms, exists := s.rolePermissions[role]
	if !exists {
		return nil
	}
	result := make([]string, len(perms))
	copy(result, perms)
	return result
}

// GetAllPermissionsForRoles returns the deduplicated union of permissions for multiple roles.
func (s *RBACService) GetAllPermissionsForRoles(roles []models.RoleName) []string {
	seen := make(map[string]bool)
	var result []string

	for _, role := range roles {
		for _, perm := range s.rolePermissions[role] {
			if !seen[perm] {
				seen[perm] = true
				result = append(result, perm)
			}
		}
	}

	return result
}

// RequirePermission returns a middleware that checks if the authenticated user
// has the required permission based on their roles.
func (s *RBACService) RequirePermission(permission string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Extract roles from the context (set by AuthenticateMiddleware)
			rolesVal := r.Context().Value(contextKeyRoles)
			if rolesVal == nil {
				slog.Warn("RBAC check failed: no roles in context",
					"path", r.URL.Path,
					"permission", permission,
				)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				json.NewEncoder(w).Encode(models.ErrorResponse{
					Error:       "forbidden",
					Description: "insufficient permissions",
				})
				return
			}

			roles, ok := rolesVal.([]models.RoleName)
			if !ok {
				slog.Error("RBAC check failed: invalid roles type in context")
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				json.NewEncoder(w).Encode(models.ErrorResponse{
					Error:       "server_error",
					Description: "internal authorization error",
				})
				return
			}

			if !s.HasPermission(roles, permission) {
				slog.Warn("RBAC check denied",
					"path", r.URL.Path,
					"method", r.Method,
					"permission", permission,
					"roles", roles,
					"user_id", r.Context().Value(contextKeyUserID),
				)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				json.NewEncoder(w).Encode(models.ErrorResponse{
					Error:       "forbidden",
					Description: "you do not have the required permission: " + permission,
				})
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireRole returns a middleware that checks if the user has one of the required roles.
func (s *RBACService) RequireRole(requiredRoles ...models.RoleName) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rolesVal := r.Context().Value(contextKeyRoles)
			if rolesVal == nil {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				json.NewEncoder(w).Encode(models.ErrorResponse{
					Error:       "forbidden",
					Description: "no roles found",
				})
				return
			}

			userRoles, ok := rolesVal.([]models.RoleName)
			if !ok {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				json.NewEncoder(w).Encode(models.ErrorResponse{
					Error: "server_error",
				})
				return
			}

			for _, userRole := range userRoles {
				for _, required := range requiredRoles {
					if userRole == required {
						next.ServeHTTP(w, r)
						return
					}
				}
			}

			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			json.NewEncoder(w).Encode(models.ErrorResponse{
				Error:       "forbidden",
				Description: "insufficient role",
			})
		})
	}
}

// contextKey is a private type for context keys to avoid collisions.
type contextKey string

const (
	contextKeyUserID    contextKey = "user_id"
	contextKeyEmail     contextKey = "email"
	contextKeyRoles     contextKey = "roles"
	contextKeySessionID contextKey = "session_id"
)

// ContextKeyUserID returns the context key for the user ID.
func ContextKeyUserID() contextKey { return contextKeyUserID }

// ContextKeyEmail returns the context key for the email.
func ContextKeyEmail() contextKey { return contextKeyEmail }

// ContextKeyRoles returns the context key for the roles.
func ContextKeyRoles() contextKey { return contextKeyRoles }

// ContextKeySessionID returns the context key for the session ID.
func ContextKeySessionID() contextKey { return contextKeySessionID }
