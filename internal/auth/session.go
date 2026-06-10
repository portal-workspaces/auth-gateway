package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/redis/go-redis/v9"

	"github.com/portal-workspaces/auth-gateway/internal/models"
)

const (
	sessionPrefix     = "session:"
	userSessionPrefix = "user_sessions:"
)

// SessionManager handles session lifecycle backed by Redis.
type SessionManager struct {
	rdb                   *redis.Client
	sessionTimeout        time.Duration
	maxConcurrentSessions int
}

// NewSessionManager creates a new Redis-backed session manager.
func NewSessionManager(rdb *redis.Client, timeout time.Duration, maxSessions int) *SessionManager {
	return &SessionManager{
		rdb:                   rdb,
		sessionTimeout:        timeout,
		maxConcurrentSessions: maxSessions,
	}
}

// CreateSession creates a new session for the user, enforcing concurrent session limits.
func (sm *SessionManager) CreateSession(ctx context.Context, userID uuid.UUID, ipAddress, userAgent string) (*models.Session, error) {
	// Enforce concurrent session limit
	if err := sm.enforceSessionLimit(ctx, userID); err != nil {
		return nil, fmt.Errorf("enforcing session limit: %w", err)
	}

	now := time.Now()
	session := &models.Session{
		ID:           uuid.New().String(),
		UserID:       userID,
		IPAddress:    ipAddress,
		UserAgent:    userAgent,
		CreatedAt:    now,
		LastActiveAt: now,
		ExpiresAt:    now.Add(sm.sessionTimeout),
		MFAVerified:  false,
	}

	data, err := json.Marshal(session)
	if err != nil {
		return nil, fmt.Errorf("marshaling session: %w", err)
	}

	pipe := sm.rdb.Pipeline()

	// Store the session
	sessionKey := sessionPrefix + session.ID
	pipe.Set(ctx, sessionKey, data, sm.sessionTimeout)

	// Track session in user's session set
	userKey := userSessionPrefix + userID.String()
	pipe.SAdd(ctx, userKey, session.ID)
	pipe.Expire(ctx, userKey, sm.sessionTimeout*2) // Keep set alive longer than individual sessions

	if _, err := pipe.Exec(ctx); err != nil {
		return nil, fmt.Errorf("storing session in Redis: %w", err)
	}

	slog.Info("session created",
		"session_id", session.ID,
		"user_id", userID.String(),
		"ip_address", ipAddress,
	)

	return session, nil
}

// GetSession retrieves and validates a session by ID.
func (sm *SessionManager) GetSession(ctx context.Context, sessionID string) (*models.Session, error) {
	sessionKey := sessionPrefix + sessionID
	data, err := sm.rdb.Get(ctx, sessionKey).Bytes()
	if err == redis.Nil {
		return nil, fmt.Errorf("session not found")
	}
	if err != nil {
		return nil, fmt.Errorf("fetching session from Redis: %w", err)
	}

	var session models.Session
	if err := json.Unmarshal(data, &session); err != nil {
		return nil, fmt.Errorf("unmarshaling session: %w", err)
	}

	if time.Now().After(session.ExpiresAt) {
		// Clean up expired session
		sm.rdb.Del(ctx, sessionKey)
		sm.rdb.SRem(ctx, userSessionPrefix+session.UserID.String(), sessionID)
		return nil, fmt.Errorf("session expired")
	}

	return &session, nil
}

// RefreshSession extends the session timeout and updates the last active timestamp.
func (sm *SessionManager) RefreshSession(ctx context.Context, sessionID string) (*models.Session, error) {
	session, err := sm.GetSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	session.LastActiveAt = now
	session.ExpiresAt = now.Add(sm.sessionTimeout)

	data, err := json.Marshal(session)
	if err != nil {
		return nil, fmt.Errorf("marshaling session: %w", err)
	}

	sessionKey := sessionPrefix + sessionID
	if err := sm.rdb.Set(ctx, sessionKey, data, sm.sessionTimeout).Err(); err != nil {
		return nil, fmt.Errorf("updating session in Redis: %w", err)
	}

	return session, nil
}

// RevokeSession deletes a specific session.
func (sm *SessionManager) RevokeSession(ctx context.Context, sessionID string) error {
	session, err := sm.GetSession(ctx, sessionID)
	if err != nil {
		// Session already gone, that's fine
		return nil
	}

	pipe := sm.rdb.Pipeline()
	pipe.Del(ctx, sessionPrefix+sessionID)
	pipe.SRem(ctx, userSessionPrefix+session.UserID.String(), sessionID)

	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("revoking session: %w", err)
	}

	slog.Info("session revoked",
		"session_id", sessionID,
		"user_id", session.UserID.String(),
	)

	return nil
}

// RevokeAllUserSessions deletes all sessions for a user.
func (sm *SessionManager) RevokeAllUserSessions(ctx context.Context, userID uuid.UUID) error {
	userKey := userSessionPrefix + userID.String()
	sessionIDs, err := sm.rdb.SMembers(ctx, userKey).Result()
	if err != nil {
		return fmt.Errorf("fetching user sessions: %w", err)
	}

	if len(sessionIDs) == 0 {
		return nil
	}

	pipe := sm.rdb.Pipeline()
	for _, sid := range sessionIDs {
		pipe.Del(ctx, sessionPrefix+sid)
	}
	pipe.Del(ctx, userKey)

	if _, err := pipe.Exec(ctx); err != nil {
		return fmt.Errorf("revoking all sessions: %w", err)
	}

	slog.Info("all sessions revoked",
		"user_id", userID.String(),
		"count", len(sessionIDs),
	)

	return nil
}

// SetMFAVerified marks a session as MFA-verified.
func (sm *SessionManager) SetMFAVerified(ctx context.Context, sessionID string) error {
	session, err := sm.GetSession(ctx, sessionID)
	if err != nil {
		return err
	}

	session.MFAVerified = true

	data, err := json.Marshal(session)
	if err != nil {
		return fmt.Errorf("marshaling session: %w", err)
	}

	remaining := time.Until(session.ExpiresAt)
	if remaining <= 0 {
		return fmt.Errorf("session already expired")
	}

	sessionKey := sessionPrefix + sessionID
	if err := sm.rdb.Set(ctx, sessionKey, data, remaining).Err(); err != nil {
		return fmt.Errorf("updating session MFA status: %w", err)
	}

	slog.Info("MFA verified for session",
		"session_id", sessionID,
		"user_id", session.UserID.String(),
	)

	return nil
}

// GetUserActiveSessions returns all active sessions for a user.
func (sm *SessionManager) GetUserActiveSessions(ctx context.Context, userID uuid.UUID) ([]*models.Session, error) {
	userKey := userSessionPrefix + userID.String()
	sessionIDs, err := sm.rdb.SMembers(ctx, userKey).Result()
	if err != nil {
		return nil, fmt.Errorf("fetching user session IDs: %w", err)
	}

	var sessions []*models.Session
	for _, sid := range sessionIDs {
		session, err := sm.GetSession(ctx, sid)
		if err != nil {
			// Session expired or invalid, clean up
			sm.rdb.SRem(ctx, userKey, sid)
			continue
		}
		sessions = append(sessions, session)
	}

	return sessions, nil
}

// enforceSessionLimit removes the oldest sessions if the user exceeds the limit.
func (sm *SessionManager) enforceSessionLimit(ctx context.Context, userID uuid.UUID) error {
	sessions, err := sm.GetUserActiveSessions(ctx, userID)
	if err != nil {
		return err
	}

	if len(sessions) < sm.maxConcurrentSessions {
		return nil
	}

	// Find and revoke the oldest sessions to make room
	sessionsToRevoke := len(sessions) - sm.maxConcurrentSessions + 1
	// Sort by creation time (oldest first) and revoke
	for i := 0; i < sessionsToRevoke && i < len(sessions); i++ {
		oldest := sessions[0]
		oldestIdx := 0
		for j, s := range sessions {
			if s.CreatedAt.Before(oldest.CreatedAt) {
				oldest = s
				oldestIdx = j
			}
		}

		if err := sm.RevokeSession(ctx, oldest.ID); err != nil {
			slog.Warn("failed to revoke old session during limit enforcement",
				"session_id", oldest.ID,
				"error", err,
			)
		}

		// Remove from slice
		sessions = append(sessions[:oldestIdx], sessions[oldestIdx+1:]...)
	}

	return nil
}
