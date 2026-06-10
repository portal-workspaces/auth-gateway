package store

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/lib/pq"
	"golang.org/x/crypto/bcrypt"

	"github.com/portal-workspaces/auth-gateway/internal/models"
)

const bcryptCost = 12

// UserStore defines the interface for user persistence operations.
type UserStore interface {
	CreateUser(ctx context.Context, req *models.RegisterRequest) (*models.User, error)
	GetUserByID(ctx context.Context, id uuid.UUID) (*models.User, error)
	GetUserByEmail(ctx context.Context, email string) (*models.User, error)
	UpdateUser(ctx context.Context, user *models.User) error
	DeleteUser(ctx context.Context, id uuid.UUID) error
	VerifyPassword(ctx context.Context, email, password string) (*models.User, error)
	UpdatePassword(ctx context.Context, userID uuid.UUID, newPassword string) error
	SetMFASecret(ctx context.Context, userID uuid.UUID, secret string, backupCodes []string) error
	EnableMFA(ctx context.Context, userID uuid.UUID) error
	DisableMFA(ctx context.Context, userID uuid.UUID) error
	ConsumeBackupCode(ctx context.Context, userID uuid.UUID, codeIndex int) error
	IncrementFailedAttempts(ctx context.Context, userID uuid.UUID) error
	ResetFailedAttempts(ctx context.Context, userID uuid.UUID) error
	LockUser(ctx context.Context, userID uuid.UUID) error
}

// PostgresUserStore implements UserStore with PostgreSQL.
type PostgresUserStore struct {
	db *sql.DB
}

// NewPostgresUserStore creates a new PostgreSQL-backed user store.
func NewPostgresUserStore(db *sql.DB) *PostgresUserStore {
	return &PostgresUserStore{db: db}
}

// CreateUser registers a new user with a hashed password.
func (s *PostgresUserStore) CreateUser(ctx context.Context, req *models.RegisterRequest) (*models.User, error) {
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcryptCost)
	if err != nil {
		return nil, fmt.Errorf("hashing password: %w", err)
	}

	user := &models.User{
		ID:           uuid.New(),
		Email:        strings.ToLower(strings.TrimSpace(req.Email)),
		PasswordHash: string(hash),
		FirstName:    strings.TrimSpace(req.FirstName),
		LastName:     strings.TrimSpace(req.LastName),
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}

	query := `
		INSERT INTO users (id, email, password_hash, first_name, last_name, mfa_enabled, email_verified, locked, failed_attempts, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		RETURNING id, created_at`

	err = s.db.QueryRowContext(ctx, query,
		user.ID, user.Email, user.PasswordHash,
		user.FirstName, user.LastName,
		false, false, false, 0,
		user.CreatedAt, user.UpdatedAt,
	).Scan(&user.ID, &user.CreatedAt)

	if err != nil {
		if pqErr, ok := err.(*pq.Error); ok && pqErr.Code == "23505" {
			return nil, fmt.Errorf("user with email %s already exists", req.Email)
		}
		return nil, fmt.Errorf("inserting user: %w", err)
	}

	// Assign default patient role
	if err := s.assignRole(ctx, user.ID, models.RolePatient); err != nil {
		return nil, fmt.Errorf("assigning default role: %w", err)
	}

	user.Roles = []models.Role{{Name: models.RolePatient}}

	return user, nil
}

// GetUserByID retrieves a user by their UUID.
func (s *PostgresUserStore) GetUserByID(ctx context.Context, id uuid.UUID) (*models.User, error) {
	user := &models.User{}
	query := `
		SELECT id, email, password_hash, first_name, last_name, mfa_enabled, mfa_secret,
		       email_verified, locked, failed_attempts, last_login_at, created_at, updated_at
		FROM users WHERE id = $1`

	var lastLogin sql.NullTime
	var mfaSecret sql.NullString

	err := s.db.QueryRowContext(ctx, query, id).Scan(
		&user.ID, &user.Email, &user.PasswordHash,
		&user.FirstName, &user.LastName,
		&user.MFAEnabled, &mfaSecret,
		&user.EmailVerified, &user.Locked, &user.FailedAttempts,
		&lastLogin, &user.CreatedAt, &user.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("user not found")
	}
	if err != nil {
		return nil, fmt.Errorf("querying user: %w", err)
	}

	if lastLogin.Valid {
		user.LastLoginAt = &lastLogin.Time
	}
	if mfaSecret.Valid {
		user.MFASecret = mfaSecret.String
	}

	roles, err := s.getUserRoles(ctx, id)
	if err != nil {
		return nil, err
	}
	user.Roles = roles

	backupCodes, err := s.getBackupCodes(ctx, id)
	if err != nil {
		return nil, err
	}
	user.BackupCodes = backupCodes

	return user, nil
}

// GetUserByEmail retrieves a user by email address.
func (s *PostgresUserStore) GetUserByEmail(ctx context.Context, email string) (*models.User, error) {
	user := &models.User{}
	query := `
		SELECT id, email, password_hash, first_name, last_name, mfa_enabled, mfa_secret,
		       email_verified, locked, failed_attempts, last_login_at, created_at, updated_at
		FROM users WHERE email = $1`

	var lastLogin sql.NullTime
	var mfaSecret sql.NullString

	err := s.db.QueryRowContext(ctx, query, strings.ToLower(strings.TrimSpace(email))).Scan(
		&user.ID, &user.Email, &user.PasswordHash,
		&user.FirstName, &user.LastName,
		&user.MFAEnabled, &mfaSecret,
		&user.EmailVerified, &user.Locked, &user.FailedAttempts,
		&lastLogin, &user.CreatedAt, &user.UpdatedAt,
	)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("user not found")
	}
	if err != nil {
		return nil, fmt.Errorf("querying user by email: %w", err)
	}

	if lastLogin.Valid {
		user.LastLoginAt = &lastLogin.Time
	}
	if mfaSecret.Valid {
		user.MFASecret = mfaSecret.String
	}

	roles, err := s.getUserRoles(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	user.Roles = roles

	backupCodes, err := s.getBackupCodes(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	user.BackupCodes = backupCodes

	return user, nil
}

// UpdateUser persists changes to an existing user.
func (s *PostgresUserStore) UpdateUser(ctx context.Context, user *models.User) error {
	query := `
		UPDATE users
		SET email = $2, first_name = $3, last_name = $4, mfa_enabled = $5,
		    email_verified = $6, locked = $7, updated_at = $8
		WHERE id = $1`

	user.UpdatedAt = time.Now()

	result, err := s.db.ExecContext(ctx, query,
		user.ID, user.Email, user.FirstName, user.LastName,
		user.MFAEnabled, user.EmailVerified, user.Locked, user.UpdatedAt,
	)
	if err != nil {
		return fmt.Errorf("updating user: %w", err)
	}

	rows, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("checking rows affected: %w", err)
	}
	if rows == 0 {
		return fmt.Errorf("user not found")
	}

	return nil
}

// DeleteUser soft-deletes a user by locking the account and anonymizing PII.
func (s *PostgresUserStore) DeleteUser(ctx context.Context, id uuid.UUID) error {
	query := `
		UPDATE users
		SET email = 'deleted_' || id::text || '@deleted.medvault.io',
		    first_name = 'DELETED', last_name = 'DELETED',
		    password_hash = '', locked = true, updated_at = $2
		WHERE id = $1`

	result, err := s.db.ExecContext(ctx, query, id, time.Now())
	if err != nil {
		return fmt.Errorf("deleting user: %w", err)
	}

	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("user not found")
	}

	return nil
}

// VerifyPassword authenticates a user by email and password.
func (s *PostgresUserStore) VerifyPassword(ctx context.Context, email, password string) (*models.User, error) {
	user, err := s.GetUserByEmail(ctx, email)
	if err != nil {
		return nil, fmt.Errorf("invalid credentials")
	}

	if user.Locked {
		return nil, fmt.Errorf("account is locked")
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		// Increment failed attempts
		_ = s.IncrementFailedAttempts(ctx, user.ID)

		// Lock after 5 failed attempts
		if user.FailedAttempts+1 >= 5 {
			_ = s.LockUser(ctx, user.ID)
		}

		return nil, fmt.Errorf("invalid credentials")
	}

	// Reset failed attempts on successful login
	_ = s.ResetFailedAttempts(ctx, user.ID)

	// Update last login time
	_, err = s.db.ExecContext(ctx,
		"UPDATE users SET last_login_at = $2, updated_at = $2 WHERE id = $1",
		user.ID, time.Now(),
	)
	if err != nil {
		// Non-fatal: log but don't fail the login
		fmt.Printf("warning: failed to update last_login_at: %v\n", err)
	}

	return user, nil
}

// UpdatePassword changes a user's password (hashing the new one).
func (s *PostgresUserStore) UpdatePassword(ctx context.Context, userID uuid.UUID, newPassword string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcryptCost)
	if err != nil {
		return fmt.Errorf("hashing new password: %w", err)
	}

	query := "UPDATE users SET password_hash = $2, updated_at = $3 WHERE id = $1"
	result, err := s.db.ExecContext(ctx, query, userID, string(hash), time.Now())
	if err != nil {
		return fmt.Errorf("updating password: %w", err)
	}

	rows, _ := result.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("user not found")
	}

	return nil
}

// SetMFASecret stores the TOTP secret and backup codes for a user.
func (s *PostgresUserStore) SetMFASecret(ctx context.Context, userID uuid.UUID, secret string, backupCodes []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer tx.Rollback()

	_, err = tx.ExecContext(ctx,
		"UPDATE users SET mfa_secret = $2, updated_at = $3 WHERE id = $1",
		userID, secret, time.Now(),
	)
	if err != nil {
		return fmt.Errorf("setting MFA secret: %w", err)
	}

	// Replace backup codes
	_, err = tx.ExecContext(ctx, "DELETE FROM backup_codes WHERE user_id = $1", userID)
	if err != nil {
		return fmt.Errorf("clearing old backup codes: %w", err)
	}

	for _, code := range backupCodes {
		_, err = tx.ExecContext(ctx,
			"INSERT INTO backup_codes (id, user_id, code_hash, used, created_at) VALUES ($1, $2, $3, $4, $5)",
			uuid.New(), userID, code, false, time.Now(),
		)
		if err != nil {
			return fmt.Errorf("inserting backup code: %w", err)
		}
	}

	return tx.Commit()
}

// EnableMFA marks MFA as enabled for a user.
func (s *PostgresUserStore) EnableMFA(ctx context.Context, userID uuid.UUID) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE users SET mfa_enabled = true, updated_at = $2 WHERE id = $1",
		userID, time.Now(),
	)
	return err
}

// DisableMFA marks MFA as disabled and clears the secret.
func (s *PostgresUserStore) DisableMFA(ctx context.Context, userID uuid.UUID) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE users SET mfa_enabled = false, mfa_secret = NULL, updated_at = $2 WHERE id = $1",
		userID, time.Now(),
	)
	return err
}

// ConsumeBackupCode marks a backup code as used so it cannot be reused.
func (s *PostgresUserStore) ConsumeBackupCode(ctx context.Context, userID uuid.UUID, codeIndex int) error {
	// Get all unused backup codes for the user, ordered by creation
	rows, err := s.db.QueryContext(ctx,
		"SELECT id FROM backup_codes WHERE user_id = $1 AND used = false ORDER BY created_at",
		userID,
	)
	if err != nil {
		return fmt.Errorf("querying backup codes: %w", err)
	}
	defer rows.Close()

	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			return fmt.Errorf("scanning backup code: %w", err)
		}
		ids = append(ids, id)
	}

	if codeIndex >= len(ids) {
		return fmt.Errorf("backup code index out of range")
	}

	_, err = s.db.ExecContext(ctx,
		"UPDATE backup_codes SET used = true WHERE id = $1",
		ids[codeIndex],
	)
	return err
}

// IncrementFailedAttempts increases the failed login counter.
func (s *PostgresUserStore) IncrementFailedAttempts(ctx context.Context, userID uuid.UUID) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE users SET failed_attempts = failed_attempts + 1, updated_at = $2 WHERE id = $1",
		userID, time.Now(),
	)
	return err
}

// ResetFailedAttempts sets the failed login counter back to zero.
func (s *PostgresUserStore) ResetFailedAttempts(ctx context.Context, userID uuid.UUID) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE users SET failed_attempts = 0, updated_at = $2 WHERE id = $1",
		userID, time.Now(),
	)
	return err
}

// LockUser locks a user account.
func (s *PostgresUserStore) LockUser(ctx context.Context, userID uuid.UUID) error {
	_, err := s.db.ExecContext(ctx,
		"UPDATE users SET locked = true, updated_at = $2 WHERE id = $1",
		userID, time.Now(),
	)
	return err
}

// assignRole gives a role to a user.
func (s *PostgresUserStore) assignRole(ctx context.Context, userID uuid.UUID, roleName models.RoleName) error {
	query := `
		INSERT INTO user_roles (user_id, role_name, assigned_at)
		VALUES ($1, $2, $3)
		ON CONFLICT (user_id, role_name) DO NOTHING`

	_, err := s.db.ExecContext(ctx, query, userID, string(roleName), time.Now())
	if err != nil {
		return fmt.Errorf("assigning role %s: %w", roleName, err)
	}
	return nil
}

// getUserRoles retrieves all roles for a user.
func (s *PostgresUserStore) getUserRoles(ctx context.Context, userID uuid.UUID) ([]models.Role, error) {
	query := "SELECT role_name FROM user_roles WHERE user_id = $1"
	rows, err := s.db.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, fmt.Errorf("querying user roles: %w", err)
	}
	defer rows.Close()

	var roles []models.Role
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, fmt.Errorf("scanning role: %w", err)
		}
		roles = append(roles, models.Role{Name: models.RoleName(name)})
	}

	return roles, nil
}

// getBackupCodes retrieves unused backup code hashes for a user.
func (s *PostgresUserStore) getBackupCodes(ctx context.Context, userID uuid.UUID) ([]string, error) {
	query := "SELECT code_hash FROM backup_codes WHERE user_id = $1 AND used = false ORDER BY created_at"
	rows, err := s.db.QueryContext(ctx, query, userID)
	if err != nil {
		return nil, fmt.Errorf("querying backup codes: %w", err)
	}
	defer rows.Close()

	var codes []string
	for rows.Next() {
		var hash string
		if err := rows.Scan(&hash); err != nil {
			return nil, fmt.Errorf("scanning backup code: %w", err)
		}
		codes = append(codes, hash)
	}

	return codes, nil
}
