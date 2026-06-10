package auth

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/bcrypt"
)

const (
	backupCodeCount  = 10
	backupCodeLength = 8 // bytes, rendered as 16 hex characters
	totpPeriod       = 30
	totpDigits       = 6
)

// MFAService handles multi-factor authentication operations.
type MFAService struct {
	issuer string
}

// NewMFAService creates a new MFA service.
func NewMFAService(issuer string) *MFAService {
	return &MFAService{
		issuer: issuer,
	}
}

// GenerateSecret creates a new TOTP secret and provisioning URI for a user.
func (s *MFAService) GenerateSecret(email string) (secret string, uri string, err error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      s.issuer,
		AccountName: email,
		Period:      totpPeriod,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1,
	})
	if err != nil {
		return "", "", fmt.Errorf("generating TOTP key: %w", err)
	}

	return key.Secret(), key.URL(), nil
}

// ValidateCode checks whether a TOTP code is valid for the given secret.
func (s *MFAService) ValidateCode(secret, code string) bool {
	valid, err := totp.ValidateCustom(code, secret, totp.ValidateOpts{
		Period:    totpPeriod,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	if err != nil {
		return false
	}
	return valid
}

// GenerateBackupCodes creates a set of single-use backup codes.
// Returns both the plaintext codes (to show the user once) and their bcrypt hashes (to store).
func (s *MFAService) GenerateBackupCodes() (plaintextCodes []string, hashedCodes []string, err error) {
	plaintextCodes = make([]string, backupCodeCount)
	hashedCodes = make([]string, backupCodeCount)

	for i := 0; i < backupCodeCount; i++ {
		code, err := generateSecureCode(backupCodeLength)
		if err != nil {
			return nil, nil, fmt.Errorf("generating backup code: %w", err)
		}

		// Format as XXXX-XXXX-XXXX-XXXX for readability
		formatted := formatBackupCode(code)
		plaintextCodes[i] = formatted

		hash, err := bcrypt.GenerateFromPassword([]byte(formatted), bcrypt.DefaultCost)
		if err != nil {
			return nil, nil, fmt.Errorf("hashing backup code: %w", err)
		}
		hashedCodes[i] = string(hash)
	}

	return plaintextCodes, hashedCodes, nil
}

// ValidateBackupCode checks a code against the stored hashed backup codes.
// Returns the index of the matched code (so it can be removed), or -1 if no match.
func (s *MFAService) ValidateBackupCode(code string, hashedCodes []string) int {
	normalizedCode := strings.TrimSpace(code)
	for i, hashed := range hashedCodes {
		if err := bcrypt.CompareHashAndPassword([]byte(hashed), []byte(normalizedCode)); err == nil {
			return i
		}
	}
	return -1
}

// EnrollmentResult contains everything needed to complete MFA enrollment.
type EnrollmentResult struct {
	Secret          string
	ProvisioningURI string
	PlaintextCodes  []string
	HashedCodes     []string
}

// BeginEnrollment starts the MFA enrollment process for a user.
func (s *MFAService) BeginEnrollment(email string) (*EnrollmentResult, error) {
	secret, uri, err := s.GenerateSecret(email)
	if err != nil {
		return nil, err
	}

	plaintext, hashed, err := s.GenerateBackupCodes()
	if err != nil {
		return nil, fmt.Errorf("generating backup codes: %w", err)
	}

	return &EnrollmentResult{
		Secret:          secret,
		ProvisioningURI: uri,
		PlaintextCodes:  plaintext,
		HashedCodes:     hashed,
	}, nil
}

// VerifyEnrollment validates the TOTP code during enrollment to confirm the user
// has correctly configured their authenticator app.
func (s *MFAService) VerifyEnrollment(secret, code string) bool {
	return s.ValidateCode(secret, code)
}

// generateSecureCode creates a cryptographically random code of the specified byte length.
func generateSecureCode(length int) (string, error) {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("reading random bytes: %w", err)
	}
	return hex.EncodeToString(bytes), nil
}

// formatBackupCode formats a hex string as XXXX-XXXX-XXXX-XXXX.
func formatBackupCode(code string) string {
	var parts []string
	for i := 0; i < len(code); i += 4 {
		end := i + 4
		if end > len(code) {
			end = len(code)
		}
		parts = append(parts, code[i:end])
	}
	return strings.Join(parts, "-")
}
