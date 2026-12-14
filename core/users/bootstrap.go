package users

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/yangguangdijia/warden/internal/audit"
)

// BootstrapConfig controls first-run admin creation.
type BootstrapConfig struct {
	Enabled      bool   // WARDEN_BOOTSTRAP_ADMIN (default true)
	Username     string // WARDEN_BOOTSTRAP_ADMIN_USERNAME (default admin)
	PasswordFile string // WARDEN_BOOTSTRAP_ADMIN_PASSWORD_FILE (optional)
	DataDir      string // WARDEN_DATA_DIR (default /var/lib/warden)
}

// BootstrapConfigFromEnv reads the bootstrap settings.
func BootstrapConfigFromEnv(get func(string) string) BootstrapConfig {
	c := BootstrapConfig{Enabled: get("WARDEN_BOOTSTRAP_ADMIN") != "false", Username: get("WARDEN_BOOTSTRAP_ADMIN_USERNAME"),
		PasswordFile: get("WARDEN_BOOTSTRAP_ADMIN_PASSWORD_FILE"), DataDir: get("WARDEN_DATA_DIR")}
	if c.Username == "" {
		c.Username = "admin"
	}
	if c.DataDir == "" {
		c.DataDir = "/var/lib/warden"
	}
	return c
}

// InitialPasswordPath is where a generated first-run password is written.
func (c BootstrapConfig) InitialPasswordPath() string {
	return filepath.Join(c.DataDir, "initial-admin-password")
}

// BootstrapResult says what Bootstrap did. It never carries the password.
type BootstrapResult struct {
	Created      bool
	Username     string
	PasswordFile string // set when a generated password was written to disk
}

// Bootstrap creates the first admin when the user table is empty. It is safe
// to call from several replicas at once: an advisory lock serialises callers
// and only an empty table is seeded. A generated password goes to a 0600 file,
// never to logs or audit, and the account must change it at first login.
func (s Service) Bootstrap(ctx context.Context, c BootstrapConfig) (BootstrapResult, error) {
	res := BootstrapResult{Username: c.Username}
	if !c.Enabled {
		return res, nil
	}
	var empty bool
	if err := s.Pool.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM users)`).Scan(&empty); err != nil || !empty {
		return res, err
	}
	username := strings.ToLower(strings.TrimSpace(c.Username))
	if !usernameRE.MatchString(username) {
		return res, fmt.Errorf("WARDEN_BOOTSTRAP_ADMIN_USERNAME 不合法")
	}
	password, generated := "", false
	if c.PasswordFile != "" {
		b, err := os.ReadFile(c.PasswordFile)
		if err != nil {
			return res, fmt.Errorf("读取 WARDEN_BOOTSTRAP_ADMIN_PASSWORD_FILE: %w", err)
		}
		password = strings.TrimRight(string(b), "\r\n")
	} else {
		password, generated = TemporaryPassword(), true
	}
	hash, err := HashPassword(password)
	if err != nil {
		return res, err
	}
	var path, tmp string
	if generated {
		// Write the secret before the account exists, so a crash never leaves
		// an admin nobody can log in as. Renamed into place only on commit.
		path = c.InitialPasswordPath()
		if err := os.MkdirAll(c.DataDir, 0o700); err != nil {
			return res, fmt.Errorf("创建 WARDEN_DATA_DIR: %w", err)
		}
		f, err := os.CreateTemp(c.DataDir, ".initial-admin-*")
		if err != nil {
			return res, fmt.Errorf("写入初始密码文件: %w", err)
		}
		tmp = f.Name()
		defer os.Remove(tmp)
		if err := f.Chmod(0o600); err == nil {
			_, err = f.WriteString(password + "\n")
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return res, fmt.Errorf("写入初始密码文件: %w", err)
		}
	}
	err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(727011)`); err != nil {
			return err
		}
		var id string
		err := tx.QueryRow(ctx, `INSERT INTO users(username, display_name, password_hash, roles, must_change_password)
			SELECT $1, '管理员', $2, ARRAY['admin'], $3 WHERE NOT EXISTS (SELECT 1 FROM users) RETURNING id`, username, hash, generated).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // another replica won
		}
		if err != nil {
			return err
		}
		res.Created = true
		return audit.Append(ctx, tx, audit.Entry{Actor: "system:bootstrap", Action: "user.bootstrap_admin", Target: "user:" + id,
			Detail: map[string]any{"username": username, "generatedPassword": generated}})
	})
	if err != nil || !res.Created {
		return res, err
	}
	if generated {
		if err := os.Rename(tmp, path); err != nil {
			return res, fmt.Errorf("写入初始密码文件: %w", err)
		}
		res.PasswordFile = path
	}
	return res, nil
}

// RemoveInitialPassword deletes the generated first-run password file once the
// admin has chosen their own password. Missing files are fine.
func (c BootstrapConfig) RemoveInitialPassword() error {
	err := os.Remove(c.InitialPasswordPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
