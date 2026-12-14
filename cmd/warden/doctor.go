package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/yangguangdijia/warden/core/modelgw"
	"io"
	"os"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/yangguangdijia/warden/core/doctor"
	"github.com/yangguangdijia/warden/core/supportbundle"
	"github.com/yangguangdijia/warden/core/users"
	"github.com/yangguangdijia/warden/internal/audit"
	"github.com/yangguangdijia/warden/internal/db"
)

func collectDoctor(ctx context.Context, probe bool) (doctor.Report, *pgxpool.Pool) {
	options := doctor.Options{BrokerKey: os.Getenv("WARDEN_BROKER_KEY"), DockerSocket: os.Getenv("WARDEN_DOCKER_SOCKET"), Models: os.Getenv("WARDEN_MODELS"), ProbeModels: probe, ModelConfigKey: os.Getenv(modelgw.ConfigKeyEnv)}
	options.ExpectedMigrations, _ = db.EmbeddedMigrationNames()
	options.BootstrapAdmin = users.BootstrapConfigFromEnv(os.Getenv).Enabled
	var pool *pgxpool.Pool
	if url := os.Getenv("WARDEN_DATABASE_URL"); url != "" {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		pool, _ = pgxpool.New(c, url)
		cancel()
		if pool != nil {
			options.DB = doctor.PoolDB{Pool: pool}
			options.ModelCredentials = func(ctx context.Context) (modelgw.CredentialStatus, error) {
				return modelgw.InspectStoredCredentials(ctx, pool)
			}
		}
	}
	return doctor.Run(ctx, options), pool
}

func runDoctor(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	jsonOutput := fs.Bool("json", false, "output JSON")
	probe := fs.Bool("probe-models", false, "probe configured model endpoints")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected doctor arguments")
	}
	report, pool := collectDoctor(ctx, *probe)
	if pool != nil {
		defer pool.Close()
	}
	if *jsonOutput {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			return err
		}
	} else {
		w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(w, "CHECK\tSTATUS\tSUMMARY\tDETAIL")
		for _, c := range report.Checks {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", c.Name, c.Status, c.Summary, c.Detail)
		}
		if err := w.Flush(); err != nil {
			return err
		}
	}
	if report.HasFailures() {
		return errors.New("doctor found failed checks")
	}
	return nil
}

func runSupportBundle(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("support-bundle", flag.ContinueOnError)
	path := fs.String("out", "support-bundle.tar.gz", "output archive")
	limit := fs.Int("audit-limit", 200, "maximum recent audit records (1-1000)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *limit < 1 || *limit > 1000 {
		return errors.New("invalid arguments or audit limit (must be 1-1000)")
	}
	report, pool := collectDoctor(ctx, false)
	if pool != nil {
		defer pool.Close()
	}
	in := supportbundle.Input{Report: report, Environment: os.Environ()}
	if pool != nil {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		in.Migrations, _ = (doctor.PoolDB{Pool: pool}).Migrations(c)
		in.Audit, _ = audit.Verify(c, pool)
		in.Diagnostics, _ = audit.List(c, pool, "", *limit)
		cancel()
	}
	f, err := os.CreateTemp(filepath.Dir(*path), ".warden-support-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := supportbundle.Write(f, in); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Link(tmp, *path); err != nil {
		return fmt.Errorf("save support bundle: %w", err)
	}
	_, err = fmt.Fprintln(out, "support bundle written")
	return err
}
