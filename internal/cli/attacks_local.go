package cli

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/honeypot"
	"github.com/tarpit-pro/tarpit-agent/internal/storage"
)

var attacksShowCmd = &cobra.Command{
	Use:   "show <id>",
	Short: "Show details for an attack recorded on this server",
	Long: `Show one attack from this server's local storage. The ID can be shortened to
any unique prefix, like the 8 characters 'attacks list --local' prints.

The captured payload is shown on the Starter and Pro tiers and on a standalone server.`,
	Args: cobra.ExactArgs(1),
	RunE: runAttacksShow,
}

var attacksExportCmd = &cobra.Command{
	Use:   "export",
	Short: "Export this server's recorded attacks as JSON or CSV (Pro or standalone)",
	Long: `Export the attacks stored on this server for analysis or compliance reporting.

The format follows --format, or else the output file's extension, or else JSON.

Examples:
  tarpit-pro attacks export -o attacks.json
  tarpit-pro attacks export --format csv -o attacks.csv
  tarpit-pro attacks export --since 24h --format csv`,
	Args: cobra.NoArgs,
	RunE: runAttacksExport,
}

var (
	exportFormat string
	exportOutput string
	exportSince  time.Duration
)

func init() {
	attacksExportCmd.Flags().StringVar(&exportFormat, "format", "", "Output format: json or csv")
	attacksExportCmd.Flags().StringVarP(&exportOutput, "output", "o", "", "Write to this file instead of standard output")
	attacksExportCmd.Flags().DurationVar(&exportSince, "since", 0, "Only attacks newer than this, e.g. 24h")
	attacksCmd.AddCommand(attacksShowCmd, attacksExportCmd)
}

func openLocalStore() (*storage.SQLiteStore, error) {
	store, err := storage.NewSQLiteStore(filepath.Join(config.ConfigDir(), "data"))
	if err != nil {
		return nil, fmt.Errorf("failed to open local storage: %w", err)
	}
	return store, nil
}

func runAttacksShow(cmd *cobra.Command, args []string) error {
	store, err := openLocalStore()
	if err != nil {
		return err
	}
	defer store.Close()

	a, err := store.GetAttack(args[0])
	if errors.Is(err, storage.ErrAttackNotFound) {
		return fmt.Errorf("no attack %s in this server's local storage (older attacks are pruned; the dashboard keeps your tier's full history)", args[0])
	}
	if err != nil {
		return err
	}
	cfg := config.LoadOrDefault()
	fmt.Print(formatAttackDetail(a, showsPayload(cfg.License.Tier)))
	return nil
}

// formatAttackDetail renders one attack for `attacks show`.
// showsPayload follows config.KeepsPayload: a tier that never stored a
// payload has none to show.
func showsPayload(tier string) bool {
	return config.KeepsPayload(tier)
}

func formatAttackDetail(a *honeypot.Attack, withPayload bool) string {
	var b strings.Builder
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, "%-14s %s\n", k+":", v)
		}
	}
	row("ID", a.ID)
	row("Time", a.Timestamp.Local().Format("2006-01-02 15:04:05 MST"))
	src := a.SourceIP
	if a.SourcePort > 0 {
		src += ":" + strconv.Itoa(a.SourcePort)
	}
	if a.SourceUnverified {
		src += " (unverified source)"
	}
	row("Source", src)
	row("Target port", fmt.Sprintf("%d %s", a.TargetPort, a.Service))
	row("Type", a.AttackType)
	row("Banned", yesNo(a.WasBanned))
	if a.Duration > 0 {
		row("Duration", fmt.Sprintf("%.1fs", a.Duration))
	}
	if a.Credentials != nil {
		row("Username", a.Credentials.Username)
		row("Password", a.Credentials.Password)
	}
	for i, c := range a.Commands {
		label := ""
		if i == 0 {
			label = "Commands"
		}
		fmt.Fprintf(&b, "%-14s %s\n", label+pick(i == 0, ":", ""), c)
	}
	for _, f := range a.Files {
		row("File", fmt.Sprintf("%s (%d bytes, sha256 %s)", f.Name, f.Size, f.SHA256))
	}
	size := int64(a.PayloadSize)
	if a.PayloadTotal > size {
		size = a.PayloadTotal
	}
	row("Payload", fmt.Sprintf("%d bytes", size))
	if !withPayload {
		if a.PayloadASCII != "" || a.PayloadHex != "" {
			b.WriteString("\nPayload view requires the Starter or Pro tier.\n")
		}
		return b.String()
	}
	if a.BannerSent != "" {
		fmt.Fprintf(&b, "\nBanner sent:\n%s\n", strings.TrimRight(a.BannerSent, "\r\n"))
	}
	if a.PayloadASCII != "" {
		fmt.Fprintf(&b, "\nPayload (ASCII):\n%s\n", strings.TrimRight(a.PayloadASCII, "\r\n"))
	}
	if a.PayloadHex != "" {
		fmt.Fprintf(&b, "\nPayload (hex):\n%s\n", a.PayloadHex)
	}
	return b.String()
}

func yesNo(v bool) string { return pick(v, "yes", "no") }

func pick(c bool, a, b string) string {
	if c {
		return a
	}
	return b
}

func runAttacksExport(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()
	// A standalone agent's history is only on this machine, so export is
	// the only way to get it out.
	if cfg.License.Tier != "pro" && cfg.License.Tier != config.TierLocal {
		return fmt.Errorf("attack export requires the Pro tier (this server is on %s)", cfg.License.Tier)
	}
	format, err := exportFormatFor(exportFormat, exportOutput)
	if err != nil {
		return err
	}

	store, err := openLocalStore()
	if err != nil {
		return err
	}
	defer store.Close()
	var since time.Time
	if exportSince > 0 {
		since = time.Now().Add(-exportSince)
	}
	attacks, err := store.GetAttacksSince(since, 0)
	if err != nil {
		return fmt.Errorf("failed to read attacks: %w", err)
	}

	var w io.Writer = os.Stdout
	var f *os.File
	if exportOutput != "" {
		if f, err = os.OpenFile(exportOutput, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600); err != nil {
			return fmt.Errorf("failed to create %s: %w", exportOutput, err)
		}
		w = f
	}
	if format == "csv" {
		err = writeAttacksCSV(w, attacks)
	} else {
		err = writeAttacksJSON(w, attacks)
	}
	if f != nil {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		return fmt.Errorf("export failed: %w", err)
	}
	if exportOutput != "" {
		printSuccess("Exported %d attacks to %s", len(attacks), exportOutput)
	}
	return nil
}

// exportFormatFor picks the format from the flag, else the file extension, else JSON.
func exportFormatFor(flag, output string) (string, error) {
	f := strings.ToLower(strings.TrimSpace(flag))
	if f == "" {
		f = strings.TrimPrefix(strings.ToLower(filepath.Ext(output)), ".")
		if f != "csv" {
			f = "json"
		}
	}
	if f != "json" && f != "csv" {
		return "", fmt.Errorf("unknown format %q (use json or csv)", flag)
	}
	return f, nil
}

// exportRecord is one exported attack. Captured file bodies stay out: they
// can be megabytes each and are listed by name and hash instead.
type exportRecord struct {
	ID           string                    `json:"id"`
	Timestamp    time.Time                 `json:"timestamp"`
	SourceIP     string                    `json:"source_ip"`
	SourcePort   int                       `json:"source_port,omitempty"`
	TargetPort   int                       `json:"target_port"`
	Service      string                    `json:"service"`
	AttackType   string                    `json:"attack_type,omitempty"`
	WasBanned    bool                      `json:"was_banned"`
	Unverified   bool                      `json:"source_unverified,omitempty"`
	Duration     float64                   `json:"duration_seconds,omitempty"`
	Username     string                    `json:"username,omitempty"`
	Password     string                    `json:"password,omitempty"`
	Commands     []string                  `json:"commands,omitempty"`
	PayloadSize  int64                     `json:"payload_size"`
	PayloadASCII string                    `json:"payload_ascii,omitempty"`
	PayloadHex   string                    `json:"payload_hex,omitempty"`
	Files        []honeypot.PayloadFileRef `json:"files,omitempty"`
}

func toExportRecord(a *honeypot.Attack) exportRecord {
	r := exportRecord{
		ID: a.ID, Timestamp: a.Timestamp.UTC(), SourceIP: a.SourceIP, SourcePort: a.SourcePort,
		TargetPort: a.TargetPort, Service: a.Service, AttackType: a.AttackType,
		WasBanned: a.WasBanned, Unverified: a.SourceUnverified, Duration: a.Duration,
		Commands: a.Commands, PayloadSize: int64(a.PayloadSize),
		PayloadASCII: a.PayloadASCII, PayloadHex: a.PayloadHex, Files: a.Files,
	}
	if a.PayloadTotal > r.PayloadSize {
		r.PayloadSize = a.PayloadTotal
	}
	if a.Credentials != nil {
		r.Username, r.Password = a.Credentials.Username, a.Credentials.Password
	}
	return r
}

func writeAttacksJSON(w io.Writer, attacks []*honeypot.Attack) error {
	records := make([]exportRecord, len(attacks))
	for i, a := range attacks {
		records[i] = toExportRecord(a)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(records)
}

var exportCSVHeader = []string{"id", "timestamp", "source_ip", "source_port", "target_port", "service",
	"attack_type", "was_banned", "source_unverified", "duration_seconds", "username", "password",
	"commands", "payload_size", "payload_hex"}

func writeAttacksCSV(w io.Writer, attacks []*honeypot.Attack) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(exportCSVHeader); err != nil {
		return err
	}
	for _, a := range attacks {
		r := toExportRecord(a)
		row := []string{
			r.ID, r.Timestamp.Format(time.RFC3339), r.SourceIP, strconv.Itoa(r.SourcePort),
			strconv.Itoa(r.TargetPort), r.Service, r.AttackType, strconv.FormatBool(r.WasBanned),
			strconv.FormatBool(r.Unverified), strconv.FormatFloat(r.Duration, 'f', 2, 64),
			r.Username, r.Password, strings.Join(r.Commands, "; "),
			strconv.FormatInt(r.PayloadSize, 10), r.PayloadHex,
		}
		for i := range row {
			row[i] = csvSafe(row[i])
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// csvSafe defuses spreadsheet formulas: usernames, passwords and commands
// come from attackers, and a cell starting with = + - @ runs as a formula
// when the export is opened in Excel or Sheets.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}
