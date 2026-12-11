package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/tarpit-pro/tarpit-agent/internal/config"
	"github.com/tarpit-pro/tarpit-agent/internal/webguard"
)

// The local level needs armFloor: below it the picture of the site is too
// thin to trust even for a one-day ban on this server. Everywhere needs a
// ready family (readyPercent): its bans spread across the fleet.
const (
	armFloor     = 30
	readyPercent = 100
	trapCount    = 8
)

var webCmd = &cobra.Command{
	Use:   "web",
	Short: "Web tripwire: catch attackers probing your real website (Pro)",
	Long: `The web tripwire follows your web server's access logs (nginx or apache) and
treats requests no real visitor makes as an attack. Detections come in families,
each set separately:

  secret_files   .env, .git, .aws, backups and dumps
  traversal      ../ path traversal
  exploits       exploit URLs and injection payloads
  webshells      requests for known webshells
  admin_panels   admin panels this site does not run
  scanner_tools  scanner user agents (sqlmap, nuclei, ...)
  burst          a burst of missing pages from one address
  traps          hidden links and robots.txt traps
  maze           banned addresses returning on 80/443 go into a slow maze

Each log family has a level, like AppArmor's complain and enforce:

  learning       record what it would have caught, ban nothing
  local          ban on this server only, for 24 hours, tell nobody
  everywhere     ban and report, so your other servers block it too

Families start in learning. Confidence is how far a family's clean streak
(no false alarm, nothing new about the site) is towards 7 days and 100
requests. local needs 30%, everywhere needs 100%. A false alarm steps a
family down a level by itself: everywhere to local, local to learning. It only reads the logs, so it never sits in your
visitors' path. When a learning detection is really normal traffic for your
site, teach it with 'tarpit-pro web allow'.

On Pro it starts by itself when an access log is found; 'tarpit-pro web
disable' turns it off for good.

Examples:
  tarpit-pro web status
  tarpit-pro web arm secret_files
  tarpit-pro web arm secret_files --level everywhere
  tarpit-pro web arm all
  tarpit-pro web off burst
  tarpit-pro web allow /wp-admin/admin-ajax.php --family admin_panels --status 403
  tarpit-pro web snippet`,
}

var webEnableCmd = &cobra.Command{
	Use:   "enable",
	Short: "Turn the web tripwire on",
	Args:  cobra.NoArgs,
	RunE:  runWebEnable,
}

var webDisableCmd = &cobra.Command{
	Use:   "disable",
	Short: "Turn the web tripwire and maze off, and keep them off",
	Args:  cobra.NoArgs,
	RunE:  runWebDisable,
}

var webStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Show each family's state, confidence and detections",
	Args:  cobra.NoArgs,
	RunE:  runWebStatus,
}

var webArmCmd = &cobra.Command{
	Use:   "arm <family|all> [--level local|everywhere]",
	Short: "Start banning on a family's detections ('all': every log family, not the maze)",
	Args:  cobra.ExactArgs(1),
	RunE:  runWebArm,
}

var webLearnCmd = &cobra.Command{
	Use:   "learn <family|all>",
	Short: "Put a family back in learning: report, never ban",
	Args:  cobra.ExactArgs(1),
	RunE:  runWebLearn,
}

var webOffCmd = &cobra.Command{
	Use:   "off <family|all>",
	Short: "Switch a family off: no detections at all",
	Args:  cobra.ExactArgs(1),
	RunE:  runWebOff,
}

var webSnippetCmd = &cobra.Command{
	Use:   "snippet",
	Short: "Print the robots.txt lines and hidden links for the trap paths",
	Args:  cobra.NoArgs,
	RunE:  runWebSnippet,
}

var webAllowCmd = &cobra.Command{
	Use:   "allow <path>",
	Short: "Teach the tripwire that requests to a path are normal for this site",
	Args:  cobra.ExactArgs(1),
	RunE:  runWebAllow,
}

var webExceptionsCmd = &cobra.Command{
	Use:   "exceptions",
	Short: "List the paths taught as normal",
	Args:  cobra.NoArgs,
	RunE:  runWebExceptions,
}

var webUnallowCmd = &cobra.Command{
	Use:   "unallow <id>",
	Short: "Remove an exception",
	Args:  cobra.ExactArgs(1),
	RunE:  runWebUnallow,
}

var webDenyCmd = &cobra.Command{
	Use:   "deny <path>",
	Short: "Ban requests to a path at once on every server, whatever the families' state",
	Args:  cobra.ExactArgs(1),
	RunE:  runWebDeny,
}

var webDeniesCmd = &cobra.Command{
	Use:   "denies",
	Short: "List the deny rules",
	Args:  cobra.NoArgs,
	RunE:  runWebDenies,
}

var webUndenyCmd = &cobra.Command{
	Use:   "undeny <id>",
	Short: "Remove a deny rule",
	Args:  cobra.ExactArgs(1),
	RunE:  runWebUndeny,
}

var (
	webDenyPrefix  bool
	webDenyStatus  int
	webDenyNote    string
	webLogs        []string
	webLearnDays   int
	webMaze        bool
	webArmForce    bool
	webArmLevel    string
	webLearnReset  bool
	webAllowPrefix bool
	webAllowFamily string
	webAllowStatus int
	webAllowNote   string
)

func init() {
	webEnableCmd.Flags().StringArrayVar(&webLogs, "log", nil, "access log to follow (repeatable; default: auto-detect nginx/apache)")
	webEnableCmd.Flags().IntVar(&webLearnDays, "learn-days", 0, "days of learning before status reminds you to review arming")
	webEnableCmd.Flags().BoolVar(&webMaze, "maze", false, "send banned addresses that return on 80/443 into the maze (Linux)")
	webArmCmd.Flags().BoolVar(&webArmForce, "force", false, fmt.Sprintf("arm below the confidence the level needs (local %d%%, everywhere %d%%)", armFloor, readyPercent))
	webArmCmd.Flags().StringVar(&webArmLevel, "level", webguard.StateLocal, "local: ban on this server for 24h; everywhere: ban and propagate to the fleet")
	webLearnCmd.Flags().BoolVar(&webLearnReset, "reset", false, "with 'all': forget everything learned and start again")
	webAllowCmd.Flags().BoolVar(&webAllowPrefix, "prefix", false, "allow everything under the path, not just the path itself")
	webAllowCmd.Flags().StringVar(&webAllowFamily, "family", "", "only for this family (default: every family except secret_files)")
	webAllowCmd.Flags().IntVar(&webAllowStatus, "status", 0, "only when the site answered with this status (default: any)")
	webAllowCmd.Flags().StringVar(&webAllowNote, "note", "", "why this is normal, for whoever reads the list later")
	webDenyCmd.Flags().BoolVar(&webDenyPrefix, "prefix", false, "deny everything under the path, not just the path itself")
	webDenyCmd.Flags().IntVar(&webDenyStatus, "status", 0, "only when the site answered with this status (default: any)")
	webDenyCmd.Flags().StringVar(&webDenyNote, "note", "", "why this is an attack, for whoever reads the list later")
	webCmd.AddCommand(webDenyCmd, webDeniesCmd, webUndenyCmd)
	webCmd.AddCommand(webEnableCmd, webDisableCmd, webStatusCmd, webArmCmd, webLearnCmd, webOffCmd,
		webSnippetCmd, webAllowCmd, webExceptionsCmd, webUnallowCmd)
	rootCmd.AddCommand(webCmd)
}

// saveWeb saves a web settings change and moves the revision on, so a
// dashboard push based on what it saw before cannot undo it.
func saveWeb(cfg *config.Config) error {
	cfg.Web.Touch()
	return config.Save(cfg)
}

func webDataDir() string {
	return filepath.Join(config.ConfigDir(), "data")
}

// webEntitled: Pro and standalone servers, and honey collectors.
func webEntitled(cfg *config.Config) bool {
	return config.HasWebGuard(cfg.License.Tier) || cfg.HoneyCollector
}

func refuseWebTier(cfg *config.Config) bool {
	if webEntitled(cfg) {
		return false
	}
	printWarning("The web tripwire is included with the Pro tier; this server is on %s.", cfg.License.Tier)
	fmt.Printf("  Run %s to see the options. Nothing was changed.\n", cyan("tarpit-pro upgrade"))
	return true
}

func runWebEnable(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()
	if refuseWebTier(cfg) {
		return nil
	}

	w := cfg.Web
	w.Enabled = true
	w.DisabledByOperator = false
	if cmd.Flags().Changed("log") {
		w.Logs = webLogs
	}
	if cmd.Flags().Changed("learn-days") {
		w.LearnDays = webLearnDays
	}
	if cmd.Flags().Changed("maze") {
		w.Maze.Enabled = webMaze
	}
	if len(w.TrapPaths) == 0 {
		w.TrapPaths = webguard.GenerateTrapPaths(trapCount)
	}
	if err := w.Validate(); err != nil {
		return err
	}
	for _, p := range w.Logs {
		if _, err := os.Stat(p); err != nil {
			printWarning("%s is not readable yet (%v); the tripwire follows it once it appears", p, err)
		}
	}
	cfg.Web = w.WithDefaults()
	if err := saveWeb(cfg); err != nil {
		return err
	}

	printSuccess("Web tripwire enabled")
	if len(w.Logs) == 0 {
		fmt.Printf("  %s auto-detect (nginx, apache)\n", dim("Logs:"))
	} else {
		for _, p := range w.Logs {
			fmt.Printf("  %s %s\n", dim("Log: "), p)
		}
	}
	if cfg.Web.Maze.Enabled {
		if runtime.GOOS == "linux" {
			fmt.Printf("  %s on (ports %d and %d)\n", dim("Maze:"), cfg.Web.Maze.HTTPPort, cfg.Web.Maze.HTTPSPort)
		} else {
			printWarning("The maze needs a Linux firewall; it stays off on %s", runtime.GOOS)
		}
	}
	fmt.Println()
	fmt.Printf("  Learning families ban nothing. Check progress with %s\n", cyan("tarpit-pro web status"))
	fmt.Printf("  and arm a family with %s once its confidence is high enough.\n", cyan("tarpit-pro web arm <family> --level local|everywhere"))
	fmt.Printf("  Add the trap links to your site: %s\n", cyan("tarpit-pro web snippet"))
	fmt.Println()
	notifyAgentOfWeb()
	return nil
}

func runWebDisable(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()
	if !cfg.Web.Enabled && cfg.Web.DisabledByOperator {
		fmt.Println("The web tripwire is already off.")
		return nil
	}
	cfg.Web.Enabled = false
	cfg.Web.DisabledByOperator = true
	cfg.Web.Touch()
	cfg.Web.DisabledRev = cfg.Web.ConfigRev
	if err := config.Save(cfg); err != nil {
		return err
	}
	printSuccess("Web tripwire disabled and kept off; what it learned is kept for 'tarpit-pro web enable'")
	notifyAgentOfWeb()
	return nil
}

func runWebStatus(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()
	w := cfg.Web.WithDefaults()

	fmt.Println(bold("Web tripwire"))
	switch {
	case !webEntitled(cfg):
		fmt.Printf("  %s %s\n", dim("State: "), yellow("not included with the "+cfg.License.Tier+" tier (Pro feature)"))
	case w.Enabled:
		fmt.Printf("  %s %s\n", dim("State: "), green("enabled"))
	case w.DisabledByOperator:
		fmt.Printf("  %s %s\n", dim("State: "), yellow("disabled by you"))
	default:
		fmt.Printf("  %s %s\n", dim("State: "), yellow("off (no access log found yet)"))
	}
	if len(w.Logs) == 0 {
		fmt.Printf("  %s auto-detect\n", dim("Logs:  "))
	} else {
		for _, p := range w.Logs {
			fmt.Printf("  %s %s\n", dim("Log:   "), p)
		}
	}
	fmt.Printf("  %s %d   %s %d\n", dim("Traps: "), len(w.TrapPaths), dim("Exceptions:"), len(w.Exceptions))

	st, live, err := webguard.LoadLiveStatus(webDataDir())
	if err != nil {
		return fmt.Errorf("reading the tripwire state: %w", err)
	}
	if !live && w.Enabled && webEntitled(cfg) {
		fmt.Println()
		printWarning("Agent not running: no live status from the tripwire in the last minute. Showing what it last saved; start the agent with 'tarpit-pro service start'.")
	}
	fmt.Println()
	printWebStatus(st, w)
	return nil
}

func printWebStatus(st webguard.Status, w config.WebConfig) {
	if st.NotStarted {
		fmt.Printf("  %s\n\n", dim("Not started yet: learning begins when the agent runs the tripwire."))
	} else {
		fmt.Printf("  %s since %s, %d requests, %d known paths\n", dim("Learning:"),
			st.LearnStarted.Local().Format("2006-01-02 15:04"), st.Requests, st.Allowlist)
		fmt.Printf("  %s %d days and %d requests without a false alarm or anything new about the site\n",
			dim("Ready:   "), w.ReadyDays, w.ReadyRequests)
		fmt.Println()
	}
	fmt.Printf("  %-14s %-10s %10s %8s %8s %12s %9s  %s\n", "FAMILY", "STATE", "CONFIDENCE", "24H", "TOTAL", "FALSE ALARM", "ALLOWED", "STREAK")
	for _, f := range st.Families {
		fmt.Printf("  %-14s %-10s %10s %8d %8d %12s %9d  %s\n", f.Name, stateText(f.State), confidenceText(f.Confidence),
			f.Detections24h, f.DetectionsTotal, fmt.Sprintf("%d/%d", f.FalseAlarmIPs, f.DetectingIPs), f.Excepted24h, streakText(f))
	}
	maze := webguard.StateOff
	if w.Maze.Enabled {
		maze = webguard.StateOn
	}
	fmt.Printf("  %-14s %-10s %10s %8d %8d %12s %9s\n", webguard.FamilyMaze, stateText(maze), "-", st.Maze24h, st.MazeTotal, "-", "-")
	fmt.Printf("  %-14s %-10s %10s %8d %8d %12s %9s  %d deny rules\n", webguard.FamilyCustom, stateText(webguard.StateEverywhere), "-", st.Custom24h, st.CustomTotal, "-", "-", len(w.DenyRules))
	fmt.Println()
	for _, f := range st.Families {
		if d := f.LastDemotion; d != nil {
			printWarning("%s stepped down from %s to %s on %s: %s", f.Name, d.From, d.To, d.At.Local().Format("2006-01-02 15:04"), d.Reason)
		}
	}
	fmt.Printf("  %s\n", dim("learning: reports, bans nothing. local: bans here for 24h. everywhere: bans and propagates."))
	fmt.Printf("  %s\n", dim("FALSE ALARM: addresses that tripped the family but otherwise browsed like people / all that tripped it."))
	if st.ReminderDue {
		fmt.Printf("  %s\n", cyan(fmt.Sprintf("Learning has run %d days or more: review the detections and arm the families whose confidence allows.", st.LearnDays)))
	}
	if n := len(st.SuspectedProxies); n > 0 {
		printWarning("%d address%s behave like a proxy or load balancer, so bans on them are held back: %s", n, plural(n, "", "es"), strings.Join(st.SuspectedProxies, ", "))
	}
	if st.ProxyHits > 0 {
		printWarning("%d requests came from a CDN, proxy or load balancer and were never banned: log the real client IP (nginx real_ip_header / set_real_ip_from)", st.ProxyHits)
	}
}

func stateText(s string) string {
	f := fmt.Sprintf("%-10s", s)
	switch s {
	case webguard.StateEverywhere, webguard.StateOn:
		return green(f)
	case webguard.StateLocal:
		return cyan(f)
	case webguard.StateLearning:
		return yellow(f)
	}
	return dim(f)
}

func confidenceText(pct int) string {
	s := fmt.Sprintf("%9d%%", pct)
	switch {
	case pct < armFloor:
		return red(s)
	case pct < readyPercent:
		return yellow(s)
	}
	return green(s)
}

// streakText says how long the family has gone clean and, when it was
// reset, why: the reason is what the operator acts on.
func streakText(f webguard.FamilyStatus) string {
	days := time.Since(f.StreakStarted).Hours() / 24
	if f.StreakStarted.IsZero() || days < 0 {
		days = 0
	}
	s := fmt.Sprintf("%.1fd, %d req", days, f.StreakRequests)
	if f.LastResetReason != "" {
		s += dim(" (reset: " + f.LastResetReason + ")")
	}
	return s
}

// webTargets expands a family argument. "all" never includes the maze for
// arm and learn: it redirects firewall traffic and is its own decision.
func webTargets(arg string, withMaze bool) ([]string, error) {
	if arg == "all" {
		if withMaze {
			return webguard.Families, nil
		}
		return webguard.LogFamilies, nil
	}
	if !webguard.IsFamily(arg) {
		return nil, fmt.Errorf("unknown family %q; one of: %s, or all", arg, strings.Join(webguard.Families, ", "))
	}
	return []string{arg}, nil
}

// setWebFamilies applies family states: the maze in the config, the log
// families in the tripwire state.
func setWebFamilies(targets []string, state string, force bool) ([]webguard.Refusal, error) {
	changes := map[string]string{}
	for _, f := range targets {
		if f == webguard.FamilyMaze {
			cfg := config.LoadOrDefault()
			cfg.Web.Maze.Enabled = state == webguard.StateOn
			if err := saveWeb(cfg); err != nil {
				return nil, err
			}
			continue
		}
		changes[f] = state
	}
	if len(changes) == 0 {
		return nil, nil
	}
	refused, err := webguard.SetFamilies(webDataDir(), changes, force)
	if err == nil && len(refused) < len(changes) {
		// Family levels live in the tripwire state, but the revision that
		// guards them against stale dashboard pushes lives in the config.
		cfg := config.LoadOrDefault()
		if serr := saveWeb(cfg); serr != nil {
			return refused, serr
		}
	}
	return refused, err
}

func runWebArm(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()
	if refuseWebTier(cfg) {
		return nil
	}
	targets, err := webTargets(args[0], false)
	if err != nil {
		return err
	}
	level := webArmLevel
	if level != webguard.StateLocal && level != webguard.StateEverywhere {
		return fmt.Errorf("--level is local or everywhere, not %q", level)
	}
	if len(targets) == 1 && targets[0] == webguard.FamilyMaze {
		if runtime.GOOS != "linux" {
			return fmt.Errorf("the maze needs a Linux firewall")
		}
		if _, err := setWebFamilies(targets, webguard.StateOn, false); err != nil {
			return err
		}
		printSuccess("Maze on")
		notifyAgentOfWeb()
		return nil
	}
	need := armFloor
	if level == webguard.StateEverywhere {
		need = readyPercent
	}
	st, err := webguard.LoadStatus(webDataDir())
	if err != nil {
		return fmt.Errorf("reading the tripwire state: %w", err)
	}
	for _, name := range targets {
		f, ok := st.Family(name)
		if !ok || f.State == level || f.Confidence >= need || !webArmForce {
			continue
		}
		printWarning("%s: %s at %d%% confidence because of --force: watch for bans on real visitors.", name, level, f.Confidence)
	}
	refused, err := setWebFamilies(targets, level, webArmForce)
	if err != nil {
		return err
	}
	for _, r := range refused {
		printError("%s: confidence %d%%, %s needs %d%%. Banning now could hit real visitors: let it learn longer, or use --force.", r.Family, r.Confidence, level, r.Need)
	}
	if done := without(targets, refused); len(done) > 0 {
		printSuccess("%s: %s", level, strings.Join(done, ", "))
		notifyAgentOfWeb()
	}
	if len(refused) > 0 {
		return fmt.Errorf("%d famil%s not moved to %s: confidence too low", len(refused), plural(len(refused), "y", "ies"), level)
	}
	return nil
}

func without(targets []string, refused []webguard.Refusal) []string {
	skip := map[string]bool{}
	for _, r := range refused {
		skip[r.Family] = true
	}
	var out []string
	for _, t := range targets {
		if !skip[t] {
			out = append(out, t)
		}
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func runWebLearn(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()
	if refuseWebTier(cfg) {
		return nil
	}
	if args[0] == webguard.FamilyMaze {
		return fmt.Errorf("the maze does not learn: it only meets addresses already banned; use 'web arm maze' or 'web off maze'")
	}
	targets, err := webTargets(args[0], false)
	if err != nil {
		return err
	}
	if webLearnReset {
		if args[0] != "all" {
			return fmt.Errorf("--reset forgets the whole site, so it only goes with 'all'")
		}
		if err := webguard.Relearn(webDataDir()); err != nil {
			return err
		}
		if err := saveWeb(config.LoadOrDefault()); err != nil {
			return err
		}
		printSuccess("Every family back in learning, relearning the site from scratch")
		notifyAgentOfWeb()
		return nil
	}
	if _, err := setWebFamilies(targets, webguard.StateLearning, false); err != nil {
		return err
	}
	printSuccess("Learning: %s", strings.Join(targets, ", "))
	notifyAgentOfWeb()
	return nil
}

func runWebOff(cmd *cobra.Command, args []string) error {
	targets, err := webTargets(args[0], true)
	if err != nil {
		return err
	}
	if _, err := setWebFamilies(targets, webguard.StateOff, false); err != nil {
		return err
	}
	printSuccess("Off: %s", strings.Join(targets, ", "))
	notifyAgentOfWeb()
	return nil
}

func runWebAllow(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()
	x := config.WebException{
		ID: config.NewWebExceptionID(), Path: args[0], Match: config.WebExceptionExact,
		Family: webAllowFamily, Status: webAllowStatus, Note: webAllowNote, CreatedAt: time.Now().UTC().Truncate(time.Second),
	}
	if webAllowPrefix {
		x.Match = config.WebExceptionPrefix
	}
	if x.Family == webguard.FamilyMaze {
		return fmt.Errorf("the maze has nothing to except: it only meets banned addresses")
	}
	if err := x.Validate(); err != nil {
		return err
	}
	for _, d := range cfg.Web.DenyRules {
		if d.Same(x) {
			return fmt.Errorf("deny rule %s covers exactly this; remove it first with 'tarpit-pro web undeny %s'", d.ID, d.ID)
		}
	}
	if len(cfg.Web.Exceptions) >= config.MaxWebExceptions {
		return fmt.Errorf("already %d exceptions, the most a server keeps", config.MaxWebExceptions)
	}
	cfg.Web.Exceptions = append(cfg.Web.Exceptions, x)
	if err := saveWeb(cfg); err != nil {
		return err
	}
	printSuccess("Allowed %s %s (%s)", x.Match, x.Path, x.ID)
	if x.Family == "" {
		fmt.Printf("  %s\n", dim("Covers every family except secret_files; name --family secret_files to allow a secret file."))
	}
	notifyAgentOfWeb()
	return nil
}

func runWebExceptions(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()
	if len(cfg.Web.Exceptions) == 0 {
		fmt.Println("No exceptions. Teach one with 'tarpit-pro web allow <path>'.")
		return nil
	}
	fmt.Printf("%-15s %-7s %-14s %-6s %-40s %s\n", "ID", "MATCH", "FAMILY", "STATUS", "PATH", "NOTE")
	for _, x := range cfg.Web.Exceptions {
		fam, status := x.Family, "any"
		if fam == "" {
			fam = "all"
		}
		if x.Status != 0 {
			status = fmt.Sprint(x.Status)
		}
		fmt.Printf("%-15s %-7s %-14s %-6s %-40s %s\n", x.ID, x.Match, fam, status, x.Path, x.Note)
	}
	return nil
}

func runWebUnallow(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()
	kept := cfg.Web.Exceptions[:0]
	found := false
	for _, x := range cfg.Web.Exceptions {
		if x.ID == args[0] {
			found = true
			continue
		}
		kept = append(kept, x)
	}
	if !found {
		return fmt.Errorf("no exception %s; see 'tarpit-pro web exceptions'", args[0])
	}
	cfg.Web.Exceptions = kept
	if err := saveWeb(cfg); err != nil {
		return err
	}
	printSuccess("Removed exception %s", args[0])
	notifyAgentOfWeb()
	return nil
}

func runWebDeny(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()
	if refuseWebTier(cfg) {
		return nil
	}
	d := config.WebDenyRule{
		ID: config.NewWebDenyID(), Path: args[0], Match: config.WebExceptionExact,
		Status: webDenyStatus, Note: webDenyNote, CreatedAt: time.Now().UTC().Truncate(time.Second),
	}
	if webDenyPrefix {
		d.Match = config.WebExceptionPrefix
	}
	if err := d.Validate(); err != nil {
		return err
	}
	for _, x := range cfg.Web.Exceptions {
		if d.Same(x) {
			return fmt.Errorf("exception %s allows exactly this; remove it first with 'tarpit-pro web unallow %s'", x.ID, x.ID)
		}
	}
	if len(cfg.Web.DenyRules) >= config.MaxWebDenyRules {
		return fmt.Errorf("already %d deny rules, the most a server keeps", config.MaxWebDenyRules)
	}
	cfg.Web.DenyRules = append(cfg.Web.DenyRules, d)
	if err := saveWeb(cfg); err != nil {
		return err
	}
	printSuccess("Denied %s %s (%s): matching requests now ban on every server", d.Match, d.Path, d.ID)
	notifyAgentOfWeb()
	return nil
}

func runWebDenies(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()
	if len(cfg.Web.DenyRules) == 0 {
		fmt.Println("No deny rules. Add one with 'tarpit-pro web deny <path>'.")
		return nil
	}
	fmt.Printf("%-15s %-7s %-6s %-40s %s\n", "ID", "MATCH", "STATUS", "PATH", "NOTE")
	for _, d := range cfg.Web.DenyRules {
		status := "any"
		if d.Status != 0 {
			status = fmt.Sprint(d.Status)
		}
		fmt.Printf("%-15s %-7s %-6s %-40s %s\n", d.ID, d.Match, status, d.Path, d.Note)
	}
	return nil
}

func runWebUndeny(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()
	kept := cfg.Web.DenyRules[:0]
	found := false
	for _, d := range cfg.Web.DenyRules {
		if d.ID == args[0] {
			found = true
			continue
		}
		kept = append(kept, d)
	}
	if !found {
		return fmt.Errorf("no deny rule %s; see 'tarpit-pro web denies'", args[0])
	}
	cfg.Web.DenyRules = kept
	if err := saveWeb(cfg); err != nil {
		return err
	}
	printSuccess("Removed deny rule %s", args[0])
	notifyAgentOfWeb()
	return nil
}

func runWebSnippet(cmd *cobra.Command, args []string) error {
	cfg := config.LoadOrDefault()
	if len(cfg.Web.TrapPaths) == 0 {
		return fmt.Errorf("no trap paths yet: run 'tarpit-pro web enable' first")
	}
	robots, html := webguard.Snippet(cfg.Web.TrapPaths)
	fmt.Println(bold("1. Add to robots.txt") + dim(" (well-behaved crawlers never visit these; anything that does is reading robots.txt for targets)"))
	fmt.Println()
	fmt.Println(robots)
	fmt.Println()
	fmt.Println(bold("2. Add to your page template") + dim(" (invisible to people and screen readers; only scrapers follow them)"))
	fmt.Println()
	fmt.Println(html)
	return nil
}

// notifyAgentOfWeb tells the user when a config change takes effect.
func notifyAgentOfWeb() {
	if runtime.GOOS == "windows" {
		fmt.Println("The running agent applies the change within 10 seconds.")
		return
	}
	err := signalAgentReload()
	if errors.Is(err, errAgentNotRunning) {
		fmt.Println("The agent is not running; the change applies when it starts.")
		return
	}
	if err != nil {
		fmt.Println("The running agent applies the change within 10 seconds (or at its next start).")
		return
	}
	fmt.Println("The running agent is applying the change.")
}
