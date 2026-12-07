package cli

import (
	"fmt"
	"os"
	"runtime"
)

// ANSI color codes
const (
	colorReset  = "\033[0m"
	colorRed    = "\033[31m"
	colorGreen  = "\033[32m"
	colorYellow = "\033[33m"
	colorBlue   = "\033[34m"
	colorCyan   = "\033[36m"
	colorBold   = "\033[1m"
	colorDim    = "\033[2m"
)

var colorsEnabled = true

func init() {
	// The classic Windows console does not interpret ANSI escapes and would
	// print them literally; Windows Terminal and the VS Code terminal do.
	if runtime.GOOS == "windows" {
		if os.Getenv("WT_SESSION") == "" && os.Getenv("TERM_PROGRAM") != "vscode" {
			colorsEnabled = false
		}
	}
	// Disable if NO_COLOR env is set (standard)
	if os.Getenv("NO_COLOR") != "" {
		colorsEnabled = false
	}
	// Disable if not a terminal
	// A Windows service has no stdout, so Stat fails and fileInfo is nil;
	// dereferencing it panicked before the service could reach the SCM.
	if fileInfo, err := os.Stdout.Stat(); err != nil || (fileInfo.Mode()&os.ModeCharDevice) == 0 {
		colorsEnabled = false
	}
}

// colorize wraps s with the given ANSI code if colors are enabled.
func colorize(s, code string) string {
	if !colorsEnabled {
		return s
	}
	return code + s + colorReset
}

// Color helpers
func red(s string) string    { return colorize(s, colorRed) }
func green(s string) string  { return colorize(s, colorGreen) }
func yellow(s string) string { return colorize(s, colorYellow) }
func blue(s string) string   { return colorize(s, colorBlue) }
func cyan(s string) string   { return colorize(s, colorCyan) }
func bold(s string) string   { return colorize(s, colorBold) }
func dim(s string) string    { return colorize(s, colorDim) }

// Styled output helpers
func printSuccess(format string, args ...interface{}) {
	fmt.Printf(green("✓ ")+format+"\n", args...)
}

func printError(format string, args ...interface{}) {
	fmt.Printf(red("✗ ")+format+"\n", args...)
}

func printWarning(format string, args ...interface{}) {
	fmt.Printf(yellow("⚠ ")+format+"\n", args...)
}

func printInfo(format string, args ...interface{}) {
	fmt.Printf(cyan("→ ")+format+"\n", args...)
}

func printStep(format string, args ...interface{}) {
	fmt.Printf(blue("• ")+format+"\n", args...)
}

// printBanner prints the TarPit.pro ASCII banner with version
func printBanner(version string) {
	if colorsEnabled {
		fmt.Printf("%s", cyan(""))
	}
	fmt.Println(`  _____          ____  _ _     ____            `)
	fmt.Println(` |_   _|_ _ _ __|  _ \(_) |_  |  _ \ _ __ ___  `)
	fmt.Println(`   | |/ _` + "`" + ` | '__| |_) | | __| | |_) | '__/ _ \ `)
	fmt.Println(`   | | (_| | |  |  __/| | |_ _|  __/| | | (_) |`)
	fmt.Printf(`   |_|\__,_|_|  |_|   |_|\__(_)_|   |_|  \___/  %s`, version)
	fmt.Println()
	if colorsEnabled {
		fmt.Printf("%s", colorReset)
	}
	fmt.Println()
}

// printUsefulCommands shows common commands after init
func printUsefulCommands() {
	fmt.Println(bold("Useful commands:"))
	fmt.Println()
	fmt.Printf("  %s      %s\n", cyan("tarpit-pro start"), dim("Start the honeypot agent"))
	fmt.Printf("  %s       %s\n", cyan("tarpit-pro stop"), dim("Stop the running agent"))
	fmt.Printf("  %s     %s\n", cyan("tarpit-pro status"), dim("Show current status"))
	fmt.Printf("  %s %s\n", cyan("tarpit-pro ports list"), dim("List monitored ports"))
	fmt.Printf("  %s       %s\n", cyan("tarpit-pro help"), dim("Show all available commands"))
	fmt.Println()
}
