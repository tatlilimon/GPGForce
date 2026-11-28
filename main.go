package main

import (
	"bufio"
	"context"
	"crypto"
	"flag"
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/ProtonMail/go-crypto/openpgp/s2k"
	"github.com/joho/godotenv"
)

var hexPattern = regexp.MustCompile(`^[0-9A-F]+$`)

const (
	cReset   = "\033[0m"
	cBold    = "\033[1m"
	cDim     = "\033[2m"
	cRed     = "\033[91m"
	cGreen   = "\033[92m"
	cYellow  = "\033[93m"
	cBlue    = "\033[94m"
	cMagenta = "\033[95m"
	cCyan    = "\033[96m"
	cWhite   = "\033[97m"
)

var useColor = false

func clr(color, text string) string {
	if !useColor {
		return text
	}
	return color + text + cReset
}

var spinnerChars = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

func humanizeInt(n uint64) string {
	s := fmt.Sprintf("%d", n)
	if len(s) <= 3 {
		return s
	}
	var result []byte
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			result = append(result, ',')
		}
		result = append(result, byte(c))
	}
	return string(result)
}

// humanizeRate formats a per-second rate with a K/M/G suffix.
func humanizeRate(r float64) string {
	switch {
	case r >= 1e9:
		return fmt.Sprintf("%.1fG", r/1e9)
	case r >= 1e6:
		return fmt.Sprintf("%.1fM", r/1e6)
	case r >= 1e3:
		return fmt.Sprintf("%.1fK", r/1e3)
	default:
		return fmt.Sprintf("%.0f", r)
	}
}

// saveKeys stores both private and public keys to files with given prefix
func saveKeys(entity *openpgp.Entity, prefix string, passphrase string) error {

	// Create keys directory if it doesn't exist
	err := os.MkdirAll("keys", 0755)
	if err != nil {
		return err
	}

	// Save private key with encryption
	privateKeyFile, err := os.OpenFile(fmt.Sprintf("keys/%s_private.gpg", prefix), os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer privateKeyFile.Close()

	// Configure encryption parameters
	config := &packet.Config{
		DefaultHash:            crypto.SHA256,
		DefaultCipher:          packet.CipherAES256,
		DefaultCompressionAlgo: packet.CompressionZLIB,
		S2KConfig: &s2k.Config{
			S2KMode:  s2k.IteratedSaltedS2K,
			Hash:     crypto.SHA256,
			S2KCount: 65011712, // Maximum S2K iteration count for passphrase derivation (65M iterations)
		},
	}

	err = entity.EncryptPrivateKeys([]byte(passphrase), config)
	if err != nil {
		return fmt.Errorf("failed to encrypt private keys: %v", err)
	}

	err = entity.SerializePrivateWithoutSigning(privateKeyFile, config)
	if err != nil {
		return fmt.Errorf("failed to serialize private key: %v", err)
	}

	// Save public key
	publicKeyFile, err := os.Create(fmt.Sprintf("keys/%s_public.gpg", prefix))
	if err != nil {
		return err
	}
	defer publicKeyFile.Close()

	return entity.Serialize(publicKeyFile)
}

func formatDuration(d time.Duration) string {
	if d < time.Second {
		return "<1s"
	}
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	minutes := int(d.Minutes()) % 60
	seconds := int(d.Seconds()) % 60

	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh %dm", days, hours, minutes)
	case hours > 0:
		return fmt.Sprintf("%dh %dm %ds", hours, minutes, seconds)
	case minutes > 0:
		return fmt.Sprintf("%dm %ds", minutes, seconds)
	default:
		return fmt.Sprintf("%ds", seconds)
	}
}

// formatETA formats a number of seconds, switching to years before the value
// would overflow time.Duration (about 292 years).
func formatETA(sec float64) string {
	const year = 365 * 86400
	if sec >= year {
		return humanizeInt(uint64(sec/year)) + "y"
	}
	return formatDuration(time.Duration(sec * float64(time.Second)))
}

func processCPUTime() float64 {
	var ru syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return float64(ru.Utime.Sec) + float64(ru.Utime.Usec)/1e6 +
		float64(ru.Stime.Sec) + float64(ru.Stime.Usec)/1e6
}

func cpuFreqGHz() float64 {
	// Try scaling_max_freq first (most accurate for max capacity)
	if f, err := os.Open("/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq"); err == nil {
		defer f.Close()
		var freqKHz int
		if _, err := fmt.Fscanf(f, "%d", &freqKHz); err == nil && freqKHz > 0 {
			return float64(freqKHz) / 1e6
		}
	}
	// Fallback: parse cpu MHz from /proc/cpuinfo
	if f, err := os.Open("/proc/cpuinfo"); err == nil {
		defer f.Close()
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := scanner.Text()
			if strings.HasPrefix(line, "cpu MHz") {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 {
					var mhz float64
					if _, err := fmt.Sscanf(strings.TrimSpace(parts[1]), "%f", &mhz); err == nil && mhz > 0 {
						return mhz / 1000
					}
				}
			}
		}
	}
	return 0
}

func fail(format string, args ...interface{}) {
	fmt.Printf("%s %s\n", clr(cBold+cRed, "[ERROR]"), fmt.Sprintf(format, args...))
	os.Exit(1)
}

func main() {
	stdoutInfo, _ := os.Stdout.Stat()
	useColor = (stdoutInfo.Mode()&os.ModeCharDevice) != 0 && os.Getenv("NO_COLOR") == ""

	algo := flag.String("algo", algoEd25519, "primary key algorithm: ed25519, or rsa (RSA-2048)")
	maxAge := flag.Int("max-age", 365, "how many `days` back the key creation date may be set")
	workers := flag.Int("workers", runtime.NumCPU(), "number of parallel workers")
	gpuPipe := flag.Bool("gpu-pipe", false, "serve public key templates to a GPU driver (gpu/modal_gpu.py) over stdin/stdout instead of searching")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "%s gpgforce [flags] <desired-prefix>\n\nFlags:\n", clr(cBold+cWhite, "Usage:"))
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(1)
	}

	// Get desired prefix from the positional argument
	desiredPrefix := strings.ToUpper(flag.Arg(0))

	// Prefix can't be longer than 40 character
	if len(desiredPrefix) > 40 {
		fail("The prefix length cannot be longer than 40 characters (full fingerprint length)")
	}
	if !hexPattern.MatchString(desiredPrefix) {
		fail("The prefix must contain only hexadecimal characters (0-9 or A-F)")
	}
	if *algo != algoEd25519 && *algo != algoRSA {
		fail("Unknown algorithm %q (use %s or %s)", *algo, algoEd25519, algoRSA)
	}
	if *workers < 1 {
		fail("Workers must be at least 1")
	}
	startTime := time.Now()
	newest, oldest, err := creationWindow(startTime, *maxAge)
	if err != nil {
		fail("%v", err)
	}

	if err := godotenv.Load(); err != nil {
		fmt.Printf("%s Error loading .env file: %v\n", clr(cBold+cRed, "[ERROR]"), err)
	}

	// Validate required environment variables are set
	id := identity{name: os.Getenv("NAME"), comment: os.Getenv("COMMENT"), email: os.Getenv("EMAIL")}
	if id.name == "" || id.email == "" {
		fail("Required environment variables NAME and EMAIL are not set. Please ensure these are set in your .env file")
	}
	if id.comment == "" {
		id.comment = "Generated by GPGForce 1.0"
	}

	gpgKeyPassword := os.Getenv("GPG_KEY_PASSWORD")
	if gpgKeyPassword == "" {
		fail("GPG_KEY_PASSWORD environment variable is required for private key encryption")
	}

	if *gpuPipe {
		// stdout carries the protocol; everything for humans goes to stderr.
		if *algo != algoEd25519 {
			fail("-gpu-pipe supports only ed25519 keys")
		}
		if len(desiredPrefix) > 16 {
			fail("-gpu-pipe supports prefixes of up to 16 hex digits")
		}
		pc := pipeConfig{prefix: desiredPrefix, newest: newest, oldest: oldest, id: id, passphrase: gpgKeyPassword}
		if err := runGPUPipe(os.Stdin, os.Stdout, os.Stderr, pc); err != nil {
			fmt.Fprintf(os.Stderr, "%s GPU pipe: %v\n", clr(cBold+cRed, "[ERROR]"), err)
			os.Exit(1)
		}
		return
	}

	expected := expectedAttempts(len(desiredPrefix))
	fmt.Printf("\n%s Searching for GPG key with fingerprint starting with: %s\n", clr(cBold+cCyan, "[START]"), clr(cBold+cWhite, desiredPrefix))
	fmt.Printf("  %s Desired Prefix probability: 1/%.0f\n", clr(cBold+cYellow, "[INFO]"), expected)
	fmt.Printf("  %s Algorithm: %s, creation date within the last %d days, %d workers\n\n",
		clr(cBold+cYellow, "[INFO]"), *algo, *maxAge, *workers)

	cfg := searchConfig{prefix: desiredPrefix, algo: *algo, newest: newest, oldest: oldest, workers: *workers}
	var attempts uint64
	type outcome struct {
		m   match
		err error
	}
	resultChan := make(chan outcome, 1)
	go func() {
		m, err := search(context.Background(), cfg, &attempts)
		resultChan <- outcome{m, err}
	}()

	fileInfo, _ := os.Stderr.Stat()
	isTerminal := (fileInfo.Mode() & os.ModeCharDevice) != 0

	freqGHz := cpuFreqGHz()
	totalGHz := float64(runtime.NumCPU()) * freqGHz

	ticker := time.NewTicker(time.Second)
	done := make(chan struct{})
	progressStopped := make(chan struct{})
	go func() {
		defer close(progressStopped)
		defer ticker.Stop()

		var prevAttempts uint64
		var rateMin, rateMax float64
		var rateSum float64
		var rateCount int
		var ema float64
		var prevCPUTime float64
		var prevWallTime = time.Now()

		for {
			select {
			case <-done:
				if isTerminal {
					// Clear the progress line in place; padding with spaces would wrap
					// onto an extra line in terminals narrower than the padding.
					fmt.Fprint(os.Stderr, "\r\033[K")
				}
				return
			case <-ticker.C:
				now := time.Now()
				currentAttempts := atomic.LoadUint64(&attempts)
				delta := currentAttempts - prevAttempts
				prevAttempts = currentAttempts
				wallDelta := now.Sub(prevWallTime).Seconds()
				prevWallTime = now

				curRate := float64(delta) / wallDelta
				if curRate <= 0 {
					continue
				}

				if rateCount == 0 {
					rateMin = curRate
					rateMax = curRate
					ema = curRate
				} else {
					if curRate < rateMin {
						rateMin = curRate
					}
					if curRate > rateMax {
						rateMax = curRate
					}
				}
				rateSum += curRate
				rateCount++
				ema = 0.7*ema + 0.3*curRate

				// Attempts are independent, so the expected remaining time does not
				// shrink with the attempts already made.
				etaStr := formatETA(expected / ema)

				cpuTime := processCPUTime()
				cpuDelta := cpuTime - prevCPUTime
				prevCPUTime = cpuTime
				usedCores := 0.0
				if wallDelta > 0 {
					usedCores = cpuDelta / wallDelta
				}
				usedGHz := usedCores * freqGHz

				var memStats runtime.MemStats
				runtime.ReadMemStats(&memStats)
				ramMB := float64(memStats.Alloc) / 1024 / 1024
				avgRate := rateSum / float64(rateCount)

				sep := clr(cDim, " │ ")
				progressMsg := fmt.Sprintf(" %s %s hashes%s%s %s%s%s%s%s%s%s%s",
					clr(cDim, spinnerChars[rateCount%len(spinnerChars)]),
					clr(cBold+cCyan, humanizeInt(currentAttempts)),
					sep,
					clr(cBold+cGreen, humanizeRate(curRate)+"/s"),
					clr(cDim, fmt.Sprintf(" (%s-%s avg:%s)", humanizeRate(rateMin), humanizeRate(rateMax), humanizeRate(avgRate))),
					sep,
					clr(cBold+cYellow, fmt.Sprintf("ETA ~%s", etaStr)),
					sep,
					clr(cBold+cBlue, fmt.Sprintf("RAM %.0fMB", ramMB)),
					sep,
					clr(cBold+cMagenta, fmt.Sprintf("CPU %.1f/%.1f GHz", usedGHz, totalGHz)),
					clr(cDim, fmt.Sprintf(" [%.1f/%d cores]", usedCores, runtime.NumCPU())),
				)
				if isTerminal {
					fmt.Fprintf(os.Stderr, "\r\033[K%s", progressMsg)
				}
			}
		}
	}()

	res := <-resultChan
	close(done) // Stop progress reporting
	<-progressStopped

	if res.err != nil {
		fail("Search failed: %v", res.err)
	}

	entity, err := buildEntity(res.m, id, *algo)
	if err != nil {
		fail("Building the key failed: %v", err)
	}
	fingerprint := fingerprintString(entity)
	if !strings.HasPrefix(fingerprint, desiredPrefix) {
		// Cannot happen unless the fingerprint layout assumptions break.
		fail("Internal error: built key %s does not match prefix %s", fingerprint, desiredPrefix)
	}

	fmt.Printf("\n%s Found matching key!\n", clr(cBold+cGreen, "[OK]"))
	fmt.Printf("   %s Total attempts: %s\n", clr(cDim, "[LOG]"), clr(cBold+cWhite, humanizeInt(atomic.LoadUint64(&attempts))))
	fmt.Printf("   %s Key Fingerprint: %s\n", clr(cDim, "[LOG]"), clr(cBold+cWhite, fingerprint))
	fmt.Printf("   %s Key creation date: %s\n", clr(cDim, "[LOG]"), clr(cBold+cWhite, res.m.created.UTC().Format("2006-01-02 15:04:05 MST")))

	err = saveKeys(entity, desiredPrefix, gpgKeyPassword)
	if err != nil {
		fail("Error saving keys: %v", err)
	}

	fmt.Printf("%s Keys saved successfully:\n", clr(cBold+cGreen, "[OK]"))
	fmt.Printf("   %s keys/%s_private.gpg\n", clr(cDim, "[LOG]"), desiredPrefix)
	fmt.Printf("   %s keys/%s_public.gpg\n", clr(cDim, "[LOG]"), desiredPrefix)

	elapsedTime := time.Since(startTime)
	fmt.Printf("\n%s Total time: %v\n\n", clr(cBold+cMagenta, "[END]"), elapsedTime.Round(time.Millisecond))
}
