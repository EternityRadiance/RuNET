// Package netlog writes detailed per-attempt network diagnostics to
// ./logs/net_YYYY-MM-DD_HH-MM-SS.log (next to runet.exe) and provides
// Windows network environment / firewall inspection helpers.
package netlog

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Logger is a thread-safe timestamped diagnostic file logger. A nil *Logger is
// valid and silently discards writes.
type Logger struct {
	mu    sync.Mutex
	f     *os.File
	path  string
	start time.Time
}

// DefaultLogsDir returns the "./logs" directory next to the running executable
// (RUNET_LOG_DIR, or legacy MCP2P_LOG_DIR, overrides it, e.g. for tests). If
// the executable directory is not writable, %APPDATA%\runet\logs is used as a
// fallback.
func DefaultLogsDir() (string, error) {
	for _, env := range []string{"RUNET_LOG_DIR", "MCP2P_LOG_DIR"} {
		if dir := os.Getenv(env); dir != "" {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return "", err
			}
			return dir, nil
		}
	}
	var firstErr error
	if exe, err := os.Executable(); err == nil {
		if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
			exe = resolved
		}
		dir := filepath.Join(filepath.Dir(exe), "logs")
		if err := os.MkdirAll(dir, 0o755); err == nil {
			return dir, nil
		} else {
			firstErr = err
		}
	}
	if base, err := os.UserConfigDir(); err == nil && base != "" {
		dir := filepath.Join(base, "runet", "logs")
		if err := os.MkdirAll(dir, 0o755); err == nil {
			return dir, nil
		}
	}
	if firstErr == nil {
		firstErr = fmt.Errorf("cannot create logs directory")
	}
	return "", firstErr
}

// New creates a new diagnostic log file in dir with the name
// net_YYYY-MM-DD_HH-MM-SS.log (a numeric suffix is added if the file already
// exists, e.g. when host and client start in the same second).
func New(dir string) (*Logger, error) {
	if dir == "" {
		var err error
		dir, err = DefaultLogsDir()
		if err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	now := time.Now()
	base := "net_" + now.Format("2006-01-02_15-04-05")
	var f *os.File
	var path string
	for i := 0; i < 100; i++ {
		name := base + ".log"
		if i > 0 {
			name = fmt.Sprintf("%s_%02d.log", base, i)
		}
		path = filepath.Join(dir, name)
		var err error
		f, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err == nil {
			break
		}
		if !os.IsExist(err) {
			return nil, err
		}
		f = nil
	}
	if f == nil {
		return nil, fmt.Errorf("netlog: cannot create log file in %s", dir)
	}
	l := &Logger{f: f, path: path, start: now}
	l.Printf("================================================================")
	l.Printf("RuNET сетевой диагностический лог: %s", path)
	l.Printf("время старта: %s", now.Format("2006-01-02 15:04:05.000"))
	l.Printf("================================================================")
	return l, nil
}

// NewDefault creates a logger in DefaultLogsDir().
func NewDefault() (*Logger, error) { return New("") }

// Path returns the log file path ("" for a nil logger).
func (l *Logger) Path() string {
	if l == nil {
		return ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.path
}

// Printf appends one timestamped line (with milliseconds and elapsed time).
func (l *Logger) Printf(format string, args ...any) {
	if l == nil {
		return
	}
	now := time.Now()
	msg := fmt.Sprintf(format, args...)
	line := fmt.Sprintf("%s [+%6dms] %s\n", now.Format("2006-01-02 15:04:05.000"), now.Sub(l.start).Milliseconds(), msg)
	l.mu.Lock()
	if l.f != nil {
		_, _ = l.f.WriteString(line)
	}
	l.mu.Unlock()
}

// Section writes a titled section separator.
func (l *Logger) Section(title string, args ...any) {
	if l == nil {
		return
	}
	l.Printf("---- %s ----", fmt.Sprintf(title, args...))
}

// Close flushes and closes the log file (idempotent, nil-safe).
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}
