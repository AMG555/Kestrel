package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"kestrel/internal/audit"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

const (
	terminalMaxCommandLen = 4096
	terminalMaxOutputLen  = 256 * 1024 // 256KB
	terminalTimeout       = 30 * time.Minute
)

// TerminalHandler handles terminal command execution in system settings.
type TerminalHandler struct {
	logger         *zap.Logger
	audit          *audit.Service
	disabled       bool
	allowedOrigins []string
}

// SetAudit wires platform audit logging.
func (h *TerminalHandler) SetAudit(s *audit.Service) {
	h.audit = s
}

// SetDisabled disables the Web terminal command/PTY endpoints. Call before serving.
func (h *TerminalHandler) SetDisabled(disabled bool) {
	if h == nil {
		return
	}
	h.disabled = disabled
}

// SetAllowedOrigins sets exact additional origins permitted for the WebSocket
// terminal handshake (normally server.cors_allowed_origins). Call before serving.
func (h *TerminalHandler) SetAllowedOrigins(origins []string) {
	if h == nil {
		return
	}
	h.allowedOrigins = append([]string(nil), origins...)
}

func (h *TerminalHandler) rejectIfDisabled(c *gin.Context) bool {
	if h == nil || !h.disabled {
		return false
	}
	c.JSON(http.StatusForbidden, gin.H{"error": "web terminal is disabled by configuration (security.terminal_disabled: true)"})
	return true
}

// maskTerminalCommand redacts potentially sensitive info from terminal commands to avoid logging passwords etc.
func maskTerminalCommand(cmd string) string {
	trimmed := strings.TrimSpace(cmd)
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "sudo") || strings.Contains(lower, "password") {
		return "[masked sensitive terminal command]"
	}
	if len(trimmed) > 256 {
		return trimmed[:256] + "..."
	}
	return trimmed
}

// NewTerminalHandler creates the terminal handler.
func NewTerminalHandler(logger *zap.Logger) *TerminalHandler {
	return &TerminalHandler{logger: logger}
}

// RunCommandRequest execute commandrequest
type RunCommandRequest struct {
	Command string `json:"command"`
	Shell   string `json:"shell,omitempty"`
	Cwd     string `json:"cwd,omitempty"`
	Timeout int    `json:"timeout,omitempty"`
}

// RunCommandResponse execute commandresponse
type RunCommandResponse struct {
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	ExitCode   int    `json:"exit_code"`
	DurationMs int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

// RunCommand executes a terminal command (requires login).
func (h *TerminalHandler) RunCommand(c *gin.Context) {
	if h.rejectIfDisabled(c) {
		return
	}
	var req RunCommandRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body, command field is required"})
		return
	}

	cmdStr := strings.TrimSpace(req.Command)
	if cmdStr == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "command cannot be empty"})
		return
	}
	if len(cmdStr) > terminalMaxCommandLen {
		c.JSON(http.StatusBadRequest, gin.H{"error": "command is too long"})
		return
	}

	shell := req.Shell
	if shell == "" {
		if runtime.GOOS == "windows" {
			shell = "cmd"
		} else {
			shell = "sh"
		}
	}

	timeoutDuration := terminalTimeout
	if req.Timeout > 0 {
		timeoutDuration = time.Duration(req.Timeout) * time.Second
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), timeoutDuration)
	defer cancel()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		if shell == "powershell" || shell == "pwsh" {
			cmd = exec.CommandContext(ctx, shell, "-NoProfile", "-NonInteractive", "-Command", cmdStr)
		} else {
			cmd = exec.CommandContext(ctx, "cmd", "/c", cmdStr)
		}
	} else {
		cmd = exec.CommandContext(ctx, shell, "-c", cmdStr)
		// When no TTY, set COLUMNS/TERM so tools like ping display usage formatting consistent with a real terminal.
		cmd.Env = append(os.Environ(), "COLUMNS=256", "LINES=40", "TERM=xterm-256color")
	}

	if req.Cwd != "" {
		absCwd, err := filepath.Abs(req.Cwd)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid working directory"})
			return
		}
		cur, _ := os.Getwd()
		curAbs, _ := filepath.Abs(cur)
		rel, err := filepath.Rel(curAbs, absCwd)
		if err != nil || strings.HasPrefix(rel, "..") || rel == ".." {
			c.JSON(http.StatusBadRequest, gin.H{"error": "working directory must be under the current process directory"})
			return
		}
		cmd.Dir = absCwd
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	startTime := time.Now()
	err := cmd.Run()
	durationMs := time.Since(startTime).Milliseconds()
	stdoutBytes := stdout.Bytes()
	stderrBytes := stderr.Bytes()

	// Limit output length to prevent excessive memory usage (truncate after copy to avoid modifying the original buffer).
	truncSuffix := []byte("\n...(output truncated)\n")
	if len(stdoutBytes) > terminalMaxOutputLen {
		tmp := make([]byte, terminalMaxOutputLen+len(truncSuffix))
		n := copy(tmp, stdoutBytes[:terminalMaxOutputLen])
		copy(tmp[n:], truncSuffix)
		stdoutBytes = tmp
	}
	if len(stderrBytes) > terminalMaxOutputLen {
		tmp := make([]byte, terminalMaxOutputLen+len(truncSuffix))
		n := copy(tmp, stderrBytes[:terminalMaxOutputLen])
		copy(tmp[n:], truncSuffix)
		stderrBytes = tmp
	}

	exitCode := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
		if ctx.Err() == context.DeadlineExceeded {
			so := strings.ReplaceAll(string(stdoutBytes), "\r\n", "\n")
			so = strings.ReplaceAll(so, "\r", "\n")
			se := strings.ReplaceAll(string(stderrBytes), "\r\n", "\n")
			se = strings.ReplaceAll(se, "\r", "\n")
			resp := RunCommandResponse{
				Stdout:     so,
				Stderr:     se,
				ExitCode:   -1,
				DurationMs: durationMs,
				Error:      "command execution timed out (" + timeoutDuration.String() + ")",
			}
			c.JSON(http.StatusOK, resp)
			return
		}
		h.logger.Debug("terminal command execution abnormal", zap.String("command", maskTerminalCommand(cmdStr)), zap.Error(err))
	}

	// Normalize to \n to avoid front-end misalignment or diagonal layout due to \r.
	stdoutStr := strings.ReplaceAll(string(stdoutBytes), "\r\n", "\n")
	stdoutStr = strings.ReplaceAll(stdoutStr, "\r", "\n")
	stderrStr := strings.ReplaceAll(string(stderrBytes), "\r\n", "\n")
	stderrStr = strings.ReplaceAll(stderrStr, "\r", "\n")

	resp := RunCommandResponse{
		Stdout:     stdoutStr,
		Stderr:     stderrStr,
		ExitCode:   exitCode,
		DurationMs: durationMs,
	}
	if err != nil && exitCode != 0 {
		resp.Error = err.Error()
	}
	if h.audit != nil {
		h.audit.RecordOK(c, "terminal", "command_exec", "terminal command executed", "terminal", "", map[string]interface{}{
			"command":   maskTerminalCommand(cmdStr),
			"exit_code": exitCode,
		})
	}

	c.JSON(http.StatusOK, resp)
}

// streamEvent SSE event
type streamEvent struct {
	T string `json:"t"` // "out" | "err" | "exit"
	D string `json:"d,omitempty"`
	C int    `json:"c"` // exit code (omitempty not used, otherwise 0 is not serialized causing frontend to show [exit undefined])
}

// RunCommandStream streams command execution and pushes output in real time to the frontend (SSE).
func (h *TerminalHandler) RunCommandStream(c *gin.Context) {
	if h.rejectIfDisabled(c) {
		return
	}
	var req RunCommandRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request body, command field is required"})
		return
	}
	cmdStr := strings.TrimSpace(req.Command)
	if cmdStr == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "command cannot be empty"})
		return
	}
	if len(cmdStr) > terminalMaxCommandLen {
		c.JSON(http.StatusBadRequest, gin.H{"error": "command is too long"})
		return
	}
	shell := req.Shell
	if shell == "" {
		if runtime.GOOS == "windows" {
			shell = "cmd"
		} else {
			shell = "sh"
		}
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), terminalTimeout)
	defer cancel()

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		if shell == "powershell" || shell == "pwsh" {
			cmd = exec.CommandContext(ctx, shell, "-NoProfile", "-NonInteractive", "-Command", cmdStr)
		} else {
			cmd = exec.CommandContext(ctx, "cmd", "/c", cmdStr)
		}
	} else {
		cmd = exec.CommandContext(ctx, shell, "-c", cmdStr)
		cmd.Env = append(os.Environ(), "COLUMNS=256", "LINES=40", "TERM=xterm-256color")
	}
	if req.Cwd != "" {
		absCwd, err := filepath.Abs(req.Cwd)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid working directory"})
			return
		}
		cur, _ := os.Getwd()
		curAbs, _ := filepath.Abs(cur)
		rel, err := filepath.Rel(curAbs, absCwd)
		if err != nil || strings.HasPrefix(rel, "..") || rel == ".." {
			c.JSON(http.StatusBadRequest, gin.H{"error": "working directory must be under the current process directory"})
			return
		}
		cmd.Dir = absCwd
	}

	c.Header("Content-Type", "text/event-stream")
	c.Header("Cache-Control", "no-cache")
	c.Header("Connection", "keep-alive")
	c.Header("X-Accel-Buffering", "no")
	c.Writer.WriteHeader(http.StatusOK)
	flusher, ok := c.Writer.(http.Flusher)
	if !ok {
		cancel()
		return
	}

	var sendMu sync.Mutex
	sendEvent := func(ev streamEvent) {
		sendMu.Lock()
		defer sendMu.Unlock()
		body, _ := json.Marshal(ev)
		c.SSEvent("", string(body))
		flusher.Flush()
	}

	exitCode := runCommandStreamImpl(cmd, sendEvent, ctx)
	if h.audit != nil {
		h.audit.RecordOK(c, "terminal", "command_stream", "terminal command streamed", "terminal", "", map[string]interface{}{
			"command":   maskTerminalCommand(cmdStr),
			"exit_code": exitCode,
		})
	}
}
