package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/r1s1226/rscan/internal/verify"
	"github.com/r1s1226/rscan/internal/web"
	"github.com/spf13/cobra"
)

// newServeCmd 返回启动本地 Web 界面的子命令。
func newServeCmd() *cobra.Command {
	var port int
	var noOpen bool
	var dataDir string

	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the local web UI",
		Long: "Starts the rscan web UI on this machine.\n\n" +
			"Scans always run on this machine and requests go out from your own IP -\n" +
			"bug bounty programs often require you to register your scanning IP, which hosted scanners cannot do.\n\n" +
			"The server listens on the loopback address only. To use it from another machine, set up an SSH tunnel;\n" +
			"do not expose the port directly: the scanner can send requests to any target, so exposing it is like running an open proxy.",
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if dataDir == "" {
				dataDir = defaultDataDir()
			}
			srv := web.NewServer(dataDir)

			// 以前被强行结束的扫描会在系统临时目录里留下浏览器用户目录 (每个几百 MB),
			// 攒多了能把 C 盘占满。启动时后台清掉没有浏览器占用的, 不拖慢启动。
			go func() {
				if n := verify.SweepStaleProfiles(); n > 0 {
					fmt.Fprintf(os.Stderr, "Removed %d leftover browser temp directories\n", n)
				}
			}()

			ln, err := web.Listen(port)
			if err != nil {
				return fmt.Errorf("listen on port %d: %w", port, err)
			}
			addr := fmt.Sprintf("http://127.0.0.1:%d/?token=%s",
				ln.Addr().(*net.TCPAddr).Port, srv.Token())

			fmt.Fprintf(os.Stderr, "rscan UI started\n\n  %s\n\n", addr)
			fmt.Fprintf(os.Stderr, "Data directory: %s\n", dataDir)
			fmt.Fprintf(os.Stderr, "Memory limit: %s (change with --mem-limit)\n", formatSize(memLimitInEffect))
			fmt.Fprintf(os.Stderr, "Press Ctrl+C to stop.\n\n")

			if !noOpen {
				// 打不开浏览器不是致命问题, 地址已经印在上面了。
				go func() {
					time.Sleep(200 * time.Millisecond)
					_ = openBrowser(addr)
				}()
			}

			hs := &http.Server{
				Handler:           srv.Handler(),
				ReadHeaderTimeout: 10 * time.Second,
			}
			return hs.Serve(ln)
		},
	}
	cmd.Flags().IntVar(&port, "port", 7317, "port to listen on, 0 picks one automatically")
	cmd.Flags().BoolVar(&noOpen, "no-open", false, "do not open the browser automatically")
	cmd.Flags().StringVar(&dataDir, "data-dir", "", "directory for scan history and authorizations")
	return cmd
}

// defaultDataDir 返回放历史扫描和授权信息的目录。
func defaultDataDir() string {
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "rscan")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".rscan"
	}
	return filepath.Join(home, ".rscan")
}

// openBrowser 尽力打开系统默认浏览器。
func openBrowser(url string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		return exec.Command("open", url).Start()
	default:
		return exec.Command("xdg-open", url).Start()
	}
}
