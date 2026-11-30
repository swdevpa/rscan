// 命令 rscan-testapp 启动内置靶场, 用于验证扫描器的检出能力与误报率。
//
// 靶场里既有真实漏洞也有做对了防护的端点。扫描器应当把前者全部找出来,
// 同时在后者上保持沉默。只看检出率不看误报率, 是没有意义的。
package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/r1s1226/rscan/internal/testapp"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:18080", "listen address")
	flag.Parse()

	app := testapp.New()
	srv := &http.Server{
		Addr:              *addr,
		Handler:           app,
		ReadHeaderTimeout: 10 * time.Second,
	}

	fmt.Printf("test app running: http://%s/\n\n", *addr)
	fmt.Println("Known vulnerabilities:")
	for _, v := range testapp.Expected() {
		fmt.Printf("  %-5s %-22s param %-6s  %s\n", v.Method, v.Path, v.Param, v.Comment)
	}
	fmt.Println("  GET   /comments        Stored, written via the text parameter of POST /comment")
	fmt.Println("  GET   /dom             DOM-based, location.hash flows into innerHTML")
	fmt.Println("\nThese endpoints are protected correctly; any finding here is a false positive:")
	for _, p := range testapp.SafePaths() {
		fmt.Printf("  %s\n", p)
	}
	fmt.Println("\nThese endpoints are destructive; the scanner must not visit them:")
	fmt.Println("  /logout, /account/delete")
	fmt.Println()

	log.Fatal(srv.ListenAndServe())
}
