package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/devlink123/fuse-box/internal/agent"
	"github.com/devlink123/fuse-box/internal/bashproxy"
	"github.com/devlink123/fuse-box/internal/fusefs"
	"github.com/devlink123/fuse-box/internal/pathmap"
	"github.com/devlink123/fuse-box/internal/protocol"
)

func main() {
	fileCount := flag.Int("files", 40, "Number of project files to generate for latency benchmark")
	flag.Parse()

	hostDir, err := os.MkdirTemp("", "fusebox-bench-host-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(hostDir)

	// Populate a realistic multi-directory code workspace.
	var relPaths []string
	for i := 0; i < *fileCount; i++ {
		sub := fmt.Sprintf("pkg/mod%d", i%5)
		dir := filepath.Join(hostDir, sub)
		_ = os.MkdirAll(dir, 0755)
		rel := fmt.Sprintf("/%s/file_%03d.go", sub, i)
		relPaths = append(relPaths, rel)
		content := fmt.Sprintf("package mod%d\n// TARGET_SYMBOL_%03d\nfunc Value%d() int { return %d }\n", i%5, i, i, i)
		if err := os.WriteFile(filepath.Join(hostDir, filepath.FromSlash(rel[1:])), []byte(content), 0644); err != nil {
			log.Fatal(err)
		}
	}

	var missingProbes []string
	for i := 0; i < 15; i++ {
		missingProbes = append(missingProbes, fmt.Sprintf("/pkg/mod%d/.eslintrc.json", i%5))
	}

	fmt.Printf("Fuse-Box Relay Latency Benchmark (%d files + %d missing config probes)\n", *fileCount, len(missingProbes))
	fmt.Printf("-----------------------------------------------------------------------------\n")

	for _, rtt := range []time.Duration{0, 100 * time.Millisecond, 200 * time.Millisecond} {
		runScenario(hostDir, relPaths, missingProbes, rtt)
	}
}

func runScenario(hostDir string, relPaths, missingProbes []string, rtt time.Duration) {
	stateDir, _ := os.MkdirTemp("", "fusebox-bench-guest-*")
	defer os.RemoveAll(stateDir)
	mountDir := filepath.Join(stateDir, "workspace")
	sockPath := filepath.Join(stateDir, "ctrl.sock")

	mapper, err := pathmap.NewMapper(pathmap.Config{
		WorkspacePrefix: mountDir,
		HostRoot:        hostDir,
		CaseSensitive:   true,
	})
	if err != nil {
		log.Fatal(err)
	}

	ag, err := agent.New(agent.Config{
		ListenAddr:   "127.0.0.1:0",
		AuthToken:    "bench-tok",
		Mapper:       mapper,
		SimulatedRTT: rtt,
	})
	if err != nil {
		log.Fatal(err)
	}
	addr, err := ag.Start()
	if err != nil {
		log.Fatal(err)
	}
	defer ag.Close()

	ctrl := fusefs.NewController(fusefs.ControllerConfig{
		ServerURL:      "ws://" + addr + protocol.TunnelPath,
		AuthToken:      "bench-tok",
		SessionID:      "bench",
		WorkspaceMount: mountDir,
		ControlSock:    sockPath,
	})
	if err := ctrl.Connect(context.Background()); err != nil {
		log.Fatal(err)
	}
	defer ctrl.Close()

	ctx := context.Background()

	// 1. Naive uncached per-file stat + missing probes (limit sample at high RTT so benchmark stays fast & clear).
	sampleN := len(relPaths)
	if rtt >= 100*time.Millisecond && sampleN > 12 {
		sampleN = 12
	}
	ctrl.Cache().InvalidateAll()
	t0 := time.Now()
	for _, p := range relPaths[:sampleN] {
		var attr protocol.FileAttr
		_ = ctrl.Client().Call(ctx, ctrl.SessionID(), "", protocol.MethodFSStat, protocol.StatRequest{Path: p}, &attr)
	}
	naiveSampleDur := time.Since(t0)
	// Extrapolate linear per-file cost to full fileCount + missingProbes for exact apples-to-apples comparison.
	totalOps := len(relPaths) + len(missingProbes)
	naiveFullEst := time.Duration(int64(naiveSampleDur) * int64(totalOps) / int64(sampleN))

	// 2. Batch stat + LayeredCache (warmed + negative cache second pass).
	ctrl.Cache().InvalidateAll()
	allProbes := append(append([]string(nil), relPaths...), missingProbes...)
	tBatch := time.Now()
	if _, err := ctrl.PrefetchBatchStat(ctx, allProbes); err != nil {
		log.Fatal(err)
	}
	// Second pass hits positive + negative cache in 0 RTT!
	for _, p := range allProbes {
		_, _ = ctrl.Stat(ctx, p)
	}
	batchAndCacheDur := time.Since(tBatch)

	// 3. Small-file single-RTT open_read vs 3-RTT stat+open+read+close.
	tOpenRead := time.Now()
	var orResp protocol.OpenReadResponse
	_ = ctrl.Client().Call(ctx, ctrl.SessionID(), "", protocol.MethodFSOpenRead, protocol.OpenReadRequest{
		Path:      relPaths[0],
		MaxBytes:  65536,
		AutoClose: true,
	}, &orResp)
	openReadDur := time.Since(tOpenRead)

	// 4. Push-down search across ALL files via proxy-bash (1 process-level execution on host).
	runner := &bashproxy.Runner{
		ControlSock:    sockPath,
		WorkspaceMount: mountDir,
		RealBash:       "/bin/bash",
	}
	var out, errBuf bytes.Buffer
	tPush := time.Now()
	rc := runner.RunEntrypoint("bash", []string{"-c", "grep -rn TARGET_SYMBOL_ ."}, mountDir, nil, nil, &out, &errBuf)
	pushDur := time.Since(tPush)
	if rc != 0 {
		log.Fatalf("push-down grep failed: %s", errBuf.String())
	}

	speedup := float64(naiveFullEst) / float64(maxDur(pushDur, time.Microsecond))
	fmt.Printf("RTT=%-6v | Naive per-file (%d ops): %8v | batch_stat+neg-cache (2x pass): %7v | open_read(1-file): %6v | Push-down grep(all files): %7v (%.1fx faster)\n",
		rtt, totalOps, naiveFullEst.Round(time.Millisecond), batchAndCacheDur.Round(time.Millisecond),
		openReadDur.Round(time.Millisecond), pushDur.Round(time.Millisecond), speedup)
}

func maxDur(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}
