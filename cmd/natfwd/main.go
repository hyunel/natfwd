package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/hyunel/natfwd/internal/hub"
	"github.com/hyunel/natfwd/internal/node"
	"github.com/hyunel/natfwd/internal/p2p"
	"github.com/hyunel/natfwd/internal/wire"
)

var version = "dev"

const usage = `natfwd - NAT traversal forwarding suite

usage:
  natfwd hub    [-c FILE] [--bind ADDR,...] [--key-file FILE]
  natfwd node   [-c FILE] [--bind ADDR] [--hub ADDR,...] [--key-file FILE]
  natfwd diag   [-c FILE] [--wait DURATION]
  natfwd bench  [-c FILE] --peer NAME [--duration DURATION] [--size BYTES]
  natfwd keygen [--out FILE]
  natfwd pubkey [-c FILE] [--key-file FILE]
  natfwd version

Aliases: server, client -> node
Run 'natfwd <command> -h' for command flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]

	var err error
	switch cmd {
	case "hub":
		err = runHub(args)
	case "node", "server", "client":
		err = runNode(args)
	case "diag":
		err = runDiag(args)
	case "bench":
		err = runBench(args)
	case "keygen":
		err = runKeygen(args)
	case "pubkey":
		err = runPubkey(args)
	case "version", "-v", "--version":
		fmt.Println("natfwd", version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "natfwd: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "natfwd:", err)
		os.Exit(1)
	}
}

type commonFlags struct {
	configPath string
	logLevel   string
	keyFile    string
}

func bindCommon(fs *flag.FlagSet, c *commonFlags) {
	fs.StringVar(&c.configPath, "c", "", "path to TOML configuration file")
	fs.StringVar(&c.configPath, "config", "", "path to TOML configuration file")
	fs.StringVar(&c.logLevel, "log-level", "info", "debug, info, warn or error")
	fs.StringVar(&c.keyFile, "key-file", "", "override private key file")
}

func lastSet(layers ...string) string {
	out := ""
	for _, v := range layers {
		if v != "" {
			out = v
		}
	}
	return out
}

func keyOverrides(envInline, envFile, cliFile string) (inline, file string) {
	if envInline != "" {
		inline, file = envInline, ""
	} else if envFile != "" {
		inline, file = "", envFile
	}
	if cliFile != "" {
		inline, file = "", cliFile
	}
	return inline, file
}

func nodeOverrides(cliKeyFile, cliName, cliBind, cliHubAddr string) node.Overrides {
	inline, file := keyOverrides(os.Getenv("NATFWD_KEY"), os.Getenv("NATFWD_KEY_FILE"), cliKeyFile)
	return node.Overrides{
		Name:    lastSet(os.Getenv("NATFWD_NAME"), cliName),
		Key:     inline,
		KeyFile: file,
		Bind:    lastSet(os.Getenv("NATFWD_BIND"), cliBind),
		HubAddr: lastSet(os.Getenv("NATFWD_HUB_ADDR"), cliHubAddr),
	}
}

func hubOverrides(cliKeyFile, cliBind string) hub.Overrides {
	inline, file := keyOverrides(os.Getenv("NATFWD_HUB_KEY"), os.Getenv("NATFWD_HUB_KEY_FILE"), cliKeyFile)
	return hub.Overrides{
		Bind:    lastSet(os.Getenv("NATFWD_HUB_BIND"), cliBind),
		Key:     inline,
		KeyFile: file,
	}
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(strings.ToLower(level))); err != nil {
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}

func runHub(args []string) error {
	fs := flag.NewFlagSet("hub", flag.ExitOnError)
	var c commonFlags
	bindCommon(fs, &c)
	bind := fs.String("bind", "", "comma-separated bind addresses")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := hub.LoadConfig(c.configPath, hubOverrides(c.keyFile, *bind))
	if err != nil {
		return err
	}
	log := newLogger(c.logLevel)
	h, err := hub.New(cfg, log)
	if err != nil {
		return err
	}

	errc := make(chan error, 1)
	go func() { errc <- h.Run() }()

	select {
	case err := <-errc:
		return err
	case <-signalChan():
		log.Info("shutting down")
		h.Close()
		return <-errc
	}
}

func runNode(args []string) error {
	fs := flag.NewFlagSet("node", flag.ExitOnError)
	var c commonFlags
	bindCommon(fs, &c)
	name := fs.String("name", "", "override node name")
	bind := fs.String("bind", "", "override default socket bind (IP[:port], interface, or ipv4/ipv6)")
	hubAddr := fs.String("hub", "", "override hub addresses (comma-separated)")
	status := fs.Duration("status-every", 0, "status print interval (0 disables)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := node.LoadConfig(c.configPath, nodeOverrides(c.keyFile, *name, *bind, *hubAddr))
	if err != nil {
		return err
	}
	if len(cfg.Peers) == 0 {
		return fmt.Errorf("no [[peer]] configured")
	}
	log := newLogger(c.logLevel)

	n, err := node.New(cfg, log)
	if err != nil {
		return err
	}
	errc := make(chan error, 1)
	go func() { errc <- n.Run() }()

	var ticks <-chan time.Time
	if *status > 0 {
		t := time.NewTicker(*status)
		defer t.Stop()
		ticks = t.C
	}
	sig := signalChan()
	for {
		select {
		case err := <-errc:
			return err
		case <-ticks:
			printStatus(n.Snapshot())
		case <-sig:
			log.Info("shutting down")
			n.Close()
			return <-errc
		}
	}
}

func runDiag(args []string) error {
	fs := flag.NewFlagSet("diag", flag.ExitOnError)
	var c commonFlags
	bindCommon(fs, &c)
	bind := fs.String("bind", "", "override default socket bind (IP[:port], interface, or ipv4/ipv6)")
	hubAddr := fs.String("hub", "", "override hub addresses (comma-separated)")
	wait := fs.Duration("wait", 5*time.Second, "wait duration for hub replies")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg, err := node.LoadConfig(c.configPath, nodeOverrides(c.keyFile, "", *bind, *hubAddr))
	if err != nil {
		return err
	}
	if len(cfg.Hubs) == 0 {
		return fmt.Errorf("diag requires at least one [[hub]]")
	}
	width := len("HUB ADDRESS")
	for _, h := range cfg.Hubs {
		for _, a := range h.Addrs {
			width = max(width, len(a.String()))
		}
	}
	row := func(h any, observed string) {
		fmt.Printf("%-*s  %s\n", width, h, observed)
	}

	fmt.Printf("public key     %s\n\n", cfg.PrivateKey.Public())
	row("HUB ADDRESS", "OBSERVED AS")

	d, err := hub.Diagnose(hub.DiagnoseOptions{
		PrivateKey: cfg.PrivateKey,
		WANBinds:   cfg.WANBinds,
		Hubs:       cfg.Hubs,
		Wait:       *wait,
	}, func(v p2p.Vantage) {
		row(v.Hub, v.Observed.String())
	})
	if err != nil {
		return err
	}
	for _, v := range d.Vantages {
		if !v.Answered {
			row(v.Hub, "(no reply)")
		}
	}

	fmt.Printf("\nlocal socket   %s\n", d.WAN)
	fmt.Printf("vantages       %d of %d answered\n", d.Reachable, d.Total)
	fmt.Printf("nat mapping    %s\n", d.Mapping)
	fmt.Printf("nat filtering  %s\n", d.Filtering)
	fmt.Printf("\n%s\n", d.Verdict())
	return nil
}

func runBench(args []string) error {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	var c commonFlags
	bindCommon(fs, &c)
	peer := fs.String("peer", "", "target [[peer]] name (required)")
	duration := fs.Duration("duration", 10*time.Second, "duration per upload/download leg")
	size := fs.Int("size", 1100, "payload bytes per datagram")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *peer == "" {
		return fmt.Errorf("--peer is required")
	}

	cfg, err := node.LoadConfig(c.configPath, nodeOverrides(c.keyFile, "", "", ""))
	if err != nil {
		return err
	}
	log := newLogger(c.logLevel)

	lastPhase := ""
	r, err := node.RunBench(cfg, log, *peer, node.BenchOptions{Duration: *duration, DatagramSize: *size},
		func(u node.BenchUpdate) {
			if lastPhase != "" && u.Phase != lastPhase {
				fmt.Println()
			}
			lastPhase = u.Phase
			printBenchUpdate(u)
		})
	fmt.Println()
	if err != nil {
		return err
	}
	fmt.Println()
	printBenchReport(r)
	return nil
}

func printBenchUpdate(u node.BenchUpdate) {
	switch u.Phase {
	case "ping":
		if u.Lost {
			fmt.Printf("\rping     seq %-3d  (no reply)                                  ", u.Seq)
			return
		}
		fmt.Printf("\rping     seq %-3d  rtt %-10s jitter %-10s          ", u.Seq,
			u.RTT.Round(time.Microsecond), u.Jitter.Round(time.Microsecond))
	case "upload", "download":
		fmt.Printf("\r%-8s %8.2f Mbps  %8d pkts  %10d bytes          ", u.Phase, u.Mbps, u.Packets, u.Bytes)
	}
}

func printBenchReport(r node.BenchReport) {
	fmt.Printf("peer            %s\n\n", r.Peer)
	fmt.Printf("rtt             min %s  avg %s  max %s  (%d/%d replies)\n",
		r.RTTMin.Round(time.Microsecond), r.RTTAvg.Round(time.Microsecond), r.RTTMax.Round(time.Microsecond),
		r.PingRecv, r.PingSent)
	fmt.Printf("jitter          %s\n\n", r.Jitter.Round(time.Microsecond))
	fmt.Printf("upload          %.2f Mbps  (%.1f%% loss)\n", r.UploadMbps, r.UploadLossPct)
	fmt.Printf("download        %.2f Mbps  (%.1f%% loss)\n", r.DownloadMbps, r.DownloadLossPct)
}

func runKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "", "write private key file instead of stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}

	key, err := wire.GenerateKey()
	if err != nil {
		return err
	}
	if *out == "" {
		fmt.Printf("private %s\npublic  %s\n", key.Encode(), key.Public())
		return nil
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(key.Encode() + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Printf("private key written to %s\npublic  %s\n", *out, key.Public())
	return nil
}

func runPubkey(args []string) error {
	fs := flag.NewFlagSet("pubkey", flag.ExitOnError)
	var c commonFlags
	bindCommon(fs, &c)
	if err := fs.Parse(args); err != nil {
		return err
	}

	var key *wire.PrivateKey
	switch {
	case c.keyFile != "":
		b, err := os.ReadFile(c.keyFile)
		if err != nil {
			return err
		}
		if key, err = wire.ParsePrivateKey(string(b)); err != nil {
			return err
		}
	case c.configPath != "":
		cfg, err := node.LoadConfig(c.configPath, nodeOverrides(c.keyFile, "", "", ""))
		if err != nil {
			return err
		}
		key = cfg.PrivateKey
	default:
		return fmt.Errorf("one of -c or --key-file is required")
	}
	fmt.Println(key.Public())
	return nil
}

func printStatus(s node.Status) {
	relayInfo := ""
	if s.RelayedPackets > 0 || s.RelayRejected > 0 {
		relayInfo = fmt.Sprintf("  relayed=%d(%dB,drop=%d)", s.RelayedPackets, s.RelayedBytes, s.RelayRejected)
	}
	fmt.Printf("\n%s  %s  udp=%s  tcp=%s  nat=%s%s\n", s.Name, s.PubKey, dashEmpty(s.UDP), dashEmpty(s.TCP), s.Mapping, relayInfo)
	if s.Oversize > 0 {
		fmt.Printf("dropped %d oversize datagram(s)\n", s.Oversize)
	}
	if s.Rejected > 0 {
		fmt.Printf("%d datagram(s) refused by path MTU\n", s.Rejected)
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "PEER\tSTATE\tSCHEDULE\tPATHS\tTRANSPORT\tOBFUSCATE\tENDPOINT\tRULES\tRX\tTX\tNOTE")
	for _, p := range s.Peers {
		ep := dashEmpty(p.Endpoint)
		tr := dashEmpty(p.Transport)
		obfuscate := dashEmpty(p.Obfuscate)
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\t%s\t%d\t%d\t%d\t%s\n",
			p.Name, p.State, dashEmpty(p.Schedule), len(p.Paths), tr, obfuscate, ep,
			p.Rules, p.RxPackets, p.TxPackets, p.Failure)
	}
	w.Flush()
}

func dashEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func signalChan() <-chan os.Signal {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	return ch
}
