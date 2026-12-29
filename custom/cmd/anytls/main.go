package main

import (
	"anytls/util"
	"fmt"
	"os"
)

func printUsage() {
	fmt.Fprintf(os.Stderr, `AnyTLS Go (unified single binary) - %s

Usage:
  anytls <command> [flags]

Commands:
  client    Run local SOCKS5/HTTP proxy client
  server    Run AnyTLS proxy server
  version   Print version information

Run 'anytls <command> -h' for command-specific flags.
`, util.ProgramVersionName)
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "client":
		runClient(os.Args[2:])
	case "server":
		runServer(os.Args[2:])
	case "version", "-v", "-V", "--version":
		fmt.Println(util.ProgramVersionName)
	case "-h", "--help", "help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}
