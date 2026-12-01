package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	platformnats "github.com/example/wafplatform/controlplane/internal/platform/nats"
)

func main() {
	region := flag.String("region", "", "edge region for an optional durable emergency consumer")
	edgeID := flag.String("edge-id", "", "edge UUID for an optional durable emergency consumer")
	flag.Parse()
	if err := run(*region, *edgeID); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(region, edgeID string) error {
	url := os.Getenv("NATS_ADMIN_URL")
	if url == "" {
		return errors.New("NATS_ADMIN_URL is required for one-time JetStream provisioning")
	}
	nc, err := platformnats.Connect(url)
	if err != nil {
		return fmt.Errorf("connect NATS provisioning account: %w", err)
	}
	defer nc.Close()
	if err = nc.ProvisionEmergencyStream(); err != nil {
		return fmt.Errorf("provision WAF_EMERGENCY stream: %w", err)
	}
	if (region == "") != (edgeID == "") {
		return errors.New("-region and -edge-id must be provided together")
	}
	if region != "" {
		if err = nc.ProvisionEmergencyConsumer(region, edgeID); err != nil {
			return fmt.Errorf("provision durable emergency consumer: %w", err)
		}
	}
	return nil
}
