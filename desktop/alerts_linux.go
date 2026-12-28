package main

import (
	"context"
	"os/exec"
	"time"
)

func notify(message string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		// Avoid exposing device names, addresses or packet details on lock screens.
		_ = exec.CommandContext(ctx, "notify-send", "--app-name=LastGasp", "LastGasp", message).Run()
	}()
}
