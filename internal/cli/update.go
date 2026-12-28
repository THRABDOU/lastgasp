package cli

import (
	"fmt"

	"github.com/lanpus/lastgasp/internal/update"
	"github.com/lanpus/lastgasp/internal/version"
	"github.com/spf13/cobra"
)

func newUpdateCmd() *cobra.Command {
	var manifest, signature string
	var rollback bool
	cmd := &cobra.Command{Use: "update", Short: "Verify a signed offline update"}
	verify := &cobra.Command{
		Use: "verify ARTIFACT", Short: "Check the release signature, platform, version and checksum before installation",
		Args: argsExit(cobra.ExactArgs(1)),
		RunE: func(cmd *cobra.Command, args []string) error {
			m, err := update.Verify(manifest, signature, args[0], version.Version, rollback)
			if err != nil {
				return &exitError{code: ExitUsage, err: err}
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Verified %s (%s) SHA-256 %s\n", m.File, m.Version, m.SHA256)
			return err
		},
	}
	f := verify.Flags()
	f.StringVar(&manifest, "manifest", "update.json", "signed release manifest")
	f.StringVar(&signature, "signature", "update.json.sig", "detached Ed25519 signature")
	f.BoolVar(&rollback, "rollback", false, "verify an older release for an explicit rollback")
	cmd.AddCommand(verify)
	return cmd
}
