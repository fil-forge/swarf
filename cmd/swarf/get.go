package main

import (
	"fmt"
	"net/url"

	"github.com/fil-forge/swarf/pkg/client"
	"github.com/fil-forge/ucantone/did"
	"github.com/ipfs/go-cid"
	"github.com/spf13/cobra"
)

func newGetCommand() *cobra.Command {
	var serviceURL string
	command := &cobra.Command{
		Use:   "get <revoke-cid>",
		Short: "List the revocations of a delegation",
		Long: `List every revocation of a delegation, in the order they were recorded,
printing each as a DAG-JSON record on its own line. Prints nothing when the
delegation has not been revoked.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			revoke, err := cid.Decode(args[0])
			if err != nil {
				return fmt.Errorf("decoding revoke CID: %w", err)
			}
			endpoint, err := url.Parse(serviceURL)
			if err != nil {
				return fmt.Errorf("parsing service URL: %w", err)
			}
			if !endpoint.IsAbs() || endpoint.Host == "" {
				return fmt.Errorf("service URL must be absolute: %q", serviceURL)
			}
			// Reading revocations needs no service identity.
			service, err := client.New(did.Undef, *endpoint)
			if err != nil {
				return err
			}
			for revocation, err := range service.Revocations(cmd.Context(), revoke) {
				if err != nil {
					return err
				}
				if err := revocation.MarshalDagJSON(cmd.OutOrStdout()); err != nil {
					return fmt.Errorf("printing revocation: %w", err)
				}
				if _, err := fmt.Fprintln(cmd.OutOrStdout()); err != nil {
					return err
				}
			}
			return nil
		},
	}
	command.Flags().StringVar(&serviceURL, "service-url", defaultServiceURL, "Swarf service URL")
	return command
}
