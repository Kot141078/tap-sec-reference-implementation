# Katy M4 remote witness deployment

This directory is a deployment template for an explicitly owner-designated
second physical node. It must not be activated on the Liya physical host and it
must not be used for endpoint discovery.

Before activation:

1. verify that the node is owned and physically distinct;
2. render the single listen address and Katy client CIDR;
3. install an independent service key and mTLS certificate with mode `0400`;
4. pin both certificate SHA-256 fingerprints in the JSON configuration;
5. validate the configuration against
   `schemas/remote-witness-config.schema.json`;
6. run the server's chain-only startup verification;
7. run `systemd-analyze verify` on the rendered unit.

The store accepts typed hash-only records for Katy lineage
`urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782`. Raw memory, prompts,
documents, credentials, or private event bodies are outside the protocol.
Missing ownership evidence leaves M4-G05 and M4-G06 `BLOCKED`.
