# Private holdout pack

This directory holds holdout scenarios for private evaluation. The
scenario JSON files here are **git-ignored and never published**: if every
case were public, a model could be tuned to pass exactly those cases.
Public reports state that a holdout exists without revealing its
contents. See [docs/holdout.md](../docs/holdout.md) for the rotation
policy and how to run it (`--include-holdout`).
