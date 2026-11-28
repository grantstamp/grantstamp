# Pinned log policies

A file here named `<origin>.policy` (with `/` and `:` written as `_`) pins a registry's log for every
user of this package: the key that signs its checkpoints, its witnesses and how many must cosign.
The format is c2sp.org/tlog-policy.

For the hosted registry, after it runs version 0.4:

    curl -s https://registry.grantstamp.io/v1/log/policy > src/grantstamp/logs/registry.grantstamp.io_log.policy

Check the `log` line against the key the registry operator published elsewhere (for example in the
release notes), then commit the file. Change it only in a release, and say why in the changelog.
