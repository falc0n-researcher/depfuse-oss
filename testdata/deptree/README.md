Resolved dependency trees for the package-mode fixtures (`next@15.1.0`,
`express@4.17.1`, `jquery@3.2.1` and the monorepo fixture), keyed as
`internal/resolve/tree_cache.go` keys them.

Tests point `DEPFUSE_TREE_CACHE` at a temporary copy whose `savedAt` is set
to the start of the run, so they never read `~/.depfuse/deptree` and never
expire. In `DEPFUSE_CASSETTE=record` mode the copy is skipped, so the
registry requests that build these trees are recorded too.
