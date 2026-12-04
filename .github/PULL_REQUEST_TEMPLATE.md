## Summary

<!-- Describe what this pull request changes and why. -->

## Motivation & Context

<!-- Link related issue(s) or architectural decision(s). -->

## Verification

- [ ] `make bpf-check` passes (if `bpf/c/` was modified, committed `bpf2go` artifacts are updated)
- [ ] `make fmt-check` and `make lint` pass with 0 issues
- [ ] `make vuln` passes (`go mod verify` + `govulncheck ./...`)
- [ ] `make test-linux` passes with `-race`
- [ ] `make test-integration` passes (live Linux netns tests for firewall/capture changes)
- [ ] `CGO_ENABLED=0 GOOS=linux go build ./cmd/adarga` succeeds

## Safety Invariant Review

- [ ] Whitelist protection (`firewall.Guard` + kernel `adarga_allow_v4/v6`) preserved
- [ ] SSH lockout prevention preserved
- [ ] Mandatory kernel-enforced fail-open TTLs preserved
- [ ] Foreign firewall tables/chains (Docker, UFW, operator rules) remain untouched
- [ ] Memory remains bounded (LRU caps, no unbounded per-IP allocations)
