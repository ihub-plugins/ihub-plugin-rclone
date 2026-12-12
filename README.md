<!-- This plugin lives in its own repository: inkandcoin/ihub-plugin-rclone -->
> **Its own repository.** Code, issues and releases live in `inkandcoin/ihub-plugin-rclone`; `registry.json` in `inkandcoin/ihub-plugins` only carries
> the marketplace entry.

# Rclone, a ihub plugin

Mount rclone remotes (including encrypted `crypt` remotes) as local directories, watch mount health on the wall, and probe or unmount from the panel, CLI, or MCP.

```bash
ihub plugin install rclone
ihub plugin install inkandcoin/ihub-plugin-rclone   # straight from the repository
ihub plugin install ~/Projects/ihub-plugin-rclone --id rclone   # from a local checkout
ihub rclone list
ihub rclone status
ihub rclone mount vault --read-only
ihub rclone probe vault
ihub rclone umount vault
```

## Security boundary

- Passwords passed on mount go into the `rclone` child process environment once and are never written to disk, logged, or echoed back.
- `faces.mcp` exposes only `rclone_status`, `rclone_probe`, and `rclone_umount` — mounting with a password is restricted to the panel and CLI.
