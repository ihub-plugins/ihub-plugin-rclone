# rclone plugin for ihub (Go)

A standalone, pure-Go external plugin for [ihub](https://github.com/inkandcoin/ihub) that mounts
rclone remotes (including `crypt` encrypted volumes) and watches their health on the wall.

独立的纯 Go 外部插件，不内嵌在 ihub 宿主二进制里：通过标准插件协议（`IHUB_LISTEN` UDS/TCP +
`X-IHub-Token`）与宿主通信，按需拉起、空闲自动回收。

## Highlights / 特性

- **Passwords never in `argv` or on disk**: plaintext passwords are turned into rclone's obscured
  form in-process (AES-256-CTR) and passed only via `RCLONE_CONFIG_<NAME>_PASSWORD` env vars.
  明文密码只在进程内用 rclone obscure（AES-256-CTR）转换后经环境变量传给 rclone，绝不进 `argv` 或落盘。
- **Preflight password verification**: runs `rclone lsf` before mounting so a wrong crypt password is
  rejected up front rather than mounting garbage names. 挂载前先预检密码，密码错不挂载。
- **Non-blocking probes**: mount-table checks run on request paths, while directory reads (`ls`/`df`)
  happen in isolated background probes — a wedged FUSE mount never blocks HTTP requests.
  探测在独立后台协程执行，僵死的 FUSE 挂载点不会拖死请求。
- **Shared files**: reads the same `rclone.conf` (`RCLONE_CONFIG` supported) and persists tracking
  state to `~/.ihub/rclone.state.json` (`IHUB_CONFIG_DIR` respected).

## Build, test, install / 构建、测试与安装

Requires Go 1.26+ (standard library only). Zero third-party Go dependencies.

```bash
make test       # unit tests with a stub rclone binary; safe against real mounts
make build      # produces standalone bundle in dist/rclone/
make install    # runs `ihub plugin install --force .../dist/rclone` into ~/.ihub/plugins/rclone
```

Endpoints exposed over the plugin protocol (`api_prefixes: ["/api/rclone"]`):

- `GET /api/rclone` — overview: binary, remotes, tracked & untracked mounts
- `POST /api/rclone/mount` — mount `{name, mountpoint, password, password2, read_only, allow_non_empty, extra}`
- `POST /api/rclone/umount` — unmount `{name}`
- `POST /api/rclone/probe` — read mount point once `{name}`
- `POST /api/rclone/open-config` / `POST /api/rclone/open-mountpoint` — open in OS Finder/editor

Wall tile: `rclone.mounts` (served via `GET /tile/cells`).
Panel: self-contained `panel/index.html` served from `panel/`.

## License

MIT (same as the original plugin).
