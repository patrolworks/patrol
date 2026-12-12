# Release notes

## 1.0.0

The first release of the family: `patrol` (the shell and the deploy), `omnipatrol`, `tracepatrol` and `contextpatrol`,
versioned together and installed from pins.

### What is supported

- **Linux x86_64 and arm64, with Docker.** The base installs, creates its first user, logs in, passes the doctor,
  rotates a module's credentials, removes it keeping its data, and leaves no container, volume, network or process of
  its own behind. `tracepatrol` and `contextpatrol` run the same case on both architectures.
- **macOS on Apple Silicon** for the same installation, with Apple's `container` as the engine. It is not gated by the
  release CI: a manual acceptance on a real machine is recorded in the GitHub release of this version.

### What is a preview, and what is experimental

- **`omnipatrol` is a preview, and no agent turn is proven by 1.0.** On Linux the module installs and is diagnosed and
  its sandbox does not run, for a cause that differs by architecture: on x86_64 the image is built from arm64-only
  binaries; on arm64 the runner lacks the OpenShell CLI that the image build needs. The matrix says exactly that —
  `partial` on x86_64, `blocked` on arm64 — and those cases end green as diagnostics, named in the run's summary.
  macOS with an OpenShell of its own is the path, and the manual acceptance recorded in the GitHub release of this
  version is where the machine's own result belongs.
- **`systemd --user` as the service manager is experimental.** The manager the release proves is the deploy's own
  foreground supervisor; the release job can demand systemd (`require_systemd`) and fails rather than let a fallback pass
  for the real thing.

### Known gaps

- A hosted install of `omnipatrol` on arm64 needs the OpenShell CLI of the pinned version on the runner; until then the
  case is `blocked` and says so.
- The matrix runs on the public repositories with no secret of the repository, and a module's caller pins the revision it
  was synced from.
