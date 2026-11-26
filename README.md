# Systemd Unit & Service Viewer for VS Code

Open Linux systemd `.service`, `.timer`, `.socket`, `.mount` and `.target` files in the editor without guessing how directives interact or which sandboxing flags are missing. Production service units accumulate `After=`, `Requires=`, `ExecStart=` and security options where running as `root` or skipping `NoNewPrivileges=yes` and `ProtectSystem=strict` is easy to overlook. This extension parses systemd unit files locally in plain JavaScript with no cloud calls and no `systemd-analyze` binary required.

![Systemd Unit & Service Viewer showing section directives, dependency graph, timer schedule preview and hardening scorecard](images/screenshot.png)

## What it opens

- Systemd unit files: `*.service`, `*.timer`, `*.socket`, `*.mount` and `*.target`.
- Any open unit or drop-in `.conf` file via the Command Palette or Explorer context menu (Open in Systemd Unit & Service Viewer).
- Nothing to install, no Linux host or `systemd-analyze` binary required, nothing uploaded.

## The free part

- Section and directive table: parses `[Unit]`, `[Service]`, `[Timer]`, `[Socket]`, `[Mount]` and `[Install]` sections with line numbers, multiline continuations, section filter and keyword search.
- Dependency graph: extracts `Requires`, `Wants`, `After`, `Before`, `BindsTo`, `PartOf`, `Conflicts`, `WantedBy`, `RequiredBy` and `Also` relationships into a structured dependency table.
- Timer `OnCalendar` schedule preview: decodes common systemd `OnCalendar` expressions (`daily`, `hourly`, `weekly`, `monthly`, `*-*-* HH:MM:SS`, `Mon..Fri *-*-* HH:MM:SS`, `*:0/15`) plus `OnBootSec` and `OnUnitActiveSec` and lists upcoming UTC runs.
- Security hardening scorecard: grades `.service` units from 0 to 100 across `User`, `NoNewPrivileges`, `ProtectSystem`, `PrivateTmp`, `ProtectHome`, `PrivateDevices`, `ProtectKernelTunables`, `RestrictSUIDSGID` and `MemoryDenyWriteExecute`, flagging `User=root` and missing sandboxing options.

## The Pro tools, with 1 free try

Pro adds the audit, comparison and export steps: generate a Markdown security hardening audit report across one unit file or a folder, compare two systemd unit files in Markdown by section, directive, dependencies and hardening score, or export Markdown service documentation and a CSV directive and dependency table locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Checking whether a service runs as root, tracing `After=` and `Requires=` ordering, or decoding a timer's `OnCalendar=` expression takes manual cross-referencing in raw INI text. A local viewer puts the directive table, dependency graph, timer schedule and hardening scorecard on one screen.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-systemd-viewer/](https://vscode.zovo.one/extensions/zovo-systemd-viewer/), browse all Zovo VS Code extensions at [vscode.zovo.one](https://vscode.zovo.one/), or explore [Zovo Pro](https://vscode.zovo.one/pro/).
