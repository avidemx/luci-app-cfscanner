# luci-app-cfscanner

Native LuCI interface and OpenWrt service integration for
[MortezaBashsiz/CFScanner](https://github.com/MortezaBashsiz/CFScanner).

- `cfscanner`: architecture-specific Go scanner engine with embedded Xray-core.
- `luci-app-cfscanner`: architecture-independent native LuCI interface, rpcd ACL,
  UCI settings and procd service.

The scanner supports VMess, Trojan and VLESS over WebSocket/TLS. Configure your
own endpoint and credential before starting a scan: VMess/VLESS use a UUID,
while Trojan uses its password. No demo credentials are bundled.

## Build matrix

The manual GitHub Actions workflow produces both package formats using matching
SDKs: OpenWrt 24.10.8 (`.ipk`) and OpenWrt 25.12.6 (`.apk`). Target architectures:
x86_64, aarch64_generic, aarch64_cortex-a53, arm_cortex-a7_neon-vfpv4 and
mipsel_24kc. Each target is supported only after both the Go cross-build and
OpenWrt SDK package build pass.

Builds are manual only. Open **Actions → Build OpenWrt packages → Run workflow**
when the source and UI are ready for a full architecture build.

## LuCI

Open **Services → CFScanner → Dashboard** to start/stop scans, view the process
state, sorted results and recent logs. Use **Clear Logs** beside the Recent Logs
heading to empty the current scan log. **CFScanner → Settings** contains separate
Connection, Scan Settings and Speed Tests tabs.

The Start/Stop control waits for the scanner process to reach the requested state
before reporting success. The process state is identified by the actual
`/usr/bin/cfscanner` executable, not by a generic process-name match. The subnet
setting accepts a file path, single IP or CIDR. The upstream subnet list is bundled
by default. Upload testing and fronting testing are disabled by default.

The app runs within LuCI; it does not create a separate web server. The procd
service stores runtime configuration under `/var/run/cfscanner`, results under
`/var/lib/cfscanner/results` and logs under `/var/log/cfscanner`.

## Manual UI and service testing without a package build

The following files can be copied to the router for a manual test:

- `luci-app-cfscanner/htdocs/luci-static/resources/view/cfscanner/index.js` →
  `/www/luci-static/resources/view/cfscanner/index.js`
- `luci-app-cfscanner/htdocs/luci-static/resources/view/cfscanner/settings.js` →
  `/www/luci-static/resources/view/cfscanner/settings.js`
- `luci-app-cfscanner/root/usr/share/luci/menu.d/luci-app-cfscanner.json` →
  `/usr/share/luci/menu.d/luci-app-cfscanner.json`
- `luci-app-cfscanner/root/usr/libexec/rpcd/cfscanner` →
  `/usr/libexec/rpcd/cfscanner`
- `luci-app-cfscanner/root/usr/bin/cfscanner-run` →
  `/usr/bin/cfscanner-run`
- `luci-app-cfscanner/root/usr/share/rpcd/acl.d/luci-app-cfscanner.json` →
  `/usr/share/rpcd/acl.d/luci-app-cfscanner.json`

Make the two RPC/launcher scripts executable, clear LuCI's menu cache, restart
rpcd and refresh the browser:

```sh
chmod 755 /usr/libexec/rpcd/cfscanner /usr/bin/cfscanner-run
rm -f /tmp/luci-indexcache*
/etc/init.d/rpcd restart
```

The init script and UCI changes can also be copied separately when testing
service configuration. Do not overwrite an existing `/etc/config/cfscanner`
during a UI-only update, or saved credentials and settings may be lost.

**Important:** the Trojan/VLESS outbound support and the corrected speed-test
timeouts are Go engine changes. They cannot take effect by copying the Go source
to an OpenWrt router; the `cfscanner` executable must be rebuilt before those
backend changes can be tested. The workflow is intentionally not triggered by
pushes, so UI-only edits will not start package builds.

See [UPSTREAM.md](UPSTREAM.md) for source attribution and licensing details.
