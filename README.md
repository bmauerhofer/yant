# YANT - Yet Another Network Tool

Topology diagram for Cisco switches with additional views for **STP**, **VTP**, **PoE** and **interface errors**.
Discovery runs via **CDP/LLDP**; the diagram is shown in the browser and can be edited in draw.io style.
Export of the view on the screen to **draw.io**.

**Cisco devices only:** YANT polls Cisco **IOS, IOS-XE and NX-OS** (Catalyst, Nexus, C9800 WLC). Switches of other
vendors are drawn from the CDP/LLDP data of their Cisco neighbours, but not polled – the diagram ends there. If a seed is
no Cisco device, YANT stops after `show version`: with only this seed the scan is stopped ("choose a Cisco switch as
seed", the previous data is unchanged); with several seeds that one is skipped with a warning and the scan continues.
A neighbour of another vendor is skipped the same way (badge *Other vendor*, one line in the scan log).

**Only show commands** are executed; nothing is configured. One exception, only on request: *Find internet exit* runs
a `traceroute` (changes nothing either, but sends test packets to the internet, see *Internet exit*).

Runs on **Windows, macOS and Linux** – Python 3.9 or newer is required.

**Version:** shown under the name beside the logo (at every window width); a click on the logo always opens *About YANT*
with version, Python / Netmiko version, system and data folder (*Copy info* for bug reports).
`python -m switchtopo --version` prints it on the command line. The number is kept in `switchtopo/__init__.py`.

## Screenshots

All pictures show invented demo networks.

<table>
  <tr>
    <td align="center"><a href="docs/screenshots/plan.png"><img src="docs/screenshots/plan.png" width="400" alt="Plan with findings"></a><br>Plan with findings</td>
    <td align="center"><a href="docs/screenshots/datacenter.png"><img src="docs/screenshots/datacenter.png" width="400" alt="Blocks with a datacenter block"></a><br>Blocks with a datacenter block</td>
  </tr>
  <tr>
    <td align="center"><a href="docs/screenshots/tree-dark.png"><img src="docs/screenshots/tree-dark.png" width="400" alt="Tree in dark mode"></a><br>Tree in dark mode</td>
    <td align="center"><a href="docs/screenshots/stp.png"><img src="docs/screenshots/stp.png" width="400" alt="STP view"></a><br>STP view</td>
  </tr>
  <tr>
    <td align="center"><a href="docs/screenshots/errors.png"><img src="docs/screenshots/errors.png" width="400" alt="Interface errors"></a><br>Interface errors</td>
    <td align="center"><a href="docs/screenshots/poe.png"><img src="docs/screenshots/poe.png" width="400" alt="PoE overview"></a><br>PoE overview</td>
  </tr>
</table>


## Starting

| | Web UI | Demo (no switches) |
|---|---|---|
| **Windows** | double-click `start.bat` | double-click `start-demo.bat` |
| **macOS** | double-click `start.command` | double-click `start-demo.command` |
| **Linux** | `./start.sh` in a terminal | `./start-demo.sh` in a terminal |

The browser opens automatically (`http://127.0.0.1:8080`, another port if it is in use).

**All systems:** on first start the scripts create a dedicated Python virtual environment `.venv` in the project
folder and install netmiko and pyyaml into it (internet access needed, about 1 minute, once). The system Python is
left unchanged – important because current Linux distributions and Homebrew block `pip install` into the system Python,
and because it keeps the right Paramiko version (below 5, for older Cisco switches). Other commands also run through
the script, e.g. `./start.sh discover --quick` or `start.bat export drawio -o topology.drawio`. To start afresh (e.g.
after a Python update): delete the `.venv` folder.

- **Windows:** Python 3.9 or newer from [python.org](https://www.python.org/downloads/) (tick *Add python.exe to
  PATH*) or `winget install Python.Python.3.12`; the Microsoft Store Python works too. Without Python, `start.bat`
  says so and where to get it. In a Dropbox folder, `start.bat` marks `.venv` as *ignored*, so Dropbox does not sync
  its several thousand files.

- **macOS:** Python comes with the developer tools (`xcode-select --install`) or via `brew install python`.
  On the first double-click on `start.command`, macOS may report "unidentified developer": right-click →
  *Open* → *Open*. Alternatively run `xattr -dr com.apple.quarantine <project folder>` once in a terminal.
  If the file is not executable (unpacked with another tool): `chmod +x *.sh *.command`.
- **Linux:** Debian/Ubuntu additionally need `sudo apt install python3-venv`.
- **Behind a proxy:** before the first start `export HTTPS_PROXY=http://proxy.company.local:8080` (Windows, in a
  command prompt: `set HTTPS_PROXY=http://proxy.company.local:8080`, then `start.bat`).

## Quick start (demo, no switches)

Manually, without a start script:

```
pip install pyyaml
python -m switchtopo demo
```
The demo network has 2 core and 3 access switches, a StackWise Virtual distribution pair, a Nexus vPC pair (NX-OS)
with routed OSPF uplinks, a firewall without CDP, OSPF over SVIs and a GRE tunnel incl. a third-party router without
CDP/LLDP, VTPv3 with a primary server, APs and several VLAN groups with different STP topologies. Built in are, among others, a misconfiguration (VLAN 69
without a root priority), an endpoint port without PortFast with many topology changes, a VTP client with a too high
configuration revision, a loop, a self-loop, an open stack ring, HSRP problems and a vPC that is down after a failed
consistency check.

## Use in a real network

Start via the script for your operating system (see above) or manually:

```
pip install -r requirements.txt
python -m switchtopo serve
```

On first start the browser shows the **Scan network** dialog. Always open: scan mode, seed or IP list, username,
password and enable secret. The rest sits in three sections that show a one-line summary while closed – an open
section is tinted so its options are easy to tell apart: **Scope and limits** (hop limit, networks, scan speed),
**Data to collect** (routing tables, WLC) and **Jumphost**. If a setting is invalid, the dialog opens its section
and marks the field.

The settings:

- **Scan mode** – two cards at the top:
  - **Follow CDP/LLDP:** start at a seed device and discover the network neighbour by neighbour (fields: seed,
    max. hops, stay within these networks – see below).
  - **Scan IP addresses:** poll exactly the listed addresses, no crawling beyond them. Networks `198.51.100.0/24`,
    ranges `198.51.100.1-35` or `198.51.100.1-198.51.100.35`, single IPs and exclusions `!…`, separated by commas and
    mixed as needed (at most 4,096 addresses per scan). Below the field, chips show how each entry was understood
    and how many addresses it contains, plus the total. The scan first checks port 22 on all addresses in parallel
    (1 s timeout, `sweep_timeout` in `inventory.yaml`) and logs in only where SSH answers; addresses without SSH are
    just counted. Links between the found devices still come from CDP/LLDP. Neighbours outside the list are shown
    as *seen, not polled* with the badge `not in list`, unless **Also poll CDP/LLDP neighbours outside the list
    (1 hop)** is ticked. Several addresses of the same device (e.g. SVIs of a core) lead to one login only. Access
    points and wireless controllers in the range are recognised from `show version` and skipped. *Test connection*
    logs in to the first address of the list that answers on port 22. Saved as `scan_mode: ips`, `targets` and
    `target_neighbors` in `inventory.yaml`; a quick scan in this mode checks the list again.
- **Seed device** (CDP mode): hostname or IP, several separated by commas
- **Username / password**, optionally **enable secret**
- **WLC for the AP list** (optional, e.g. C9800, same credentials)
- **Stay within these networks** (CDP mode, optional): prevents the scan from continuing across WAN links. Entries separated by
  commas, mixed as needed:
  - network `198.51.100.0/24`
  - range `198.51.100.1-35` (last octet) or `198.51.100.1-198.51.100.35`
  - single IP `198.51.100.32`
  - exclusion with a leading `!`, e.g. `198.51.0.0/16, !198.51.99.0/24` (only exclusions = everything else)

  Example: `198.51.100.2-9, 198.51.100.32`. Invalid entries are rejected in the dialog.
- **Max. hops from the seed** (CDP mode, optional, empty = no limit): polls only switches at most N CDP/LLDP hops away from a seed
  (seed = hop 0, the shortest path counts – also in rings, where parallel polling may find a longer path first;
  a stack/SVL pair is one switch). Switches right beyond the limit are shown with the badge `Hop limit`, everything
  behind them is missing. **The diagram can then be incomplete or inaccurate** – redundant paths, loops, an STP root,
  VTP server or gateway beyond the limit are not visible (the ⓘ next to the field explains this). Saved as
  `max_depth` in `inventory.yaml`.
- **Read routing tables** (optional, off by default): reads the routing tables for the [Routing view](#routing-view)
  on devices that route (routing protocol or several L3 interfaces). **The scan takes longer**, mainly on cores
  with many routes. Devices with more than 5,000 routes keep only the summary (`routing_limit` in
  `inventory.yaml`). A quick scan without this option keeps the routing tables of the last scan (shown with its
  date). Saved as `read_routing` in `inventory.yaml`.
- **Jumphost** (optional, section *Jumphost*): host or host:port, username, password – empty = SSH key from the
  agent or `~/.ssh`; a specific key file only via `key_file` in `inventory.yaml` (kept when saving from the dialog) – see [Jumphost](#jumphost)
- **Test connection:** logs in to the first switch (via the jumphost, if set) and shows hostname, OS, model, version
  and the number of CDP neighbors
- **Remember settings:** saves scan mode, seed, IP list, networks, hop limit, scan speed, jumphost and usernames in `inventory.yaml`, passwords **never**

**Scan profiles:** at the top of the dialog all settings can be saved under a name (*Save as profile* / *Save as new*),
e.g. one per site. Choosing a profile fills the dialog; *changed* marks unsaved changes, *Save* keeps them. *Manage
profiles* renames and deletes. A profile holds scan mode, seed, IP list, networks, hop limit, excluded names, speed,
login protection, routing, WLC, the username and the jumphost with its username – **never a password**: password,
enable secret and jumphost password are typed for each scan and are cleared when you choose another profile. If the
profile starts somewhere else than the current map, the scan is set to *Full scan* and YANT asks whether to archive the
current map first, because the scan replaces it (archived only when the scan has succeeded; if it fails, the map stays). Profiles are in `inventory.yaml` under `scan_profiles`; *Delete all
data* with the network settings removes them.

There is no device type to choose: YANT picks the SSH driver **per device** from the platform that CDP/LLDP
reports (Nexus → `cisco_nxos`, everything else → `cisco_ios`, which also covers IOS-XE). Seeds without CDP information
start with `cisco_ios`; the command set (IOS/IOS-XE or NX-OS) is always chosen from `show version`. A fixed driver
for one device can be set in `inventory.yaml`:
```yaml
devices:
  - hostname: LEAF-7
    device_type: cisco_nxos
```

Later you reach the dialog via **Scan** at the top right.

For special cases (several credentials per subnet, tier patterns, names for firewalls, CML node definitions)
`inventory.yaml` can also be edited by hand; template: `inventory.example.yaml`.
The fields in the dialog override the saved values. Profiles with `subnets` are kept.
Saving via the dialog removes comments from `inventory.yaml`.

Without the web UI it also works from the command line: `python -m switchtopo discover` (uses `inventory.yaml` and
prompts for the password).

The web UI listens on `127.0.0.1` only. Other computers can only connect with `serve --host 0.0.0.0`;
the UI is then reachable on the network without authentication.
Requests whose Host header is a foreign name are refused (protection against DNS rebinding: a web page cannot
point its own name at 127.0.0.1 and use YANT). Open YANT via `127.0.0.1`, `localhost`, an IP address or the
computer's own name.

### Update notice

At start YANT asks GitHub once whether a newer release exists (`https://api.github.com/repos/bmauerhofer/yant/releases/latest`).
If so, a badge appears beside the version number and a bar above the plan with *What's new* (the release notes as
text) and *Download page*. *Later* hides the bar until YANT is opened again, ✕ for this version; the badge and the
About dialog keep showing it.

- **Notice only:** YANT downloads and installs nothing. Updating is done by hand (download, replace the program
  files – `data/` and `inventory.yaml` stay).
- **What leaves the PC:** one HTTPS request to api.github.com – no scan data, no inventory, no credentials. GitHub
  sees the IP address and the time. Switch it off in `inventory.yaml`: `update_check: false`.
- The About dialog shows the result in the line *Updates*: "up to date", "no release published yet" (the
  repository has no release – a normal state), "repository not reachable" (private or renamed) or "check failed"
  (no connection: offline, proxy, certificate). Only a newer version shows a notice in the plan. The proxy from
  the Windows settings / `HTTPS_PROXY` is used.
- A notice needs a *release* on GitHub (Releases -> Draft a new release, tag e.g. `v1.0.5`) – a commit alone is
  not offered. The tag must be higher than `__version__` in `switchtopo/__init__.py`.

### Discovery process

1. Poll the seed switch and read its neighbors from CDP and LLDP.
2. Poll neighbors with the capability *Switch* within the scope and the hop limit, in parallel.
3. Merge links from both sides and bundle port-channel members into one logical link.
   Native VLAN and duplex mismatches are reported.
4. Detect the firewall or gateway: default gateway / default route → ARP → MAC address table → port,
   vendor via the OUI. Firewalls that send LLDP (FortiGate, PAN-OS, ASA …) are detected directly.

Commands used: `show version`, `show cdp neighbors detail`, `show lldp neighbors detail`,
`show etherchannel summary`, `show spanning-tree summary`, `show spanning-tree detail`
(with MST: `show spanning-tree mst detail` and `show spanning-tree mst configuration`),
`show spanning-tree inconsistentports`, `show logging | include SPANTREE|MACFLAP|DUPLEX|STORM|LOOP|ERR_DISABLE`,
`show interfaces status err-disabled`, `show processes cpu | include CPU utilization`, `show clock`,
`show environment all` (older IOS: `show environment`), `show processes memory | include Processor Pool`,
`dir crashinfo:` (older IOS: `dir flash: | include crashinfo`),
optionally on the WLC `show ap summary`, `show vtp status`, `show vlan brief`,
`show power inline`, `show mac address-table`, `show switch`, `show switch stack-ports summary`,
`show stackwise-virtual` (+ `dual-active-detection`), `show interfaces`, `show interfaces status`, `show interfaces trunk`,
`show ip protocols`, `show ip ospf interface brief`, `show ip ospf neighbor`, `show ip eigrp interfaces`,
`show ip eigrp neighbors`, `show ip bgp summary`, `show isis neighbors`, `show ip interface brief`, `show ipv6 interface brief`,
`show ip interface | include line protocol|Internet address` (switches with several L3 interfaces: all prefixes incl. SVIs in one command; otherwise `show ip interface <if> | include Internet address`), `show standby brief`, `show vrrp brief`,
`show glbp brief`, `show ip default-gateway`, `show ip route 0.0.0.0`, `show ip arp <ip>`,
`show mac address-table address <mac>`; on devices that route `show vrf` and `show ip static route [vrf <name>]`
(older IOS without it: `show ip route static`). For every VRF with an interface (not the management VRF)
`show ip protocols vrf <name>`, and only for the protocols running there `show ip eigrp vrf <name> interfaces` /
`neighbors` and `show ip bgp vpnv4 vrf <name> summary` (OSPF of all VRFs is in `show ip ospf interface brief`).

With *Read routing tables* additionally on devices that route: `show ip route summary`, `show vrf`,
`show ip route [vrf <name>]` (and the summary per VRF), `show ip ospf database external | include …` (only with
OSPF); on NX-OS `show ip route summary vrf all`, `show ip route vrf all`,
`show ip ospf database external detail vrf all | include …`. Static routes on NX-OS (always):
`show ip route static vrf all` and `show ip static-route vrf all`. The management VRF of the management ports
(`Mgmt-vrf` on IOS-XE, `management` on NX-OS) is left out: no routing table, no static routes, no VRF choice.

**IPv6:** YANT evaluates IPv4 only (discovery, login, routing, HSRP/VRRP, endpoint search). It only detects whether a
polled device uses IPv6: the device card shows *active on n interfaces* with the addresses. Interfaces with nothing but a
link-local address (`FE80::`) do not count as active. Data from scans before this version show *not read yet*.

On Nexus switches YANT uses its own NX-OS command set, see [Cisco NX-OS (Nexus)](#cisco-nx-os-nexus).

The raw outputs of every switch are stored in `data/raw/<ip>/`. If something is detected incorrectly,
the outputs are there for review.

## Cisco NX-OS (Nexus)

Nexus switches are recognised from `show version` and polled with NX-OS commands. The results end up in the same
views as for IOS/IOS-XE (topology, STP, VTP, errors, L3/routing, first hop redundancy, loops):

| Data | NX-OS command |
|---|---|
| Version, model, serial number, uptime | `show version` |
| Neighbours | `show cdp neighbors detail`, `show lldp neighbors detail` (NX-OS format) |
| Enabled features (decides which further commands run) | `show feature` |
| IP addresses (all VRFs), prefixes | `show ip interface brief vrf all`, `show ip interface vrf all` |
| IPv6 in use | `show ipv6 interface brief vrf all` |
| Port-channels | `show port-channel summary` |
| Spanning tree (incl. vPC ports and peer-link) | `show spanning-tree summary`, `show spanning-tree detail` |
| vPC | `show vpc brief` |
| Interfaces, error counters, err-disabled | `show interface`, `show interface status`, `show interface counters errors` |
| Trunks (VLAN view) | `show interface trunk` |
| MAC address table | `show mac address-table dynamic` |
| HSRP (incl. version, timers, authentication), VRRP | `show hsrp`, `show vrrp` |
| Routing (all VRFs) | `show ip ospf interface brief vrf all`, `show ip ospf neighbors vrf all`, `show ip eigrp … vrf all`, `show ip bgp summary vrf all`, `show isis adjacency` |
| Default route, CPU, memory, clock, syslog | `show ip route 0.0.0.0/0`, `show system resources`, `show clock`, `show logging last 1000` |
| Hardware (power supplies, fans, temperature, cores) | `show environment`, `show cores` |

- **vPC:** badge per switch (`vPC 10 · P` = domain 10, primary), the peer-link is labelled in the diagram, and the
  sidebar has a vPC card. Checks: peer adjacency, **peer-keepalive** (risk of dual-active), global and type-2
  consistency, peer-link down, **vPCs that are down or failed the consistency check** (with the reason), both peers
  in the same role, peer not polled. The operational role counts ("primary, operational secondary").
- **vPC peer-switch and STP:** YANT reads `vPC peer-switch is enabled (operational)` from `show spanning-tree summary`
  (no extra command). Following the Cisco vPC guidelines, peer-switch needs the same STP priority on both peers, and
  the pair must be root for all VLANs / MST instances
  ([Cisco Nexus 9000 guide 10.6(x), Guidelines and Limitations for vPC](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/interfaces/cisco-nexus-9000-series-nx-os-interfaces-configuration-guide-release-106x/m_configuring_vpcs_9x.html#id_75907)):
  - **critical:** peer-switch + MST + different priority – a reload of one peer can cause STP reconvergence and a loop
    in all MST instances except MST0
  - **warning:** peer-switch + different priority with Rapid-PVST, or the pair is not root for all VLANs / instances
  - no finding: peer-switch with the same priority, or MST / Rapid-PVST with primary and secondary root without
    peer-switch

  In the plan (Topology and STP view) the vPC pair gets a red or orange frame with **vPC-Error** / **vPC-Warning** on the
  top right edge; the tooltip shows the values. The vPC card shows a table per peer (peer-switch, STP mode,
  priority, root for all instances), and in the findings list **Details** opens the values, the reason, a
  recommendation and the source.
- **Syslog:** NX-OS messages (`%STP-…`, `%L2FM-…MAC_MOVE`, `%ETHPORT-…ERROR_DISABLED`) are translated, so that BPDU
  guard, MAC flapping and err-disable count for the loop analysis as on IOS.
- **HSRP on vPC peers:** the note "Active ≠ STP root" is not shown, because both vPC peers forward for the virtual MAC.
- **Auto layout:** vPC peers are placed side by side.
- Nexus switches are always polled completely, also in a quick scan. No PoE query.

## Jumphost

If the switches are only reachable through a jump server, enter it in the scan dialog under **Jumphost** (or in
`inventory.yaml`):

```yaml
jumphost:
  host: jump.company.local      # or host:port
  username: ops
  key_file: ~/.ssh/id_ed25519   # optional; without key file and password the SSH agent / default keys are used
  # password_env: SWITCHTOPO_JUMP_PASSWORD
```

- **How it works:** YANT opens **one** SSH connection to the jumphost and runs a separate TCP channel through it
  for every switch (`direct-tcpip`, like `ssh -J`). The SSH session to the switch runs inside this channel and stays
  **end-to-end encrypted** – the jumphost only forwards bytes and sees neither the switch credentials nor the outputs.
  Host names (seeds, WLC) are resolved by the jumphost.
- **Requirement:** port forwarding must be allowed on the jumphost (`AllowTcpForwarding yes`, `PermitOpen` if used).
  Otherwise the devices are marked *Forwarding ✗*. PAM jump servers with session recording usually do not allow this.
- **Host key:** checked against the system `known_hosts` and YANT's `data/known_hosts`. An unknown key is shown
  with its SHA256 fingerprint (*Test connection* and *Start scan*: the jumphost is checked before the scan starts) and
  is only accepted after you confirmed it (*Trust this host key*, which then repeats the test or starts the scan);
  it is then stored in `data/known_hosts`. A **changed** key is always rejected (possible man-in-the-middle).
  On the command line the fingerprint is shown and you are asked to confirm.
- **Authentication:** password (kept in memory only, like the switch password) or SSH key / SSH agent.
- **Errors:** jumphost unreachable or login failed → the scan stops right away instead of trying every switch;
  devices that do not answer through the jumphost are marked *Timeout* or *SSH ✗* as usual.
- The port 22 pre-check runs through the jumphost as well (the channel is opened with the short pre-check timeout).

## Scan process and timing

- **Login test first:** before the scan starts, YANT logs in to the first reachable seed (in IP list mode: the
  first address that answers on port 22). Wrong username/password or a wrong enable secret stop the scan right
  there – no further switch is tried and the previous data stays. With kept sessions the session of the test is
  used for the polling, so it costs no extra login. An unreachable seed is skipped (at most 3 are tried).
- **Protection against account lockout:** if 3 logins in a row are rejected with wrong credentials (counted per
  user name; a successful login resets the count), the scan stops with an error and nothing is saved.
  `auth_fail_limit` in `inventory.yaml` (default 3, 0 = off). Once the user name has logged in successfully (the
  login test counts), the password is known to be right: a rejection then means "this device does not know the
  account" (switches of other teams, local accounts) and is shown as *Login failed – other credentials needed
  here?*. Only `auth_fail_limit_known` rejections in a row (default 15, 0 = off) stop the scan then.
  In the scan dialog under **Scope and limits ▸ Login protection**: *Strict · 3* (always 3 in a row – for networks
  where a SIEM watches failed logins), *Normal · 3 → 15* (default, as described above) or *Off* (no stop; red
  warning, the login test before the scan stays). Saved as `login_protection` with "Remember settings".
- **Do not log in to:** host name patterns in the scan dialog under **Scope and limits** (e.g.
  `*aruba*, lab-*, *ucs*`; `*` and `?` as wildcards, case-insensitive, with or without domain) – switches of other
  teams are drawn from CDP/LLDP, but YANT does not log in (badge *Excluded*). Saved as `skip_hosts` with "Remember
  settings". A fixed login IP (`devices:` in `inventory.yaml`) wins. **Cisco UCS fabric interconnects** (platform
  `UCS-FI-…`) are never logged in to (badge *UCS FI*): they have no switch CLI. A device whose login failed is never tried again in
  the same scan (no other IP, no gateway IP); it is shown as *Login failed*.
- **Work queue instead of levels:** every switch first returns `show version`, CDP, LLDP and `show ip interface brief`.
  Its neighbors start immediately while the remaining commands still run on it. A slow switch no longer holds up
  the rest. Parallel SSH sessions: in the scan dialog under **Scope and limits ▸ Scan speed** – *Gentle 4*, *Normal 8*
  (default), *Fast 16* or *Custom* (1–32) – or `workers` in `inventory.yaml`. Each switch still gets only one
  session; more sessions mean more switches at once. Above 16 the dialog warns: more load on the TACACS/RADIUS
  server, possible IPS alarms, and more failed logins before the lockout protection stops the scan if some switches
  use other credentials. A value above 32 is only possible in `inventory.yaml` and is then kept by the dialog.
- **SSH sessions stay open until the end of the scan:** the lookups after the crawl (default gateway via ARP and
  MAC address table, routing neighbors without CDP/LLDP) reuse the session of each switch instead of logging in
  again, and they run on all switches in parallel. One VTY line per switch stays in use during the scan; a session
  the switch closed in the meantime (exec-timeout) is opened again automatically. At most 200 sessions are open at
  once (`max_open_sessions`); `keep_sessions: false` in `inventory.yaml` restores the old behaviour.
- **Commands only where they return something** (when in doubt, the command is run):
  - Routing: first `show ip protocols` (running protocols, router ID, ASBR/ABR, redistribution with route-maps),
    details only for running protocols (OSPF, EIGRP, BGP, IS-IS). On NX-OS `show ip ospf vrf all` if OSPF is enabled.
  - HSRP/VRRP/GLBP only with more than one IP interface; `show standby` details only if HSRP is running.
    VRRP and GLBP are read on devices with HSRP too.
  - StackWise Virtual only on Catalyst 9400/9500/9600, DAD only with an active SVL.
  - Stack ports only with more than one stack member.
  - PoE not if all models definitely have no PoE (e.g. C9300-48T, C9500-16X, WS-C2960X-48TS-L).
- **Timing:** duration per login, command and device. The summary appears at the end of the scan
  ("Scan finished in … · slowest: …"), details in the sidebar under *Scan timing*.
- **Smaller outputs:** `show spanning-tree detail` and `show interfaces` are filtered with `| include` to the lines
  that YANT evaluates (about half). The MAC address table without uplinks and port-channels
  (`| exclude`) – only ports without a known neighbor are evaluated. If a switch rejects the filter,
  the command is run unfiltered.
- **Port 22 pre-check** (`probe_timeout`, default 3 s): unreachable devices cost only this time instead of
  the SSH timeout of 20 s.
- **SSH:** Netmiko with `fast_cli` – shorter wait times per command.
- **Quick scan** (selectable in the scan dialog, command line `discover --quick`): all switches of the
  last scan start immediately in parallel, each via the IP that worked last time. Reused instead of polled are
  the VLAN list (as long as VTP revision, VLAN count and last VTP change are unchanged), prefixes of
  the L3 interfaces (as long as the interface IPs are unchanged), running routing protocols and routing interfaces
  (neighbors are read again), HSRP version/timers (as long as the groups are unchanged) and PoE (only switches
  that had PoE). After a reload or device replacement (uptime/serial number) the switch is polled completely.
  New neighbors are discovered as usual.
- The result does not depend on which switch finishes first.
- Demo with simulated latency: set `SWITCHTOPO_DEMO_LATENCY=0.05` before starting.

### Progress display

After *Start scan* the dialog closes; the plan stays usable while the scan runs.

- **Bar:** a thin blue bar under the header shows the share of polled devices (moves without a percentage while
  the first devices are being found).
- **Card at the bottom left:** phase (*Polling devices*, *Rebuilding links and analyses*, *Analysis & saving* …),
  `finished / found` devices, elapsed time, what the busiest sessions are running right now and the last log lines.
  ▸ expands the full log. On success the card disappears after a few seconds and the plan is reloaded; on an
  error it stays red until it is closed.
- Opening or reloading the page during a scan shows the running scan again.
- **■ Stop** (in the card) cancels the scan or re-scan after a question. Nothing is saved: the plan, the history and
  `devices.json.gz` stay as they were (a cancelled re-scan leaves the devices with their previous data). Commands
  that are running are finished first, a login waits for its timeout – the card shows *Cancelling …* until then.
- **Skip** next to a running device stops polling only this device (e.g. a login that hangs). It appears in the plan
  as *not polled* with the badge *Skipped*; a re-scan of the device or the next scan polls it again. While the mouse
  is over the card the list does not reorder, so *Skip* hits the device you aim at.

### Re-scan of single devices

For a device that changed (new cabling, a reload, a fixed login) a full scan is not necessary:

- **Device card:** *Re-scan* ▸ **Device** or **With neighbours** (the device and its directly connected neighbours).
- **Right-click a device in the plan:** *Re-scan device*, *Re-scan with neighbours*, *Running config …*,
  *Show in inventory*, *Show details*.
- Possible for polled switches/routers and for switches with an IP that were not polled (login failed, outside the
  hop limit …). Not for APs, phones, firewalls and inferred devices.
- Only the selected devices are polled (same show commands as a scan). Links, STP, VLANs, routing and all other
  analyses are then rebuilt with the saved data of all other devices (`data/devices.json.gz`, written at the end of
  every scan – polled data only, no credentials, no configurations). Lookups on other switches (ARP/MAC for
  gateways and routing neighbours) are taken from the last scan as well, so no other switch is logged in to.
- New neighbours of a re-scanned device appear as *not polled*; the next full scan polls them.
- A device that cannot be polled keeps its previous data and is marked *re-scan failed*; a successful re-scan shows
  *re-scanned HH:MM* in the device card. The scan date in the status line stays the date of the last full scan.
- PoE and interface counter history get no new data point from a re-scan.
- Credentials as for *Refresh PoE*: from the last scan (memory), otherwise the tool asks for the password.
- Only one scan or re-scan runs at a time.

## Several IP addresses per device

CDP and LLDP often report several addresses, on routed links frequently the IP of the transit network. YANT
collects all reported addresses, merges neighbors **by hostname** and polls every device **exactly once**.

- **Order for the login:** fixed entry under `devices` (`hostname` + `ip`) > address from `mgmt_networks` >
  CDP management address > order as reported. Addresses outside `scope` are not tried.
- **Fallback:** if an IP does not answer (timeout or connection refused), the next one is tried. Not on wrong
  credentials – otherwise the account could be locked.
- **Display:** the sidebar shows the login IP, below it the other addresses and, if applicable, "tried first".
  The search finds a device by any of its IPs.
- **Choose the login IP yourself:** in the device card (polled switches and switches that were only seen) under
  **Login IP**: a list of all known addresses – including the default gateway, if it is presumably this switch –
  or any other IP. *Test login* logs in via this IP and checks the hostname; *Save* writes it as a fixed entry under
  `devices` in `inventory.yaml`, so the next scan (also a quick scan) and a re-scan of the device try it first,
  even outside the scope. A device with a fixed login IP is polled even if it is beyond the hop limit or – in the
  scan mode *IP addresses* – not in the IP list. *Automatic* removes the entry again.
- **Default gateway behind an unpolled neighbour:** a Layer 3 switch often reports only one address via CDP (e.g.
  Vlan1), which may be outside the scope, although it is also the default gateway of the other switches (e.g.
  Vlan100). If the gateway's MAC address is learned on the port towards such a neighbour, YANT
  1. logs in via the gateway IP (if it is in the scope) and polls the switch normally – only if the hostname
     matches the CDP/LLDP name;
  2. if that is not possible: shows the neighbour as *Default-GW* with the gateway IP instead of an extra gateway
     box. If the MAC belongs to another vendor (e.g. a firewall), the gateway box is drawn behind the neighbour.

## Device type

- **APs** are detected via CDP (platform/capabilities), LLDP (description "Cisco AP Software" – LLDP reports
  APs only as *Bridge*), the WLC (`show ap summary`, matched by name and IP) and, as a last resort, via
  `show version` if a login to an AP succeeds. APs are never polled as switches.
- **Routers** (ISR 8xx/9xx/1100/4000, Catalyst 8000 Edge, IR …) are detected by the model from `show version`.
- **Catalyst 9800 wireless controllers** (C9800-40/-80/-L/-CL, CW98xx) are polled like a switch: a CDP/LLDP
  neighbour with a C9800 platform is followed whatever its capabilities. Additionally `show chassis`,
  `show redundancy`, `show inventory` and `show ap summary` are read:
  - **Plan:** purple tile with a controller icon, model and number of APs; its uplinks as links to the switches.
  - **HA SSO pair:** double tile (like a stack) and a round symbol at the top right – green ⇄ = peer
    *STANDBY HOT*, amber/red ! = no stateful switchover possible right now (also a finding). The device card shows
    both chassis with role, priority, model, serial number and state.
  - **Inventory:** *Wireless controller · HA SSO ×2 · n APs*, the symbol next to the name and one row per chassis.
  - **AP list:** without a WLC in the scan dialog the AP list of the polled C9800 is used.
  - AireOS controllers (AIR-CT…) have a different CLI and are still skipped (enter them as WLC for the AP list).
- **In the plan** every device shows its type by shape and icon; the fill color stays free for the status
  (STP root, VTP mode, errors …). The shapes (the tooltip of the icon names the type):
  - Switch (L2): rectangle, icon ⇄
  - L3 switch: double frame, square with router arrows – a polled switch with a routing protocol, at least two
    SVIs with an IP address or a routed port (the management port does not count). Switches that were not
    polled stay L2: the CDP capability *Router* proves nothing, `ip routing` is on by default on IOS-XE.
  - Router: capsule, circle with arrows
  - Firewall / gateway: brick edges left and right, brick icon
  - Access point: ellipse, radio waves; unmanaged switch / hub: dashed
  The draw.io export uses the same shapes (capsule, *process* shape, double frame) and stores the kind as a
  property.
- **Default gateway:** if the gateway is a polled device (also via another SVI address), it gets the
  *Default-GW* marker instead of an additional gateway box.

## First hop redundancy (HSRP / VRRP / GLBP)

YANT reads `show standby brief`, `show standby | include - Group|Hello time|Authentication`, `show vrrp brief`
and `show glbp brief`. The entries of all switches are merged per VLAN and group.

- **Diagram:** layer *First hop redundancy* – badge per switch, e.g. "HSRP A7·S1" (Active in 7, Standby in 1 group),
  orange/red with ⚠ if there are issues.
- **Sidebar:** notes and a table VLAN · virtual IP · Active · Standby (with priority, P = preempt).
  Clicking a row zooms to the group. If a switch is selected, only its groups are shown.
- **STP view:** row *HSRP Active* per VLAN group; green if Active = STP root.
- **Search:** also finds virtual IPs.
- **Default gateway:** if a switch's default gateway points to a virtual IP, the devices of the group are marked
  as *Default-GW*.
- **Checks:** two Active (split brain), no Active, no Standby or only one device, virtual IP mismatch,
  HSRP version, timer or authentication mismatch, highest priority not Active (preempt not configured), equal
  priorities, **Active ≠ STP root** in the VLAN (detour via the inter-switch link), flapping (≥ 3 state changes in the
  time window `loops.window_hours`) and `BADAUTH` in the log.
- **Groups that were not polled** (e.g. the routers of a provider): a default gateway with a virtual MAC gets a badge
  with protocol and group number, which are part of the MAC, e.g. "VRRP 4". If 2 to 4 devices of its VLAN are on the
  same port, they are the *presumed members*: the badge says "VRRP 4 · 2×", the box looks stacked, and the device card
  lists IP, MAC and vendor. Which one is master/active stays unknown. **Correction** in the card rejects the members
  (`data/overrides.json`). The search finds them by IP.
- **CML export:** `standby`/`vrrp`/`glbp` lines are carried over to the SVIs.

## Web UI

- **Header bar:** the views as tabs, grouped: *Topology*, *Layer 2 ▾* (STP, VTP, VLANs, Redundancy, Uplinks),
  *Routing*, *Health ▾* (NTP-Sync, Hardware, PoE, Interface errors) and *Inventory*. A group opens a menu with its views; while
  one of them is shown, the group reads e.g. *Layer 2 › STP*. The number on a tab shows the notes of that view, on a
  group the sum of its views (red = critical). On the right: search, export and scan.
- **Search** (key `/`): finds devices by hostname, IP, platform or serial number and ports such as `gi1/0/48`.
  Arrow keys and Enter jump to the match and select it; hidden devices are shown.
- **Layers** (panel at the top left of the diagram), collapsible with the arrow. Four sections that open and close
  like the scan dialog – one at a time, the open one has a blue bar on the left, a closed one shows a summary of what
  is on:
  - **Devices:** access points, IP phones, devices without SSH login, inferred devices, endpoints.
  - **Grouping:** APs / phones per switch, access switches per uplink switch.
  - **Overlays:** L3/routing, first hop redundancy, loops, suspected loops.
  - **Display:** tier bands, interface names.
- **Zoom** at the bottom right: zoom in, zoom out, fit to screen, auto layout. The mouse wheel zooms as well.

- **Editing the diagram:** drag devices (10 px grid). Positions are saved automatically and are kept
  on a new scan. New devices are placed automatically and marked **NEW**.
  **Auto layout** arranges everything in tiers: firewall, core, distribution, access, endpoints
  (see *Tiers* below).
- **Topology:** hostname, IP, platform, interface names on the links, port-channels as a thick line.
  Clicking a device shows details and all links.
- **Layer 3 / routing** (toggle *L3/Routing*): routed links (port with an IP address, no VLAN interface)
  are purple and carry the routing protocol in the middle, e.g. `OSPF 1/A0`, `EIGRP 100`, `eBGP 65100`
  or `IS-IS L2`. Detected are OSPF, EIGRP, BGP (neighbor in the subnet of the port) and IS-IS.
  A red label with ⚠ shows a problem, e.g. an OSPF neighbor stuck in EXSTART (often an MTU mismatch) or INIT,
  a BGP session in Idle or Active, missing adjacencies, area or AS number mismatches or
  subnets that do not match. The sidebar lists all L3 links with IP addresses.
  In the STP view routed links are grey because no spanning tree runs on them.
  - **Routing via SVI:** an adjacency over VLAN interfaces (e.g. OSPF on a transit VLAN between the cores) is shown
    as a dashed purple line on top of the Layer 2 link, label with the VLAN (`OSPF 1/A0 · Vl900`). The link itself
    stays Layer 2 (STP view, CML export). Without a direct link between both devices (SVI behind other switches,
    tunnel) a separate dashed purple arc is drawn (`OSPF 1/A0 · Tu10`); click it for details.
  - **Routing neighbours without CDP/LLDP** (third-party router, firewall, CDP disabled): YANT looks for them
    via the neighbour address – routed port: box directly on that port; SVI: `show ip arp <address>` and
    `show mac address-table address <mac>` find the access port, the vendor comes from the OUI
    (e.g. `Juniper 10.255.0.9` on ACC-SW1 Gi1/0/47). If the MAC is learned on the port to an unpolled Cisco
    CDP/LLDP neighbour, that neighbour is the router itself (no extra box). Without an ARP entry or for tunnels
    the box has no physical link, only the dashed adjacency.
  - **Routing neighbors** in the device card: all OSPF/EIGRP/BGP/IS-IS neighbours with interface, neighbour,
    address and state – also those without a line in the diagram; for unpolled devices as seen by the polled side.
- **Stacks:** StackWise stacks and StackWise Virtual are detected (`show switch`, `show switch stack-ports summary`,
  member table from `show version`, `show stackwise-virtual` incl. dual-active detection).
  - **Access stacks** are always collapsed: stacked box with label `Stack 2` (orange `Stack 2 ⚠` if there are
    problems). The sidebar lists the members with number, role, priority, model, serial number and state, the state
    of the stack ring and the uplinks per member.
  - **StackWise Virtual** is always expanded: both members side by side (Active green, Standby purple), with the
    SVL and DAD link in between. Uplinks are attached to the correct member (Te**2**/0/1 → member 2).
  - Warnings: member not "Ready" (e.g. V-Mismatch), software version mismatch, no Standby (not for 2960/C1000 FlexStack: one Active, the rest Member by design), stack ring open,
    all uplinks on one member, no or faulty dual-active detection, SVL link down.
- **Links and port-channels:** hovering over a link shows both ends with status, speed and duplex; for
  port-channels all member interfaces, errors are highlighted. A click shows the details in the sidebar.
- **Interface Errors** (separate tab): interface errors from `show interfaces`, i.e. CRC, input errors, output and input drops,
  collisions and late collisions, runts/giants, output errors and resets.
  - **In the diagram:** links red (critical) or orange (warning) with a short note at the affected end, e.g.
    `CRC 18.6k ▲`; devices colored by their worst port.
  - **Growth counts, not the total:** the counters of a switch run since its last reload (often years). The
    counters of every scan are saved (`data/ifcounters_history.json`); increasing errors are marked with ▲.
  - **Ports that are down** only get a note with their old counters, never a warning.
  - **CRC:** always reported on a port that is up – warning; critical from 10 ppm (per million received packets)
    or from 10 new CRC errors since the last scan.
  - **Output drops** in % of the packets sent *since the last scan*, from at least 1000 new drops:
    link between devices (uplink) warning from 0.1 %, critical from 1 %; port to end devices warning from 2 %,
    critical from 10 % (1–3 % are normal there: microbursts, slow end devices, broadcast). Without a previous scan
    only an uplink with at least 1 % in total is reported, everything else is a note.
  - **Input errors without CRC:** warning from 100 ppm. **Runts/giants:** only when increasing. **Interface
    resets:** only on uplinks, from 5 new resets since the last scan (an end device port counts every PC start).
  - Sidebar: key figures, filter (CRC, drops, collisions, runts/giants, increasing, only links between devices) and
    the list with a hint at the cause. A click zooms to the link.
  - Thresholds in `inventory.yaml` under `errors` (see `inventory.example.yaml`).
- **Loops** (toggle *Loops* for confirmed loops, *Suspected loops* for potential loops, i.e. orange and yellow;
  the same choice exists for the draw.io export): affected devices get a colored frame with a title, the links in
  the loop are red and animated, and the device shows `LOOP`, `Loop protection` or `Suspected`. The sidebar lists the
  areas with all evidence; a click zooms to the area.
  - **Red – loop:** MAC flapping in the syslog (`%SW_MATM-4-MACFLAP_NOTIF`). If an inferred unmanaged switch is
    connected to two ports of the same switch, the second connection is drawn. In addition a **ring check per
    VLAN group**: if the links that are forwarding on both sides in a VLAN group form a ring, there is no blocked
    port. The cause is e.g. a BPDU filter (shown), `no spanning-tree vlan` or a device without STP.
  - **Self-loop** (cable between two ports of the same switch): CDP/LLDP reports the switch itself as a neighbor,
    STP role *backup* (the switch receives its own BPDUs), keepalive loopback (`LOOP_BACK_DETECTED`, err-disable
    *loopback*), own MAC learned on a port, or two ports err-disabled by BPDU guard within the same second.
    Shown in the diagram as a red arc at the side of the switch with both ports.
  - **Time reference:** log messages are aged using `show clock`. *Active* is what applies now (port err-disabled,
    in `show spanning-tree inconsistentports`, ring, self-loop) or is younger than `loops.active_minutes` (15 min).
    *Recent* (up to `loops.window_hours`, 24 h) appears only as a pale badge with its age, e.g. "⏱ 3 h ago".
    Older events are collapsed under *resolved* in the sidebar. Without a clock, loops count as active and
    loop protection as recent. Tip: `service timestamps log datetime msec localtime` on the switches.
  - **NEW / Acknowledge:** events that were not present in the previous scan are marked *NEW*. *Acknowledge* hides
    a recent finding until a new event occurs on the same port (saved in `data/loop_acks.json`).
  - **Wireless roaming, not a loop:** if MACs move between two ports with APs behind each of them (also
    indirectly, e.g. behind a router) and there is no second path between the two sides, this is client roaming with
    FlexConnect local switching. It is shown as a note, not as a loop. The list is collapsed (one line with the number of entries
    and the switches) – click to expand.
  - **Orange – loop protection triggered:** BPDU guard, loop guard, root guard, storm control, keepalive loopback and
    err-disabled ports with the reason bpduguard, loopback, storm-control, loopdetect or udld.
  - **Yellow – suspected:** many topology changes or CPU utilization of 80 % or more. With real loops these values are
    added to the area as additional evidence.
  - In the STP view only the loops of the selected VLAN group appear. The CML export carries over a detected
    BPDU filter so that the loop can be reproduced in the lab.
- **Seen but not polled:** switches that are visible via CDP/LLDP but could not be polled get a colored
  label with the reason. The sidebar lists them with the possible cause, the original message and where they were
  seen (switch + port):
  `Login ✗` (credentials rejected), `Enable ✗`, `SSH ✗` (port 22 refused – SSH disabled, transport input, VTY ACL),
  `Timeout` (no response – route, firewall, SVI down), `no IP` (CDP/LLDP reports no management IP),
  `Scope` (outside the allowed networks or excluded), `Hop limit` (further away than *Max. hops from seed*) and
  `not polled` (capability).
  If Netmiko only rejects the connection in general terms, a short TCP test on port 22 distinguishes between
  "refused" and "no response". For login failures you can enter **other credentials for this device only**
  in the device card. A rescan follows; these credentials are kept in memory only until YANT is stopped.
  Devices with only one neighbor are placed by the auto layout right next to that switch.
- **APs and devices without CDP/LLDP** (toggles *Access points* and *Inferred devices*):
  - **Access points** from CDP/LLDP, from the AP list of the WLC (optional, `show ap summary`; the AP MAC is looked
    up in the MAC address tables and thus mapped to the switch port) or from the PoE device name.
    If client MACs appear on the AP port, the AP counts as **FlexConnect with local switching**. These MACs are
    counted as wireless clients and do not trigger a switch suspicion.
  - **Hub (suspected):** port runs half duplex, with several MACs or collisions.
  - **Unmanaged switch:** at least 3 MACs on a port without a CDP/LLDP neighbor and without another explanation.
    MAC flapping in the syslog is added as evidence (possible loop).
  - **Gateway behind an unmanaged switch:** if a default gateway or routing neighbor is learned on a port together with
    at least 3 other MACs (2 of them real devices), the unmanaged switch is drawn in between. With fewer MACs the
    gateway stays directly on the port – the data gives no hint of a switch there.
  - **Gateway with a virtual MAC** (VRRP, HSRP, GLBP) that is in no MAC address table: if all other devices of its VLAN
    were learned on one port, the gateway is drawn there (dashed, with the evidence). If a second port, a port-channel
    or a switch that was not polled is possible, no link is drawn.
  - **Switch without CDP:** BPDUs are received on an endpoint port, or the designated bridge is unknown.
    If the designated bridge is a known switch, the link to it is drawn directly ("detected via STP").
  - **Not counted as a switch:** servers/VM hosts (MACs of VMware, Hyper-V, KVM …) and APs with mostly
    random client MACs (typical of smartphones and laptops).
  - Inferred devices and links are dashed. A click shows the **evidence**, and **Correction** lets you
    reclassify or ignore the device (`data/overrides.json`, kept across new scans).
  - Thresholds in `inventory.yaml` under `inference`.
- **STP:** VLANs with an identical STP topology (root, priorities, port roles) are combined into one button,
  e.g. `1,10-34`, `35-42`, `69`. The **root bridge** (green) and the **backup root** (purple) glow and carry a
  label "Root bridge" / "Backup root" (also in the draw.io export). Shown are also bridge priorities, the number of configured
  VLANs per switch (`show vlan brief` excluding 1002–1005) and how many of them have an STP instance, blocked links
  red dashed, topology changes (counter, time, source port) and the `%SPANTREE` syslog.
  - **Interface names and port roles are separate:** the interface name is always shown as a neutral label (as in
    the other views, toggle *Interface names*); next to it a colored chip shows the port role:
    **R** root port, **D** designated port, **A** alternate port (blocking), **B** backup port (blocking),
    **M** master port. Hovering over a chip shows the role in full.
  - **M – master port (MST):** the port is on the boundary to another MST region (different region name,
    revision or VLAN-to-instance mapping) and is the port of this region towards the CIST root. YANT reads
    `show spanning-tree mst configuration` and reports a **region mismatch** between neighbors with the differing
    values; often this is unintended (e.g. a forgotten revision number).
  - Warnings for: no root priority, root on an access switch, no backup root,
    many topology changes from an endpoint port without PortFast, mixed STP modes, MST region boundaries.
- **VTP:** every box shows the mode (Server/Client/Transparent), VTP domain, configuration revision and
  VTP version; interface names on the links as in the topology view; the sidebar has a table with the number of VLANs.
  VTP servers glow green with the label *VTP server* (as the root bridge in the STP view); the VTPv3 primary server
  (mode *Primary Server* or primary ID = own device ID) also carries an orange *★ Primary* label.
  Warnings for several domains or versions, a client/server with a higher revision than the server (orange) and
  a VLAN database that differs from the server; with VTPv3 also: no primary server (VLANs cannot be changed),
  several primary servers, a switch that knows a different primary ID (it neither accepts nor sends updates – not
  counted as an overwrite risk). In the CML export a primary server becomes `vtp mode server`; the lab notes
  remind you to run `vtp primary`.
- **NTP-Sync:** every polled device is coloured by the sync status of its clock and carries a round icon top right:
  green ✓ *synced*, orange ! *sync lost*, red ✕ *never synced*, gray ? *no data* (polled with an older version –
  scan again). The box shows the time source and the clock as the switch reported it, with its prefix. Source:
  `show clock detail` – no prefix = time authoritative, `.` = synchronisation lost, `*` = never set / synchronised
  (a header from `exec prompt timestamp` is ignored; very old IOS without `detail`: `show clock`). NX-OS has no
  prefix: there `show ntp peer-status` decides (peer with `*` = synced, peers but none selected = lost, no peers =
  never). The sidebar shows the counts and a note per device that is not synced; the notes also appear in the
  findings list. No offset between the clocks is calculated.
- **Hardware:** every polled device is coloured by its hardware state and carries four squares on its top edge:
  **P** power supplies, **F** fans, **T** temperature, **M** memory – green OK, orange warning, red failed /
  critical, gray *not reported* (the device has no such sensor or answers in a form YANT does not know; never an
  error). Findings: a failed power supply or fan (critical), a temperature above the yellow (warning) or red
  (critical) threshold – or the state the switch reports where it gives no threshold –, memory from 85 % (warning)
  or 95 % (critical) and crash files (warning when younger than 30 days by the device clock, otherwise a note).
  With a device selected the sidebar lists every power supply, fan and sensor. Sources: `show environment all`
  (older IOS: `show environment`), `show processes memory | include Processor Pool` (the IOS processor pool) and
  `dir crashinfo:` (older IOS: `dir flash: | include crashinfo`); NX-OS: `show environment`, the memory line of
  `show system resources` and `show cores`. The *Overview* page has a *Hardware* tile and a *Hardware health*
  table (problems only or all devices, sorted by a click on a heading; a row opens the device in this view).

## Plan display and sidebar

**Busy indicator:** while something is loaded or worked on (loading the map, archiving, opening or importing an
archive, exports, the report, running configs, routing queries …) a small dark bar under the header says what is being
done. It appears only when the action takes longer than a moment, also above open dialogs. Where progress can be
measured it shows a percentage and a filling bar: the download of the network map (then *Drawing the network map*),
of running configs and other answers, the upload when importing an archive, and the draw.io export. While only the
server is working (archiving, restoring, fetching configs from the switches) the bar runs without a number.

The plan always uses the display below and the sidebar the *Inspector* (the former *Classic* views were removed).

**Plan · Blocks · Tree** (top left in the Topology view) – three displays of the same network:
- **Plan** (default): the plan as arranged by hand or by *Auto-arrange*. All other views and *Compare* use it.
- **Blocks** (for large networks): every distribution switch (pair) – or core switch, where the access switches hang
  directly on the core – is one box with the switches below it as tiles. A tile names its uplinks (*2 uplinks*,
  *via ACC-SW2*) instead of drawing them; the line to the own uplink switch appears when the device is selected. Always drawn
  are lines between blocks with their speed, links between access switches (dashed), loops and links with a warning. A
  switch with uplinks into two blocks stands in the block with most links. Lines that only pass behind a block are pale.
  With *Group access switches* (Layers box) the access switches of a block become one chip.
  A block is hierarchical: the uplink switches on top, below them the switches connected to them, below each of these
  what hangs behind it (in a light frame). Datacenter access switches stand in the block of their datacenter core.
  Links to management ports do not count as uplinks; a device connected only that way is marked *mgmt via …*.
- **Datacenter block:** the Nexus switch (vPC pair) with the most other Cisco switches connected to it is the core and stands
  on top. Below it every vPC pair and every switch with devices behind it is a branch of its own; single switches, other
  devices (routers, servers, fabric interconnects …) and the management network stand in the panels *Switches on the core*,
  *Other devices* and *Management* beside them.
  - Uplinks are **bundled** into one right-angled line per branch, with number and speed (*4 × 10 G*); the more links, the
    thicker. A loop or a link with a warning colours the bundled line, a routed link too (with the layer *L3/Routing* on). Point at
    the line for the list of its links (faults first), click it or the device to see the single links.
  - A second datacenter core that is connected to the first one is a branch below it, unless it leads to the same switches
    (redundant cores). By hand: right-click ▸ *Tier* ▸ *DC core* keeps a switch on top, *DC acc.* puts it below the core.
- **Tree**: one row per tier with right-angled lines. The two interface names of a link stand above the lower device:
  the upper one belongs to the upper device.
- **vPC pairs** always stand side by side in a frame *vPC domain …*, like the members of a StackWise Virtual pair, and move
  together in Blocks and Tree. In the Plan the frame appears where the two switches stand next to each other.
- A selected device stays selected when the display changes; in Blocks and Tree its whole way up to the core is highlighted.
- **Moving by hand:** in *Blocks* whole blocks (drag the frame or the uplink switch) and devices outside of blocks move
  freely; a tile can be re-ordered among the devices below the same switch. **Drop a device on another block** and it
  becomes part of that block, with everything that hangs only behind it; drag an uplink switch there and its whole
  block joins. Dragged out again, it returns to its automatic place. In *Tree* devices move sideways; the row stays, it stands for the tier (change it with
  right-click ▸ *Tier*).
- Each display keeps its own arrangement (`data/layout.json`), also after a scan; the plan is never changed by the
  others. New switches appear at the end of their block; a switch connected to another uplink switch changes its block by itself. The
  arrange button (bottom right) sets only the display on the screen back to automatic.

**Dark mode:** the moon / sun button in the header switches between light and dark; the choice is kept in this browser.
Print, the report as PDF and the draw.io export always use the light colours.

**Plan:**
- **Tier bands** (Layers box ▸ Display, off by default; Topology, STP, VTP, NTP-Sync, Interface errors, VLANs, Uplinks): fixed lanes *Firewall / WAN*, *Datacenter core*, *Datacenter access*,
  *Core*, *Distribution*, *Access*, *Not polled*, *Other devices* (*Core / Distribution* in a two-tier
  network). A band covers the row of its tier, including tall boxes such as a StackWise Virtual pair, and grows
  when a device is moved further up or down within its band. Where devices of two rows overlap in height, the
  bands meet in between; the usual row of each band always stays inside it.
  - **Drag into another band:** a polled switch snaps into the row of that band and takes over its tier (saved in
    `inventory.yaml`, as with right-click ▸ *Tier*). Within its own band a device moves freely; other devices
    (not polled, APs …) cannot change their band and jump back.
  - **Hold Alt while dragging:** place a device anywhere without changing its tier; the bands keep their rows.
  - **Tier bands off** (Layers box): no bands, every device can be placed freely as before.
  - **Auto-arrange** builds one block per distribution switch (pair): the distribution switches on top, their
    access switches below them, wrapped into rows of up to 6 (`layout_wrap` in `inventory.yaml`; every second
    row is offset by half a step so that the uplinks run between the switches). Distribution switches that share
    their access switches (a redundant pair) form one block. The blocks stand side by side in the order with the
    shortest links between them; the core and the rows above are centred over the blocks they connect to.
    An access switch with uplinks into two blocks joins the block with most links (equal: the first by name); a
    switch in a chain behind it stays next to it. Where nothing hangs below the distribution switches (access
    directly on the core), the core switches head the block. Switches that were seen but not polled get their
    own row *Not polled* below the access switches. Saved positions stay: click *Auto-arrange* to see a plan in
    the new arrangement.
- **Access points, IP phones, Servers / storage, Other devices** (Layers box ▸ Devices, all off by default): show or
  hide the APs, the IP phones, servers and storage systems, and the remaining devices of unknown type seen via CDP/LLDP.
- **End devices left out:** PCs, notebooks, printers, cameras, media devices … that report themselves via LLDP/CDP are
  not part of the plan, the search, the analysis, the report or the exports at all (a note under *Devices* says how
  many; its tooltip lists names). The decision uses what the device reports about itself, never its name:
  - *end device*: LLDP/CDP capability only *Station* / *Other* or none, and at most 3 MACs on each of its switch ports
    (PC, docking station, a few VMs); without the explicit capability *Station* at most 2 switch ports
  - *server / storage* (kept, layer *Servers / storage*): platform or description of a server, storage system or
    server network card (NetApp AFF/FAS, ProLiant, PowerEdge, UCS C, ESXi, Broadcom/Intel/Mellanox server NICs …) or
    the CDP capability *Host* only. Cisco UCS fabric interconnects report themselves as switches, but are shown and
    hidden with this layer too
  - anything else stays (*Other devices*), e.g. a device without capabilities seen on 35 ports
  - **several end devices on one switch port**: a switch or hub must be in between – shown as *Unmanaged switch*
    with the names as evidence. Before, the first PC on such a port hid the small switch.
  - kept anyway: devices listed under `devices:` in `inventory.yaml` (hostname or IP) and devices with a manual type.
    `endpoints: {filter: false}` keeps all of them, `max_macs` changes the limit of 3. The scan data itself is not
    changed – the filter applies when the map is prepared, also to scans made before.
- **Links to management ports** (Layers box ▸ Display, off by default): links to `mgmt0`, `Management1`, `GigabitEthernet0`
  and `0/0` of switches, `e0M` (NetApp) … are hidden in all views; the devices stay. A link selected in the findings and
  one that is part of a loop are shown anyway.
- **Highlight devices with findings** (Layers box ▸ Display, off by default): the devices with critical findings or
  warnings stand out, all others are pale – as when a device is clicked. A selected device takes precedence.
- **Group APs / phones** (Layers box, on by default): APs and phones connected to one switch are shown as one chip
  under the switch (`▸ 7 APs · 3 phones`); a click shows or hides them.
- **Group access switches** (Layers box ▸ Grouping, off by default): the access switches below the same uplink
  switch are shown as one chip under it (`▸ 12 access switches`) – clearer in large networks. A click shows or hides
  them. Uplink switch = the neighbour one tier up (distribution, in a two-tier network the core); with two uplink
  switches the first by name. Access switches chained behind a grouped one go with it; APs and other devices hanging
  only below a grouped switch are hidden with it. Only where at least two access switches hang below the same switch.
  A dot on the chip shows the worst finding of the hidden switches; selecting one (search, findings list) opens its
  group.
- **Devices without SSH login** (Layers box, on by default): on = shown, off = hidden.
  These are the devices on which the login failed (credentials or enable rejected, SSH refused, no answer, host key,
  jumphost) – the number is shown next to the switch. Devices that were not tried (hop limit, not in the IP list, out of scope) stay.
- **Lines by speed:** 1 G thin, 10 G medium, 40/100 G thick (from `show interfaces status`), port-channels as
  a double line. Status colors (loop, blocked, warning, Layer 3) stay as they are.
- **Detail levels when zooming:** zoomed out only the device names (larger) and a **counter** per device
  (red = critical, orange = warning, gray = note; the tooltip lists the findings); medium zoom adds the badges
  (HSRP, vPC, stack …); zoomed in also the interface names.
- **Calmer colors:** red and orange only for problems. Login/SSH/timeout badges are gray, HSRP/vPC/stack/
  Default-GW badges gray as long as they are fine, Layer 3 labels lighter.
- **Focus:** clicking a device highlights it, its neighbours and their links (with interface names);
  everything else fades. Clicking the background ends the focus.
- **Layer 3 lines** are off at the start (toggle *L3/Routing*), the Layers box starts collapsed.
- **"?"** at the bottom left of a switch: its tier is a guess – the tooltip names the reasons.

**Collapse and pin the sidebar** (all views): the arrow at the top right of the sidebar collapses it to a narrow
rail with the number of critical findings and warnings and the selected device – a click opens it again (a click on
a counter shows those findings). **Pin**: pinned, the sidebar stays as it is; not pinned, it opens when a device is
selected and closes on a click into the empty plan. Both are kept in the browser.

**Sidebar – Inspector** for the Topology view:
- **Without a selection:** tiles *Critical*, *Warnings*, *Notes*, *Switches polled* (click filters the list) and
  all **findings** of the network in one list (loops, HSRP, vPC, stacks, trunks, uplinks, routing, static routes,
  VTP, interface errors, crashes, devices that could not be polled). Clicking a finding selects the device and
  zooms to it. Loops, protection features, *root bridge on an access switch*, *FHRP Active ≠ STP root*, interface
  errors, *LLDP not running* and the vPC peer-switch check have a **Details** button: what was found, why it
  matters, the recommendation and – where there is one – the Cisco document (also in the device's findings). Below, further sections collapsed (loops, not polled, vPC, stacks, Layer 3,
  first hop redundancy, detected without CDP, scan and overview).
- **With a selection:** the device at the top – name, IP, model, software, buttons *Re-scan*, *+ neighbours*,
  *Inventory* and the tier – and the tabs **Overview** (uptime, ports, PoE, tier, findings of this device,
  details, login IP), **Ports** (connected/not connected/disabled/err-disabled, interface errors, neighbours
  with speed – click to jump), **L3** (IP interfaces, HSRP/VRRP, routing neighbours) and **Config** (re-scan,
  running configuration).

## Internet exit
The Topology view shows a **cloud** at the last device towards the internet. Point at it to see how the position was
found; the text in the cloud says it in short:

| Cloud | Line | Found by |
|---|---|---|
| `presumed` | dashed | **Default route** only: followed from router to router (routing tables if they were read, otherwise the default gateway of the devices). It shows where the traffic leaves the scanned network – not whether the internet or, for example, the headquarters is behind it. |
| `confirmed` | solid | **Traceroute**: a public address answered behind this device. *Traceroute + default route*: the device itself did not answer (usual for firewalls), or both lead to it. |
| `set by you` | solid | Set by hand; always wins. |

**Find internet exit** (top of the sidebar; a cloud symbol when the sidebar is collapsed) runs a traceroute on a polled
device – by default the one where the default route leaves the network – and shows it live. The target is `8.8.8.8`;
only public IPv4 addresses are accepted (checked in the dialog and on the server). YANT logs in again with the
credentials of the last scan (also over the jumphost) and asks for the password only if it was restarted since.
- IOS / IOS-XE: `traceroute 8.8.8.8 numeric timeout 1 probe 1 ttl 1 15`; if the device rejects the options, and on NX-OS,
  the plain `traceroute 8.8.8.8` (slower: 3 probes per hop). It stops at the first public address that answers.
- No public address answers (firewall blocks traceroute, internet only over a proxy): nothing is confirmed, the exit
  stays presumed, one confirmed earlier stays confirmed. The user needs the right to run `traceroute` (TACACS command authorization).
- While it runs, no scan, archive or restore can start. *Stop* or closing the dialog ends it; then nothing is saved.
- Two default routes to firewalls that do not answer: both stay presumed – the traceroute does not tell which one it was.
- Public addresses used inside the own network do not count as internet, if YANT knows them: interfaces of polled
  devices, networks from OSPF / EIGRP / IS-IS / RIP (with *Routing tables*) and the scope of the scan.
- If the default route changes after the traceroute (e.g. a new firewall), the exit is only presumed again.
- With several exits the traceroute only confirms the one its start device uses at that moment.
- **VRFs** (e.g. guests with their own internet line): every VRF with a default route of its own is looked at
  separately (with *Read routing tables*; not the management VRF). Its cloud says *VRF GUEST* below it. *Find internet
  exit* then has a *Routing table* choice: `traceroute vrf GUEST 8.8.8.8 …` on IOS / IOS-XE, `traceroute 8.8.8.8 vrf GUEST`
  on NX-OS, only on devices with an interface in that VRF. A traceroute in a VRF does not replace the one of the global
  table. The default route is followed within the same VRF: a VRF that hands its traffic to another table (route
  leaking) ends at the device where it leaves the VRF.

Afterwards the button is called *Internet exit* and zooms to the cloud. Click or right-click the cloud: check again, show the
traceroute, confirm, move to another device, remove; *Back to automatic* forgets all changes by hand. The right-click
menu of a device has *Set as internet exit*. The cloud can be dragged. Everything is saved in `data/internet.json` and
archived with the map; a traceroute older than the last scan is marked as such.

If the cloud belongs to a device that is hidden at the moment (switched off under *Layers*, or grouped), this device and
the hidden ones on the way to it are shown as long as the cloud is there; removing the cloud hides them again. The way is
the one of the traceroute, or else the shortest one from the device where the default route leaves the network. A cloud
that is only presumed shows hidden devices once *Find internet exit* has been used.

**Internet firewall:** the last device towards the internet is often the router of the provider. The firewall on the way
to it gets an orange frame with the title *Internet firewall*, as long as there is a cloud in the plan:
- solid – the firewall answered the traceroute, or it is itself a confirmed exit, or you set it
- dashed, *Internet firewall?* – only the default route leads to it (it did not answer, or no traceroute was run yet)
- no frame – no firewall was seen on the way. YANT does not guess; set it yourself: right-click the device → *Set as
  internet firewall*, or the menu of the cloud → *Set internet firewall …* (also for devices YANT did not recognise as a
  firewall). Your choice replaces the automatic one; with *Set as internet firewall* on a second device both are marked.

The draw.io export contains the cloud (Topology view) as a cloud shape, with its line docked to the device, and the
frame of the internet firewall.

## Saving and transfer

- All files in the data folder (`topology.json`, `layout.json`, histories) and `inventory.yaml` are written via a
  temporary file and renamed: a crash or a page reload while saving never leaves half a file; saves from several
  browser tabs at once are done one after the other.
- **inventory.yaml edited by hand stays as it is:** saving from the web UI (*Remember settings*, login IP, tier)
  changes only the affected top-level keys (`seeds`, `devices` …) – comments, order and formatting of the rest are
  kept. Only unusual YAML (e.g. a key twice) is written as a whole.
- Answers of the web server are gzip-compressed (the topology of a large network shrinks by about 90 %).

### Archive and start over

**Archive** in the header opens a dialog to start a new network map (another site, another customer):

- Enter a name (default: date and number of switches) and click *Archive and start over*. All data of the current
  map – topology, device details, raw outputs, PoE / counter / loop history, plan positions, manual device types – is
  moved to `data/archive/<date-time>-<name>/` together with an `archive.json` (name, time of archiving, scan date,
  number of switches). Nothing is deleted. The plan starts empty.
- Not archived: `inventory.yaml` (seeds, credentials, settings, fixed login IPs, manual tiers), trusted jumphost host
  keys (`known_hosts`) and the OUI lists.
- The list under *Saved archives* always shows all archives with their name and the time they were archived.
  *Restore* opens a copy as the current map – the archive stays in the list and is marked *open now*.
- If there is a current map, it is saved first: a map opened from an archive goes back into that archive (no new
  entry), any other map becomes a new archive *Before restoring …* – switching back and forth loses nothing.
- *Archive and start over* on a map opened from an archive suggests that archive's name: keep it to save the changes
  back, enter another name for a new archive. The empty plan also offers *Restore an archive*.
- The trash icon next to an archive deletes it for good (after a confirmation in the row). Deleting the archive the
  current map was opened from keeps the map; it is simply no longer linked to an archive.
- **Export / import:** *Export* next to an archive downloads it as one file `YANT <name>.yant` (a ZIP with
  `archive.json` and the archived data) – for another PC, a colleague or as a backup. *Import archive…* above the
  list adds such a file as a new archive (the current map is not touched; *Restore* opens it). A name that already
  exists gets *(2)*, *(3)* …; the list shows when it was imported. The file is checked before anything is unpacked
  (no paths outside the archive folder, at most 2 GB upload / 4 GB unpacked). An exported archive contains the
  switch outputs and configurations, never passwords – still handle it as confidential.
- *Danger zone → Delete scan data…* deletes the current map without archiving it, for a completely fresh start.
  Archives, `inventory.yaml`, trusted host keys and the OUI lists stay.
- Not possible while a scan is running. Archive and restore are refused when the request does not come from the
  YANT page itself (no JSON body, or an Origin of another site) – another web page cannot move your data.

### Compare with an archive (before / after)

*Archive* → **Compare** next to an archive compares it with the current network map – e.g. before and after a
rebuild. A yellow bar above the plan switches between:
- **Before** – the archived plan (devices that are still there keep their current place); devices that were removed
  later have a red ring, changed ones an amber ring
- **Changes** – the current plan with the differences marked: new devices and links green, changed devices amber,
  removed devices as red dashed ghosts at their old place, removed links as red dashed lines
- **After** – the current plan without marks

Every view shows its own changes: Topology devices, links, software, IP, model, tier and stack members; STP the root
bridge per VLAN (e.g. *Root bridge VLAN 1,10-34: CORE-SW2 → CORE-SW1*) and the STP mode; VTP mode and domain;
Redundancy the uplink status; and in every view the findings that are new or fixed (numbers inside a finding, such
as a percentage, are ignored). The sidebar lists the changes of the view (or of all views); a click, or ◀ ▶ in the
bar, zooms to it. Access points are summed up in one line. *Exit* ends the comparison; a scan or opening an archive
ends it too. Comparing changes nothing: neither the archive nor the current map, and positions moved in the
*Before* plan are not saved. The archive is analysed in a temporary copy in the system temp folder.

### Delete all data (before handing the tool on)

*Scan* ▸ **Delete all data …** (bottom left in the scan dialog) removes everything the scans collected, e.g. before
the tool is passed on to someone else. Always deleted: the current network map (scan data, device details, raw
outputs, history, plan positions) and the **logs** (`yant.log*`, `logs/sessions/`). Optional, ticked in the dialog:
- **Archives** – all archived network maps
- **Network settings** – in `inventory.yaml`: `seeds`, `scope`, `mgmt_networks`, `scan_mode`, `targets`,
  `target_neighbors`, `max_hops`, `credentials` (user names), `jumphost`, `wlc`, `devices`, `skip_hosts`
  (*Do not log in to*) and `tiers` (name patterns). General settings (workers, timeouts, error thresholds, login
  protection, CML …) and the comments in the file stay.
- **Trusted host keys** – `data/known_hosts`

The OUI lists stay. To confirm, type `DELETE`; this cannot be undone. Not possible while a scan is running.
Passwords are never stored on disk; a password still held in memory is gone when YANT is closed. Afterwards
`yant.log` contains only the line *All scan data deleted*.

## Tiers

Order of the decision per device:
1. **Manual:** right-click a switch ▸ *Tier* ▸ Core / DC core / DC acc. / Distr. / Access (or in the inspector). Saved under
   `devices` in `inventory.yaml` (`tier: core|datacenter|datacenter_access|distribution|access`), applies at once and to every later scan. The device
   moves into the row of its new tier. *Auto* removes the entry.
2. **Device type:** switches that were seen but not polled → *Not polled*; firewall, router, gateway → *Firewall / WAN*; APs, phones, inferred devices → *Other devices*;
   **Nexus switches** (NX-OS or platform N3K/N5K/N7K/N9K …) → *Datacenter*, a row above the core (below firewall / WAN) –
   only if the network also has other switches (a pure data center keeps core/distribution/access) and not for
   a Nexus whose tier was set manually. Off with `datacenter_band: false` in `inventory.yaml`.
   The data center is split into **Datacenter core** and **Datacenter access**: core are the Nexus switches with a
   core name (`CR`, `CORE`, `SPINE` as a part of the name, or the core pattern) or with the most links to other data
   center switches, and their vPC peers; the others (leaf / server switches) are access. In the plan the data center
   stands left of the campus: its core switches head blocks with their access switches below them.
   A tier set by hand counts more than all of this – a switch dragged into a band by accident keeps that tier until
   you choose *Auto* again (right-click ▸ *Tier*). Existing positions
   are not changed: the Layers box offers *Auto-arrange* until the plan is arranged by tier.
3. **Hostname:** `CORE|CSW|-C1|BB` → core, `DIST|DSW|AGG` → distribution, `ACC|ASW|EDGE` → access
   (patterns adjustable under `tiers:` in `inventory.yaml`).
4. **Signals from the polled data** (no naming convention):
   routing (SVIs, routing protocol), HSRP/VRRP, STP root or lowered priority, model (C9500/C9600/Nexus …)
   count for core/distribution; many ports with endpoints, PoE load and access models (C9200, C9300-48P …) for
   access; mostly trunk ports for distribution. Among the core/distribution switches those with an uplink to a
   firewall/router (or the STP root of the network) become core.
5. **Hop distance** to the core (or to the switch with the most links) – a guess, shown with "?".

The device card names the source (hostname, signals, set manually) and, for a guess, the reasons.

## VLANs view

Tab **VLANs** – trunks and the path of a VLAN through the network, from `show interfaces trunk` (allowed, allowed
and active, forwarding / not pruned, native VLAN), `show vlan brief`, `show interfaces status` (access ports) and the
SVIs / first hop redundancy groups.

- **Overview** (no VLAN selected): every trunk in blue; red or orange when something is wrong.
- **One VLAN** (selection in the bar above the plan, or the VLANs with problems as buttons): the trunks that carry it
  (solid = forwarding, dashed = blocked by STP), red dashed where it is allowed on one side only. Under the switches:
  access ports (all / connected), SVI with HSRP/VRRP state, STP root, *carried, not used*. Switches without the VLAN
  are greyed out. The side panel lists gateway, STP root and all trunks with their state.
- **Checks:**
  - allowed VLAN lists differ on the two ends of a link (red if the VLAN is in use – e.g. the redundant uplink does
    not carry it, so after a failure the VLAN is cut off)
  - native VLAN mismatch, trunk on one side / access port on the other
  - VLAN with access ports on a switch, but on none of its trunks (the VLAN ends there)
  - informational: VLANs carried to an access switch that does not use them (candidates for the allowed list or VTP
    pruning). Switches that pass the VLAN on to another switch, also to one that was not polled, are not listed.

## Uplinks view

Tab **Uplinks** – utilization of the links at scan time: the 5-minute input/output rate from `show interfaces`
(already read) relative to the port speed; a port-channel counts all members. Line width and colour show the
busier direction (from 50 % orange, from 80 % red); the labels show both directions (↑ = towards the device higher
up in the plan, usually the core) – by default from 30 %, optionally on every link. Side panel: warnings, the
busiest links, and the **oversubscription per access switch** (connected access ports × speed against the
forwarding uplinks; an uplink blocked by STP does not count). A note shows up when one uplink carries the load
and the redundant one is blocked by STP or hardly used.
It is a snapshot (`load-interval` of the interface, default 5 minutes) – not a replacement for monitoring.

**Legend:** a small card at the top right of the plan (and in the sidebar) explains the colours: green below the
warning threshold (default 50 %), orange from the warning threshold, red from the critical threshold (80 %), gray
= no rate (not polled, not a switch uplink); the thicker the line, the busier the link.

## Redundancy view

Tab **Layer 2 ▾ → Redundancy** – how each polled switch (and WLC) is connected towards the core. Uplinks are the links
to neighbours that are closer to the core (shortest path over the switch-to-switch links; core = tier *Core* or
above, datacenter core, firewall/WAN – set by name, signals or by hand, see *Tiers*). Daisy-chained access switches
count their neighbour towards the core as uplink. Per device:
- **redundant** (green) – two or more uplinks to two devices, or to two members of an upstream stack / SVL
- **redundant via ring** (green) – only one uplink or one upstream device, but another way to the core when it fails,
  e.g. the other way round a ring of switches. YANT removes the uplink (or the upstream device) and looks whether the
  device still reaches the core; only switches count as a way, not a WLC, router or firewall in between. The tooltip
  shows the second way. Cabling only: whether STP and the allowed VLANs let it take over is not checked
- **one upstream device** (orange) – all uplinks, e.g. both members of a port-channel, end on one device: if it fails,
  the switch is cut off. A warning when there is a second device at that level (redundancy possible), else a note
- **one uplink only** (red line, warning) – a broken cable, SFP or port cuts the switch off; the finding names the
  switches behind it that are cut off with it
- **not polled** (gray, dashed) – only the links seen from polled neighbours are known; never a finding

A ring survives a broken cable, but not the failure of the switch it hangs on: that switch gets the finding *single
point of failure* with the devices it would cut off (a warning when there is a second device at that level, else a note).

The plan colours the uplinks by the status and labels the devices that are not redundant (optionally all). The
sidebar has the counts (click one to filter), the findings and a table per device with its uplink ports and
upstream devices; *member n* marks a stack whose uplinks are all on one member (see also the *Stacks* findings).
The findings appear in the report under *Redundancy*.

## Inventory view

Tab **Inventory** – all polled devices as a list with a dashboard on top. No additional commands: everything
comes from `show version`, `show switch` and `show interfaces status`.

- **Key figures:** devices, software versions, devices in BUNDLE mode (IOS-XE), crash / power loss as last reload
  reason, port utilization. A click on a key figure filters the list.
- **Bars** (clickable, several values of one group = OR, different groups = AND): device type, software, model,
  last reload reason, mode (INSTALL/BUNDLE), port utilization. With a filter, each bar shows *matching / total*.
- **List:** hostname (type, stack/SVL members), IP address, model, serial number(s), software, uptime, last
  reload reason, system restarted at, INSTALL/BUNDLE mode, port utilization (connected / physical ports incl.
  uplinks; port-channels and SVIs not counted). Sorting by click on the column header, search field, row click
  shows the device card, double click opens the device in the plan.
- Marked: software that differs from the most common version of the same model, BUNDLE mode, a reload because of
  a crash / exception / power failure, ports ≥ 90 % used.
- **Export CSV** (semicolon, UTF-8 – opens directly in Excel) and **Export Excel** (.xlsx with filter and frozen
  header) – always the filtered list.

## Endpoint search (where is a device connected?)

Type a MAC address (any notation – `a4b1.c1a0.2f11`, `A4-B1-C1-…`, `a4:b1:…`, also a part of it), an IP address
(also its beginning), a vendor or a name into the search field. Below the devices and ports of the plan the list
shows **Endpoints** with IP, switch, port and VLAN. A click selects the switch in the plan and shows a card:
MAC, IP, vendor, name (LLDP/CDP), switch and port with description, VLAN, port status, PoE, error counters,
other ports with the same MAC and the scan time. *Copy* puts the details on the clipboard.

- **Where the data comes from:** the MAC tables of the polled switches, `show ip arp` of the routing devices
  (devices with several IP interfaces – IP ↔ MAC), LLDP/CDP of the end devices (also those the endpoint filter
  leaves out of the plan) and the OUI list (vendor, needs `oui.csv` in the data folder). Nothing is asked live.
- **The access port:** a MAC address is seen on every switch on the way. The port that is not a link to another
  polled switch counts; if there are several, the one with the fewest MAC addresses. The card says when a device
  is behind an AP (WLAN client), an IP phone or a switch that was not polled, when more than 3 MAC addresses share
  the port (unmanaged switch or hub) and when it was seen on uplinks only.
- **Endpoint list:** *Export → Endpoint list* downloads all endpoints as Excel (also `/api/endpoints.csv`).
- The ARP query can be switched off in `inventory.yaml` (`endpoints: {arp: false}`); without ARP data the search
  works by MAC, vendor and name only. Data of a scan before version 1.0.4 has no ARP data: scan again.
- The result is the state of the last scan: a device moved or switched off since then is found after the next scan.

## Running configuration download

`show running-config` on demand – a show command, nothing is changed on the device.
- **One device:** device card → *Running config* → *View* (with copy and download) or *Download*.
- **Several / all devices:** *Export → Running configs*: quick selection (all, L2 switches, L3 switches and routers,
  failed ones again), filter, checkboxes; *Read configs* reads 8 devices at a time with a status per device,
  *Download ZIP* gives one `<hostname>_<date>_<time>.cfg` per device plus `_README.txt` with the devices that
  could not be read.
- **Secrets are masked by default** (`<removed>`): enable secret/password, user passwords and secrets, line
  passwords, SNMP communities and SNMPv3 keys, TACACS+/RADIUS keys, key-chain keys, OSPF/HSRP/VRRP authentication,
  BGP neighbor passwords, IKE pre-shared keys, WPA PSK – IOS, IOS-XE and NX-OS. Unmasked only after unticking the
  option (with a warning).
- Needs privilege 15 or the command authorized in AAA (with privilege 1 the device shows *no access*); every
  read shows up in AAA accounting.
- The configurations are kept **in memory only** (15 minutes, then discarded) and are **never written to disk**
  – also not into `data/raw`. Credentials as for *Refresh PoE*: from the last scan, otherwise the tool asks.

## Routing view

Tab **Routing** – the Layer 3 topology in three levels, plus the static routes:

OSPF areas are shown as an IP address (area 10 → *0.0.0.10*), as in the device configuration.

1. **Domain map** (start): every routing domain (OSPF area, EIGRP AS, BGP AS, IS-IS; external BGP AS dashed) is one
   block with the number of routers and networks. Border routers (ABR, ASBR, routers in several domains) sit as
   purple blocks between them, with what they redistribute (`C→OSPF, EIGRP→OSPF`, route-maps in the tooltip and the
   sidebar). This stays readable with many routers, because a domain is one block until you open it.
   - **Move by hand:** drag a box – on the domain map (domains, border routers, *Static routes*), inside a domain
     (routers with their networks, network pills) and in the static-route view (routers, next hops, targets).
     Lines, arrows and labels follow; the arrangement is saved per view (`layout.json`, kept across scans).
     *reset arrangement* (above the sidebar cards) returns the view on screen to the automatic arrangement.
   - **Summary** at the top: where the default route enters, the backbone, the number of redistributions between
     domains and the routing problems.
   - **Redistribution as arrows** in the direction of the routes, in the color of the source protocol and labelled
     (`EIGRP 100 → OSPF area 0.0.0.0 · RM-CONN`); several on one router side by side. Redistribution of connected/static
     networks stays in the router box (`C→OSPF`).
   - **Default route:** an amber label `⬇ 0.0.0.0/0 · static from FW-01` on the router where it enters (from a
     device that was not polled, an eBGP peer, or originated there).
   - **Counter** (red/orange) on routers and domains with routing problems (adjacencies, static routes) – the
     tooltip lists them.
   - **Packet path:** in the sidebar under *Trace* enter **From** (a device, `VLAN 10` or an IP address) and **To**
     (an IP address). YANT follows the installed route on every polled router (longest match, default route
     included; with several equal paths the first one) and draws the path numbered over the map: border routers are
     highlighted, other routers appear as small boxes inside their domain, devices outside every domain below.
     Everything else fades. A problem at a hop (static route that overrides a protocol, unreachable next hop,
     routing loop) is marked at the hop. The sidebar lists every hop with the route used (prefix, protocol, AD,
     next hop, interface) and the result: *reached*, *leaves the polled network*, *routing loop*, *no route*,
     *discarded (Null0)*. A Layer 2 switch as source uses its default gateway, a VLAN or IP its gateway (the FHRP
     active router). **Show in plan** switches to the topology and numbers the routers of the path there; routers
     connected directly have their link highlighted, otherwise a dashed line (via Layer 2 switches, which are not
     part of the routing path). Without *From* the trace shows where a network comes from (level 3).
2. **Domain opened** (click a domain): its routers – also those that were not polled (dashed, from the routing
   adjacencies) – and its networks: /30 transfer networks on the lines, networks with several routers (HSRP VLANs,
   transit VLAN) as pills, the other networks of a router as small pills under it. Many networks on the same router
   pair (e.g. all user VLANs on the core pair) are one pill (`▸ 6 networks`), a click shows them individually.
   Colors: protocol color = network on an interface of the routing protocol, purple = redistributed, gray = not in
   the protocol, **red = not announced** (no other polled router knows it – e.g. a VLAN missing in the route-map).
3. **Origin of a network** (click a network or search an IP/network in the sidebar): a tree from the origin along the
   installed next hops, one column per step, arrows in the direction of the advertisement and colored by protocol.
   Each router shows its routing code (`O E2 [110/20]`), the origin is green, a redistribution is marked at the
   router where it happens (`redistribute D EX → O E2`). The ASBR of external OSPF routes comes from the type-5
   LSA (advertising router), not from the next hop. Static routes lead to their next hop, eBGP routes to the
   peer. The sidebar lists every router with code, AD/metric and where it learned the route, routers that only have
   a less specific route (e.g. only the default route) and routers where it is missing. The domain map and the
   opened domain highlight the traced network.

4. **Static routes** (block under the domain map, sidebar link or the `S n` badge on a router; shown directly if the
   network has no routing protocol): dashed gray arrows from the router to its next hop, labelled with the
   networks; the default route is bold, floating static routes (AD > 1, backup) are dotted. The next hop is the
   polled device or detected firewall with that address, an FHRP virtual IP, or a box *next hop, not polled*;
   a route to an interface without next hop gets an interface box, `Null0` routes a small pill under the router.
   Static routes are read on every routing device – also without *Read routing tables* (`show ip static route`
   lists a handful of lines and also the routes that are configured but not installed). Checks:
   - **routing loop** – the static next hops of a network lead back to a router already on the path (red).
     If a router of the loop knows parts of the network itself (more specific routes, e.g. a summary static route
     `10.1.0.0/16` to a switch that only has `10.1.1.0/30` and a default route back), only the unused rest of the
     network loops: shown as a warning with the networks the router knows and the usual fix (a `Null0` route for
     the summary on that router, or more specific static routes)
   - **next hop unreachable** – not in a connected network and no route to it, or configured but not installed
     (with routing tables certain = red, without = orange; a recursive next hop via another route is fine)
   - **static route overrides a routing protocol** – AD 1 for a network that another router announces in
     OSPF/EIGRP: if the path changes, the static route stays
   - **interface without next hop** (e.g. `ip route 10.200.0.0 255.255.0.0 Vlan50`) – relies on proxy ARP
   - **FHRP pair with different static routes** (HSRP/VRRP/GLBP peers) – after a failover the other router routes
     differently; a route that points to the peer counts as the same on both sides
   - informational: floating static (backup for which AD), discard route (Null0), recursive next hop

   Warnings are counted on the Routing tab; the device card lists the static routes of the device.

Without *Read routing tables* the domain map and the opened domain still work: domains from the OSPF/EIGRP
interfaces and BGP neighbors, border routers with ASBR/ABR and redistribution (incl. route-maps) from
`show ip protocols`, all networks incl. SVIs. A network that is neither on an interface of the routing protocol nor
covered by a `redistribute connected` is marked *not announced?* (presumably – a static route or a BGP `network`
statement is not visible without routing tables). With `redistribute connected` and a route-map the network is
shown as redistributed; whether the route-map filters it, only the routing tables show. The trace needs the routing
tables. An OSPF area or EIGRP AS in another VRF is a domain of its own (*OSPF area 0 · VRF GUEST*); the same network
in two VRFs is two networks. A BGP AS is one domain; its peers of all VRFs count. A device card in this view shows the number of routes per code
and **Show routing table** (with filter; a click on a route traces it). Only installed routes are known – an
alternative path that lost because of AD or metric is not in the routing table.

## PoE dashboard

The **PoE** tab shows a dashboard instead of the diagram:

- **Key figures:** total PoE budget, consumption (W and %), remaining power, active PoE ports, problems
- **Notes:** switches above the warning threshold (default 80 % / 90 %, adjustable in `inventory.yaml` under `poe`),
  ports with *power-deny*, *faulty* or *err-disable*
- **Utilization per switch:** bar with threshold marks. For stacks there is one bar per member,
  because every member has its own budget. Plus the remaining power, converted into free Class 4 slots (30 W).
  Sortable by utilization, consumption or name.
- **Port list:** clicking a switch shows all PoE ports with power, maximum, class and device in the sidebar.
  Problems are at the top, ports close to their maximum are highlighted.
- **Top consumers** and **consumption by device type** (access point, IP phone, camera …). The type is derived
  from the device field or the CDP/LLDP neighbor.
- **History:** every scan and every refresh stores a data point in `data/poe_history.json`.

**Refresh PoE** polls only `show power inline` on the known switches and is therefore much faster than a full
scan. It uses the credentials of the last scan. They are kept in memory only until YANT is stopped.
After a restart the tool asks for the password once.

## Export

**draw.io:** *Export → draw.io* saves **the view on the screen** as one draw.io page – exactly as shown:
the current view (Topology, STP with the selected VLAN group, VTP, PoE, Interface errors, VLANs, Uplinks, Routing at
the current level: domain map, one domain, static routes, trace), the current layer settings (APs/phones grouped,
devices without SSH hidden, ports, loops …), positions, tier bands, colours, badges and labels. The whole plan is
saved, not only the part visible in the window; labels that are hidden on the screen only because of the zoom level
are included. In draw.io every device, tile (routing view) and chip is a draw.io group, as with Ctrl+G (box or
ellipse with its texts and badges: a click selects the whole tile, a second click a part of it), and the links are
docked to the tiles at the same points as on the screen, so they follow when a tile is moved – in every view,
including the routing view. The PoE dashboard has no plan and cannot be exported to draw.io. Tooltips stay as
draw.io tooltips. The page is named after the view, e.g. *STP – VLANs 1,10-34*.
The command line (`python -m switchtopo export drawio -o topology.drawio`) still writes the older multi-page file
(Topology, STP per VLAN group, VTP, Interface Errors) without the browser.

**HTML file (for people without YANT):** *Export → HTML file* saves the whole network map as one file, e.g.
`network-map-2026-12-14.html`. The recipient opens it with a double click in a current version of Edge, Chrome, Firefox or Safari –
no YANT, no installation, no internet connection. Inside are all views, the layers, zoom, the device cards, notes,
search (also for MAC and IP addresses of end devices), route trace and packet path, the report and the draw.io export.
- **Read only:** scanning, archiving, Open SSH, tiers and notes are off. Devices can be moved on the screen; after a
  reload they are back in place. The file is a snapshot of the last scan and does not update itself.
- **Not in the file:** running configurations, passwords, user names, the jumphost and the log lines of the switches.
- **In the file:** host names, IP and MAC addresses, models, serial numbers, software versions, routing tables and device
  notes. The file has no password – pass it on only to people who may know this.
- The page cannot contact any other computer (Content-Security-Policy).

**Report:** *Export → Report* (or the *Report* button above the findings in the sidebar) opens a written report of
all findings. A switch at the top changes the layout:
- **By view** – one section per view (Topology, STP, VTP, NTP-Sync, Hardware, PoE, Routing, Interface errors, VLANs, Uplinks,
  Inventory), inside it the findings grouped by remedy, each group with a short solution hint
- **By device** – the devices with the worst findings first; each finding with its view and hint
- **Action list** – one line per remedy (*Immediately* = critical, *Soon* = warnings, *When convenient* = notes) with
  the devices it concerns; the single findings follow as appendix

The second switch filters: *Critical* only, *+ Warnings* (default) or *+ Notes*. Interface errors are listed per port
(with the remote end and *growing* if the counters rose since the last scan). The header shows scan time, seed, scope
and device counts. A device name jumps to the device in the plan. *Print / PDF* prints the report alone; choose
*Save as PDF* as the printer for a PDF. Layout and filter are kept in the browser.

**SecureCRT sessions:** *Export → SecureCRT sessions* turns the polled devices into SecureCRT sessions (SSH2,
port 22). APs, phones and end devices are left out; switches, routers, WLCs and firewalls that were seen but not
polled can be added (folder *Not polled*). The dialog sets:
- **Folders** – by tier (*Core*, *Distribution*, *Access*, *Datacenter core*, *WLC*, *Router*, *Firewall* …), by
  model family (*C9300*, *N9K* …) or flat; all below a top folder (default *YANT*)
- **Session name** – hostname or *hostname (IP)*; **Connect to** – IP address or hostname (DNS)
- **Username** – optional, prefilled with the username of the scan; empty: SecureCRT asks at login
- **Format** – XML for SecureCRT *File → Import Settings*, or CSV for VanDyke's script
  *ImportArbitraryDataFromFileToSecureCRTSessions* (columns session_name, hostname, protocol, port, username, folder)

A preview shows the folder tree before the export. No passwords are exported (YANT does not store any). The import
adds the folder; existing sessions in SecureCRT stay as they are. All other session settings (terminal, colours,
logging) come from SecureCRT's default session. The options are kept in the browser.

**Device notes:** the device card (sidebar, Topology view) has *+ Add note*, the right-click menu of a device *Add note …* (in every view) – free text such as site, room, rack,
contact or a planned replacement (up to 1000 characters; Ctrl+Enter saves, Esc cancels). The note shows as a yellow
box in the card, with the date of the last change; a click edits or deletes it. In the plan a device with a note has
a small ✎ at its top left corner – point at it to read the note (layer *Notes* switches the marks off). The note is
also a column of the inventory export. Notes are saved in `inventory.yaml` under `notes:` (key = hostname), so they
survive every scan and archive; *Delete all data* with the network settings removes them.

**Open SSH:** the device card in the sidebar and the right-click menu of a device have *Open SSH*. It opens the link
`ssh://user@IP`; Windows starts the program registered for ssh:// links – SecureCRT, PuTTY, WinSCP or another one.
To use SecureCRT, register it as the program for SSH links (in SecureCRT under *Options → Global Options*, or in
Windows under *Settings → Apps → Default apps → Choose defaults by link type → SSH*). The username is the one of the
SecureCRT dialog, otherwise the one of the scan. The browser asks once before it opens the program. Available for
devices with an IP address except APs, phones and end devices.

**Cisco CML** (command line only: `python -m switchtopo export cml -o lab.yaml`; not in the web UI).
Import in CML via *Import Lab*. Included are:
- nodes with position, node definition as configured (`iosvl2`, `cat9000v`, `ioll2-xe`; firewall as `asav`;
  Nexus as `nxosv9000` with an NX-OS startup configuration: features, VLANs, STP, vPC domain and peer-link, vPC
  port-channels, routed ports with OSPF/EIGRP, SVIs with HSRP/VRRP, BGP – peer-keepalive via the loopbacks,
  because mgmt0 is not connected in the lab)
- links per physical port. The ports are remapped to the lab interfaces; the mapping is in the lab notes and
  in the interface descriptions.
- startup configuration: hostname, VTP, VLANs, STP mode, STP priorities per VLAN group, STP cost per port,
  trunks, port-channels (LACP), management SVI, default gateway, HSRP/VRRP/GLBP
- routed links as `no switchport` with IP address, plus `ip routing` and OSPF (area per interface),
  EIGRP (AS) and BGP neighbors
- routers that were not polled (e.g. the WAN router) as `iosv`. IPs and routing are rebuilt from the neighbors'
  point of view so that the adjacencies come up in the lab. Errors such as an MTU mismatch are not carried over.

STP therefore behaves in the lab as in the real network; even errors like the one in VLAN 69 can be reproduced.
Node definitions and `lab_version` can be set in `inventory.yaml` in the `cml` section
if your CML installation uses other names or another schema.

## Limitations / known issues

- The parsers are written for IOS and IOS-XE and tested against simulated outputs and typical
  sample outputs. On the first real scan please check whether roles and links are correct.
  If not, the raw outputs in `data/raw/` help.
- NX-OS: the parsers are tested against typical Nexus 9000 outputs (NX-OS 9.3/10.x). Routing neighbours are read in
  all VRFs; FEX, VXLAN/EVPN and vPC+ (FabricPath) are not evaluated.
- The jumphost support is tested with simulated Paramiko/Netmiko objects, not yet against a real jump server –
  please check it once in your environment (*Test connection*).
- With MST there are no topology change counters (`show spanning-tree mst detail` does not provide them).
- The OUI list is small. For complete vendor detection, store the IEEE list as `data/oui.csv`
  (https://standards-oui.ieee.org/oui/oui.csv); custom entries go into `data/oui_custom.csv`.
- Please test the CML import once with your CML version.
- **Other vendors** (Aruba, HPE, Juniper, Huawei, Arista, …) are not polled: they appear only from CDP/LLDP of their Cisco
  neighbours, and switches behind them are not found. A seed of another vendor is recognised by `show version` (no
  "Cisco", no CDP answer); after it YANT sends no further command. Devices of other vendors often speak LLDP
  only: if LLDP is off on the Cisco switches, a note *LLDP not running on n switch(es)* appears (findings list, and
  *LLDP: off* in the device card) – `lldp run` (IOS / IOS-XE) or `feature lldp` (NX-OS) makes them visible.

## Logs

| File | Content | Size limit |
|---|---|---|
| `data/yant.log` | application log: scan log, warnings, errors (with `-v` also debug) | 5 MB, 3 old files (`yant.log.1` …) |
| `data/logs/sessions/<ip>.log` | Netmiko session log per switch: everything sent and received | 2 MB per switch (+ `.1`), 100 MB in total – the oldest are deleted |
| `data/raw/<ip>/` | raw output of every command of the last scan | replaced by every scan |

- **Download:** click on the logo → *About YANT* → **Download logs** (zip with `yant.log*`, the session logs and
  an `about.txt` with version, Python and system).
- **Passwords** and the enable secret are masked in the session logs (`********`). The switch output itself
  (host names, IP addresses, interface descriptions …) is logged as it is – check the logs before you pass them on.
- Session logs are written for scans and re-scans only, not for *Running configuration download*.
  `session_logs: false` in `inventory.yaml` turns them off.
- Logs are not part of an archive and are kept by *Delete scan data*.

## Troubleshooting

- **"Pattern not detected: '\^@'" (lookups take 90 s each):** fixed in YANT. Kept-open sessions were checked
  with Netmiko's `is_alive()`, which writes a NUL byte; IOS echoes it as `^@`, and Netmiko took that for the prompt
  of the next command. YANT now checks the SSH channel without sending anything, and every command waits for the
  prompt from the login as its own line (`HOSTNAME#` / `HOSTNAME>`), so neither a stray `^@` nor the host name
  inside the output can end or block the read.

- **WinError 10013 / port in use:** Windows sometimes reserves port ranges (Hyper-V, WSL, Docker), or another
  program uses the port. YANT then automatically falls back to a free port (8765, 8766 …) and shows
  the address in the window. Choose a fixed port with `python -m switchtopo serve --port 8765`.
  Reserved ranges are shown by `netsh interface ipv4 show excludedportrange protocol=tcp`.
- **Port in use (macOS/Linux):** same behavior, YANT picks a free port automatically.
- **"Netmiko is not installed":** start YANT through `start.bat` / `./start.sh` (installs missing packages into
  `.venv`); for a fresh environment delete the `.venv` folder (`rmdir /s /q .venv` or `rm -rf .venv`).
- **"externally-managed-environment" on `pip install`** (Debian/Ubuntu/Homebrew): use the start scripts; they
  install into `.venv` instead of the system Python.

## Tests

```
python -m unittest discover tests          # with the start script environment: .venv/bin/python (Windows: .venv\Scripts\python) -m unittest discover tests
```

## Project structure

```
switchtopo/
  collector.py      SSH (Netmiko, optionally through a jumphost) or demo files, IOS command list, driver per device
  nxos.py           NX-OS command set and parsers, vPC
  parsers.py        parsers for all show commands (without TextFSM)
  discovery.py      CDP/LLDP crawl, links, port-channels, gateway/firewall detection, quick scan,
                    re-scan of single devices, live progress
  scope.py          scan scope: networks, ranges, single IPs, exclusions
  routing.py        routing tables (scan option), routing domains, origin trace (Routing view)
  analysis.py       STP groups, root/backup, MST regions, VTP, PoE, L3, FHRP, stacks, vPC, loops, interface errors
  views.py          VLANs/trunks, uplink utilization, inventory
  configs.py        running config download: jobs in memory, masking of secrets, ZIP
  xlsx.py           minimal .xlsx writer (inventory export)
  inference.py      APs, hubs and unmanaged switches without CDP/LLDP
  layout.py         tiers and auto layout
  export_drawio.py  .drawio export
  export_cml.py     CML lab export with startup configuration
  share.py          the map as one HTML file for people without YANT (with web/share.js in place of the server)
  locate.py         endpoint search (MAC/ARP tables -> switch port)
  update.py         update notice (asks GitHub once at start, downloads nothing)
  securecrt.py      SecureCRT sessions of the polled devices (XML / CSV)
  internet.py       internet exit: default route, traceroute on request, changes by hand
  profiles.py       scan profiles in inventory.yaml (never passwords)
  server.py         web server + API (standard library only)
  web/              web UI (HTML/JS/CSS, no external libraries); look.js: new plan display, report.js: written report, busy.js: busy indicator,
                    locate.js: endpoint search, update.js: update notice, securecrt.js: SecureCRT export, notes.js: device notes, compare.js: compare with an archive, profiles.js: scan profiles, internet.js: internet exit,
                    altmap.js: displays Blocks and Tree, theme.js: dark mode,
                    inspector.js: inspector sidebar, progress.js: scan progress and re-scan
demo/               demo generator (nxos_demo.py: Nexus vPC pair, routing_demo.py: routing tables,
                    extra_demo.py: port lists, trunks, rates, running configs), demo inventory (inventory.demo.yaml, copied to
                    demo/inventory.yaml at the first start)
tests/              unit tests
start.bat, start-demo.bat           start on Windows (creates .venv)
start.command, start-demo.command   start on macOS (double-click)
start.sh, start-demo.sh             start on Linux/macOS (creates .venv)
```

## License

Copyright (C) 2026 Bernhard Mauerhofer

YANT is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License,
version 3, as published by the Free Software Foundation. The full text is in [LICENSE](LICENSE).

YANT is distributed in the hope that it will be useful, but **without any warranty**; without even the implied
warranty of merchantability or fitness for a particular purpose.

In short: use it freely, also at work. If you pass on YANT or a changed version, pass on the source code under the
same license.

Python packages that YANT uses (installed separately, not part of this repository): Netmiko (MIT), Paramiko (LGPL),
PyYAML (MIT).
