"""Tier assignment (firewall/core/distribution/access/endpoints) and auto layout."""
import math
import re
from collections import deque

TIER_NAMES = {0: "Firewall / Gateway", 0.5: "Datacenter core", 0.75: "Datacenter access", 1: "Core", 2: "Distribution", 3: "Access", 3.5: "Not polled",
              4: "Endpoints"}
DC_TIER = 0.5          # own row above the core (below firewall/WAN) for Nexus switches (data center)
DC_ACCESS = 0.75       # the data center's access/leaf switches: a row below the data center core
DC_CORE_NAME = re.compile(r"(^|[-_.])(cr|core|spine|sp)(\d*)([-_.]|$)", re.I)
NOT_POLLED = 3.5       # switches that were seen but not polled: own row below the access switches
UNPOLLED_NET = ("switch", "unmanaged", "hub", "stp_switch")
NEXUS = re.compile(r"^N\d+K|Nexus|^N[3579]\d{3}", re.I)
DEFAULT_PATTERNS = {"core": r"CORE|CSW|-C\d|BB", "distribution": r"DIST|DSW|AGG", "access": r"ACC|ASW|EDGE"}
NODE_W, NODE_H = 150, 64
X_GAP, Y_GAP = 150, 200


def node_width(n):
    """Width in the diagram: StackWise Virtual is expanded (two members side by side)."""
    st = n.get("stack") or {}
    return 2 * NODE_W + 34 + 36 if st.get("type") == "svl" else NODE_W


UPPER_MODEL = re.compile(r"C9[456]\d\d|C9[456]0|N[2-9]K|N9K|C68\d\d|C65\d\d|WS-C65|WS-C45|C45\d\d|C9410|C9407", re.I)
ACCESS_MODEL = re.compile(r"C92\d\d|C93\d\d-\d+[PUHT]|C2960|C1000|C1300|CBS|IE-\d|C3560CX|C9200", re.I)
TIER_KEYS = {"core": 1, "datacenter": DC_TIER, "datacenter_access": DC_ACCESS, "distribution": 2, "access": 3}


def is_nexus(n):
    return n.get("os") == "nxos" or n.get("driver") == "cisco_nxos" or bool(NEXUS.search(n.get("platform") or ""))


def _signals(n, kind):
    """Points for 'upper tier' (core/distribution) and for 'access', with the reasons (shown in the UI)."""
    up, acc, why = 0, 0, []
    if kind == "l3":
        up += 2; why.append("routes (SVIs / routing protocol)")
    fh = [g for g in n.get("fhrp") or [] if str(g.get("state", "")).lower() in ("active", "standby", "master", "backup")]
    if fh:
        up += 2; why.append(f"first hop redundancy in {len(fh)} group(s)")
    inst = ((n.get("stp") or {}).get("instances") or {}).values()
    roots = sum(1 for i in inst if i.get("is_root"))
    if roots:
        up += 2; why.append(f"STP root for {roots} VLAN(s)/instance(s)")
    elif any(int(i.get("priority") or 32768) < 32768 for i in inst):
        up += 1; why.append("STP priority lowered (root backup)")
    plat = n.get("platform") or ""
    if UPPER_MODEL.search(plat):
        up += 1; why.append(f"model {plat}")
    elif ACCESS_MODEL.search(plat):
        acc += 1; why.append(f"model {plat}")
    st = n.get("int_status") or {}
    conn = [v for k, v in st.items() if v.get("status") == "connected" and not k.lower().startswith(("port-channel", "po", "vlan"))]
    trunk = sum(1 for v in conn if str(v.get("vlan")).lower() in ("trunk", "routed"))
    edge = len(conn) - trunk
    if edge >= 6:
        acc += 2; why.append(f"{edge} endpoint ports in use")
    elif edge >= 2:
        acc += 1; why.append(f"{edge} endpoint ports in use")
    if trunk >= 3 and edge <= 2:
        up += 1; why.append(f"{trunk} trunk/routed ports, hardly any endpoints")
    poe = sum(float(m.get("used") or 0) for m in ((n.get("poe") or {}).get("modules") or []))
    if poe > 0:
        acc += 1; why.append(f"PoE load {poe:.0f} W")
    return up, acc, why


def tier_info(topo, inv=None):
    """Tier per device with the source and how certain it is:
    manual (inventory.yaml) > device type > hostname pattern > signals from the polled data > hop distance.
    {id: {"tier": 0-4, "source": ..., "confidence": "high|medium|low", "reasons": [...]}}"""
    from .analysis import device_kind
    inv = inv or {}
    pats = dict(DEFAULT_PATTERNS)
    pats.update(inv.get("tiers") or {})
    rx = {k: re.compile(v, re.I) for k, v in pats.items() if v}
    manual = {}
    for e in inv.get("devices") or []:
        h = str(e.get("hostname") or e.get("name") or "").lower()
        if h and e.get("tier") in TIER_KEYS:
            manual[h] = TIER_KEYS[e["tier"]]
    # with the current inventory.yaml its 'devices' entries decide (a tier removed in the UI must count at once);
    # the copy that the last scan wrote into the node is only used without an inventory
    from_scan = not inv
    out = {}
    adj = {}
    for l in topo["links"]:
        adj.setdefault(l["a"], set()).add(l["b"])
        adj.setdefault(l["b"], set()).add(l["a"])

    def put(i, t, src, conf, why=()):
        out[i] = {"tier": t, "source": src, "confidence": conf, "reasons": list(why)}

    for n in topo["nodes"]:
        i = n["id"]
        if str(i).lower() in manual:
            put(i, manual[str(i).lower()], "manual", "high", ["set manually"]); continue
        if from_scan and isinstance(n.get("tier"), int):
            put(i, n["tier"], "manual", "high", ["inventory.yaml"]); continue
        if from_scan and isinstance(n.get("tier"), str) and n["tier"] in TIER_KEYS:
            put(i, TIER_KEYS[n["tier"]], "manual", "high", ["inventory.yaml"]); continue
        t = n.get("type")
        if not n.get("managed") and t in UNPOLLED_NET:
            put(i, NOT_POLLED, "type", "high", ["seen, but not polled"]); continue
        if t in ("firewall", "gateway", "router") or device_kind(n) == "router":
            put(i, 0, "type", "high", ["firewall / router / gateway"]); continue
        if t in ("ap", "phone", "unknown", "unmanaged", "hub", "stp_switch", "server"):
            put(i, 4, "type", "high", ["end device / not a managed switch"]); continue
        for name in ("core", "distribution", "access"):
            if name in rx and rx[name].search(n.get("label") or i):
                put(i, TIER_KEYS[name], "name", "high", [f"hostname matches '{pats[name]}'"])
                break
    # polled switches without a name hint: signals
    sig = {}
    for n in topo["nodes"]:
        if n["id"] not in out and n.get("managed"):
            sig[n["id"]] = _signals(n, device_kind(n))
    upper = {i for i, (u, a, _) in sig.items() if u >= 2 and u > a}
    if upper:
        named_core = {i for i, v in out.items() if v["tier"] == 1}
        tier0 = {i for i, v in out.items() if v["tier"] == 0}
        if named_core:
            core = set()
        else:
            core = {i for i in upper if adj.get(i, set()) & tier0}
            if not core:
                roots = {i: sum(1 for x in ((next(n for n in topo["nodes"] if n["id"] == i).get("stp") or {})
                                            .get("instances") or {}).values() if x.get("is_root")) for i in upper}
                top = max(roots.values())
                core = {i for i, r in roots.items() if r == top} if top else \
                    {i for i in upper if len(adj.get(i, set()) & upper) == max(len(adj.get(j, set()) & upper) for j in upper)}
        for i in upper:
            u, a, why = sig[i]
            conf = "medium" if u - a >= 3 else "low"
            if i in core:
                put(i, 1, "signals", conf, why + ["uplink to firewall/router or STP root of the network"])
            else:
                put(i, 2, "signals", conf, why)
    for i, (u, a, why) in sig.items():
        if i not in out and a > u:
            put(i, 3, "signals", "medium" if a - u >= 2 else "low", why)
    # rest: distance to the core (or to the switch with the most links)
    rest = [n["id"] for n in topo["nodes"] if n["id"] not in out]
    if rest:
        cores = [k for k, v in out.items() if v["tier"] == 1]
        if not cores:
            sws = [n["id"] for n in topo["nodes"] if n.get("type") == "switch"]
            if sws:
                top = max(len(adj.get(s, ())) for s in sws)
                cores = [s for s in sws if len(adj.get(s, ())) == top]
                for c in cores:
                    if c not in out:
                        put(c, 1, "distance", "low", ["most links in the network"])
        dist = {c: 0 for c in cores}
        q = deque(cores)
        while q:
            u = q.popleft()
            for v in adj.get(u, ()):
                if v not in dist:
                    dist[v] = dist[u] + 1
                    q.append(v)
        for r in rest:
            if r not in out:
                d = dist.get(r)
                put(r, min(3, 1 + (d if d is not None else 2)), "distance", "low",
                    [f"{d} hop(s) from the core" if d is not None else "not connected to the core"] +
                    (sig[r][2] if r in sig else []))
    # Nexus switches: own band "Datacenter" – only if the network also has other switches
    # (a pure data center keeps core / distribution / access); off with datacenter_band: false
    sws = [n for n in topo["nodes"] if n.get("type") == "switch"]
    nx = [n for n in sws if is_nexus(n) and out[n["id"]]["source"] != "manual" and n.get("managed")]
    if nx and len(nx) < len([n for n in sws if n.get("managed") or is_nexus(n)]) and \
            str(inv.get("datacenter_band", True)).lower() not in ("false", "0", "no", "off"):
        for n in nx:
            o = out[n["id"]]
            o.update(tier=DC_TIER, reasons=["Nexus switch → data center"] + o["reasons"],
                     confidence="high" if n.get("managed") or n.get("platform") else o["confidence"])
        _dc_split(topo, out, adj, inv)
    # devices that were not polled and have only one neighbour: one tier below it,
    # so that their link does not run across the neighbours of the same tier
    managed = {n["id"]: n.get("managed") for n in topo["nodes"]}
    for n in topo["nodes"]:
        nb = adj.get(n["id"], set())
        o = out[n["id"]]
        if not n.get("managed") and len(nb) == 1 and n.get("type") == "router" and o["source"] != "manual":
            parent = next(iter(nb))
            if managed.get(parent) and o["tier"] <= out[parent]["tier"] and out[parent]["tier"] >= 1:
                o["tier"] = min(4, int(out[parent]["tier"]) + 1)
    return out


def _dc_split(topo, out, adj, inv):
    """Data center core and access: the Nexus switches with the most links to other data center switches (or a
    core name: CR, CORE, SPINE, or the core pattern) and their vPC peers are the core, the others the access
    (leaf / server switches). Tiers set by hand stay."""
    dc = [n for n in topo["nodes"] if out[n["id"]]["tier"] == DC_TIER and out[n["id"]]["source"] != "manual"]
    if not dc:
        return
    dcs = {i for i, o in out.items() if o["tier"] == DC_TIER}
    pat = re.compile((inv.get("tiers") or {}).get("core") or DEFAULT_PATTERNS["core"], re.I)
    dom = {n["id"]: str((n.get("vpc") or {}).get("domain")) for n in topo["nodes"]
           if (n.get("vpc") or {}).get("enabled") and (n.get("vpc") or {}).get("domain") is not None}
    peer = {}
    for i in dom:
        peer[i] = [j for j in dom if j != i and dom[j] == dom[i] and j in adj.get(i, ())]
    deg = {n["id"]: len([v for v in adj.get(n["id"], ()) if v in dcs and v not in peer.get(n["id"], ())]) for n in dc}
    top = max(deg.values())
    core = set()
    for n in dc:
        i = n["id"]
        if DC_CORE_NAME.search(n.get("hostname") or i) or pat.search(n.get("hostname") or i) or                 deg[i] >= max(4, top / 2):
            core.add(i)
    for i in list(core):
        core.update(p for p in peer.get(i, ()) if p in deg)
    if not core or len(core) == len(dc):
        return
    for n in dc:
        if n["id"] not in core:
            o = out[n["id"]]
            o.update(tier=DC_ACCESS, reasons=["data center access: few links to other data center switches"] +
                     o["reasons"])
        else:
            out[n["id"]]["reasons"].insert(1, "data center core: " + (
                "core name" if DC_CORE_NAME.search(n.get("hostname") or n["id"]) else
                f"{deg[n['id']]} links to data center switches" if deg[n["id"]] >= max(4, top / 2) else "vPC peer of a core"))


def two_tier(info):
    """Collapsed core: switches only in core and access, no distribution."""
    ts = {v["tier"] for v in info.values()}
    return 1 in ts and 3 in ts and 2 not in ts


def tiers(topo, inv=None):
    return {i: v["tier"] for i, v in tier_info(topo, inv).items()}


WRAP = 6                   # access switches side by side in one block before a new row starts
ROW_GAP = NODE_H + 70      # between the rows of one tier (room for the chips below a switch)
BLOCK_GAP, GROUP_GAP, IN_GAP = 160, 110, 70


def _block_positions(topo, t, adj, leaves, children, inv=None):
    """Block layout: every distribution switch (pair) forms a block with the switches below it. The blocks stand
    side by side, in an order with short links between them; the core and the rows above are centred over the
    blocks they connect to. Long rows of access switches wrap after `layout_wrap` (6) switches.
    Returns ({id: {x, y}} for all devices except the leaves, y of the row for the leaves below access switches);
    leaves beside a distribution switch are placed in its block as well."""
    nodes = {n["id"]: n for n in topo["nodes"]}
    W = lambda i: node_width(nodes[i])        # noqa: E731
    try:
        wrap = max(2, int((inv or {}).get("layout_wrap") or WRAP))
    except (TypeError, ValueError):
        wrap = WRAP
    ids = sorted(i for i in nodes if i not in leaves)
    if not ids:
        return {}, 40
    present = sorted({t[i] for i in ids})
    # P: the tier whose switches head the blocks – distribution, or the core where nothing hangs below the
    # distribution (access switches directly on the core)
    P = min([x for x in present if x >= 1] or present)
    if P == 1 and any(t[i] == 2 and any(t.get(v, 0) > 2 for v in adj.get(i, ()) if v not in leaves) for i in ids):
        P = 2
    # the data center: its core heads blocks of its own (left of the campus), its access switches below it
    DCH = DC_TIER if DC_TIER in present and P > DC_TIER else None
    in_dc_pod = lambda v: DCH is not None and t[v] == DC_ACCESS     # noqa: E731
    vdom = {n["id"]: str((n.get("vpc") or {}).get("domain")) for n in topo["nodes"]
            if n.get("managed") and (n.get("vpc") or {}).get("enabled")}

    def units_of(tier_ids):            # vPC peers (same domain) side by side as one unit
        units, seen = [], set()
        for i in tier_ids:
            if i in seen:
                continue
            u = [i] + [j for j in tier_ids if j != i and i in vdom and vdom.get(j) == vdom[i]]
            seen.update(u)
            units.append(u)
        return units
    nbs = lambda i: [v for v in adj.get(i, ()) if v in t and v not in leaves]     # noqa: E731

    # ---- blocks: units of the tier P (distribution) that share most switches below them form one block
    punits = units_of([i for i in ids if t[i] == P])
    if DCH is not None:
        punits = units_of([i for i in ids if t[i] == DCH]) + punits
    below = [{v for i in u for v in nbs(i) if t[v] > P or in_dc_pod(v)} for u in punits]
    root = list(range(len(punits)))

    def find(a):
        while root[a] != a:
            root[a] = root[root[a]]
            a = root[a]
        return a
    for a in range(len(punits)):
        for b in range(a + 1, len(punits)):
            sh = len(below[a] & below[b])
            if sh and t[punits[a][0]] == t[punits[b][0]] and sh * 2 >= min(len(below[a]), len(below[b])):
                root[find(b)] = find(a)
    grp = {}
    for k in range(len(punits)):
        grp.setdefault(find(k), []).append(punits[k])
    blocks = [{"units": us, "mem": [], "pod": "dc" if t[us[0][0]] == DCH else "lan"} for us in grp.values()]
    block_of = {}
    for b, bl in enumerate(blocks):
        for u in bl["units"]:
            for i in u:
                block_of[i] = b

    # ---- every switch below the tier P joins the block of its uplinks (most links; a chain follows its neighbour)
    members = sorted((i for i in ids if t[i] > P or in_dc_pod(i)), key=lambda i: (t[i], i))
    orphan = {}

    def assign():
        for upper_only in (True, False):
            changed = True
            while changed:
                changed = False
                for m in members:
                    if m in block_of:
                        continue
                    cnt, near = {}, {}
                    for v in nbs(m):
                        if v in block_of and (t[v] < t[m] or not upper_only):
                            cnt[block_of[v]] = cnt.get(block_of[v], 0) + 1
                            near[block_of[v]] = max(near.get(block_of[v], -1), t[v])
                    if cnt:     # most links; equal: the uplink of the closest tier (distribution before core)
                        block_of[m] = min(cnt, key=lambda b: (-cnt[b], -near[b], b))
                        blocks[block_of[m]]["mem"].append(m)
                        changed = True
    assign()
    # switches only below the core (no distribution switch above them): a block below that core switch – then the
    # switches below them follow again; without any uplink: one block at the right end
    while True:
        new = [m for m in members if m not in block_of and any(t[v] < P for v in nbs(m))]
        if not new:
            break
        top = min(t[m] for m in new)
        for m in new:
            if t[m] != top:
                continue
            up = sorted(v for v in nbs(m) if t[v] < P)[0]
            if up not in orphan:
                orphan[up] = len(blocks)
                blocks.append({"units": [], "mem": [], "pod": "dc" if in_dc_pod(m) else "lan"})
            block_of[m] = orphan[up]
            blocks[block_of[m]]["mem"].append(m)
        assign()
    loose = [m for m in members if m not in block_of]
    # devices that were not polled and connect several blocks (a server on two distribution switches): between
    # the blocks, placed at the end
    late = []
    for m in members:
        if m in block_of and not nodes[m].get("managed"):
            bs = {block_of[v] for v in nbs(m) if v in block_of and v != m}
            if len(bs) > 1:
                blocks[block_of[m]]["mem"].remove(m)
                del block_of[m]
                late.append(m)
    loose = [m for m in loose if m not in late]
    # a block head without any switch below it (a WLC, a switch set to this tier by hand): no block of its own –
    # placed in its row next to its neighbours, like the devices between blocks
    for bl in blocks:
        if not bl["mem"]:
            for u in bl["units"]:
                for i in u:
                    del block_of[i]
                    late.append(i)
            bl["units"] = []

    # ---- order of the blocks: short links between blocks and to the core (few crossings)
    upper = [i for i in ids if t[i] < P and i not in block_of and i not in late and i not in loose]
    inter, uplk = {}, {}
    for l in topo["links"]:
        a, b = l["a"], l["b"]
        ba, bb = block_of.get(a), block_of.get(b)
        if ba is not None and bb is not None and ba != bb:
            k = (min(ba, bb), max(ba, bb))
            inter[k] = inter.get(k, 0) + 1
        elif ba is not None and bb is None and b in t and t[b] < P:
            uplk[(ba, b)] = uplk.get((ba, b), 0) + 1
        elif bb is not None and ba is None and a in t and t[a] < P:
            uplk[(bb, a)] = uplk.get((bb, a), 0) + 1

    def label(b):
        us = blocks[b]["units"]
        return min((i for u in us for i in u), default=min(blocks[b]["mem"] or [""]))
    def arrange(order):
        ins = set(order)
        inter_ = {k: w for k, w in inter.items() if k[0] in ins and k[1] in ins}
        uplk_ = {k: w for k, w in uplk.items() if k[0] in ins}

        def cost(order_):
            p = {b: k for k, b in enumerate(order_)}
            c = sum(w * abs(p[a] - p[b]) for (a, b), w in inter_.items())
            acc = {}
            for (b, u), w in uplk_.items():
                s = acc.setdefault(u, [0, 0])
                s[0] += w * p[b]
                s[1] += w
            return c + sum(w * abs(p[b] - acc[u][0] / acc[u][1]) for (b, u), w in uplk_.items())
        if len(order) > 2 and (inter_ or uplk_):
            for _ in range(4):                      # barycentre passes
                p = {b: k for k, b in enumerate(order)}
                upos = {}
                for (b, u), w in uplk_.items():
                    s = upos.setdefault(u, [0, 0])
                    s[0] += w * p[b]
                    s[1] += w

                def bc(b):
                    xs = [(p[o], w) for (a, c), w in inter_.items() for o in ((c,) if a == b else (a,) if c == b else ())]
                    xs += [(upos[u][0] / upos[u][1], w) for (bb, u), w in uplk_.items() if bb == b]
                    return (sum(x * w for x, w in xs) / sum(w for _, w in xs)) if xs else p[b]
                new = sorted(order, key=lambda b: (bc(b), label(b)))
                if cost(new) < cost(order):
                    order = new
            best = cost(order)
            for _ in range(12):                     # swap neighbours while that shortens the links
                better = False
                for k in range(len(order) - 1):
                    o = order[:k] + [order[k + 1], order[k]] + order[k + 2:]
                    c = cost(o)
                    if c < best:
                        order, best, better = o, c, True
                if not better:
                    break

        return order
    order = []
    for pod in ("dc", "lan"):                    # the data center on the left, the campus beside it
        order += arrange(sorted((b for b in range(len(blocks)) if blocks[b]["pod"] == pod and
                                 (blocks[b]["units"] or blocks[b]["mem"])), key=label))
    pos_b = {b: k for k, b in enumerate(order)}
    if loose:
        order.append(len(blocks))
        blocks.append({"units": [], "mem": loose, "pod": "lan"})
        for m in loose:
            block_of[m] = order[-1]

    # ---- inside a block: the distribution switches in a row, the switches below wrapped into rows
    lx, lrow = {}, {}
    rows_of = {}                                 # tier -> number of rows
    extent = {}
    leaf_side = {}
    for b in order:
        bl = blocks[b]
        seq = []
        for k, u in enumerate(sorted(bl["units"], key=lambda u: u[0])):
            kids = sorted((c for i in u for c in children.get(i, ())), key=lambda c: (nodes[c].get("type") != "switch", c))
            if k == 0 and len(bl["units"]) > 1:
                seq += kids + u
            else:
                seq += u + kids
            leaf_side.update({c: t[u[0]] for c in kids})
        x = -(sum(W(i) for i in seq) + IN_GAP * (len(seq) - 1)) / 2
        for i in seq:
            lx[i] = x + W(i) / 2
            lrow[i] = 0
            x += W(i) + IN_GAP
        mem_t = sorted({t[m] for m in bl["mem"]})
        for n_, tier in enumerate(mem_t):
            row = [m for m in bl["mem"] if t[m] == tier]
            key = {}
            for m in row:                        # under the uplinks in this block
                xs = [lx[v] for v in nbs(m) if v in lx and t[v] < tier]
                if xs:
                    key[m] = sum(xs) / len(xs)
            for _ in range(len(row)):            # chained switches: next to their neighbour
                more = False
                for m in row:
                    if m not in key:
                        xs = [key[v] for v in nbs(m) if v in key and t[v] == tier]
                        if xs:
                            key[m] = min(xs) + 0.01
                            more = True
                if not more:
                    break
            # links to other blocks: towards that side
            for m in row:
                if m in key:
                    side = [pos_b.get(block_of.get(v), pos_b.get(b, 0)) - pos_b.get(b, 0) for v in nbs(m)
                            if block_of.get(v) not in (None, b)]
                    if side:
                        key[m] += 40 * (1 if sum(side) > 0 else -1 if sum(side) < 0 else 0)
            row.sort(key=lambda m: (key.get(m, 1e9), m))
            step = max(W(m) for m in row) + IN_GAP
            if n_ > 0 and len(row) > wrap:        # many not polled switches: a grid as well, by their neighbours
                want = {}
                for m in row:
                    xs = [lx[v] for v in nbs(m) if v in lx]
                    want[m] = sum(xs) / len(xs) if xs else 1e9
                row.sort(key=lambda m: (want[m], m))
            if n_ == 0 or len(row) > wrap:       # the first row below: a grid, every second row half a step offset
                wr = wrap if n_ == 0 else max(wrap, math.ceil(math.sqrt(len(row) * 2)))   # many: wider, less tall
                nr = -(-len(row) // wr)
                cols = -(-len(row) // nr)
                for k, m in enumerate(row):
                    r, c = divmod(k, cols)
                    cnt = min(cols, len(row) - r * cols)
                    off = (step / 4 if r % 2 else -step / 4) if nr > 1 else 0
                    lx[m] = (c - (cnt - 1) / 2) * step + off
                    lrow[m] = r
                rows_of[tier] = max(rows_of.get(tier, 1), nr)
            else:                                # further rows (not polled …): below their neighbours
                want = {}
                for m in row:
                    xs = [lx[v] for v in nbs(m) if v in lx]
                    want[m] = sum(xs) / len(xs) if xs else None
                anchored = sorted([m for m in row if want[m] is not None], key=lambda m: (want[m], m))
                end = None
                for m in anchored:
                    s = want[m] - W(m) / 2
                    if end is not None and s < end + IN_GAP:
                        s = end + IN_GAP
                    lx[m] = s + W(m) / 2
                    end = s + W(m)
                cur = (end + IN_GAP) if end is not None else 0
                for m in row:
                    if want[m] is None:
                        lx[m] = cur + W(m) / 2
                        cur += W(m) + IN_GAP
                for m in row:
                    lrow[m] = 0
        allin = [i for u in bl["units"] for i in u] + bl["mem"] + [c for u in bl["units"] for i in u
                                                                  for c in children.get(i, ())]
        if allin:
            extent[b] = (min(lx[i] - W(i) / 2 for i in allin), max(lx[i] + W(i) / 2 for i in allin), allin)

    # ---- y of the tiers (rows of a tier one below the other)
    ybase, y = {}, 40
    for tier in present:
        ybase[tier] = y
        y += (rows_of.get(tier, 1) - 1) * ROW_GAP + Y_GAP
    leaf_y = y          # APs & co. below access switches: a row of their own below all rows

    xc, pos = {}, {}

    def put(i, cx, row=0):
        xc[i] = cx
        tier = leaf_side.get(i, t[i])            # leaves beside a distribution switch: in its row
        pos[i] = {"x": round((cx - W(i) / 2) / 10) * 10, "y": round((ybase[tier] + row * ROW_GAP) / 10) * 10}
    # ---- blocks side by side
    cur, last_pod = 0, None
    for b in order:
        if b not in extent:
            continue
        x0, x1, allin = extent[b]
        if last_pod is not None and blocks[b].get("pod") != last_pod:
            cur += 2 * BLOCK_GAP                 # a wider gap between the data center and the campus
        last_pod = blocks[b].get("pod")
        off = cur - x0
        for i in allin:
            put(i, lx[i] + off, lrow.get(i, 0))
        cur = off + x1 + BLOCK_GAP

    # ---- devices between blocks and block heads without switches below: in their row near their neighbours,
    # at the nearest free place (first the ones whose neighbours stand in the blocks, the others at the end)
    def place_late(items):
        for i in sorted(items):
            nx = [xc[v] for v in nbs(i) if v in xc]
            want = sum(nx) / len(nx) if nx else (max(xc.values()) + BLOCK_GAP if xc else 0)
            y_ = round(ybase[t[i]] / 10) * 10
            others = [(xc[k], W(k)) for k in xc if pos[k]["y"] == y_]

            def clash(c):
                return any(abs(c - ox) < (W(i) + ow) / 2 + IN_GAP for ox, ow in others)
            c = want
            for d in range(0, 2000):      # nearest free place, alternating right / left
                c = want + ((d + 1) // 2) * 20 * (1 if d % 2 else -1)
                if not clash(c):
                    break
            put(i, c)
    place_late([i for i in late if any(v in xc for v in nbs(i))])

    # ---- the rows above the blocks (core, data center, firewall/WAN): centred over their neighbours
    for tier in sorted({t[i] for i in upper}, reverse=True):
        units = units_of([i for i in upper if t[i] == tier])
        placed = []
        for u in units:
            xs = [xc[v] for i in u for v in nbs(i) if v in xc and v not in u]
            if tier >= 1:                        # the campus core: over the campus, not between it and the DC
                lan = [xc[v] for i in u for v in nbs(i) if v in xc and v not in u and
                       v in block_of and blocks[block_of[v]]["pod"] == "lan"]
                xs = lan or xs
            wid = sum(W(i) for i in u) + IN_GAP * (len(u) - 1)
            placed.append([sum(xs) / len(xs) if xs else None, wid, u])
        anch = sorted([g for g in placed if g[0] is not None], key=lambda g: (g[0], g[2][0]))
        wants = [g[0] for g in anch]
        end = None
        for g in anch:
            s = g[0] - g[1] / 2
            if end is not None and s < end + GROUP_GAP:
                s = end + GROUP_GAP
            g[0] = s + g[1] / 2
            end = s + g[1]
        if anch:                                 # pushed apart to the right: centre the row again
            d = sum(wants) / len(wants) - sum(g[0] for g in anch) / len(anch)
            for g in anch:
                g[0] += d
            end += d
        cur = (end + GROUP_GAP) if end is not None else (max(xc.values()) + BLOCK_GAP if xc else 0)
        for g in placed:
            if g[0] is None:
                g[0] = cur + g[1] / 2
                cur += g[1] + GROUP_GAP
        for c, wid, u in placed:
            x = c - wid / 2
            for i in u:
                put(i, x + W(i) / 2)
                x += W(i) + IN_GAP
    place_late([i for i in late if i not in xc])
    return pos, leaf_y


def auto_layout(topo, inv=None, keep=None):
    """Positions {id: {x, y}}. keep: existing positions that are preserved."""
    keep = keep or {}
    t = tiers(topo, inv)
    adj = {}
    for l in topo["links"]:
        adj.setdefault(l["a"], set()).add(l["b"])
        adj.setdefault(l["b"], set()).add(l["a"])
    nodes = {n["id"]: n for n in topo["nodes"]}
    # devices with exactly one polled neighbour (APs, phones, servers …) are placed next to it at the end –
    # they do not take room in the rows (otherwise the rows get wide and other devices end up far away)
    LEAF_TYPES = ("ap", "phone", "unknown", "server")
    children = {}
    for n in topo["nodes"]:
        nb = adj.get(n["id"], set())
        if not n.get("managed") and n.get("type") in LEAF_TYPES and len(nb) == 1:
            par = next(iter(nb))
            if nodes.get(par, {}).get("managed"):
                children.setdefault(par, []).append(n["id"])
    leaves = {c for cs in children.values() for c in cs}
    pos, leaf_y = _block_positions(topo, t, adj, leaves, children, inv)
    if pos:     # shift into view
        mx = min(p["x"] for p in pos.values())
        for p in pos.values():
            p["x"] = round((p["x"] - mx + 40) / 10) * 10
    # Place devices with exactly one polled neighbour (switches not polled, APs, inferred devices)
    # right next to it: beside core (outside), below access switches (as a group). The ones beside a
    # distribution switch already have their place in its block.
    if children:
        xs = [p["x"] for p in pos.values()]
        mid = (min(xs) + max(xs)) / 2 if xs else 0
        fixed = [pos[k] for k in pos if k not in leaves]

        def free(c):
            return not any(abs(c["x"] - q["x"]) < NODE_W + 20 and abs(c["y"] - q["y"]) < NODE_H + 20 for q in fixed)
        rects = []                   # groups below access switches placed so far
        for par in sorted(children, key=lambda p: pos[p]["x"]):
            pp = pos[par]
            kids = sorted((c for c in children[par] if c not in pos),
                          key=lambda c: (nodes[c].get("type") != "switch", c))
            if t.get(par, 3) <= 2:   # core/distribution: to the outer side
                step = -(NODE_W + X_GAP) if pp["x"] <= mid else (NODE_W + X_GAP)
                for i, c in enumerate(kids):
                    cand = {"x": pp["x"] + step * (i + 1), "y": pp["y"]}
                    while not free(cand):
                        cand["x"] += step
                    pos[c] = cand
                    fixed.append(cand)
            elif kids:               # access: as a compact group (grid) below the switch – groups do not mix:
                gap, vg = NODE_W + 30, NODE_H + 40   # where a group would overlap another one, it moves down
                cols = min(len(kids), max(3, math.ceil(math.sqrt(len(kids) * 2))))
                nrow = math.ceil(len(kids) / cols)
                w, h = cols * gap - 30, nrow * vg - 40
                x0 = pp["x"] + NODE_W / 2 - w / 2
                y = max(pp["y"] + Y_GAP, leaf_y)     # below the access rows and the row 'not polled'
                while any(x0 < r[2] + 40 and r[0] < x0 + w + 40 and y < r[3] + 40 and r[1] < y + h + 40
                          for r in rects) or not all(free({"x": x0 + k % cols * gap, "y": y + k // cols * vg})
                                                     for k in range(len(kids))):
                    y += vg
                rects.append((x0, y, x0 + w, y + h))
                for k, c in enumerate(kids):
                    cand = {"x": round((x0 + k % cols * gap) / 10) * 10, "y": round((y + k // cols * vg) / 10) * 10}
                    pos[c] = cand
                    fixed.append(cand)
    auto = {k: dict(v) for k, v in pos.items()}
    for k, v in keep.items():
        if k in pos:
            pos[k] = v
    # new devices: same offset to a kept neighbour as in the automatic arrangement (the kept plan has its own
    # coordinates – the automatic position alone may lie far away from the neighbours)
    if keep:
        for k in pos:
            if k in keep:
                continue
            nb = [v for v in adj.get(k, ()) if v in keep and v in auto]
            if nb:
                pos[k] = {c: round(sum(keep[v][c] + auto[k][c] - auto[v][c] for v in nb) / len(nb) / 10) * 10
                          for c in ("x", "y")}
    # do not place new devices on top of existing ones
    if keep:
        placed = [pos[k] for k in pos if k in keep]
        for k in pos:
            if k in keep:
                continue
            p = pos[k]
            busy = lambda c: any(abs(c["x"] - q["x"]) < NODE_W + 20 and abs(c["y"] - q["y"]) < NODE_H + 20  # noqa: E731
                                 for q in placed)
            if busy(p):     # nearest free place around it (left, right, below), not only to the right
                cands = [{"x": p["x"] + dx * (NODE_W + 40), "y": p["y"] + dy * (NODE_H + 40)}
                         for dx in range(-12, 13) for dy in range(0, 6)]
                cands.sort(key=lambda c: (abs(c["x"] - p["x"]) + 1.5 * abs(c["y"] - p["y"]), c["x"]))
                p = pos[k] = next((c for c in cands if not busy(c)), cands[-1])
            placed.append(p)
    return pos
