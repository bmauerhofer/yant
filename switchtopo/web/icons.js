// simple line icons (inline SVG), 18px
const I = (d) => `<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${d}</svg>`;
const IC = window.IC = {
  topo: I('<rect x="9" y="2" width="6" height="5" rx="1"/><rect x="2" y="17" width="6" height="5" rx="1"/><rect x="16" y="17" width="6" height="5" rx="1"/><path d="M12 7v5M5 17v-5h14v5"/>'),
  stp: I('<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M11 7.5 6 16.5M13 7.5l5 9"/><path d="M8 19h8" stroke-dasharray="2 2"/>'),
  vtp: I('<path d="M12 3 3 8l9 5 9-5-9-5z"/><path d="m3 13 9 5 9-5"/>'),
  arch: I('<rect x="3" y="4" width="18" height="5" rx="1"/><path d="M5 9v10a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9M10 13h4"/>'),
  ntp: I('<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>'),
  poe: I('<path d="M13 2 4 14h7l-1 8 9-12h-7l1-8z"/>'),
  route: I('<circle cx="5" cy="6" r="2.5"/><circle cx="19" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M7.5 6h9M6.3 8.2l4.4 7.6M17.7 8.2l-4.4 7.6"/>'),
  err: I('<path d="M12 3 2 21h20L12 3z"/><path d="M12 10v5M12 18h.01"/>'),
  layers: I('<path d="M12 3 3 8l9 5 9-5-9-5z"/><path d="m3 13 9 5 9-5"/><path d="m3 17 9 5 9-5" opacity=".5"/>'),
  scan: I('<path d="M20 12a8 8 0 1 1-2.3-5.7"/><path d="M20 4v5h-5"/>'),
  dl: I('<path d="M12 4v11M7 10l5 5 5-5"/><path d="M5 20h14"/>'),
  fit: I('<path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/>'),
  plus: I('<path d="M12 5v14M5 12h14"/>'),
  minus: I('<path d="M5 12h14"/>'),
  auto: I('<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="8.5" y="14" width="7" height="7" rx="1"/>'),
  search: I('<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>'),
  chev: I('<path d="m6 9 6 6 6-6"/>'),
  chevl: I('<path d="m15 6-6 6 6 6"/>'),
  chevr: I('<path d="m9 6 6 6-6 6"/>'),
  pin: I('<path d="M9 4h6l-1 6 3 3H7l3-3-1-6z"/><path d="M12 13v7"/>'),
  port: I('<rect x="4" y="6" width="16" height="12" rx="2"/><path d="M8 10v4M12 10v4M16 10v4"/>'),
  ap: I('<path d="M5 12.5a10 10 0 0 1 14 0M8 15.5a6 6 0 0 1 8 0"/><circle cx="12" cy="19" r="1.2"/>'),
  q: I('<rect x="4" y="5" width="16" height="14" rx="2" stroke-dasharray="3 2"/><path d="M10 10a2 2 0 1 1 3 1.7c-.6.4-1 .8-1 1.5M12 16h.01"/>'),
  dev: I('<rect x="7" y="3" width="10" height="18" rx="2"/><path d="M11 17h2"/>'),
  loop: I('<path d="M17 7a6 6 0 1 0 1.5 6"/><path d="M19 4v4h-4"/>'),
  warn: I('<circle cx="12" cy="12" r="9"/><path d="M12 7v6M12 16h.01"/>'),
  vlan: I('<rect x="3" y="4" width="18" height="5" rx="1"/><rect x="3" y="15" width="18" height="5" rx="1"/><path d="M8 9v6M16 9v6"/>'),
  load: I('<path d="M4 20V14M9 20V9M14 20v-7M19 20V4"/>'),
  list: I('<path d="M9 6h11M9 12h11M9 18h11"/><circle cx="4.5" cy="6" r="1"/><circle cx="4.5" cy="12" r="1"/><circle cx="4.5" cy="18" r="1"/>'),
  l3: I('<circle cx="6" cy="12" r="3"/><circle cx="18" cy="6" r="3"/><circle cx="18" cy="18" r="3"/><path d="M9 11l6-4M9 13l6 4"/>'),
};

// device kinds: glyph (24×24 viewBox, stroke only) drawn in the node box, and the name for legend/tooltip
window.KIND_G = {
  sw: '<rect x="2.5" y="4.5" width="19" height="15" rx="2.5"/><path d="M6 10h11l-2.5-2.5M18 14H7l2.5 2.5"/>',
  l3: '<rect x="2.5" y="2.5" width="19" height="19" rx="2.5"/><path d="M12 5.5v13M5.5 12h13M10 7.5l2-2 2 2M10 16.5l2 2 2-2M7.5 10l-2 2 2 2M16.5 10l2 2-2 2"/>',
  router: '<circle cx="12" cy="12" r="9.5"/><path d="M12 5.5v13M5.5 12h13M10 7.5l2-2 2 2M10 16.5l2 2 2-2M7.5 10l-2 2 2 2M16.5 10l2 2-2 2"/>',
  fw: '<rect x="2.5" y="4.5" width="19" height="15" rx="1"/><path d="M2.5 9.5h19M2.5 14.5h19M9 4.5v5M15 9.5v5M9 14.5v5"/>',
  ap: '<path d="M4.5 10.5a10.5 10.5 0 0 1 15 0M7.5 13.5a6 6 0 0 1 9 0"/><circle cx="12" cy="17.5" r="1.4"/>',
  phone: '<path d="M6.5 3.5h3l1.5 4-2 1.5a10 10 0 0 0 5.5 5.5l1.5-2 4 1.5v3a2 2 0 0 1-2 2A15 15 0 0 1 4.5 5.5a2 2 0 0 1 2-2z"/>',
  wlc: '<rect x="2.5" y="12.5" width="19" height="8" rx="2"/><path d="M6 16.5h.01M9 16.5h.01"/><path d="M7 8.5a7 7 0 0 1 10 0M9.5 10.8a3.5 3.5 0 0 1 5 0"/>',
  unm: '<rect x="2.5" y="4.5" width="19" height="15" rx="2.5" stroke-dasharray="3 2"/><path d="M6 10h11l-2.5-2.5M18 14H7l2.5 2.5"/>',
  hub: '<rect x="2.5" y="6.5" width="19" height="11" rx="2" stroke-dasharray="3 2"/><path d="M7 12h.01M12 12h.01M17 12h.01" stroke-width="3"/>',
};
window.KIND_NAME = { sw: "Switch (L2)", l3: "L3 switch", router: "Router", fw: "Firewall / gateway", ap: "Access point",
  wlc: "Wireless controller", phone: "IP phone", unm: "Unmanaged switch", hub: "Hub", other: "Device" };
