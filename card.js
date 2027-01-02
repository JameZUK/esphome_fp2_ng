/**
 * Aqara FP2 card for Home Assistant (esphome_fp2_ng), v2.
 *
 * Live radar map with zones, room boundaries, interference and entrance
 * areas, moving people with trails, and an editor that saves the map to the
 * sensor (needs the `set_map_config` API action, see docs/dashboard.md).
 *
 * Config:
 *   type: custom:aqara-fp2-card
 *   device: <device id>            # pick it in the visual editor
 *   entity_prefix: sensor.fp2_x    # older alternative to `device`
 *   title: Bedroom                 # default: the device name
 *   auto_tracking: true            # live tracking while the card is on screen
 *   show_trails: true
 *   show_grid: true
 *   show_zone_labels: true
 *   show_zone_list: true
 *   display_mode: full             # full | zoomed (crop to the non-excluded area)
 *   heatmap_range: 24h             # first range the heat map shows: 1h | 24h | 7d | 30d
 *   service_prefix: fp2_bedroom    # only if the card can't find the device's actions
 *   entities: { targets: sensor.x_targets, ... }   # only to override discovery
 *
 * The file also holds the radar viewer, custom:aqara-fp2-radar-card (device,
 * title, view: map | log, display_mode): what the radar's tracker is doing,
 * from the radar's own debug text.
 *
 * The DOM is built with createElement/textContent only (no HTML strings).
 */

const CARD_VERSION = "2.10.2";
const GRID = 14; // user grid: 14 x 14 cells of 0.5 m
const MAX_ZONES = 30; // the radar's limit
// The mount, as set_map_config takes it, and the radar column of user
// column 0 for each (GRID_COL_OFFSETS in the component).
const MOUNTS = [["wall", "Wall", "mdi:wall"], ["left_corner", "Left corner", "mdi:arrow-top-left"], ["right_corner", "Right corner", "mdi:arrow-top-right"]];
const MOUNT_OFFSETS = { wall: 1, left_corner: 0, right_corner: 2 };
// Objects on the map: type, name, icon, default width and height in quarter
// metres. Positions and sizes are quarter metres in the radar grid.
const OBJECT_TYPES = [
  ["bed", "Bed", "mdi:bed", 6, 8], ["sofa", "Sofa", "mdi:sofa", 8, 4], ["chair", "Chair", "mdi:chair-rolling", 2, 2],
  ["desk", "Desk", "mdi:desk", 6, 3], ["table", "Table", "mdi:table-furniture", 4, 4], ["tv", "TV", "mdi:television", 5, 1],
  ["wardrobe", "Wardrobe", "mdi:wardrobe", 4, 2], ["door", "Door", "mdi:door", 4, 1], ["window", "Window", "mdi:window-closed-variant", 6, 1],
  ["fan", "Fan", "mdi:fan", 2, 2], ["curtain", "Curtain", "mdi:curtains", 6, 1], ["plant", "Plant", "mdi:sprout", 2, 2],
  ["other", "Other", "mdi:shape-outline", 2, 2],
];
// Sensors whose live tracking was started from a card in this page, for a card
// that comes back when its view is opened again (_wantsLive).
const liveStarted = new Set();
const LIVE_RETRY_MS = 15000;
// What the cards in this page last asked each Report Targets switch for. Its
// state follows a moment later, and Home Assistant can take a card off the
// page and put it back before that.
const switchAsked = new Map(); // entity id -> { state, at }
const SWITCH_CONFIRM_MS = 3000;
const objectType = (t) => OBJECT_TYPES.find(([k]) => k === t) || OBJECT_TYPES[OBJECT_TYPES.length - 1];
// "Add a bed", "Add a TV", "Add another object".
const addObjectText = (k, l) => (k === "other" ? "Add another object" : `Add a ${k === "tv" ? l : l.toLowerCase()}`);
const OBJECTS_MAX = 16;
// What a type's shortcut does: [act, icon, label].
const OBJECT_SHORTCUTS = {
  bed: ["obj-zone", "mdi:vector-square-plus", "Make a zone from it"], sofa: ["obj-zone", "mdi:vector-square-plus", "Make a zone from it"],
  chair: ["obj-zone", "mdi:vector-square-plus", "Make a zone from it"], desk: ["obj-zone", "mdi:vector-square-plus", "Make a zone from it"],
  table: ["obj-zone", "mdi:vector-square-plus", "Make a zone from it"], door: ["obj-exit", "mdi:door-open", "Mark it as an entrance"],
  fan: ["obj-interference", "mdi:signal-off", "Mark it as interference"], curtain: ["obj-interference", "mdi:signal-off", "Mark it as interference"],
  plant: ["obj-interference", "mdi:signal-off", "Mark it as interference"],
};
// The guided setup: one step per part of the editor, in order.
const GUIDE = [
  { key: "name", title: "Name", text: "What is this sensor called? The name is Home Assistant's, shown on every dashboard." },
  { key: "mount", tab: "sensor", title: "Mounting", text: "How is the sensor mounted? Pick the mount, and mirror it if people move the wrong way across the map." },
  { key: "room", tab: "edge", tool: "room", title: "Room", text: "Drag the room's outline with Room, or press Auto-detect: one person walks to the far wall and along both side walls (about 30 s)." },
  { key: "exit", tab: "exit", tool: "box", title: "Entrances", text: "Box the doorways people come in and out through: at least 4 cells wide and 2 deep, one row of them beyond the wall." },
  { key: "objects", tab: "objects", title: "Furniture", text: "Add the bed, sofa, desk and so on from the row above the map, so the map is easy to read (optional)." },
  { key: "zones", tab: "zones", title: "Zones", text: "Add a zone for each area that needs its own presence, or pick a piece of furniture and use Make a zone from it." },
  { key: "done", title: "Done", text: "Press Save and finish to store it all on the sensor." },
];

// Settings the Sensor tab can change (set_map_config "settings"): numbers
// in cm with their ranges; the rest are picked from segments.
const SETTING_NUMBERS = { sleep_bed_height: [1, 150], overhead_height: [150, 400], width: [50, 1000], length: [50, 1000] };
const sameSetting = (a, b) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
const mountName = (m) => (/left/.test(m || "") ? "left_corner" : /right/.test(m || "") ? "right_corner" : "wall");
const TRAIL_MS = 12000;
const TRAIL_POINTS = 40;
const SVG_NS = "http://www.w3.org/2000/svg";

const ZONE_COLORS = ["#4f8ef7", "#b46ee0", "#26a69a", "#f0a030", "#ec5f9a", "#5c6bc0", "#8bc34a", "#a1887f", "#26c6da", "#d4c22a"];
const ZONE_COLOR_NAMES = ["Blue", "Purple", "Teal", "Orange", "Pink", "Indigo", "Green", "Brown", "Cyan", "Yellow"];
// Zone types as in the Aqara app (sent to the radar as 0x0152), grouped by the
// first number of Aqara's type ID: [key, name, the zone sensitivity Aqara
// recommends]. Picking one sets the zone's sensitivity to that. The radar
// itself only acts on Bed.
const ZONE_TYPE_GROUPS = [
  ["Living room", [["television_area", "Television area", 1], ["sofa_area", "Sofa area", 3], ["fitness_area", "Fitness area", 2],
    ["entertainment_area", "Entertainment area", 2], ["reading_area", "Reading area", 3], ["storage_area", "Storage area", 1]]],
  ["Balcony", [["cloth_drying_area", "Cloth drying area", 1], ["green_plant_area", "Green plant area", 1], ["leisure_area", "Leisure area", 1]]],
  ["Bedroom", [["bed", "Bed", 3], ["dressing_table", "Dressing table", 3], ["closet", "Closet", 1], ["desk", "Desk", 3],
    ["deck_chair", "Deck chair", 3], ["wardrobe", "Wardrobe", 1]]],
  ["Dining room", [["dining_table", "Dining table", 3], ["refrigerator", "Refrigerator", 2], ["wine_cabinet", "Wine cabinet", 2]]],
  ["Bathroom", [["shower_area", "Shower area", 2], ["bathtub_area", "Bathtub area", 3], ["toilet_area", "Toilet area", 3]]],
  ["Kitchen", [["wash_basin", "Wash basin", 2], ["cooking_area", "Cooking area", 1]]],
  ["Meeting room", [["conference_table", "Conference table", 3], ["negotiation_area", "Negotiation area", 3]]],
  ["Office", [["office_cubicle", "Office cubicle", 2], ["rest_area", "Rest area", 3]]],
  ["Hallway", [["stairs", "Stairs", 1], ["corridor", "Corridor", 1], ["intersection", "Intersection", 1]]],
];
const ZONE_TYPES = Object.fromEntries(ZONE_TYPE_GROUPS.flatMap(([, ts]) => ts.map(([k, name, sens]) => [k, { name, sens }])));
const SENS_NAMES = ["", "Low", "Medium", "High"];
const TARGET_COLORS = ["#ff9f1c", "#2ec4b6", "#e71d73", "#9b5de5", "#00bbf9", "#f15bb5", "#a7c957", "#fee440", "#ff595e", "#8ac926"];

// 0x0117 byte 12 / 0x0154 posture values. FW1 starts every track at 2 and
// switches to 1 once it sees the person sit down (docs/protocol.md); it never
// sends 3.
const POSTURES = {
  1: { label: "sitting", icon: "mdi:seat-recline-normal" },
  2: { label: "standing", icon: "mdi:human-handsdown" },
  3: { label: "lying", icon: "mdi:bed" },
};

// Occupancy heat map (the sensor's occupancy_heatmap text sensor; format in
// fp2_component.h). 25 cm cells: 32 radar half-columns by 28 rows (7 m),
// time split by posture 0-3 (unknown, sitting, standing, lying).
const HEAT_COLS = 32;
const HEAT_ROWS = 28;
const HEAT_CELLS = HEAT_COLS * HEAT_ROWS;
// [key, label, seconds back]; "all" = everything kept (the Aqara FP2
// integration's archive; the recorder only keeps its keep_days).
const HEAT_RANGES = [
  ["1h", "Last hour", 3600], ["24h", "Last 24 hours", 86400], ["7d", "Last 7 days", 7 * 86400], ["30d", "Last 30 days", 30 * 86400],
  ["90d", "Last 90 days", 90 * 86400], ["1y", "Last year", 365 * 86400], ["all", "All history", null],
];
// Time of day and days of the week, in Home Assistant's time zone.
const HEAT_TOD = [
  ["all", "All day", null], ["morning", "Mornings (6–12)", [6, 7, 8, 9, 10, 11]], ["afternoon", "Afternoons (12–18)", [12, 13, 14, 15, 16, 17]],
  ["evening", "Evenings (18–23)", [18, 19, 20, 21, 22]], ["night", "Nights (23–6)", [23, 0, 1, 2, 3, 4, 5]],
];
const HEAT_DAYS = [["all", "Every day", null], ["weekdays", "Weekdays", [0, 1, 2, 3, 4]], ["weekends", "Weekends", [5, 6]]];
const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const HEAT_FILTERS = [["all", "All"], ["2", "Standing"], ["1", "Sitting"], ["3", "Lying"]];
const HEAT_POSTURE_NAMES = ["posture unknown", "sitting", "standing", "lying"];
// One-hue sequential ramp (6 bins, low to high). In dark mode it runs the
// other way so near-zero recedes into the dark floor.
const HEAT_RAMP = {
  light: ["#b6d5f8", "#84b9f3", "#519ced", "#2370cd", "#1757ac", "#0e3d7e"],
  dark: ["#1757ac", "#2370cd", "#338ced", "#6aabf1", "#9dc8f7", "#cce3fd"],
};

const LAYERS = {
  zones: { label: "Zones", icon: "mdi:vector-square" },
  edge: { label: "Excluded", icon: "mdi:border-none-variant", key: "edge_grid", yaml: "edge_grid" },
  interference: { label: "Interference", icon: "mdi:signal-off", key: "interference_grid", yaml: "interference_grid" },
  exit: { label: "Entrances", icon: "mdi:door-open", key: "exit_grid", yaml: "exit_grid" },
  objects: { label: "Objects", icon: "mdi:sofa-outline" },
  targets: { label: "People", icon: "mdi:account" },
  trails: { label: "Trails", icon: "mdi:chart-timeline-variant" },
};

// role -> [domain, entity_id suffixes]
const ROLES = {
  targets: ["sensor", ["targets"]],
  presence: ["binary_sensor", ["global_presence"]],
  motion: ["binary_sensor", ["global_motion"]],
  people: ["sensor", ["total_people"]],
  report: ["switch", ["report_targets"]],
  mode: ["select", ["operating_mode"]],
  radar_state: ["sensor", ["radar_state"]],
  light: ["sensor", ["ambient_light"]],
  heart_rate: ["sensor", ["heart_rate"]],
  respiration: ["sensor", ["respiration_rate"]],
  radar_debug: ["switch", ["radar_debug_text"]],
  sleep_state: ["sensor", ["sleep_state"]],
  sleep_presence: ["binary_sensor", ["sleep_presence"]],
  fall: ["binary_sensor", ["fall_detected"]],
  heatmap: ["sensor", ["occupancy_heatmap"]],
  mounting_position: ["sensor", ["mounting_position"]],
  confirm_position: ["button", ["confirm_position"]],
  radar_update: ["update", ["radar_firmware"]],
  calibrate_edge: ["button", ["calibrate_room_boundaries"]],
  delete_false_targets: ["button", ["delete_false_targets"]],
  calibrate_interference: ["button", ["calibrate_interference"]],
  clear_edge: ["button", ["clear_room_boundaries"]],
  clear_interference: ["button", ["clear_interference"]],
};

// ---------- DOM helpers ----------

function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false || c === "") continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

// HTML element. props: class, text, style {prop: value}, dataset, on<event>, attributes.
function h(tag, props, ...children) {
  const el = document.createElement(tag);
  let tip = null;
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k === "title") tip = String(v);
    else if (k === "style") for (const [sk, sv2] of Object.entries(v)) el.style.setProperty(sk, sv2);
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  append(el, children);
  if (tip) setTip(el, tip);
  return el;
}

// A title is shown by the card's own tooltip (_bindTips): on hover, on
// keyboard focus and on press and hold, where the browser's title tooltip is
// slow and never shows on a touch screen. An icon-only control also gets it
// as its accessible name.
function setTip(el, text) {
  if (!text) {
    delete el.dataset.tip;
    return;
  }
  el.dataset.tip = text;
  if (!el.hasAttribute("aria-label") && !el.textContent.trim()) el.setAttribute("aria-label", text);
}

// SVG element.
function sv(tag, attrs, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "text") el.textContent = v;
    else if (k === "style") for (const [sk, sv2] of Object.entries(v)) el.style.setProperty(sk, sv2);
    else el.setAttribute(k, String(v));
  }
  return append(el, children);
}

const icon = (name) => h("ha-icon", { icon: name });

// A floor-plan drawing of an object, in its own unrotated box (w x h cells,
// the front towards +y: a bed's headboard, a sofa's back and a door's hinge
// wall are at y = 0). The caller rotates it into place.
function objectDrawing(type, w, h) {
  const r = (x, y, rw, rh, cls, rx = 0.06) => sv("rect", { class: cls, x, y, width: Math.max(rw, 0.01), height: Math.max(rh, 0.01), rx });
  const p = (d, cls) => sv("path", { class: cls, d });
  const m = Math.min(w, h);
  switch (type) {
    case "bed": {
      const head = Math.min(0.22, h * 0.15), pw = (w - 0.3) / 2;
      const out = [r(0, 0, w, h, "o-body", 0.08), r(0, 0, w, head, "o-solid", 0.05)];
      if (w >= 1.2) out.push(r(0.1, head + 0.08, pw, Math.min(0.35, h * 0.2), "o-soft"), r(0.2 + pw, head + 0.08, pw, Math.min(0.35, h * 0.2), "o-soft"));
      else out.push(r(0.1, head + 0.08, w - 0.2, Math.min(0.35, h * 0.2), "o-soft"));
      out.push(p(`M0.06 ${h * 0.55}H${w - 0.06}`, "o-line"));
      return out;
    }
    case "sofa": {
      const back = Math.min(0.25, h * 0.3), arm = Math.min(0.22, w * 0.15);
      const out = [r(0, 0, w, h, "o-body", 0.1), r(0, 0, w, back, "o-solid", 0.08), r(0, 0, arm, h, "o-solid", 0.08), r(w - arm, 0, arm, h, "o-solid", 0.08)];
      const seats = Math.max(1, Math.round((w - 2 * arm) / 0.8));
      for (let i = 1; i < seats; i++) out.push(p(`M${arm + (i * (w - 2 * arm)) / seats} ${back}V${h - 0.06}`, "o-line"));
      return out;
    }
    case "chair":
      return [r(0.05, 0.05, w - 0.1, h - 0.1, "o-body", 0.1), r(0.05, 0.05, w - 0.1, Math.min(0.14, h * 0.25), "o-solid", 0.06)];
    case "desk":
      return [r(0, 0, w, h, "o-body", 0.04), r(w * 0.3, 0.06, w * 0.4, Math.min(0.08, h * 0.15), "o-solid", 0.02), p(`M${w * 0.42} ${h * 0.62}h${w * 0.16}`, "o-line")];
    case "table":
      return w / h > 0.8 && w / h < 1.25
        ? [sv("ellipse", { class: "o-body", cx: w / 2, cy: h / 2, rx: w / 2, ry: h / 2 }), sv("ellipse", { class: "o-line", cx: w / 2, cy: h / 2, rx: w * 0.32, ry: h * 0.32 })]
        : [r(0, 0, w, h, "o-body", 0.08), r(0.12, 0.12, w - 0.24, h - 0.24, "o-line", 0.05)];
    case "tv":
      return [r(0, 0, w, h, "o-solid", 0.03), p(`M${w * 0.35} ${h}h${w * 0.3}`, "o-line")];
    case "wardrobe":
      return [r(0, 0, w, h, "o-body", 0.03), p(`M${w / 2} 0.04V${h - 0.04}`, "o-line"),
        p(`M${w / 2 - 0.08} ${h * 0.45}v${h * 0.1}M${w / 2 + 0.08} ${h * 0.45}v${h * 0.1}`, "o-line")];
    case "door": {
      // The leaf open at 90 degrees from the hinge (x = 0), and its swing.
      return [r(0, 0, w, Math.min(h, 0.12), "o-gap", 0), p(`M0 0V${w}`, "o-leaf"), p(`M0 ${w}A${w} ${w} 0 0 0 ${w} 0`, "o-swing")];
    }
    case "window":
      return [r(0, 0, w, h, "o-glass", 0), p(`M0 ${h / 2}H${w}M${w / 2} 0V${h}`, "o-line")];
    case "fan": {
      const c = m / 2, b = m * 0.42;
      const blades = [0, 120, 240].map((a) => {
        const t = (a * Math.PI) / 180;
        return sv("ellipse", { class: "o-soft", cx: w / 2 + Math.cos(t) * b * 0.5, cy: h / 2 + Math.sin(t) * b * 0.5, rx: b * 0.5, ry: b * 0.18,
          transform: `rotate(${a} ${w / 2 + Math.cos(t) * b * 0.5} ${h / 2 + Math.sin(t) * b * 0.5})` });
      });
      return [sv("circle", { class: "o-body", cx: w / 2, cy: h / 2, r: c }), ...blades, sv("circle", { class: "o-solid", cx: w / 2, cy: h / 2, r: m * 0.1 })];
    }
    case "curtain": {
      const n = Math.max(2, Math.round(w / 0.3)), step = w / n, amp = Math.min(h, 0.2) * 0.6;
      let d = `M0 ${h / 2}`;
      for (let i = 0; i < n; i++) d += `q${step / 4} ${i % 2 ? amp : -amp} ${step / 2} 0t${step / 2} 0`;
      return [p(`M0 0.02H${w}`, "o-line"), p(d, "o-wave")];
    }
    case "plant": {
      const c = m / 2;
      const leaves = [0, 72, 144, 216, 288].map((a) =>
        sv("ellipse", { class: "o-leafy", cx: w / 2, cy: h / 2 - c * 0.45, rx: c * 0.22, ry: c * 0.45, transform: `rotate(${a} ${w / 2} ${h / 2})` }));
      return [sv("circle", { class: "o-body", cx: w / 2, cy: h / 2, r: c }), ...leaves];
    }
    default:
      return [r(0, 0, w, h, "o-body", 0.08)];
  }
}

// Home Assistant's slugify(): strip accents and apostrophes, lowercase,
// everything else to "_".
const slugify = (v) =>
  String(v ?? "")
    .normalize("NFKD")
    .replace(/[̀-ͯ]/g, "")
    .toLowerCase()
    .replace(/['’]/g, "")
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");

// ---------- grid helpers ----------

const emptyCells = (cols = GRID, rows = GRID) => Array.from({ length: rows }, () => Array(cols).fill(false));
const cloneCells = (c) => c.map((r) => r.slice());
const sameCells = (a, b) => a.length === b.length && a.every((r, y) => r.length === b[y].length && r.every((v, x) => v === b[y][x]));
const countCells = (c) => c.reduce((n, r) => n + r.filter(Boolean).length, 0);
// Copies b into a in place: the editor keeps references to its grids.
const copyCellsInto = (a, b) => a.forEach((r, y) => r.forEach((_, x) => (r[x] = b[y][x])));
// base with the rectangle between two cells set to value (the Box tool).
const rectCells = (base, [x0, y0], [x1, y1], value) => {
  const out = cloneCells(base);
  for (let y = Math.min(y0, y1); y <= Math.max(y0, y1); y++)
    for (let x = Math.min(x0, x1); x <= Math.max(x0, x1); x++) out[y][x] = value;
  return out;
};
// base moved by (dx, dy) cells, held back so nothing painted leaves the grid
// (the Move tool).
const shiftCells = (base, dx, dy) => {
  const rows = base.length, cols = base[0]?.length || GRID;
  let minX = cols, maxX = -1, minY = rows, maxY = -1;
  base.forEach((r, y) => r.forEach((v, x) => {
    if (v) { minX = Math.min(minX, x); maxX = Math.max(maxX, x); minY = Math.min(minY, y); maxY = Math.max(maxY, y); }
  }));
  if (maxX < 0) return cloneCells(base);
  dx = Math.max(-minX, Math.min(cols - 1 - maxX, dx));
  dy = Math.max(-minY, Math.min(rows - 1 - maxY, dy));
  const out = emptyCells(cols, rows);
  base.forEach((r, y) => r.forEach((v, x) => { if (v) out[y + dy][x + dx] = true; }));
  return out;
};
// " · 2 people" for a zone's live occupancy, or "".
const liveText = (z) => (z.people ? ` · ${z.people} ${z.people === 1 ? "person" : "people"}` : z.occupied ? " · occupied" : "");

// 56-hex (14x14) or 80-hex (20x16) radar row words (bit 15 = radar column 0) <-> user cells.
function hexToCells(hex, off, cols = GRID, rows = GRID) {
  const cells = emptyCells(cols, rows);
  if (typeof hex !== "string" || hex.length < 4) return cells;
  const maxY = Math.min(rows, Math.floor(hex.length / 4));
  for (let y = 0; y < maxY; y++) {
    const word = parseInt(hex.substr(y * 4, 4), 16) || 0;
    for (let x = 0; x < cols; x++) cells[y][x] = ((word >> (15 - (x + off))) & 1) === 1;
  }
  return cells;
}

// Keeps the radar columns outside the user window as they were in `orig`.
function cellsToHex(cells, off, orig) {
  const rows = cells.length, cols = cells[0]?.length || GRID;
  let windowMask = 0;
  for (let x = 0; x < cols; x++) windowMask |= 1 << (15 - (x + off));
  let out = "";
  for (let y = 0; y < rows; y++) {
    const prev = typeof orig === "string" && orig.length >= (y + 1) * 4 ? parseInt(orig.substr(y * 4, 4), 16) || 0 : 0;
    let word = prev & ~windowMask & 0xffff;
    for (let x = 0; x < cols; x++) if (cells[y][x]) word |= 1 << (15 - (x + off));
    out += word.toString(16).padStart(4, "0");
  }
  return out;
}

const cellsToYaml = (cells) => cells.map((r) => r.map((v) => (v ? "X" : ".")).join("")).join("\n");

// A zone added in the map editor, as YAML for the device config: the zone and
// the four entities the card uses, indented to go under `zones:` after the
// existing zones (a zone's radar ID is its position in the list). Names are
// double-quoted (a JSON string is valid YAML); an ID can't start with a digit.
function zoneYaml(label, cells, sensitivity, type) {
  const name = label.trim() || "New Zone";
  const slug = slugify(name) || "new";
  const id = /^[a-z_]/.test(slug) ? `${slug}_zone` : `zone_${slug}`;
  const q = (v) => JSON.stringify(v);
  return [
    `- id: ${id}`,
    `  name: ${q(name)}`,
    ...(type ? [`  type: ${type}`] : []),
    `  presence_sensitivity: ${["low", "medium", "high"][sensitivity - 1] || "medium"}`,
    "  grid: |-",
    cellsToYaml(cells).replace(/^/gm, "    "),
    "  presence:",
    `    name: ${q(`${name} Presence`)}`,
    "  motion:",
    `    name: ${q(`${name} Motion`)}`,
    "  zone_people_count:",
    `    name: ${q(`${name} People Count`)}`,
    "  posture:",
    `    name: ${q(`${name} Posture`)}`,
  ].join("\n").replace(/^/gm, "    ");
}

// A grid from the sensor as YAML rows, with nothing lost: 14x14 if every cell
// is in the mount's 14 columns and the first 7 m, else the radar's own 20x16.
function hexToYaml(hex, off) {
  const all = hexToCells(hex, 0, 16, 20);
  const fits = all.every((r, y) => r.every((v, x) => !v || (y < GRID && x >= off && x < off + GRID)));
  return cellsToYaml(fits ? hexToCells(hex, off) : all);
}

// The map saved on the sensor as YAML for the device config: what the card
// can change, and the zones with their entities. Zones added in the card stay
// in their spare slots, so they are commented out: as YAML zones too, they
// would be there twice.
function mapYaml(m) {
  const q = (v) => JSON.stringify(v);
  const off = typeof m.grid_col_offset === "number" ? m.grid_col_offset : 1;
  const grid = (key, hex) => [`${key}: |-`, ...hexToYaml(hex, off).split("\n").map((r) => `  ${r}`)];
  const sens = (v) => ["low", "medium", "high"][v - 1] || "medium";
  const out = [
    "# The map saved on the sensor. Under aqara_fp2:, put these in place of",
    "# your own lines. Options that aren't here (filters, zone_approach,",
    "# zone_map_sensor, ...) are unknown to the card: keep yours.",
    `mounting_position: ${mountName(m.mounting_position)}`,
    `left_right_reverse: ${!!m.left_right_reverse}`,
  ];
  const st = m.settings || {}, ys = m.yaml_settings || {};
  const changed = (k) => st[k] != null && !sameSetting(st[k], ys[k]);
  for (const k of ["fall_detection_sensitivity", "sleep_mount_position", "sleep_bed_height", "overhead_height"]) if (changed(k)) out.push(`${k}: ${st[k]}`);
  if (changed("sleep_zone_size"))
    out.push(`sleep_zone_size: ${st.sleep_zone_size.width * 65536 + st.sleep_zone_size.length}  # ${st.sleep_zone_size.width} x ${st.sleep_zone_size.length} cm`);
  if (changed("presence_sensitivity")) out.push("", "# Changed in the card. Set it in your global_zone:", `#   presence_sensitivity: ${sens(st.presence_sensitivity)}`);
  let cut = false; // more zones than fit: the sensor leaves out the rows beyond 7 m
  const full = (o, key) => {
    const hex = o[`${key}_full`] ?? o[key] ?? "";
    if (m.full_rows > GRID && hex.length < 80) cut = true;
    return hex;
  };
  for (const [k, l] of Object.entries(LAYERS)) {
    if (!l.yaml) continue;
    const hex = full(m, l.key);
    // An empty one only if it was emptied in the card.
    if (/[1-9a-f]/i.test(hex) || m.overrides?.[k]) out.push("", ...grid(l.yaml, hex));
  }
  const zone = (z) => {
    const ent = z.entities || {};
    const lines = [`name: ${q(z.label || z.yaml_label || "Zone")}`];
    if (z.yaml_id) lines.unshift(`id: ${z.yaml_id}`);
    if (z.type) lines.push(`type: ${z.type}`);
    lines.push(`presence_sensitivity: ${sens(z.sensitivity)}`, ...grid("grid", full(z, "grid")));
    for (const [k, key] of [["presence", "presence"], ["motion", "motion"], ["people", "zone_people_count"], ["posture", "posture"]])
      if (ent[k]) lines.push(`${key}:`, `  name: ${q(ent[k])}`);
    return lines.map((l, i) => `${i ? "  " : "- "}${l}`);
  };
  const zones = m.zones || [];
  const yours = zones.filter((z) => !z.slot), added = zones.filter((z) => z.slot && (/[1-9a-f]/i.test(z.grid_full ?? z.grid ?? "") || z.label_overridden));
  if (yours.length) out.push("", "zones:", ...yours.flatMap((z, i) => [...(i ? [""] : []), ...zone(z).map((l) => `  ${l}`)]));
  if (added.length) {
    out.push("", "# Added in the card, and kept on the sensor without YAML. To move one here,",
      "# remove its # marks and delete it in the card once this is installed. Its",
      "# entities are new ones in Home Assistant.");
    for (const z of added) {
      const name = z.label || "Zone", slug = slugify(name) || "new";
      const lines = zone({ ...z, yaml_id: /^[a-z_]/.test(slug) ? `${slug}_zone` : `zone_${slug}`,
        entities: Object.fromEntries([["presence", "Presence"], ["motion", "Motion"], ["people", "People Count"], ["posture", "Posture"]].filter(([k]) => z.entities?.[k]).map(([k, s]) => [k, `${name} ${s}`])) });
      out.push("#", ...lines.map((l) => `#   ${l}`));
    }
  }
  if (cut) out.splice(3, 0, "# The sensor has too many zones to report the rows beyond 7 m: they are", "# missing here. Check those of your own grids.");
  return out.map((l) => (l ? `  ${l}` : l)).join("\n");
}

// Path of unit squares for every set cell, the outline between set and unset
// cells, and an X in every set cell.
function cellsPath(cells) {
  const rows = cells.length, cols = cells[0]?.length || GRID;
  let d = "";
  for (let y = 0; y < rows; y++) for (let x = 0; x < cols; x++) if (cells[y][x]) d += `M${x} ${y}h1v1h-1z`;
  return d;
}
function outlinePath(cells) {
  const rows = cells.length, cols = cells[0]?.length || GRID;
  const on = (x, y) => x >= 0 && y >= 0 && x < cols && y < rows && cells[y][x];
  let d = "";
  for (let y = 0; y < rows; y++)
    for (let x = 0; x < cols; x++) {
      if (!cells[y][x]) continue;
      if (!on(x, y - 1)) d += `M${x} ${y}h1`;
      if (!on(x, y + 1)) d += `M${x} ${y + 1}h1`;
      if (!on(x - 1, y)) d += `M${x} ${y}v1`;
      if (!on(x + 1, y)) d += `M${x + 1} ${y}v1`;
    }
  return d;
}
// The room's walls as the boundary found by Auto-detect (or drawn) gives
// them: the sides of open cells that meet an excluded one. The grid's own
// edge is not a wall.
function wallsPath(edge) {
  const rows = edge.length, cols = edge[0]?.length || GRID;
  const ex = (x, y) => x >= 0 && y >= 0 && x < cols && y < rows && edge[y][x];
  let d = "";
  for (let y = 0; y < rows; y++)
    for (let x = 0; x < cols; x++) {
      if (edge[y][x]) continue;
      if (ex(x, y - 1)) d += `M${x} ${y}h1`;
      if (ex(x, y + 1)) d += `M${x} ${y + 1}h1`;
      if (ex(x - 1, y)) d += `M${x} ${y}v1`;
      if (ex(x + 1, y)) d += `M${x + 1} ${y}v1`;
    }
  return d;
}
function crossPath(cells) {
  const rows = cells.length, cols = cells[0]?.length || GRID;
  let d = "";
  for (let y = 0; y < rows; y++)
    for (let x = 0; x < cols; x++) if (cells[y][x]) d += `M${x + 0.25} ${y + 0.25}l0.5 0.5M${x + 0.75} ${y + 0.25}l-0.5 0.5`;
  return d;
}

function decodeTargets(b64) {
  if (!b64 || b64 === "unknown" || b64 === "unavailable") return [];
  try {
    const bin = atob(b64);
    const b = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    const i16 = (o) => {
      const v = (b[o] << 8) | b[o + 1];
      return v > 32767 ? v - 65536 : v;
    };
    const out = [];
    for (let i = 0; i < (b[0] || 0); i++) {
      const o = 1 + i * 14;
      if (o + 14 > b.length) break;
      // 0x0117 record: id, x/y cm, [5-6] 0, [7-8] speed*100, [11] flag,
      // [12] posture (0xFF = none), [13] zone id.
      out.push({ id: b[o], x: i16(o + 1), y: i16(o + 3), speed: i16(o + 7), posture: b[o + 12], zone: b[o + 13] });
    }
    return out;
  } catch (e) {
    return [];
  }
}

// One heat-map summary: [{cell, posture, secs}], or null if it isn't one.
function decodeHeat(b64) {
  if (!b64 || b64 === "unknown" || b64 === "unavailable") return null;
  try {
    const b = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
    if (b.length < 4 || b[0] !== 1) return null;
    const out = [];
    for (let o = 4; o + 3 <= b.length; o += 3) {
      const w = (b[o] << 16) | (b[o + 1] << 8) | b[o + 2];
      const cell = w >>> 14;
      if (cell < HEAT_CELLS) out.push({ cell, posture: (w >> 12) & 3, secs: w & 0xfff });
    }
    return out;
  } catch (e) {
    return null;
  }
}

// Recorder history: when a row was written, in ms.
const rowTime = (row) => (row.lu ? row.lu * 1000 : Date.parse(row.last_updated || row.last_changed || ""));

// When a sensor's value last changed, in ms, by its rows from the recorder, or
// 0. A restart or a lost connection is no change, and neither is the first
// value known, which may be as old as the sensor.
function lastChange(rows) {
  let value = "", at = 0;
  for (const row of rows || []) {
    const now = row.s ?? row.state;
    if (!now || now === "unknown" || now === "unavailable") continue;
    if (value && now !== value) at = rowTime(row);
    value = now;
  }
  return at;
}

function fmtDuration(secs) {
  const s = Math.round(secs);
  if (s < 60) return `${s} s`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min`;
  const hrs = Math.floor(m / 60), mm = m % 60;
  if (hrs < 24) return mm ? `${hrs} h ${mm} min` : `${hrs} h`;
  const d = Math.floor(hrs / 24), hh = hrs % 24;
  return hh ? `${d} d ${hh} h` : `${d} d`;
}

// ---------- suggested zones ----------

const STAY_SECS = 600; // in one heat cell on one day; sitting or lying counts tenfold
const STAY_DAYS = 3;
const SEAT_SECS = 900; // a place where people stay this long on a day of use is a seat

// Places where people stay, as new zones for the map editor. No DOM and no
// Home Assistant in here.
//   days: for each day a list of [heat cell, posture, seconds]
//   map:  the editor's grid { cols, rows, off }, its layers as cells { zones,
//         excluded, interference, entrances }, the zone names in use and the
//         spare zones left { names, slots }
// Returns { zones: [{ cells, name, type, sensitivity, reason }], more: places
// left out for want of a spare zone, still: heat cells left out because
// whatever is there hardly moves, span: the days since the first one with data,
// note: why there are no zones }.
//
// Days count, not hours. Everyone who leaves is still tracked at the door for
// about 10 s, so over a month a doorway collects more hours than a sofa used
// once a week, but on no day does one square of it reach STAY_SECS.
function suggestZones(days, map) {
  const { cols, rows, off } = map;
  // The map cell a heat cell lies in, or null outside the grid.
  const cellOf = (i) => {
    const x = Math.floor((i % HEAT_COLS) / 2) - off, y = Math.floor(Math.floor(i / HEAT_COLS) / 2);
    return i < HEAT_CELLS && x >= 0 && x < cols && y < rows ? [x, y] : null;
  };
  // The heat cells up to r away from one, itself included.
  const around = (i, r) => {
    const x = i % HEAT_COLS, y = Math.floor(i / HEAT_COLS), out = [];
    for (let b = Math.max(0, y - r); b <= Math.min(HEAT_ROWS - 1, y + r); b++)
      for (let a = Math.max(0, x - r); a <= Math.min(HEAT_COLS - 1, x + r); a++) out.push(b * HEAT_COLS + a);
    return out;
  };
  const sum = (v, list) => list.reduce((n, i) => n + v[i], 0);

  // Per day, the heat cells somebody stayed in. Time from before a cell was
  // excluded doesn't count.
  const [secs, sitting, lying, daysStayed] = Array.from({ length: 4 }, () => new Float64Array(HEAT_CELLS));
  const stays = days.map((entries) => {
    const score = new Map(), stayed = new Set();
    for (const [i, posture, s] of entries) {
      const c = cellOf(i), rests = posture === 1 || posture === 3;
      if (!c || map.excluded[c[1]][c[0]]) continue;
      secs[i] += s;
      if (rests) (posture === 1 ? sitting : lying)[i] += s;
      score.set(i, (score.get(i) || 0) + (rests ? 10 * s : s));
    }
    for (const [i, s] of score) if (s >= STAY_SECS) { stayed.add(i); daysStayed[i]++; }
    return stayed;
  });

  // The free part of an area, in one piece of 4 map cells or more, that has the
  // most of these heat cells' time in it.
  const taken = map.zones.map((r, y) => r.map((v, x) => v || map.excluded[y][x] || map.interference[y][x] || map.entrances[y][x]));
  const freePart = (area, core) => {
    const free = area.map((r, y) => r.map((v, x) => v && !taken[y][x]));
    let best = { cells: [], time: 0 };
    for (let y = 0; y < rows; y++) for (let x = 0; x < cols; x++) {
      if (!free[y][x]) continue;
      const cells = [[x, y]], part = emptyCells(cols, rows);
      free[y][x] = false;
      for (const [a, b] of cells) {
        part[b][a] = true;
        for (const [c, d] of [[a - 1, b], [a + 1, b], [a, b - 1], [a, b + 1]]) if (free[d]?.[c]) { free[d][c] = false; cells.push([c, d]); }
      }
      const time = sum(secs, core.filter((i) => { const [c, d] = cellOf(i); return part[d][c]; }));
      if (cells.length >= 4 && time > best.time) best = { cells: part, time };
    }
    return best;
  };

  // The place around the busiest heat cell, then around the busiest one left,
  // and so on. A place reaches 1 m from there at most, so that a desk doesn't
  // swallow the sofa beside it.
  const places = [], still = [];
  let noRoom = 0;
  const open = new Set([...daysStayed.keys()].filter((i) => daysStayed[i]).sort((a, b) => daysStayed[b] - daysStayed[a] || secs[b] - secs[a]));
  for (const first of open) {
    const reach = new Set(around(first, 4)), group = new Set([first]);
    for (const i of group) for (const j of around(i, 1)) if (open.has(j) && reach.has(j)) group.add(j);
    // Its core: the heat cells that hold 90% of its time.
    const core = [];
    let left = 0.9 * sum(secs, [...group]);
    for (const i of [...group].sort((a, b) => secs[b] - secs[a])) {
      if (left <= 0) break;
      core.push(i);
      left -= secs[i];
    }
    // Next to a heat cell of an earlier place with twice the time of its own
    // busiest one, it is only the edge of that place.
    const edge = around(core[0], 1).some((i) => daysStayed[i] && !open.has(i) && secs[i] > 2 * secs[core[0]]);
    // Its area: the map cells around the core, with a margin of 25 cm. What
    // lies outside can be part of the next place.
    const nearby = [...new Set(core.flatMap((i) => around(i, 1)))], area = emptyCells(cols, rows);
    for (const c of nearby.map(cellOf)) if (c) area[c[1]][c[0]] = true;
    open.forEach((i) => { const [x, y] = cellOf(i); if (area[y][x]) open.delete(i); });
    const total = sum(secs, core), on = days.filter((_, d) => core.some((i) => stays[d].has(i))), used = on.length;
    if (used < STAY_DAYS || edge) continue;
    const { cells, time: held } = freePart(area, core);
    if (held < 0.5 * total) {
      noRoom++; // most of it has a zone, or can't have one
      continue;
    }
    // Nobody sits in exactly the same spot every day: when nearly all the time
    // around here lies within half a metre, it is more likely a fan or a plant.
    const half = (i) => [i, i + 1, i + HEAT_COLS, i + HEAT_COLS + 1].reduce((n, j) => n + (group.has(j) ? secs[j] : 0), 0);
    if (Math.max(...nearby.map(half)) > 0.97 * sum(secs, nearby)) {
      still.push(core[0]);
      continue;
    }
    cells.forEach((r, y) => r.forEach((v, x) => { if (v) taken[y][x] = true; }));
    // Its time on the days that count: people who only pass on the others
    // would make a short stay look longer.
    const time = on.flat().reduce((n, [i, , s]) => n + (core.includes(i) ? s : 0), 0);
    places.push({ cells, used, time, sat: sum(sitting, core) / total, lay: sum(lying, core) / total });
  }

  places.sort((a, b) => b.used - a.used || b.time - a.time);
  const names = new Set(map.names.map((n) => n.trim().toLowerCase()));
  const zones = places.slice(0, map.slots).map(({ cells, used, time, sat, lay }) => {
    const posture = lay >= 0.5 ? "mostly lying" : sat >= 0.5 ? "mostly sitting" : lay >= 0.1 ? "partly lying" : sat >= 0.1 ? "partly sitting" : "";
    // The radar can call somebody at a desk "standing" nearly all the time, so
    // a long stay makes a seat too.
    const base = lay >= 0.5 ? "Bed" : sat + lay >= 0.5 || time / used >= SEAT_SECS ? "Seat" : "Place";
    let name = base;
    for (let n = 2; names.has(name.toLowerCase()); n++) name = `${base} ${n}`;
    names.add(name.toLowerCase());
    const spent = time < 5400 ? fmtDuration(time) : `${Math.round(time / 3600)} h`;
    return { cells, name, type: base === "Bed" ? "bed" : "", sensitivity: base === "Place" ? 2 : 3, reason: `${spent} on ${used} days${posture ? `, ${posture}` : ""}` };
  });
  const seen = days.filter((d) => d.length).length, span = seen && days.length - days.findIndex((d) => d.length);
  const note = places.length ? ""
    : seen < STAY_DAYS ? `The heat map has ${seen ? `only ${seen} day${seen > 1 ? "s" : ""} of` : "no"} data yet. Suggestions need ${STAY_DAYS} different days on which people stayed in the same place.`
    : still.length ? "Nothing to suggest."
    : noRoom ? "Every place where people stay already has a zone, or is an entrance or interference."
    : `Nothing to suggest: in the last ${span} days, nobody stayed in the same place for long on ${STAY_DAYS} different days. Walking through doesn't count.`;
  return { zones, more: places.length - zones.length, still, span, note };
}

class AqaraFP2Card extends HTMLElement {
  static getConfigElement() {
    return document.createElement("aqara-fp2-card-editor");
  }

  static getStubConfig(hass) {
    const ent = Object.values(hass?.entities || {}).find(
      (e) => e.platform === "esphome" && /^(sensor\..+_targets|switch\..+_report_targets)$/.test(e.entity_id) && e.device_id,
    );
    return ent ? { device: ent.device_id } : { entity_prefix: "sensor.fp2" };
  }

  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._config = {};
    this._mapConfig = null;
    this._mapError = null;
    this._layers = { zones: true, edge: true, interference: true, exit: true, objects: true, targets: true, trails: true };
    this._trails = new Map();
    this._targetEls = new Map();
    this._edit = null;
    this._selectedTarget = null;
    this._lastUpdate = 0;
    this._pending = null;
    this._actionLookups = new Map(); // device id -> { pending } or { answered, prefix, live, at }
    this._liveSub = null; // the subscription to the device's live positions, through the integration
    this._liveFrame = ""; // the last target list it sent
    this._liveMuted = false; // live tracking was turned off with this card's button
    // The device's entities by the name the YAML gave them, from the Aqara FP2
    // integration: zone entities stay found after a rename in Home Assistant.
    this._zoneEntities = new Map(); // device id -> { pending, entities } or { entities, at }
    // Zones added in the map editor. The sensor can't store them (zones and
    // their entities are built into the firmware), so they stay here until
    // the page reloads or a zone with the same name arrives from the sensor.
    this._draftZones = [];
    this._view = "live";
    this._heat = { range: "24h", filter: "all", tod: "all", days: "all", zone: "room", loading: false, error: null, data: null, key: null,
      fetchedAt: 0, failedAt: 0, lastSeen: null, hover: null, source: null, rows: null, rowsKey: null };
  }

  setConfig(config) {
    if (!config || (!config.device && !config.entity_prefix && !config.entities?.targets)) {
      throw new Error("Pick the FP2 device (or set entity_prefix)");
    }
    const differs = (...keys) => keys.some((k) => JSON.stringify(config[k]) !== JSON.stringify(this._config[k]));
    const changed = JSON.stringify(config) !== JSON.stringify(this._config);
    if (this._edit && differs("device", "entity_prefix", "entities", "service_prefix")) {
      // Another sensor: this edit isn't for its map. Unsaved changes are kept
      // for the next time the editor is opened for the old one.
      this._writeStash();
      this._edit = null;
      this._watchWindow(false);
    }
    this._config = { ...config };
    this._layers.trails = config.show_trails !== false;
    if (HEAT_RANGES.some(([k]) => k === config.heatmap_range)) this._heat.range = config.heatmap_range;
    if (changed) {
      this._resolved = null;
      if (!this._edit) this._mapConfig = null; // an open editor needs it, and no new one is fetched meanwhile
      this._mapError = null;
      this._built = false;
      this._liveMuted = false;
      if (this._hass) this._update(true);
    }
  }

  set hass(hass) {
    this._hass = hass;
    if (!this._built) {
      this._update(true);
      return;
    }
    const wait = 200 - (Date.now() - this._lastUpdate);
    if (wait > 0) {
      if (!this._pending)
        this._pending = setTimeout(() => {
          this._pending = null;
          this._update();
        }, wait);
      return;
    }
    this._update();
  }

  connectedCallback() {
    // Off screen: another browser tab, or the page is going away (which runs
    // no disconnectedCallback).
    this._onPage ??= (ev) => {
      this._pageGone = ev.type === "pagehide" || (ev.type === "pageshow" ? false : this._pageGone);
      this._syncLive();
    };
    document.addEventListener("visibilitychange", this._onPage);
    window.addEventListener("pagehide", this._onPage);
    window.addEventListener("pageshow", this._onPage);
    this._syncLive();
    if (this._edit) this._watchWindow(true);
    // A view change detaches the card, which stops the Auto-detect timers:
    // follow a run that is still going.
    if (this._calib && !this._calib.finished) {
      if (!this._calibPoll && !this._calib.inFlight) this._calibPoll = setTimeout(() => this._pollCalibration(), 0);
      if (!this._calibTick) this._calibTick = setInterval(() => this._renderCalib(), 1000);
      this._renderCalib();
    }
    // A scroll moves the page under the tooltip: hide it.
    this._onTipScroll ??= () => this._hideTip?.();
    window.addEventListener("scroll", this._onTipScroll, { capture: true, passive: true });
  }

  disconnectedCallback() {
    if (this._onTipScroll) window.removeEventListener("scroll", this._onTipScroll, { capture: true });
    this._hideTip?.();
    this._stopCalibTimers();
    clearTimeout(this._refetchSoon);
    clearTimeout(this._refetchLate);
    if (this._pending) clearTimeout(this._pending);
    this._pending = null;
    if (this._onPage) {
      document.removeEventListener("visibilitychange", this._onPage);
      window.removeEventListener("pagehide", this._onPage);
      window.removeEventListener("pageshow", this._onPage);
    }
    this._syncLive();
    if (this._edit) this._writeStash();
    this._watchWindow(false);
  }

  getCardSize() {
    return 9;
  }

  getGridOptions() {
    return { columns: 12, rows: "auto", min_columns: 6 };
  }

  // ---------- entity and action discovery ----------

  _resolve() {
    const hass = this._hass;
    const cfg = this._config;
    const regEntities = hass.entities || {};
    if (this._resolved && this._resolved.reg === regEntities && this._resolved.map === this._mapConfig) return this._resolved;

    let deviceId = cfg.device || null;
    let candidates = [];
    const legacyBase = cfg.entity_prefix ? cfg.entity_prefix.replace(/^[^.]+\./, "") : null;
    if (!deviceId && legacyBase) {
      const t = regEntities[`sensor.${legacyBase}_targets`] || regEntities[`switch.${legacyBase}_report_targets`];
      if (t?.device_id) deviceId = t.device_id;
    }
    if (deviceId) {
      candidates = Object.values(regEntities)
        .filter((e) => e.device_id === deviceId)
        .map((e) => e.entity_id);
    }
    if (!candidates.length && legacyBase) {
      candidates = Object.keys(hass.states).filter((id) => id.split(".")[1]?.startsWith(`${legacyBase}_`));
    }

    const find = (domain, suffixes) =>
      candidates.find((id) => id.startsWith(`${domain}.`) && suffixes.some((s) => id.endsWith(`_${s}`) || id === `${domain}.${s}`)) ||
      null;
    const roles = {};
    for (const [role, [domain, suffixes]] of Object.entries(ROLES)) {
      roles[role] = cfg.entities?.[role] || find(domain, suffixes) || (legacyBase ? `${domain}.${legacyBase}_${suffixes[0]}` : null);
    }

    // Zone entities: the names the sensor reports are the YAML names. The
    // integration maps them to entity IDs; without it, match friendly names.
    const yamlNamed = deviceId ? this._zoneEntities.get(deviceId)?.entities : null;
    const byName = (domain, name) => {
      if (!name) return null;
      const known = yamlNamed?.[name]?.entity_id;
      if (known && known.startsWith(`${domain}.`)) return known;
      const lname = name.toLowerCase();
      const slug = slugify(name);
      return (
        candidates.find((id) => id.startsWith(`${domain}.`) && (hass.states[id]?.attributes?.friendly_name || "").toLowerCase().endsWith(lname)) ||
        candidates.find((id) => id.startsWith(`${domain}.`) && id.endsWith(`_${slug}`)) ||
        (legacyBase ? `${domain}.${legacyBase}_${slug}` : null)
      );
    };
    const zones = (this._mapConfig?.zones || []).map((z, i) => {
      const names = z.entities || { presence: z.name };
      return {
        index: z.index ?? i,
        presence: byName("binary_sensor", names.presence),
        motion: byName("binary_sensor", names.motion),
        people: byName("sensor", names.people),
        posture: byName("sensor", names.posture),
      };
    });

    const device = deviceId ? hass.devices?.[deviceId] : null;
    this._resolved = {
      reg: regEntities,
      map: this._mapConfig,
      deviceId,
      device,
      roles,
      zones,
      servicePrefix: this._servicePrefix(deviceId, device, roles.targets, legacyBase),
    };
    return this._resolved;
  }

  // The device's map actions are esphome.<node name>_get_map_config. The
  // Aqara FP2 integration reads the node name from the ESPHome config entry
  // (_lookupActions), and its answer is final: a guess could pick another
  // FP2's actions, and the editor would save to that unit. Without the
  // integration, the prefix is guessed from the device and entity names,
  // which a renamed device may no longer match.
  _servicePrefix(deviceId, device, targetsId, legacyBase) {
    if (this._config.service_prefix) return this._config.service_prefix;
    const looked = deviceId ? this._actionLookups.get(deviceId) : null;
    if (looked?.pending) return null;
    if (looked?.answered) return looked.prefix;
    const services = Object.keys(this._hass.services?.esphome || {});
    const prefixes = services.filter((s) => s.endsWith("_get_map_config")).map((s) => s.slice(0, -"_get_map_config".length));
    const guesses = [device?.name, device?.name_by_user, legacyBase].filter(Boolean).map(slugify);
    for (const g of guesses) if (prefixes.includes(g)) return g;
    const objectId = targetsId ? targetsId.split(".")[1] : "";
    const byEntity = prefixes.find((p) => objectId.startsWith(`${p}_`));
    if (byEntity) return byEntity;
    return prefixes.length === 1 ? prefixes[0] : guesses[0] || null;
  }

  _hasService(action) {
    const p = this._resolve().servicePrefix;
    return !!(p && this._hass.services?.esphome?.[`${p}_${action}`]);
  }

  // Asks the integration once per device which actions are the device's, then
  // fetches the map. True while the answer is pending. No answer (the card on
  // its own, or an older integration) leaves the guess in _servicePrefix. The
  // answer also says if the integration has the device's live positions.
  _lookupActions(r) {
    if (!r.deviceId || !this._hass.callWS) return false;
    const known = this._actionLookups.get(r.deviceId);
    if (known) return !!known.pending;
    this._actionLookups.set(r.deviceId, { pending: true });
    this._resolved = null;
    this._hass
      .callWS({ type: "aqara_fp2/map_actions", device_id: r.deviceId })
      .then(
        (res) => ({ answered: true, prefix: res?.prefix || null, live: !!res?.live_targets, radarText: res?.radar_text }),
        () => ({ answered: false, prefix: null, live: false })
      )
      .then((answer) => {
        this._actionLookups.set(r.deviceId, { ...answer, at: Date.now() });
        this._resolved = null;
        this._syncLive();
        this._fetchMap();
      });
    return true;
  }

  // Asks the integration for the device's entities by YAML name (again when
  // force is set, after each map fetch and after naming a zone's entities).
  _lookupZoneEntities(deviceId, force) {
    if (!deviceId || !this._hass.callWS) return;
    const known = this._zoneEntities.get(deviceId);
    if (known && (known.pending || !force)) return;
    this._zoneEntities.set(deviceId, { pending: true, entities: known?.entities || null });
    this._hass
      .callWS({ type: "aqara_fp2/zone_entities", device_id: deviceId })
      .then(
        (res) => res?.entities || null,
        () => known?.entities || null
      )
      .then((entities) => {
        this._zoneEntities.set(deviceId, { entities, at: Date.now() });
        this._resolved = null;
        // Draw again with the new entities, but don't rebuild the card: that
        // would empty an open editor and the field somebody is typing in.
        this._staticSig = this._panelSig = null;
        if (this._built) this._update();
      });
  }

  // A spare zone (zone_slots) is in use once it has cells or its own name.
  _slotInUse(ez) {
    return !!ez.adding || countCells(ez.cells) > 0 || (!!ez.label.trim() && ez.label.trim() !== ez.yamlLabel);
  }

  // Makes a spare zone a new one. beforeAdd is kept for "Don't add this zone":
  // the slot as it was just before, which may be a zone deleted earlier in
  // this edit.
  _addInSlot(ez, values) {
    ez.beforeAdd = { label: ez.label, cells: cloneCells(ez.cells), type: ez.type || "", sensitivity: ez.sensitivity };
    Object.assign(ez, { adding: true, label: "", type: "", reason: "", ...values });
  }

  // The zone the editor selects when the current one goes: the first one in
  // use, else a new (YAML) zone, else none (-1). Never an unused spare zone,
  // which is hidden: painting it would claim it unnamed.
  _fallbackZone(e) {
    const inUse = e.zones.findIndex((z) => !z.slot || this._slotInUse(z));
    if (inUse >= 0) return inUse;
    return e.drafts.length ? e.zones.length : -1;
  }

  // Drops an answer older than maxAge so the next fetch asks again: the node
  // may have been renamed while the card is open.
  _forgetLookup(deviceId, maxAge) {
    const known = deviceId ? this._actionLookups.get(deviceId) : null;
    if (!known || known.pending || Date.now() - known.at < maxAge) return false;
    this._actionLookups.delete(deviceId);
    this._resolved = null;
    return true;
  }

  async _fetchMap() {
    if (this._fetching || this._edit) return;
    let r = this._resolve();
    if (this._lookupActions(r)) return;
    if (!this._hasService("get_map_config")) {
      if (this._forgetLookup(r.deviceId, 60000)) {
        r = this._resolve();
        if (this._lookupActions(r)) return;
      }
      this._mapError = "missing_get";
      this._lastFetch = Date.now();
      return;
    }
    this._fetching = true;
    this._lastFetch = Date.now();
    try {
      const res = await this._hass.callService("esphome", `${r.servicePrefix}_get_map_config`, {}, undefined, false, true);
      this._mapConfig = res?.response || {};
      this._mapError = null;
      this._resolved = null;
      this._lookupZoneEntities(r.deviceId, true);
      this._renderStatic(true);
      this._update();
    } catch (e) {
      this._mapError = "fetch_failed";
      console.warn("[FP2 card] get_map_config failed", e);
    } finally {
      this._fetching = false;
    }
  }

  _state(id) {
    return id ? this._hass.states[id] : undefined;
  }

  // ---------- live positions ----------

  // The sensor's Targets entity is disabled in Home Assistant, so positions
  // aren't recorded: they come only from the integration's subscription.
  _unrecorded(r) {
    const id = r.roles.targets;
    return !!(r.deviceId && this._actionLookups.get(r.deviceId)?.live) && !(id && (this._hass.states[id] || this._hass.entities?.[id]));
  }

  _isLive(r) {
    return this._state(r.roles.report)?.state === "on" && (!this._unrecorded(r) || !!this._liveSub);
  }

  _wantsLive(r) {
    if (this._liveMuted || !this.isConnected || document.hidden || this._pageGone) return false;
    return !!(this._edit || this._config.auto_tracking || (this._unrecorded(r) && liveStarted.has(r.deviceId)));
  }

  // Keeps live tracking on only while this card wants it. The integration
  // counts the cards that are watching and works the switch; Home Assistant
  // ends a subscription when its tab goes away. Without the integration the
  // card works the switch itself.
  _syncLive() {
    if (!this._hass) return;
    const r = this._resolve();
    const wants = this._wantsLive(r);
    const lookup = r.deviceId && this._hass.callWS ? this._actionLookups.get(r.deviceId) || { pending: true } : null;
    const device = lookup?.live && this._hass.connection ? r.deviceId : null;
    if (this._liveSub && (!wants || (!lookup?.pending && this._liveSub.device !== device))) this._unsubscribeLive();
    if (!wants) {
      if (this._tracksItself && this._setTracking(false, true)) this._tracksItself = false;
      return;
    }
    if (lookup?.pending) return; // called again with the answer
    // A card that already works the switch keeps to it, unless it needs the
    // subscription for the positions.
    if (device && (!this._tracksItself || this._unrecorded(r))) {
      if (!this._liveSub && Date.now() >= (this._liveRetryAt || 0)) this._subscribeLive(device);
    } else if (!this._tracksItself && this._setTracking(true, true)) this._tracksItself = true;
  }

  _subscribeLive(device) {
    const conn = this._hass.connection;
    const sub = { device, conn, unsub: null };
    this._liveSub = sub;
    const failed = (err) => {
      if (this._liveSub !== sub) return;
      this._unsubscribeLive();
      this._liveRetryAt = Date.now() + LIVE_RETRY_MS;
      if (err) console.warn("[FP2 card] couldn't start live tracking", err);
    };
    // After a lost connection the card asks again itself: the integration may
    // not have started yet, and a failed automatic try isn't repeated.
    sub.ready = () => {
      sub.unsub = null;
      failed();
      this._liveRetryAt = 0;
      this._syncLive();
    };
    conn.addEventListener("ready", sub.ready);
    conn
      .subscribeMessage(
        (ev) => {
          if (this._liveSub === sub) this._onLive(ev);
        },
        { type: this._liveCommand, device_id: device },
        { resubscribe: false }
      )
      .then((unsub) => {
        sub.unsub = unsub;
        if (this._liveSub !== sub) this._endSubscription(sub);
        else if (this._built) this._renderPanels();
      }, failed);
  }

  // What the card subscribes to, and what it does with each message.
  get _liveCommand() {
    return "aqara_fp2/subscribe_targets";
  }

  _onLive(ev) {
    this._liveFrame = ev?.targets || "";
    this._renderTargets();
  }

  _unsubscribeLive() {
    const sub = this._liveSub;
    this._liveSub = null;
    this._liveFrame = "";
    sub.conn.removeEventListener("ready", sub.ready);
    this._endSubscription(sub);
    this._renderTargets();
  }

  _endSubscription(sub) {
    const unsub = sub.unsub;
    sub.unsub = null;
    // Rejects if the connection is gone, and the subscription with it.
    if (unsub) Promise.resolve(unsub()).catch(() => {});
  }

  // Someone asks for live tracking now, whatever happened to it before.
  _startLive() {
    this._liveMuted = false;
    this._liveRetryAt = 0;
    if (this._liveSub && !this._isLive(this._resolve())) this._unsubscribeLive();
    this._tracksItself = false;
    this._syncLive();
  }

  // The live button. While positions are recorded it is the Report Targets
  // switch, for everyone. While they aren't, it is about this card only.
  _toggleLive() {
    const r = this._resolve();
    const on = !this._isLive(r);
    if (!this._unrecorded(r)) {
      if (this._state(r.roles.report)) this._setTracking(on, false);
      return;
    }
    liveStarted[on ? "add" : "delete"](r.deviceId);
    if (on) this._startLive();
    else {
      this._liveMuted = true;
      this._syncLive();
    }
    this._renderPanels();
  }

  // Works the switch. `auto`: for this card, which turns it off again when it
  // goes. That is noted in the browser too, so a card that was cut off (a
  // crash, a killed app) doesn't leave it on for good. False if the switch
  // can't be used now.
  _setTracking(on, auto) {
    const id = this._resolve().roles.report;
    let state = this._state(id)?.state;
    if (state !== "on" && state !== "off") return false;
    const asked = switchAsked.get(id);
    if (asked && Date.now() - asked.at < SWITCH_CONFIRM_MS) state = asked.state;
    const work = (service) => {
      switchAsked.set(id, { state: service === "turn_on" ? "on" : "off", at: Date.now() });
      this._hass.callService("switch", service, { entity_id: id });
    };
    const key = `aqara-fp2-card:auto-tracked:${id}`;
    let noted = false;
    try {
      noted = localStorage.getItem(key) === "1";
      if (auto && on && state === "off") localStorage.setItem(key, "1");
      else if (!on || !auto) localStorage.removeItem(key);
    } catch (_) {
      // no storage: this card's own note is enough while the page lives
    }
    if (on && state === "off") {
      work("turn_on");
      if (auto) this._autoTracked = true;
    } else if (on && auto && noted) {
      this._autoTracked = true;
    } else if (!on) {
      if (state === "on" && (!auto || this._autoTracked)) work("turn_off");
      this._autoTracked = false;
    }
    return true;
  }

  // Records positions in Home Assistant, or not: enables or disables the
  // Targets entity. Home Assistant's own setting, so it isn't part of Save.
  async _setRecorded(record) {
    const id = this._resolve().deviceId;
    try {
      await this._hass.callWS({ type: "aqara_fp2/record_targets", device_id: id, record });
      this._recordSet = record;
      this._toast(record ? "Positions are recorded again. Home Assistant needs about 30 seconds to start." : "Positions are no longer recorded");
    } catch (err) {
      this._toast(`Couldn't change it: ${err?.message || err}`);
    }
    if (this._edit) this._renderEditor();
  }

  _moreInfo(entityId) {
    if (!entityId) return;
    this.dispatchEvent(new CustomEvent("hass-more-info", { detail: { entityId }, bubbles: true, composed: true }));
  }

  // ---------- auto-detect (room boundaries, interference) ----------

  // Follow one run: press the button (or follow a press made elsewhere),
  // poll the map every 2 s until the sensor reports the result.
  _startCalibration(kind, press) {
    const r = this._resolve();
    const key = LAYERS[kind].key;
    this._stopCalibTimers();
    this._calib = { kind, key, prevHex: this._layerHex(this._mapConfig, key) ?? null, startedAt: Date.now(), status: null, polledAt: 0, finished: false, result: null, legacy: false };
    if (press) {
      const id = r.roles[kind === "edge" ? "calibrate_edge" : "calibrate_interference"];
      if (id) this._hass.callService("button", "press", { entity_id: id });
    }
    this._calibPoll = setTimeout(() => this._pollCalibration(), 1500);
    this._calibTick = setInterval(() => this._renderCalib(), 1000);
    this._renderCalib();
  }

  _stopCalibTimers() {
    clearTimeout(this._calibPoll);
    clearInterval(this._calibTick);
    this._calibPoll = this._calibTick = null;
  }

  async _pollCalibration() {
    const c = this._calib;
    if (!c || c.finished || !this._hass) return;
    const r = this._resolve();
    let res = null;
    // A poll in flight keeps the loop going if the card is attached again
    // before it returns: connectedCallback starts no second one meanwhile.
    c.inFlight = true;
    try {
      res = (await this._hass.callService("esphome", `${r.servicePrefix}_get_map_config`, {}, undefined, false, true))?.response || null;
    } catch (err) {
      console.warn("[FP2 card] get_map_config during Auto-detect failed", err);
    } finally {
      c.inFlight = false;
    }
    // Detached while the call was out: connectedCallback picks it up again.
    if (this._calib !== c || c.finished || !this.isConnected) return;
    const elapsed = Date.now() - c.startedAt;
    if (res) {
      const st = res.calibration?.[c.kind] || null;
      c.legacy = !res.calibration;
      c.status = st;
      c.frameMs = res.calibration?.frame_ms || c.frameMs;
      c.polledAt = Date.now();
      // A result from this run: done after it started (not an earlier run's).
      const thisRun = st && (st.state === "done" || st.state === "no_result") && (st.age_ms ?? Infinity) < elapsed + 1000;
      if (thisRun) return this._finishCalibration(res, st);
      if (c.legacy && (this._layerHex(res, c.key) ?? null) !== c.prevHex) return this._finishCalibration(res, { state: "done" });
      if (c.legacy && elapsed > (c.kind === "edge" ? 60000 : 30000)) return this._finishCalibration(res, { state: "done", unchanged: true });
    }
    if (elapsed > 150000) return this._finishCalibration(res, { state: "no_result", reason: "no answer from the sensor" });
    this._calibPoll = setTimeout(() => this._pollCalibration(), 2000);
    this._renderCalib();
  }

  _finishCalibration(res, st) {
    const c = this._calib;
    this._stopCalibTimers();
    c.finished = true;
    c.status = st;
    if (st.state === "done" && res) {
      const freshHex = this._layerHex(res, c.key);
      const fresh = this._toCells(freshHex), prev = this._toCells(c.prevHex);
      const added = fresh.map((row, y) => row.map((v, x) => v && !prev[y][x]));
      c.result = { cells: st.cells ?? countCells(fresh), total: st.cells_total, added: countCells(added) ? added : null, addedCount: countCells(added), unchanged: !!st.unchanged };
      const e = this._edit;
      if (e) {
        // The result is on the sensor already: make it the editor's starting
        // point, so Save doesn't see it as a change made elsewhere. Edits
        // made to that layer meanwhile are kept.
        const untouched = sameCells(e.layers[c.kind], e.orig.layers[c.kind]);
        const patch = { [c.key]: res[c.key] };
        if (typeof res[`${c.key}_full`] === "string") patch[`${c.key}_full`] = res[`${c.key}_full`];
        e.baseMap = { ...e.baseMap, ...patch };
        this._mapConfig = { ...this._mapConfig, ...patch };
        e.orig.layers[c.kind] = cloneCells(fresh);
        if (untouched) e.layers[c.kind] = cloneCells(fresh);
        e.rev++;
        this._renderEditor();
      } else {
        this._mapConfig = res;
      }
    }
    this._renderStatic(true);
    this._renderCalib();
  }

  // Put back the grid the sensor had before the run.
  async _calibUndo() {
    const c = this._calib;
    if (!c) return;
    const e = this._edit;
    if (e) {
      this._record();
      e.layers[c.kind] = this._toCells(c.prevHex);
      e.rev++;
      this._calib = null;
      this._renderStatic(true);
      this._renderEditor();
      this._renderCalib();
      this._toast("The previous grid is back in the editor. Press Save to store it.");
      return;
    }
    const r = this._resolve();
    try {
      const res = await this._hass.callService("esphome", `${r.servicePrefix}_set_map_config`, { config: JSON.stringify({ [c.key]: c.prevHex ?? "" }) }, undefined, false, true);
      const out = res?.response || {};
      if (!out.success) throw new Error(out.error || "the sensor didn't accept the grid");
      this._toast("The previous grid is back on the sensor");
    } catch (err) {
      this._toast(`Couldn't put it back: ${err?.message || err}`);
    }
    this._calib = null;
    this._fetchMap();
    this._renderCalib();
  }

  _renderCalib() {
    const el = this._els?.calib;
    if (!el) return;
    const c = this._calib;
    if (!c) {
      el.hidden = true;
      el.replaceChildren();
      return;
    }
    el.hidden = false;
    const edge = c.kind === "edge";
    const what = edge ? "room boundaries" : "interference";
    const st = c.status || {};
    const kids = [];
    if (!c.finished) {
      const frames = st.frames, done = Math.min(st.frames_done ?? 0, frames ?? 0);
      // Time left from the sensor's own frame count, counted down between polls.
      const since = c.polledAt ? Date.now() - c.polledAt : 0;
      const left = st.remaining_ms != null ? Math.max(0, st.remaining_ms - since) : null;
      // Share of the run's frames done, counted on between polls.
      const pct = !frames ? null
        : Math.min(99, Math.round(100 * (left != null && c.frameMs ? 1 - left / (frames * c.frameMs) : done / frames)));
      const elapsed = Math.round((Date.now() - c.startedAt) / 1000);
      kids.push(h("div", { class: "calib-head" }, icon("mdi:auto-fix"),
        h("b", { text: st.state === "running" ? `Detecting ${what}` : `Starting Auto-detect (${what})` }),
        h("span", { class: "spacer" }),
        h("span", { class: "calib-time", text: left != null && st.state === "running" ? `about ${Math.ceil(left / 1000)} s left` : `${elapsed} s` })));
      kids.push(h("div", { class: "calib-text", text: edge
        ? "One person walks to the far wall and along both side walls, into the corners. Everyone else stays out: the sensor follows one person."
        : "Leave the room empty, also for 15 s after it ends, and keep fans and curtains as they usually are. People aren't shown while it runs." }));
      kids.push(h("div", { class: `calib-bar${pct == null ? " indeterminate" : ""}`, role: "progressbar", "aria-valuemin": 0, "aria-valuemax": 100, "aria-valuenow": pct ?? undefined },
        h("div", { class: "calib-fill", style: { width: `${pct ?? 30}%` } })));
      if (c.legacy) kids.push(h("div", { class: "hint small", text: "This sensor's firmware doesn't report progress: the map updates when it sends its result." }));
    } else if (st.state === "done") {
      const res = c.result || {};
      const line = edge
        ? res.unchanged ? "Auto-detect finished; the boundary looks the same as before."
          : res.total === 0 ? "The sensor didn't follow anyone while it ran, so nothing is excluded. Try again with one person walking where the sensor sees them."
          : res.cells ? `Room boundaries found: ${res.cells} cells outside the room are excluded${res.addedCount ? ` (${res.addedCount} new, highlighted)` : ""}.`
          : "Nothing inside the map is excluded: the walk reached beyond its edges."
        : res.unchanged ? "Auto-detect finished; interference looks the same as before."
          : res.cells ? `Interference found in ${res.cells} cell${res.cells === 1 ? "" : "s"}${res.addedCount ? ` (${res.addedCount} new, highlighted)` : ""}.`
          : "No interference found.";
      kids.push(h("div", { class: "calib-head" }, icon("mdi:check-circle-outline"), h("b", { text: line })));
      kids.push(h("div", { class: "row" },
        c.prevHex != null && !res.unchanged ? h("button", { class: "btn", dataset: { act: "calib-undo" }, title: "Put back the grid from before Auto-detect" }, icon("mdi:undo"), "Undo") : null,
        edge && res.cells && !this._zoomed() ? h("button", { class: "btn", dataset: { act: "calib-zoom" } }, icon("mdi:magnify-plus-outline"), "Zoom to the room") : null,
        h("span", { class: "spacer" }),
        h("button", { class: "btn subtle", dataset: { act: "calib-dismiss" } }, "Done")));
    } else {
      kids.push(h("div", { class: "calib-head" }, icon("mdi:alert-circle-outline"), h("b", { text: `Auto-detect (${what}) didn't finish: ${st.reason || "the sensor sent no result"}.` })));
      kids.push(h("div", { class: "row" }, h("span", { class: "spacer" }), h("button", { class: "btn subtle", dataset: { act: "calib-dismiss" } }, "OK")));
    }
    el.className = `calib${c.finished ? (st.state === "done" ? " done" : " failed") : ""}`;
    el.replaceChildren(...kids);
  }

  _toast(message) {
    this.dispatchEvent(new CustomEvent("hass-notification", { detail: { message }, bubbles: true, composed: true }));
  }

  // ---------- model ----------

  get _mount() {
    if (this._edit?.mount) return this._edit.mount;
    return mountName(this._mapConfig?.mounting_position);
  }

  get _fullGrid() {
    const m = this._mapConfig;
    return !!(m && this._mount === "wall" && typeof m.edge_grid_full === "string" && m.edge_grid_full.length >= 80);
  }

  get _gridCols() {
    return this._fullGrid ? 16 : GRID;
  }

  get _gridRows() {
    return this._fullGrid ? 20 : GRID;
  }

  get _off() {
    if (this._fullGrid) return 0;
    if (this._edit?.mount) return MOUNT_OFFSETS[this._edit.mount];
    const o = this._mapConfig?.grid_col_offset;
    return typeof o === "number" ? o : 1;
  }

  // Where the sensor is on the map (x in user cells, at the top of row 0) and
  // how far it is turned from looking straight down the map, in degrees. On a
  // corner mount the radar's Zone Detection firmware turns every position by
  // 45 degrees: the walls then run along the edges of the grid, and the sensor
  // is in its corner. The fall firmware doesn't turn them.
  get _sensorPlace() {
    const mount = /fall/i.test(this._mode()) ? "wall" : this._mount;
    if (mount === "left_corner") return { x: 0, turn: -45 };
    if (mount === "right_corner") return { x: this._gridCols, turn: 45 };
    return { x: 8 - this._off, turn: 0 }; // radar x = 0
  }

  _layerHex(map, key) {
    return this._fullGrid ? (map?.[`${key}_full`] ?? map?.[key]) : map?.[key];
  }

  _zoneHex(z) {
    return this._fullGrid ? (z?.grid_full ?? z?.grid) : z?.grid;
  }

  _toCells(hex) {
    return hexToCells(hex, this._off, this._gridCols, this._gridRows);
  }

  _emptyCells() {
    return emptyCells(this._gridCols, this._gridRows);
  }

  _objects() {
    if (this._edit?.objects) return this._edit.objects;
    return Array.isArray(this._mapConfig?.objects) ? this._mapConfig.objects : [];
  }

  // An object's box in user-grid cells for the mount in use.
  _objBox(o) {
    return { x: o.x / 2 - this._off, y: o.y / 2, w: o.w / 2, h: o.h / 2 };
  }

  // User cells an object covers (for the shortcuts): at least half the cell
  // each way, or all of the object's own width or depth where it is thinner
  // than half a cell (a door, a window).
  _objCells(o) {
    const b = this._objBox(o), cols = this._gridCols, rows = this._gridRows, cells = emptyCells(cols, rows);
    const need = (size) => Math.min(0.5, size) - 1e-6;
    for (let y = 0; y < rows; y++)
      for (let x = 0; x < cols; x++) {
        const ox = Math.min(x + 1, b.x + b.w) - Math.max(x, b.x), oy = Math.min(y + 1, b.y + b.h) - Math.max(y, b.y);
        if (ox > 0 && oy > 0 && ox >= need(b.w) && oy >= need(b.h)) cells[y][x] = true;
      }
    return cells;
  }

  // User cells to mark as the entrance at a door: its own, but at least four
  // along the wall and two across it, as the radar misses people at a smaller
  // one. The second row goes to the other side of the wall: where the excluded
  // area begins (or ends, if the door is drawn in it), else away from the
  // sensor.
  _doorCells(o) {
    const own = this._objCells(o);
    if (!countCells(own)) return own; // outside the grid
    const b = this._objBox(o), mx = b.x + b.w / 2, my = b.y + b.h / 2, cols = this._gridCols, rows = this._gridRows;
    const alongX = b.w === b.h ? !(o.rot % 2) : b.w > b.h;
    const edge = this._layerCells("edge"), x = Math.floor(mx), y = Math.floor(my);
    const excluded = (d) => !!(alongX ? edge[y + d]?.[x] : edge[y]?.[x + d]);
    // The sensor's column. On a corner mount the radar turns its positions by
    // 45 degrees, which puts the sensor in the grid's corner.
    const sx = { left_corner: 0, right_corner: cols }[this._mount] ?? 8 - this._off;
    const after = excluded(1) === excluded(-1) ? alongX || mx > sx : excluded(1) !== excluded(0);
    // First and last cell in one direction: the door's own, then the next ones
    // at the end nearer to mid, until there are n.
    const grow = (at, size, n, max, mid) => {
      let lo = Math.max(0, Math.floor(at)), hi = Math.min(max, Math.ceil(at + size));
      while (hi - lo < n) {
        if (lo > 0 && (hi === max || mid - lo < hi - mid)) lo--;
        else hi++;
      }
      return [lo, hi - 1];
    };
    const [x0, x1] = alongX ? grow(b.x, b.w, 4, cols, mx) : grow(b.x, b.w, 2, cols, after ? cols : 0);
    const [y0, y1] = alongX ? grow(b.y, b.h, 2, rows, after ? rows : 0) : grow(b.y, b.h, 4, rows, my);
    return rectCells(this._emptyCells(), [x0, y0], [x1, y1], true);
  }

  _layerCells(layer) {
    if (this._edit) return this._edit.layers[layer];
    return this._toCells(this._layerHex(this._mapConfig, LAYERS[layer].key));
  }

  // withDrafts: also the editor's new zones, after the sensor's (the map and
  // the zone picker; everything else uses only the sensor's zones).
  _zoneModels(withDrafts) {
    const r = this._resolve();
    const src = this._mapConfig?.zones || [];
    const drafts = withDrafts && this._edit ? this._edit.drafts : [];
    return src.map((z, i) => {
      const ents = r.zones[i] || {};
      const ez = this._edit?.zones[i];
      const zcells = ez ? ez.cells : this._toCells(this._zoneHex(z));
      // An unused spare zone: hidden everywhere until Add zone takes it.
      const unused = !!z.slot && (ez ? !this._slotInUse(ez) : !countCells(zcells) && !z.label_overridden);
      const presence = this._state(ents.presence);
      const people = this._state(ents.people);
      const posture = this._state(ents.posture);
      const motion = this._state(ents.motion);
      return {
        index: z.index ?? i,
        id: z.id,
        label: (ez?.adding && (ez.label.trim() || "New zone")) || (ez && ez.label.trim()) || z.label || (z.name || "").replace(/ (Presence|Occupancy)$/i, "") || `Zone ${i + 1}`,
        color: ZONE_COLORS[((ez ? ez.color : z.color) || 0) ? (ez ? ez.color : z.color) - 1 : i % ZONE_COLORS.length],
        colorIndex: (ez ? ez.color : z.color) || 0,
        slot: z.slot || 0,
        unused,
        cells: zcells,
        sensitivity: this._edit ? this._edit.zones[i].sensitivity : z.sensitivity || 2,
        occupied: presence?.state === "on",
        unknown: !!presence && presence.state !== "on" && presence.state !== "off",
        motion: motion?.state === "on",
        people: people && !isNaN(parseFloat(people.state)) ? parseFloat(people.state) : null,
        posture: posture && !["none", "unknown", "unavailable"].includes(posture.state) ? posture.state : null,
        entities: ents,
      };
    }).concat(drafts.map((d, j) => ({
      index: null,
      id: null,
      draft: true,
      label: d.label.trim() || "New zone",
      color: ZONE_COLORS[(src.length + j) % ZONE_COLORS.length],
      cells: d.cells,
      sensitivity: d.sensitivity,
      occupied: false,
      motion: false,
      people: null,
      posture: null,
      entities: {},
    })));
  }

  _mode() {
    return this._state(this._resolve().roles.mode)?.state || "";
  }

  // ---------- rendering ----------

  _update(force) {
    this._lastUpdate = Date.now();
    if (!this._hass) return;
    if (!this._built || force) {
      this._build();
      if (this._edit && this._mapConfig) this._renderEditor();
    }
    this._maybeRefetchMap();
    if (this._view === "heat") this._maybeRefreshHeat();
    this._renderStatic();
    this._renderTargets();
    this._renderPanels();
    this._renderCalib();
  }

  // Fetch the map on first load, retry after an error, and refresh it when a
  // room-setup button is pressed (Clear lands at once, Auto-detect after about
  // a minute) and every 2 minutes, so changes made outside the card show up.
  _maybeRefetchMap() {
    if (this._fetching || this._edit) return;
    const now = Date.now();
    const since = now - (this._lastFetch || 0);
    if (!this._mapConfig) {
      const retry =
        this._mapError === "fetch_failed" ? since > 30000 : this._mapError === "missing_get" ? this._hasService("get_map_config") || since > 60000 : true;
      if (retry) this._fetchMap();
      return;
    }
    const r = this._resolve();
    // A Calibrate button pressed elsewhere (its state is the press time):
    // follow that run too.
    for (const [kind, role] of [["edge", "calibrate_edge"], ["interference", "calibrate_interference"]]) {
      const st = this._state(r.roles[role])?.state;
      const seen = this._calibSeen?.[kind];
      this._calibSeen = { ...this._calibSeen, [kind]: st };
      if (seen !== undefined && st !== seen && st && st !== "unknown" && st !== "unavailable" && !(this._calib && this._calib.kind === kind && !this._calib.finished))
        this._startCalibration(kind, false);
    }
    const sig = ["calibrate_edge", "calibrate_interference", "clear_edge", "clear_interference"].map((k) => this._state(r.roles[k])?.state).join("|");
    if (this._setupSig !== undefined && sig !== this._setupSig) {
      clearTimeout(this._refetchSoon);
      clearTimeout(this._refetchLate);
      this._refetchSoon = setTimeout(() => this._fetchMap(), 3000);
      this._refetchLate = setTimeout(() => this._fetchMap(), 75000);
    }
    this._setupSig = sig;
    if (since > 120000) this._fetchMap();
  }

  _build() {
    this._built = true;
    const root = this.shadowRoot;
    root.replaceChildren();
    const els = {};
    els.title = h("div", { class: "title" });
    els.subtitle = h("div", { class: "subtitle" });
    els.live = h("button", {
      class: "icon-btn live",
      "aria-label": "Live tracking",
      onclick: () => this._toggleLive(),
    }, icon("mdi:crosshairs-gps"));
    els.heat = h("button", {
      class: "icon-btn heat",
      "aria-label": "Heat map",
      title: "Heat map: where people spent time",
      onclick: () => this._setView(this._view === "heat" ? "live" : "heat"),
    }, icon("mdi:blur"));
    els.zoom = h("button", {
      class: "icon-btn zoom",
      "aria-label": "Zoom to the room",
      hidden: true,
      onclick: () => this._setZoom(!this._zoomed()),
    }, icon("mdi:fit-to-page-outline"));
    els.ghost = h("button", {
      class: "icon-btn ghost",
      "aria-label": "Clear ghost targets",
      title: "Clear ghost targets (Delete False Targets). It clears everyone tracked, real people too; someone who sits still may not come back until they move",
      hidden: true,
      onclick: () => {
        const id = this._resolve().roles.delete_false_targets;
        if (!id) return;
        this._hass.callService("button", "press", { entity_id: id });
        this._toast("Clearing ghost targets on the sensor");
      },
    }, icon("mdi:ghost-off-outline"));
    els.edit = h("button", {
      class: "icon-btn edit",
      "aria-label": "Edit map",
      title: "Edit map",
      onclick: () => (this._edit ? this._requestCancel() : this._startEdit()),
    }, icon("mdi:pencil-ruler"));
    els.chips = h("div", { class: "chips" });
    els.banner = h("div", { class: "banner", hidden: true });
    els.heatBar = h("div", { class: "heat-bar", hidden: true });
    els.heatTip = h("div", { class: "heat-tip", hidden: true, role: "status" });
    els.svg = sv("svg", { class: "map", role: "img", "aria-label": "Radar map" });
    els.labels = h("div", { class: "labels" });
    els.overlay = h("div", { class: "overlay" }, els.labels, els.heatTip);
    els.wrap = h("div", { class: "map-wrap" }, els.svg, els.overlay);
    els.legend = h("div", { class: "legend" });
    els.editor = h("div", { class: "editor", hidden: true });
    // Above the map while editing: the guide, the tabs and the drawing tools,
    // so the controls used while drawing are next to the map.
    els.editbar = h("div", { class: "editor editbar", hidden: true });
    // Auto-detect in progress, or its result, above the map.
    els.calib = h("div", { class: "calib", hidden: true, role: "status" });
    els.panel = h("div", { class: "panel" });

    root.append(
      h("style", { text: STYLES }),
      h("ha-card", {},
        h("div", { class: "header" }, h("div", { class: "titles" }, els.title, els.subtitle), h("div", { class: "actions" }, els.zoom, els.ghost, els.live, els.heat, els.edit)),
        els.chips, els.banner, els.heatBar, els.editbar, els.calib, els.wrap, els.legend, els.editor, els.panel),
    );
    this._els = els;
    this._bindTips(root);

    // delegated clicks
    const moreInfoFrom = (e) => {
      const b = e.target.closest("[data-entity]");
      if (b) this._moreInfo(b.dataset.entity);
    };
    els.chips.addEventListener("click", moreInfoFrom);
    els.panel.addEventListener("click", moreInfoFrom);
    els.legend.addEventListener("click", (e) => {
      const b = e.target.closest("[data-layer]");
      if (!b) return;
      this._layers[b.dataset.layer] = !this._layers[b.dataset.layer];
      this._renderStatic(true);
      this._renderTargets();
    });
    els.overlay.addEventListener("click", (e) => {
      const t = e.target.closest(".target");
      this._selectedTarget = t && this._selectedTarget !== t.dataset.id ? t.dataset.id : null;
      this._renderTargets();
    });
    els.editor.addEventListener("click", (ev) => this._onEditorClick(ev));
    els.editor.addEventListener("change", (ev) => {
      const sel = ev.target.closest("select[data-ztype]");
      const e = this._edit;
      const ez = sel && e && this._editZone();
      if (!ez || (ez.type || "") === sel.value) return;
      this._record();
      ez.type = sel.value;
      const t = ZONE_TYPES[ez.type];
      if (t) ez.sensitivity = t.sens;
      e.rev++;
      this._renderStatic();
      this._renderEditor();
    });
    els.editbar.addEventListener("click", (ev) => this._onEditorClick(ev));
    els.calib.addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-act]");
      if (!b) return;
      if (b.dataset.act === "calib-undo") this._calibUndo();
      else if (b.dataset.act === "calib-zoom") this._setZoom(true);
      if (b.dataset.act !== "calib-undo") this._calib = null;
      this._renderStatic(true);
      this._renderCalib();
    });
    // The selected object's toolbar on the map.
    els.overlay.addEventListener("click", (ev) => {
      if (ev.target.closest(".obj-tools")) this._onEditorClick(ev);
    });
    els.banner.addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-act]");
      if (!b) return;
      if (b.dataset.act === "dismiss-guide") {
        this._hideGuide(this._resolve().deviceId);
        this._panelSig = null;
        this._renderPanels();
      } else if (b.dataset.act === "start-guide") {
        this._startEdit();
        if (this._edit) this._guideTo(0);
      }
    });
    // One file picker for Import, kept across editor rebuilds.
    els.importFile = h("input", { type: "file", accept: "application/json,.json", hidden: true });
    root.append(els.importFile);
    els.importFile.addEventListener("change", () => {
      const f = els.importFile.files?.[0];
      els.importFile.value = "";
      if (f) f.text().then((t) => this._importMap(t), (err) => this._toast(`Couldn't read the file: ${err?.message || err}`));
    });
    els.heatBar.addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-filter]");
      if (!b) return;
      this._heat.filter = b.dataset.filter;  // posture: filtered in the card, no refetch
      this._heat.hover = null;
      this._renderHeat();
    });
    els.heatBar.addEventListener("change", (ev) => {
      const sel = ev.target.closest("select[data-heat]");
      if (!sel) return;
      this._heat[sel.dataset.heat] = sel.value;
      this._heat.hover = null;
      this._fetchHeat(true);
      this._renderHeat();
    });
    els.panel.addEventListener("change", (ev) => {
      const sel = ev.target.closest("select[data-heat]");
      if (!sel) return;
      this._heat[sel.dataset.heat] = sel.value;
      this._fetchHeat(true);
    });
    this._bindPainting();
    this._bindHeatHover();
    this._staticSig = null;
    this._panelSig = null;
    this._targetEls.clear();
  }

  _viewBox() {
    const cols = this._gridCols, rows = this._gridRows, { x: sx, turn } = this._sensorPlace;
    let minX = 0, maxX = cols - 1, minY = 0, maxY = rows - 1;
    if (this._zoomed() && !this._edit) {
      const edge = this._layerCells("edge");
      let found = false;
      minX = cols; maxX = -1; minY = rows; maxY = -1;
      for (let y = 0; y < rows; y++)
        for (let x = 0; x < cols; x++)
          if (!edge[y][x]) {
            found = true;
            minX = Math.min(minX, x); maxX = Math.max(maxX, x);
            minY = Math.min(minY, y); maxY = Math.max(maxY, y);
          }
      if (!found) { minX = 0; maxX = cols - 1; minY = 0; maxY = rows - 1; }
      // The sensor stays in view: row 0, and in a corner its column too.
      if (turn) { minX = Math.min(minX, sx); maxX = Math.max(maxX, sx - 1); }
    }
    // In a corner the sensor's badge needs as much room beside the map as above it.
    const padL = turn < 0 ? 0.95 : 0.75, padT = 0.95, padR = turn > 0 ? 0.95 : 0.25, padB = 0.25;
    const top = Math.min(minY, 0);
    return { x: minX - padL, y: top - padT, w: maxX - minX + 1 + padL + padR, h: maxY - top + 1 + padT + padB, left: minX };
  }

  // The "New sensor? Set it up" offer, once hidden, stays hidden for that
  // sensor: kept in the Home Assistant user's frontend data (every browser
  // they use) and in this browser's storage (no wait on the next load).
  _guideHidden(id) {
    if (!id) return false;
    if (this._guideHiddenIds?.has(id)) return true;
    try {
      if (localStorage.getItem(`aqara-fp2-card:guide-hidden:${id}`) === "1") return true;
    } catch (_) {
      // no storage: the user data below
    }
    if (this._userData === undefined && this._hass?.callWS) {
      this._userData = null;
      this._hass.callWS({ type: "frontend/get_user_data", key: "aqara_fp2_card" })
        .then((r) => (this._userData = r?.value || {}))
        .catch(() => (this._userData = {}))
        .finally(() => {
          this._panelSig = null;
          this._renderPanels();
        });
    }
    // Not offered until the user data has answered, so it doesn't flash.
    if (this._userData === null) return true;
    return !!this._userData?.guide_hidden?.includes(id);
  }

  _hideGuide(id) {
    if (!id) return;
    this._guideHiddenIds = new Set([...(this._guideHiddenIds || []), id]);
    try {
      localStorage.setItem(`aqara-fp2-card:guide-hidden:${id}`, "1");
    } catch (_) {
      // not kept in this browser; the user data still has it
    }
    if (!this._hass?.callWS) return;
    const value = { ...(this._userData || {}) };
    value.guide_hidden = [...new Set([...(value.guide_hidden || []), id])];
    this._userData = value;
    this._hass.callWS({ type: "frontend/set_user_data", key: "aqara_fp2_card", value }).catch((err) =>
      console.warn("[FP2 card] couldn't save the hidden setup offer", err));
  }

  // Zoomed to the room: the viewer's choice for this sensor (kept in the
  // browser), else the card's display_mode.
  _zoomed() {
    if (this._zoom === undefined) {
      let saved = null;
      try {
        const id = this._resolve().deviceId;
        saved = id ? localStorage.getItem(`aqara-fp2-card:zoom:${id}`) : null;
      } catch (_) {
        // no storage: the card's setting
      }
      this._zoom = saved === null ? this._config.display_mode === "zoomed" : saved === "1";
    }
    return this._zoom;
  }

  _setZoom(on) {
    this._zoom = on;
    try {
      const id = this._resolve().deviceId;
      if (id) localStorage.setItem(`aqara-fp2-card:zoom:${id}`, on ? "1" : "0");
    } catch (_) {
      // not kept: fine for this page
    }
    this._renderStatic(true);
    this._renderTargets();
    this._panelSig = null;
    this._renderPanels();
  }

  _renderStatic(force) {
    if (!this._els) return;
    const zones = this._zoneModels(true);
    const editing = !!this._edit;
    const heat = this._view === "heat" && !editing;
    const sig = JSON.stringify([
      this._mapConfig, this._layers, this._config.display_mode, this._zoom, this._config.show_grid, this._config.show_zone_labels, this._sensorPlace,
      editing && [this._edit.rev, this._edit.layer, this._edit.zone, this._edit.objSel],
      zones.map((z) => [z.occupied, z.people, z.label]),
      heat && [this._heat.key, this._heat.version, this._heat.filter, this._dark(), this._heat.loading, this._heat.zone],
    ]);
    if (!force && sig === this._staticSig) return;
    this._staticSig = sig;

    const vb = this._viewBox();
    this._vb = vb;
    const svg = this._els.svg;
    svg.setAttribute("viewBox", `${vb.x} ${vb.y} ${vb.w} ${vb.h}`);
    // The wrapper takes the map's aspect ratio and is capped in width, not
    // the SVG in height. Otherwise a wide card letterboxes the SVG and the
    // HTML overlay (zone tags, people), placed by percentage of the wrapper,
    // drifts off the map.
    this._els.wrap.style.setProperty("--fp2-ar", `${vb.w} / ${vb.h}`);
    this._els.wrap.style.setProperty("--fp2-maxw", `${(70 * vb.w / vb.h).toFixed(2)}vh`);
    const { x: sx, turn } = this._sensorPlace;
    const active = editing ? this._edit.layer : null;
    const dim = (layer) => (editing && active !== "sensor" && active !== layer ? " dimmed" : "");
    const parts = [];

    const cols = this._gridCols, rows = this._gridRows;
    parts.push(
      sv("defs", {},
        sv("clipPath", { id: "grid-clip" }, sv("rect", { x: 0, y: 0, width: cols, height: rows })),
        sv("pattern", { id: "hatch", width: 0.25, height: 0.25, patternUnits: "userSpaceOnUse", patternTransform: "rotate(45)" },
          sv("rect", { width: 0.25, height: 0.25, class: "hatch-bg" }),
          sv("line", { x1: 0, y1: 0, x2: 0, y2: 0.25, class: "hatch-line" }))),
      sv("rect", { class: "floor", x: 0, y: 0, width: cols, height: rows, rx: 0.15 }),
    );

    // field of view (120 degrees) and 1 m distance rings
    const a = (60 * Math.PI) / 180, r = 30;
    const fan = `M${sx} 0L${sx - r * Math.sin(a)} ${r * Math.cos(a)}A${r} ${r} 0 0 0 ${sx + r * Math.sin(a)} ${r * Math.cos(a)}Z`;
    const view = sv("g", { "clip-path": "url(#grid-clip)" }, sv("path", { class: "fov", d: fan, transform: `rotate(${turn} ${sx} 0)` }));
    for (let m = 1; m <= 10; m++) view.append(sv("circle", { class: "ring", cx: sx, cy: 0, r: m * 2 }));
    parts.push(view);

    if (this._config.show_grid !== false) {
      let d = "";
      for (let i = 1; i < cols; i++) d += `M${i} 0V${rows}`;
      for (let i = 1; i < rows; i++) d += `M0 ${i}H${cols}`;
      parts.push(sv("path", { class: "gridline", d }));
    }
    // Distances along the left edge of what is shown (the room, when zoomed).
    for (let m = 1; m <= rows / 2; m++) parts.push(sv("text", { class: "tick", x: vb.left - 0.12, y: m * 2 + 0.14, "text-anchor": "end", text: `${m}m` }));
    // In heat view the heat cells go under the room overlays, which are
    // drawn as outlines so the colours stay readable.
    if (heat) parts.push(this._heatLayer());

    if (this._layers.edge || active === "edge") {
      const edge = this._layerCells("edge");
      parts.push(sv("path", { class: `edge${dim("edge")}`, d: cellsPath(edge) }));
      if (countCells(edge)) parts.push(sv("path", { class: `walls${dim("edge")}`, d: wallsPath(edge) }));
    }
    if (this._layers.interference || active === "interference") {
      const c = this._layerCells("interference");
      if (heat) parts.push(sv("path", { class: "interference-line", d: outlinePath(c) }));
      else parts.push(sv("path", { class: `interference${dim("interference")}`, d: cellsPath(c) }));
      parts.push(sv("path", { class: `interference-x${dim("interference")}`, d: crossPath(c) }));
    }
    if (this._layers.exit || active === "exit") {
      let c = this._layerCells("exit");
      // With no entrances drawn, show the ones the radar learned by itself.
      const learned = !editing && !countCells(c) && this._mapConfig?.learned_exit_grid;
      if (learned) c = this._toCells(this._layerHex(this._mapConfig, "learned_exit_grid"));
      const extra = learned ? " learned" : dim("exit");
      if (!heat) parts.push(sv("path", { class: `exit${extra}`, d: cellsPath(c) }));
      parts.push(sv("path", { class: `exit-line${extra}`, d: outlinePath(c) }));
    }
    const objects = this._objects();
    const objTags = [];
    if ((this._layers.objects || active === "objects") && objects.length) {
      const g = sv("g", { class: `objects${dim("objects")}${heat ? " heat-outline" : ""}` });
      objects.forEach((o, i) => {
        const b = this._objBox(o);
        const sel = editing && active === "objects" && this._edit.objSel === i;
        // Drawn unrotated (quarter turns swap width and height), then turned
        // into place about the box's centre.
        const rot = (o.rot || 0) % 4, lw = rot % 2 ? b.h : b.w, lh = rot % 2 ? b.w : b.h;
        const [, typeName, typeIcon] = objectType(o.type);
        // Hover or press and hold on the live map; the editor's drawing layer
        // covers the objects, so there every object shows its name instead.
        g.append(sv("g", { class: `obj o-${o.type}${sel ? " selected" : ""}`, "data-tip": o.label ? `${o.label} (${typeName.toLowerCase()})` : typeName,
          transform: `translate(${b.x + b.w / 2} ${b.y + b.h / 2}) rotate(${rot * 90}) translate(${-lw / 2} ${-lh / 2})` },
          ...objectDrawing(o.type, lw, lh)));
        if (sel) g.append(sv("rect", { class: "obj-sel", x: b.x - 0.04, y: b.y - 0.04, width: b.w + 0.08, height: b.h + 0.08, rx: 0.08 }),
          sv("rect", { class: "obj-handle", x: b.x + b.w - 0.22, y: b.y + b.h - 0.22, width: 0.32, height: 0.32, rx: 0.06 }));
        // Icon and name in the top-left corner, clipped to the object's width,
        // so they stay clear of the zone tags (at the zones' centres).
        const [px, py] = this._toPct(b.x + 0.06, b.y + 0.05);
        const wPct = (Math.max(b.w - 0.12, 0.4) / this._vb.w) * 100;
        // In the Objects tab an object without a name shows its type.
        const typed = !o.label && editing && active === "objects";
        if (o.label || typed)
          objTags.push(h("div", { class: `obj-tag${dim("objects")}${sel ? " selected" : ""}${typed ? " typed" : ""}`, style: { left: `${px}%`, top: `${py}%`, "max-width": `${wPct}%` } },
            typed ? icon(typeIcon) : null, h("span", { text: o.label || typeName })));
        if (sel) {
          // Above the object, or below it when it is at the top of the map.
          const above = b.y > 1.2;
          const [tx, ty] = this._toPct(b.x + b.w / 2, above ? b.y : b.y + b.h);
          const sc = OBJECT_SHORTCUTS[o.type];
          objTags.push(h("div", { class: `obj-tools${above ? " above" : " below"}`, style: { left: `${Math.min(88, Math.max(12, tx))}%`, top: `${ty}%` } },
            h("button", { class: "icon-btn", dataset: { act: "obj-rotate" }, title: "Rotate a quarter turn (R)", "aria-label": "Rotate" }, icon("mdi:rotate-right")),
            sc ? h("button", { class: "icon-btn", dataset: { act: sc[0] }, title: sc[2], "aria-label": sc[2] }, icon(sc[1])) : null,
            h("button", { class: "icon-btn", dataset: { act: "obj-delete" }, title: "Delete (Delete key)", "aria-label": "Delete" }, icon("mdi:delete-outline"))));
        }
      });
      parts.push(g);
    }
    if (this._layers.zones || active === "zones") {
      zones.forEach((z, i) => {
        if (z.unused) return;
        const sel = editing && active === "zones" && this._edit.zone === i;
        const cls = heat ? "zone heat-outline" : `zone${z.occupied ? " occupied" : ""}${z.draft ? " draft" : ""}${editing && active !== "sensor" && !sel ? " dimmed" : ""}${sel ? " selected" : ""}`;
        parts.push(sv("g", { class: cls, style: { "--zc": z.color } },
          sv("path", { class: "zone-fill", d: cellsPath(z.cells) }),
          sv("path", { class: "zone-line", d: outlinePath(z.cells) })));
      });
    }
    const showLabels = (this._layers.zones || active === "zones") && this._config.show_zone_labels !== false;

    this._trailGroup = heat ? null : sv("g", { class: "trails" });
    if (this._trailGroup) parts.push(this._trailGroup);
    parts.push(sv("g", { class: "sensor", transform: `translate(${sx} 0) rotate(${turn}) translate(0 -0.42)` },
      sv("rect", { x: -0.7, y: -0.34, width: 1.4, height: 0.68, rx: 0.34 }),
      sv("text", { y: 0.14, "text-anchor": "middle", text: "FP2" })));
    const cr = this._calib?.result;
    if (cr?.added && !heat) parts.push(sv("path", { class: "calib-new", d: cellsPath(cr.added) }));
    if (editing) parts.push(sv("rect", { class: "hit", x: 0, y: 0, width: cols, height: rows }));
    if (editing && active !== "objects" && active !== "sensor" && this._edit.cursor) {
      const [cx, cy] = this._edit.cursor;
      if (this._edit.kbdStart) {
        const [sx0, sy0] = this._edit.kbdStart;
        parts.push(sv("rect", { class: "kbd-box", x: Math.min(sx0, cx), y: Math.min(sy0, cy), width: Math.abs(cx - sx0) + 1, height: Math.abs(cy - sy0) + 1 }));
      }
      parts.push(sv("rect", { class: "kbd-cursor", x: cx + 0.04, y: cy + 0.04, width: 0.92, height: 0.92, rx: 0.08 }));
    }
    if (editing) {
      svg.setAttribute("tabindex", "0");
      svg.setAttribute("aria-description", "Arrow keys move the cursor; Space paints an empty cell or erases a painted one; on Objects, arrows move the selected object and Shift+arrows resize it");
    } else {
      svg.removeAttribute("tabindex");
      svg.removeAttribute("aria-description");
    }
    this._heatHoverEl = heat ? sv("rect", { class: "heat-hover", width: 0.5, height: 0.5, rx: 0.06, visibility: "hidden" }) : null;
    if (this._heatHoverEl) parts.push(this._heatHoverEl);
    svg.replaceChildren(...parts);
    svg.setAttribute("aria-label", heat ? `Heat map of where people spent time, last ${this._heatRangeLabel()}` : "Radar map");
    this._els.wrap.classList.toggle("editing", editing);
    // Zoomed, the map is cropped: nothing drawn outside the room shows.
    this._els.wrap.classList.toggle("zoomed", this._zoomed() && !editing && countCells(this._layerCells("edge")) > 0);
    this._els.wrap.dataset.drawTool = editing ? this._edit.tool : "";
    this._els.wrap.classList.toggle("heat", heat);
    this._els.wrap.classList.toggle("loading", heat && this._heat.loading);
    this._els.labels.replaceChildren(...objTags, ...(showLabels ? zones.map((z) => this._zoneLabel(z, editing && active !== "sensor" && !z.occupied && !z.people && !(active === "zones" && this._edit.zone === zones.indexOf(z)))).filter(Boolean) : []));

    const layerKeys = (heat ? ["zones", "edge", "interference", "exit", "objects", "targets"] : Object.keys(LAYERS))
      .filter((k) => k !== "objects" || objects.length || active === "objects");
    this._els.legend.classList.toggle("heat", heat);
    this._els.legend.replaceChildren(
      ...(heat ? [this._heatScale()] : []),
      ...layerKeys.map((k) => {
        const v = LAYERS[k];
        return h("button", { class: `legend-item l-${k}${this._layers[k] ? "" : " off"}`, dataset: { layer: k }, "aria-pressed": String(!!this._layers[k]), title: `Show or hide ${v.label.toLowerCase()}` },
          h("span", { class: "swatch" }), v.label);
      }),
    );
    this._renderTrails();
  }

  // Zone name tag, as HTML over the map so it stays readable at any size.
  _zoneLabel(z, dimmed) {
    const rows = z.cells.length, cols = z.cells[0]?.length || GRID;
    let n = 0, sx = 0, sy = 0, top = rows;
    for (let y = 0; y < rows; y++)
      for (let x = 0; x < cols; x++)
        if (z.cells[y][x]) {
          n++; sx += x + 0.5; sy += y + 0.5;
          top = Math.min(top, y);
        }
    if (!n) return null;
    let cx = sx / n, cy = sy / n;
    if (!z.cells[Math.floor(cy)]?.[Math.floor(cx)]) {
      // centroid outside an L-shaped zone: use its first cell
      cy = top + 0.5;
      cx = z.cells[top].indexOf(true) + 0.5;
    }
    const [px, py] = this._toPct(cx, cy);
    return h("div", { class: `zone-tag${z.occupied ? " occupied" : ""}${dimmed ? " dimmed" : ""}`, style: { "--zc": z.color, left: `${px}%`, top: `${py}%` } },
      z.label, z.people ? h("span", { class: "count", text: String(z.people) }) : null);
  }

  _toPct(gx, gy) {
    const vb = this._vb;
    return [((gx - vb.x) / vb.w) * 100, ((gy - vb.y) / vb.h) * 100];
  }

  _renderTargets() {
    if (!this._els || !this._vb) return;
    const r = this._resolve();
    const show = this._layers.targets;
    const targets = show ? decodeTargets(this._unrecorded(r) ? this._liveFrame : this._state(r.roles.targets)?.state) : [];
    const off = this._off, { x: sx } = this._sensorPlace;
    const now = Date.now();
    const zoneLabel = (id) => {
      const z = (this._mapConfig?.zones || []).find((zz) => zz.id === id);
      return z ? z.label || z.name : null;
    };
    const seen = new Set();

    for (const t of targets) {
      const key = String(t.id);
      seen.add(key);
      const col = (400 - t.x) / 50;
      const gx = col - off;
      const gy = t.y / 50;
      const trail = this._trails.get(key) || [];
      const last = trail[trail.length - 1];
      // Without the map's offset, which changes when the map loads or the mount does.
      if (!last || Math.hypot(last.col - col, last.y - gy) > 0.05) trail.push({ col, y: gy, t: now });
      while (trail.length > TRAIL_POINTS || (trail.length && now - trail[0].t > TRAIL_MS)) trail.shift();
      this._trails.set(key, trail);

      let el = this._targetEls.get(key);
      if (!el) {
        el = h("div", { class: "target entering", dataset: { id: key }, tabindex: 0, role: "button" },
          h("div", { class: "ping" }), h("div", { class: "dot" }, icon("mdi:account")), h("div", { class: "tip" }));
        this._els.overlay.append(el);
        this._targetEls.set(key, el);
        requestAnimationFrame(() => el.classList.remove("entering"));
      }
      const [px, py] = this._toPct(gx, gy);
      el.style.left = `${px}%`;
      el.style.top = `${py}%`;
      el.style.setProperty("--tc", TARGET_COLORS[t.id % TARGET_COLORS.length]);
      // Byte 12 is only a real posture while the sensor has posture reports on.
      const p = this._mapConfig?.posture_reports ? POSTURES[t.posture] : null;
      const iconEl = el.querySelector("ha-icon");
      const iconName = p ? p.icon : "mdi:account";
      if (iconEl.getAttribute("icon") !== iconName) iconEl.setAttribute("icon", iconName);

      const dist = Math.hypot(gx - sx, gy) / 2;
      const speed = Math.abs(t.speed) / 100;
      const zl = t.zone ? zoneLabel(t.zone) : null;
      const lines = [h("b", { text: `Person ${t.id}` }), h("span", { text: `${dist.toFixed(1)} m from the sensor${p ? `, ${p.label}` : ""}` })];
      if (zl) lines.push(h("span", { text: `In ${zl}` }));
      if (speed > 0.05) lines.push(h("span", { text: `Moving ${speed.toFixed(1)} m/s` }));
      el.querySelector(".tip").replaceChildren(...lines);
      el.setAttribute("aria-label", `Person ${t.id}, ${dist.toFixed(1)} metres from the sensor`);
      el.classList.toggle("selected", this._selectedTarget === key);
      el.classList.toggle("moving", speed > 0.05);
    }

    for (const [key, el] of this._targetEls) {
      if (!seen.has(key)) {
        el.remove();
        this._targetEls.delete(key);
      }
    }
    for (const [key, trail] of this._trails) {
      if (seen.has(key)) continue;
      while (trail.length && now - trail[0].t > TRAIL_MS) trail.shift();
      if (!trail.length) this._trails.delete(key);
    }
    this._renderTrails();
  }

  _renderTrails() {
    const g = this._trailGroup;
    if (!g) return;
    const lines = [];
    if (this._layers.targets && this._layers.trails) {
      for (const [key, tr] of this._trails) {
        if (tr.length < 2) continue;
        lines.push(sv("polyline", {
          style: { "--tc": TARGET_COLORS[Number(key) % TARGET_COLORS.length] },
          points: tr.map((p) => `${(p.col - this._off).toFixed(2)},${p.y.toFixed(2)}`).join(" "),
        }));
      }
    }
    g.replaceChildren(...lines);
  }

  _chip(stateObj, iconName, text, kind) {
    return h("button", { class: `chip${kind ? ` ${kind}` : ""}`, dataset: { entity: stateObj.entity_id } }, icon(iconName), text);
  }

  _renderPanels() {
    if (!this._els) return;
    this._syncLive();
    const r = this._resolve();
    const st = (role) => this._state(r.roles[role]);
    const mode = this._mode();
    const live = this._isLive(r);
    const radar = st("radar_state")?.state;
    const report = st("report");
    const zones = this._zoneModels();
    const sig = JSON.stringify([
      this._config.title, r.device?.name, r.device?.name_by_user, mode, radar, live, this._mapError, !!this._mapConfig, !!this._edit,
      ...["report", "presence", "people", "motion", "fall", "light", "mode", "heart_rate", "respiration", "sleep_state", "sleep_presence"].map((k) => st(k)?.state),
      st("radar_update") && [st("radar_update").state, st("radar_update").attributes.installed_version, st("radar_update").attributes.latest_version, st("radar_update").attributes.in_progress, st("radar_update").attributes.update_percentage],
      zones.map((z) => [z.label, z.occupied, z.unknown, z.people, z.posture, z.motion]),
      this._view, this._view === "heat" && [this._heat.key, this._heat.version, this._heat.filter, this._heat.loading, this._heat.error],
    ]);
    if (sig === this._panelSig) return;
    this._panelSig = sig;
    this._renderHeatBar();

    this._els.title.textContent = this._config.title || r.device?.name_by_user || r.device?.name || "Aqara FP2";
    // Ready / Presence / Sleep are normal; anything else (Booting, Init sent,
    // Re-init, No response, Lost) is worth showing.
    const radarIssue = radar && !["Ready", "Presence", "Sleep", "unknown"].includes(radar) ? `Radar: ${radar}` : "";
    this._els.subtitle.textContent = radarIssue;
    this._els.subtitle.hidden = !radarIssue;

    this._els.live.classList.toggle("on", live);
    this._els.live.hidden = !report;
    setTip(this._els.live, live ? "Live tracking is on. Tap to stop." : "Live tracking is off. Tap to start.");
    this._els.live.setAttribute("aria-pressed", String(live));
    this._els.edit.classList.toggle("on", !!this._edit);
    this._els.edit.hidden = !this._mapConfig;
    this._els.ghost.hidden = !this._state(r.roles.delete_false_targets) || !!this._edit || this._view === "heat";
    // Zoom: once there is a boundary (Excluded cells) to zoom to.
    const hasRoom = !!this._mapConfig && countCells(this._toCells(this._layerHex(this._mapConfig, "edge_grid"))) > 0;
    this._els.zoom.hidden = !hasRoom || !!this._edit;
    this._els.zoom.classList.toggle("on", hasRoom && this._zoomed());
    this._els.zoom.setAttribute("aria-pressed", String(hasRoom && this._zoomed()));
    setTip(this._els.zoom, this._zoomed() ? "Showing the room only. Tap for the whole grid." : "Zoom to the room (the area that isn't excluded)");
    const heatView = this._view === "heat" && !this._edit;
    this._els.heat.hidden = !this._mapConfig || !!this._edit || !(this._mapConfig.heatmap || this._state(r.roles.heatmap));
    this._els.heat.classList.toggle("on", heatView);
    this._els.heat.setAttribute("aria-pressed", String(heatView));

    // status chips
    const chips = [];
    const presence = st("presence");
    if (presence) {
      const on = presence.state === "on";
      const text = on ? "Occupied" : presence.state === "off" ? "Clear" : "Unknown";
      chips.push(this._chip(presence, on ? "mdi:home-account" : "mdi:home-outline", text, on ? "good" : ""));
    }
    const people = st("people");
    if (people && !isNaN(parseFloat(people.state))) {
      const n = parseFloat(people.state);
      chips.push(this._chip(people, "mdi:account-group", `${n} ${n === 1 ? "person" : "people"}`));
    }
    const motion = st("motion");
    if (motion?.state === "on") chips.push(this._chip(motion, "mdi:motion-sensor", "Motion", "accent"));
    const fall = st("fall");
    if (fall?.state === "on") chips.push(this._chip(fall, "mdi:alert", "Fall detected", "bad"));
    const light = st("light");
    if (light && !isNaN(parseFloat(light.state))) chips.push(this._chip(light, "mdi:brightness-5", `${Math.round(parseFloat(light.state))} lx`));
    const modeEnt = st("mode");
    if (modeEnt) chips.push(this._chip(modeEnt, "mdi:radar", modeEnt.state));
    // The radar firmware is older than the newest image the sensor knows of
    // (its Radar Firmware update entity). Tapping opens HA's update dialog.
    const upd = st("radar_update");
    if (upd?.state === "on" || upd?.attributes?.in_progress) {
      const a = upd.attributes;
      const pct = typeof a.update_percentage === "number" ? ` ${Math.round(a.update_percentage)}%` : "";
      const text = a.in_progress ? `Updating radar${pct}` : `Radar ${a.installed_version ?? "?"} → ${a.latest_version ?? "?"}`;
      const chip = this._chip(upd, a.in_progress ? "mdi:progress-download" : "mdi:update", text, "warn");
      setTip(chip, a.in_progress ? "The radar firmware is being updated" : "A newer radar firmware is available. Tap for details.");
      chips.push(chip);
    }
    this._els.chips.replaceChildren(...chips);

    // banner
    const banner = [];
    if (this._mapError === "missing_get")
      banner.push(h("div", {}, "The sensor has no ", h("code", { text: "get_map_config" }), " action, so zones and boundaries can't be shown. Add it to the device YAML (see docs/dashboard.md in the esphome_fp2_ng repo)."));
    if (heatView) {
      if (!this._state(r.roles.heatmap))
        banner.push(h("div", {}, "No occupancy heat map entity found. Add ", h("code", { text: "occupancy_heatmap" }), " to the device YAML (see docs/dashboard.md in the esphome_fp2_ng repo)."));
      else if (this._heat.error) banner.push(h("div", { text: `Couldn't load the history: ${this._heat.error}` }));
    } else if (report && !live && !this._config.auto_tracking) banner.push(h("div", {}, "Live tracking is off. Tap ", icon("mdi:crosshairs-gps"), " to see people on the map."));
    // A sensor with nothing set up yet: offer the guided setup.
    if (!this._edit && !this._view.startsWith("heat") && this._mapConfig && this._hasService("set_map_config") && !this._guideHidden(this._resolve().deviceId) &&
      !countCells(this._toCells(this._layerHex(this._mapConfig, "edge_grid"))) && !(this._mapConfig.objects || []).length && !zones.some((z) => !z.unused && countCells(z.cells)))
      banner.push(h("div", { class: "guide-offer" }, "New sensor? ",
        h("button", { class: "btn small", dataset: { act: "start-guide" } }, icon("mdi:map-marker-path"), "Set it up"),
        h("button", { class: "btn subtle small", dataset: { act: "dismiss-guide" }, title: "Don't offer it again for this sensor. Guided setup stays in the editor." }, "Hide")));
    this._els.banner.hidden = !banner.length;
    this._els.banner.replaceChildren(...banner);

    if (this._edit) {
      this._els.panel.replaceChildren();
      this._refreshEditorLive(zones);
      return;
    }

    // mode-aware panel
    const panel = [];
    if (heatView) {
      panel.push(this._heatPanel(zones));
    } else if (/sleep/i.test(mode)) {
      const stat = (s, iconName, label, unit) => {
        if (!s) return null;
        const n = parseFloat(s.state);
        const value = isNaN(n) ? s.state : String(Math.round(n));
        return h("button", { class: "stat", dataset: { entity: s.entity_id } },
          icon(iconName), h("span", { class: "v" }, value, unit ? h("small", { text: unit }) : null), h("span", { class: "l", text: label }));
      };
      const sp = st("sleep_presence");
      panel.push(h("div", { class: "stats" },
        sp ? h("button", { class: "stat", dataset: { entity: sp.entity_id } }, icon("mdi:bed"), h("span", { class: "v", text: sp.state === "on" ? "Yes" : "No" }), h("span", { class: "l", text: "In bed" })) : null,
        stat(st("sleep_state"), "mdi:sleep", "Sleep"),
        stat(st("heart_rate"), "mdi:heart-pulse", "Heart rate", "bpm"),
        stat(st("respiration"), "mdi:lungs", "Breathing", "/min")));
    } else if (this._config.show_zone_list !== false && zones.some((z) => !z.unused)) {
      panel.push(h("div", { class: "zones" }, ...zones.filter((z) => !z.unused).map((z) => {
        const ent = z.entities.presence || z.entities.people;
        const detail = [];
        if (z.people) detail.push(`${z.people} ${z.people === 1 ? "person" : "people"}`);
        if (z.posture) detail.push(z.posture);
        if (z.motion) detail.push("moving");
        return h("button", { class: `zone-row${z.occupied ? " occupied" : ""}`, style: { "--zc": z.color }, dataset: ent ? { entity: ent } : undefined },
          h("span", { class: "zone-dot" }),
          h("span", { class: "zone-name", text: z.label }),
          h("span", { class: "zone-detail", text: detail.join(" · ") }),
          h("span", { class: "zone-state", text: z.occupied ? "Occupied" : z.unknown ? "Unknown" : "Clear" }));
      })));
    }
    this._els.panel.replaceChildren(...panel);
  }

  // ---------- heat map ----------

  _dark() {
    return !!this._hass?.themes?.darkMode;
  }

  _heatRangeLabel() {
    return (HEAT_RANGES.find(([k]) => k === this._heat.range) || HEAT_RANGES[1])[1].toLowerCase();
  }

  _setView(view) {
    if (view === this._view) return;
    this._view = view;
    this._heat.hover = null;
    this._heat.source = null; // look for the archive again
    if (view === "heat") this._fetchHeat();
    this._renderHeat();
  }

  // Re-render everything the heat view touches.
  _renderHeat() {
    if (!this._els) return;
    this._renderHeatBar();
    this._renderStatic(true);
    this._renderTargets();
    this._renderHeatTip();
    this._panelSig = null;
    this._renderPanels();
  }

  _renderHeatBar() {
    const bar = this._els.heatBar;
    const show = this._view === "heat" && !this._edit;
    bar.hidden = !show;
    if (!show) return;
    const select = (key, label, options) => {
      const el = h("select", { class: "sel", dataset: { heat: key }, "aria-label": label },
        ...options.map(([k, text]) => h("option", { value: k, text })));
      el.value = this._heat[key];
      return el;
    };
    bar.replaceChildren(
      select("range", "Time range", HEAT_RANGES),
      select("tod", "Time of day", HEAT_TOD),
      select("days", "Days", HEAT_DAYS),
      h("div", { class: "segs small", role: "group", "aria-label": "Posture" },
        ...HEAT_FILTERS.map(([k, label]) =>
          h("button", { class: `seg${this._heat.filter === k ? " active" : ""}`, dataset: { filter: k }, "aria-pressed": String(this._heat.filter === k) }, label))),
    );
  }

  // New summaries arrive about once a minute while someone is in the room.
  _maybeRefreshHeat() {
    const ent = this._state(this._resolve().roles.heatmap);
    if (!ent || this._heat.loading) return;
    // After a failed load, wait as long as after a good one before trying
    // again. A view or filter change still tries at once.
    if (this._heat.error && Date.now() - this._heat.failedAt < 60000) return;
    if (!this._heat.data) return this._fetchHeat();
    if (ent.last_updated !== this._heat.lastSeen && Date.now() - this._heat.fetchedAt > 60000) this._fetchHeat(true);
  }

  // Heat cells of the zone the "when" chart shows, or null for the whole room.
  _heatZoneCells(zones) {
    const zi = this._heat.zone === "room" ? -1 : Number(this._heat.zone);
    if (!(zi >= 0) || !zones[zi]) return null;
    const out = [];
    for (let i = 0; i < HEAT_CELLS; i++) if (this._zoneOfHeatCell(i, zones) === zi) out.push(i);
    return out;
  }

  // Asks the Aqara FP2 integration's archive (any range, filtered on the
  // server); without it, reads the recorder and filters here.
  async _fetchHeat(force) {
    const id = this._resolve().roles.heatmap;
    const ent = this._state(id);
    if (!ent || !this._hass.callWS) return;
    const range = HEAT_RANGES.find(([k]) => k === this._heat.range) || HEAT_RANGES[1];
    const tod = (HEAT_TOD.find(([k]) => k === this._heat.tod) || HEAT_TOD[0])[2];
    const days = (HEAT_DAYS.find(([k]) => k === this._heat.days) || HEAT_DAYS[0])[2];
    const zoneCells = this._heatZoneCells(this._zoneModels());
    const key = JSON.stringify([id, range[0], this._heat.tod, this._heat.days, zoneCells]);
    if (!force && this._heat.key === key && Date.now() - this._heat.fetchedAt < 60000) return;
    if (this._heat.loading && this._heat.loadingKey === key) return;
    const token = (this._heat.token || 0) + 1;
    Object.assign(this._heat, { token, loading: true, loadingKey: key, error: null });
    this._renderHeat();
    const end = new Date();
    const start = range[2] ? new Date(end.getTime() - range[2] * 1000) : null;
    try {
      let data = null;
      if (this._heat.source !== "recorder") {
        try {
          const res = await this._hass.callWS({
            type: "aqara_fp2/heatmap",
            entity_id: id,
            end: end.toISOString(),
            ...(start ? { start: start.toISOString() } : {}),
            ...(tod ? { hours: tod } : {}),
            ...(days ? { weekdays: days } : {}),
            ...(zoneCells ? { cells: zoneCells } : {}),
          });
          data = this._heatFromArchive(res, start);
          this._heat.source = "archive";
        } catch (err) {
          if (!["unknown_command", "not_found"].includes(err?.code)) throw err;
          this._heat.source = "recorder";
        }
      }
      if (!data) data = await this._heatFromRecorder(id, range[0], start, end, tod, days, zoneCells);
      if (token !== this._heat.token) return;
      Object.assign(this._heat, { data, key, fetchedAt: Date.now(), lastSeen: ent.last_updated, version: (this._heat.version || 0) + 1 });
    } catch (err) {
      if (token === this._heat.token) Object.assign(this._heat, { error: err?.message || String(err), failedAt: Date.now() });
    } finally {
      if (token === this._heat.token) {
        this._heat.loading = false;
        this._renderHeat();
      }
    }
  }

  _emptyHeat(start, source) {
    return {
      cells: Array.from({ length: 4 }, () => new Float64Array(HEAT_CELLS)),
      profile: new Float64Array(7 * 24 * 4), // [(weekday * 24 + hour) * 4 + posture]
      samples: 0, first: null, start: start ? start.getTime() : null, source,
    };
  }

  _heatFromArchive(res, start) {
    const d = this._emptyHeat(start, "archive");
    d.first = res?.first ? Date.parse(res.first) : null;
    d.keepDays = res?.keep_days;
    d.backfilled = res?.backfilled;
    for (const [cell, p, secs] of res?.cells || [])
      if (cell >= 0 && cell < HEAT_CELLS && p >= 0 && p < 4) { d.cells[p][cell] += secs; d.samples++; }
    for (const [wd, hr, p, secs] of res?.profile || [])
      if (wd >= 0 && wd < 7 && hr >= 0 && hr < 24 && p >= 0 && p < 4) d.profile[(wd * 24 + hr) * 4 + p] += secs;
    return d;
  }

  // Weekday (Mon = 0) and hour in Home Assistant's time zone, cached per hour.
  _localSlot(t) {
    const hourKey = Math.floor(t / 3600000);
    this._slotCache ||= new Map();
    let slot = this._slotCache.get(hourKey);
    if (!slot) {
      this._slotFmt ||= new Intl.DateTimeFormat("en-GB", {
        timeZone: this._hass.config?.time_zone || undefined, weekday: "short", hour: "numeric", hourCycle: "h23",
      });
      const parts = Object.fromEntries(this._slotFmt.formatToParts(new Date(hourKey * 3600000)).map((p) => [p.type, p.value]));
      slot = [Math.max(0, WEEKDAYS.indexOf(parts.weekday)), Number(parts.hour) % 24];
      if (this._slotCache.size > 20000) this._slotCache.clear();
      this._slotCache.set(hourKey, slot);
    }
    return slot;
  }

  // The recorder's summaries, [{ t, entries }], kept for a minute.
  async _heatRows(id, rangeKey, start, end) {
    const rowsKey = `${id}|${rangeKey}`;
    if (this._heat.rowsKey !== rowsKey || Date.now() - (this._heat.rowsAt || 0) > 60000) {
      const res = await this._hass.callWS({
        type: "history/history_during_period",
        start_time: (start || new Date(end.getTime() - 3650 * 86400 * 1000)).toISOString(),
        end_time: end.toISOString(),
        entity_ids: [id],
        minimal_response: true,
        no_attributes: true,
        significant_changes_only: false,
        include_start_time_state: false,
      });
      const rows = [];
      for (const row of res?.[id] || []) {
        const entries = decodeHeat(row.s ?? row.state), t = rowTime(row);
        if (entries && !isNaN(t)) rows.push({ t, entries });
      }
      Object.assign(this._heat, { rows, rowsKey, rowsAt: Date.now() });
    }
    return this._heat.rows;
  }

  async _heatFromRecorder(id, rangeKey, start, end, tod, days, zoneCells) {
    const d = this._emptyHeat(start, "recorder");
    const zoneSet = zoneCells ? new Set(zoneCells) : null;
    for (const { t, entries } of await this._heatRows(id, rangeKey, start, end)) {
      const [wd, hr] = this._localSlot(t);
      if ((tod && !tod.includes(hr)) || (days && !days.includes(wd))) continue;
      if (d.first === null || t < d.first) d.first = t;
      d.samples++;
      for (const e of entries) {
        d.cells[e.posture][e.cell] += e.secs;
        if (!zoneSet || zoneSet.has(e.cell)) d.profile[(wd * 24 + hr) * 4 + e.posture] += e.secs;
      }
    }
    return d;
  }

  // Since when the sensor hangs as it does now: the first full hour, in ms, or 0
  // if no change is known. With another mount, mirror or position, the same heat
  // cell is another place in the room. The Aqara FP2 integration keeps note of
  // the mount and the mirror; the recorder has the mount only, and only for its
  // keep_days. A new position starts with the last press of Confirm Position.
  async _hangsSince(id, start, end) {
    const { mounting_position: mount, confirm_position: confirm } = this._resolve().roles;
    const ask = async (msg, read) => {
      try {
        return read(await this._hass.callWS(msg));
      } catch (err) {
        if (!["unknown_command", "not_found"].includes(err?.code)) throw err;
        return 0;
      }
    };
    const changes = await Promise.all([
      Date.parse(this._state(confirm)?.state), // a button's state is its last press
      ask({ type: "aqara_fp2/mount_since", entity_id: id }, (res) => Date.parse(res?.since)),
      this._state(mount) && ask({
        type: "history/history_during_period",
        start_time: new Date(start).toISOString(),
        end_time: new Date(end).toISOString(),
        entity_ids: [mount],
        minimal_response: true,
        no_attributes: true,
      }, (res) => lastChange(res?.[mount])),
    ]);
    return Math.ceil(Math.max(...changes.map((t) => t || 0)) / 3600000) * 3600000;
  }

  // The last 30 days for suggestZones(), one list of [cell, posture, seconds]
  // per day, whatever the heat map's own range and filters are. A day ends at
  // 4 in the morning, so an evening that runs past midnight is one day. What is
  // from before the sensor hung as it does now is left out; since says so, or 0.
  async _heatByDay(id) {
    const hour = 3600000, day = 24 * hour, end = Date.now();
    let start = Math.floor(end / hour) * hour; // the archive keeps whole hours
    while (this._localSlot(start)[1] !== 4) start -= hour;
    start -= 29 * day;
    const hangs = await this._hangsSince(id, start, end), since = hangs > start ? hangs : 0;
    const days = Array.from({ length: 30 }, () => []);
    if (this._heat.source !== "recorder") {
      // The archive's end hour counts too, so a day stops just before the next.
      const ask = async (i) => {
        const from = Math.max(since, start + i * day), to = Math.min(end, start + (i + 1) * day - 1);
        if (from > to) return;
        const res = await this._hass.callWS({ type: "aqara_fp2/heatmap", entity_id: id, start: new Date(from).toISOString(), end: new Date(to).toISOString() });
        days[i] = res?.cells || [];
        this._heat.source = "archive";
      };
      try {
        await ask(29); // on its own: without the integration, one refusal is enough
        await Promise.all(days.slice(1).map((_, i) => ask(i)));
        return { days, since };
      } catch (err) {
        if (!["unknown_command", "not_found"].includes(err?.code)) throw err;
        this._heat.source = "recorder";
      }
    }
    for (const { t, entries } of await this._heatRows(id, "30d", new Date(end - 30 * day), new Date(end)))
      if (t >= since) for (const e of entries) days[Math.floor((t - start) / day)]?.push([e.cell, e.posture, e.secs]);
    return { days, since };
  }

  // Seconds per heat cell for the posture filter.
  _heatValues() {
    const d = this._heat.data;
    if (!d) return null;
    const ck = `${this._heat.version}|${this._heat.filter}`;
    if (this._heatValuesKey === ck) return this._heatValuesCache;
    let v;
    if (this._heat.filter === "all") {
      v = new Float64Array(HEAT_CELLS);
      for (const arr of d.cells) for (let i = 0; i < HEAT_CELLS; i++) v[i] += arr[i];
    } else v = d.cells[Number(this._heat.filter)];
    this._heatValuesKey = ck;
    this._heatValuesCache = v;
    return v;
  }

  _heatLayer() {
    const g = sv("g", { class: "heat-cells", "clip-path": "url(#grid-clip)" });
    const values = this._heatValues();
    this._heatSc = null;
    if (!values) return g;
    let min = Infinity, max = 0;
    for (const v of values) if (v > 0) { min = Math.min(min, v); max = Math.max(max, v); }
    if (!max) return g;
    const sc = { min, max };
    this._heatSc = sc;
    const ramp = HEAT_RAMP[this._dark() ? "dark" : "light"];
    // Log scale: a desk used all day and a doorway crossed in seconds both show.
    const bin = (v) => (max <= min ? ramp.length - 1 : Math.min(ramp.length - 1, Math.floor((Math.log(v / min) / Math.log(max / min)) * ramp.length)));
    const off = this._off, cols = this._gridCols, rows = this._gridRows;
    for (let i = 0; i < HEAT_CELLS; i++) {
      const v = values[i];
      if (!(v > 0)) continue;
      const x = (i % HEAT_COLS) / 2 - off, y = Math.floor(i / HEAT_COLS) / 2;
      if (x + 0.5 <= 0 || x >= cols || y >= rows) continue;
      g.append(sv("rect", { x: (x + 0.02).toFixed(2), y: (y + 0.02).toFixed(2), width: 0.46, height: 0.46, rx: 0.06, fill: ramp[bin(v)] }));
    }
    return g;
  }

  _heatScale() {
    const sc = this._heatSc;
    const ramp = HEAT_RAMP[this._dark() ? "dark" : "light"];
    return h("div", { class: "heat-scale", role: "img", "aria-label": sc ? `Colour scale from ${fmtDuration(sc.min)} to ${fmtDuration(sc.max)}` : "Colour scale" },
      h("span", { class: "heat-scale-title", text: "Time spent" }),
      h("span", { class: "heat-scale-end", text: sc ? fmtDuration(sc.min) : "–" }),
      h("span", { class: "heat-ramp" }, ...ramp.map((c) => h("span", { style: { background: c } }))),
      h("span", { class: "heat-scale-end", text: sc ? fmtDuration(sc.max) : "–" }));
  }

  // Zone index for a heat cell (zones are drawn in 0.5 m cells), or -1.
  _zoneOfHeatCell(cell, zones) {
    const ux = Math.floor((cell % HEAT_COLS) / 2) - this._off;
    const uy = Math.floor(Math.floor(cell / HEAT_COLS) / 2);
    if (ux < 0 || ux >= this._gridCols || uy < 0 || uy >= this._gridRows) return -1;
    return zones.findIndex((z) => z.cells[uy]?.[ux]);
  }

  // "2.1 m out, 0.6 m left" for the centre of a heat cell, left/right as drawn.
  _heatCellPlace(cell) {
    const out = (Math.floor(cell / HEAT_COLS) * 25 + 12.5) / 100;
    const side = (this._sensorPlace.x + this._off) / 2 - ((cell % HEAT_COLS) * 25 + 12.5) / 100;
    const lat = Math.abs(side) < 0.05 ? "straight ahead" : `${Math.abs(side).toFixed(1)} m ${side > 0 ? "left" : "right"}`;
    return `${out.toFixed(1)} m out, ${lat}`;
  }

  _bindHeatHover() {
    const svg = this._els.svg;
    const show = (ev) => {
      if (this._view !== "heat" || this._edit) return;
      const ctm = svg.getScreenCTM();
      if (!ctm) return;
      const p = new DOMPoint(ev.clientX, ev.clientY).matrixTransform(ctm.inverse());
      const col = Math.floor((p.x + this._off) * 2), row = Math.floor(p.y * 2);
      const inside = p.x >= 0 && p.x < this._gridCols && p.y >= 0 && p.y < this._gridRows && col >= 0 && col < HEAT_COLS && row < HEAT_ROWS;
      const cell = inside ? row * HEAT_COLS + col : null;
      if (cell === this._heat.hover) return;
      this._heat.hover = cell;
      this._renderHeatTip();
    };
    svg.addEventListener("pointermove", show);
    svg.addEventListener("pointerdown", show);
    svg.addEventListener("pointerleave", (ev) => {
      if (ev.pointerType !== "mouse") return;
      this._heat.hover = null;
      this._renderHeatTip();
    });
  }

  _renderHeatTip() {
    const tip = this._els?.heatTip;
    if (!tip) return;
    const hover = this._heatHoverEl;
    const cell = this._heat.hover;
    const d = this._heat.data;
    if (cell === null || !d || this._view !== "heat" || this._edit) {
      tip.hidden = true;
      hover?.setAttribute("visibility", "hidden");
      return;
    }
    const gx = (cell % HEAT_COLS) / 2 - this._off, gy = Math.floor(cell / HEAT_COLS) / 2;
    const per = [0, 1, 2, 3].map((p) => d.cells[p][cell]);
    const total = this._heat.filter === "all" ? per.reduce((a, b) => a + b, 0) : per[Number(this._heat.filter)];
    if (hover) {
      hover.setAttribute("x", gx);
      hover.setAttribute("y", gy);
      hover.setAttribute("visibility", "visible");
    }
    const zones = this._zoneModels();
    const zi = this._zoneOfHeatCell(cell, zones);
    const filterName = this._heat.filter === "all" ? "" : ` ${HEAT_POSTURE_NAMES[Number(this._heat.filter)]}`;
    const lines = [
      h("b", { text: total >= 1 ? `${fmtDuration(total)}${filterName}` : `No time${filterName} here` }),
      h("span", { text: `${this._heatCellPlace(cell)}${zi >= 0 ? ` · ${zones[zi].label}` : ""}` }),
    ];
    const split = [2, 1, 3, 0].filter((p) => per[p] >= 1).map((p) => `${HEAT_POSTURE_NAMES[p]} ${fmtDuration(per[p])}`);
    if (this._heat.filter === "all" && split.length) lines.push(h("span", { text: split.join(" · ") }));
    tip.replaceChildren(...lines);
    const [px, py] = this._toPct(gx + 0.25, gy);
    tip.style.left = `${px}%`;
    tip.style.top = `${py}%`;
    tip.hidden = false;
  }

  // Day-of-week by hour-of-day grid of time spent, for the room or one zone.
  _whenChart(zones) {
    const d = this._heat.data;
    const f = this._heat.filter;
    const v = new Float64Array(7 * 24);
    for (let slot = 0; slot < 7 * 24; slot++)
      for (let p = 0; p < 4; p++) if (f === "all" || Number(f) === p) v[slot] += d.profile[slot * 4 + p];
    let min = Infinity, max = 0, best = -1;
    v.forEach((x, i) => {
      if (x >= 1) { min = Math.min(min, x); if (x > max) { max = x; best = i; } }
    });
    const ramp = HEAT_RAMP[this._dark() ? "dark" : "light"];
    const bin = (x) => (max <= min ? ramp.length - 1 : Math.min(ramp.length - 1, Math.floor((Math.log(x / min) / Math.log(max / min)) * ramp.length)));
    const slotText = (i) => `${WEEKDAYS[Math.floor(i / 24)]} ${String(i % 24).padStart(2, "0")}:00–${String((i % 24) + 1).padStart(2, "0")}:00`;

    const LW = 2.2, TH = 1.1; // label column width, hour-label row height
    const svg = sv("svg", { class: "when-svg", viewBox: `0 0 ${LW + 24} ${TH + 7}`, role: "img",
      "aria-label": max ? `When: busiest ${slotText(best)}` : "When: no time recorded" });
    for (const hr of [0, 6, 12, 18]) svg.append(sv("text", { class: "when-label", x: LW + hr + 0.05, y: 0.75, text: `${String(hr).padStart(2, "0")}:00` }));
    WEEKDAYS.forEach((day, wd) => svg.append(sv("text", { class: "when-label", x: 0, y: TH + wd + 0.68, text: day })));
    for (let i = 0; i < 7 * 24; i++) {
      const x = LW + (i % 24), y = TH + Math.floor(i / 24);
      svg.append(sv("rect", { class: `when-cell${v[i] >= 1 ? "" : " empty"}`, x: x + 0.05, y: y + 0.05, width: 0.9, height: 0.9, rx: 0.15,
        fill: v[i] >= 1 ? ramp[bin(v[i])] : null, dataset: undefined, "data-slot": i }));
    }
    const tip = h("div", { class: "when-tip", hidden: true, role: "status" });
    const show = (ev) => {
      const r = ev.target.closest?.("rect[data-slot]");
      if (!r) { tip.hidden = true; return; }
      const i = Number(r.getAttribute("data-slot"));
      tip.replaceChildren(h("b", { text: v[i] >= 1 ? fmtDuration(v[i]) : "No time" }), h("span", { text: slotText(i) }));
      const box = r.getBoundingClientRect(), host = chart.getBoundingClientRect();
      tip.style.left = `${box.left - host.left + box.width / 2}px`;
      tip.style.top = `${box.top - host.top}px`;
      tip.hidden = false;
    };
    svg.addEventListener("pointermove", show);
    svg.addEventListener("pointerdown", show);
    svg.addEventListener("pointerleave", () => (tip.hidden = true));

    const zoneSel = h("select", { class: "sel", dataset: { heat: "zone" }, "aria-label": "Area" },
      h("option", { value: "room", text: "Whole room" }), ...zones.map((z, i) => (z.unused ? null : h("option", { value: String(i), text: z.label }))).filter(Boolean));
    zoneSel.value = this._heat.zone;
    const chart = h("div", { class: "when-chart" }, svg, tip);
    return h("div", { class: "when" },
      h("div", { class: "row" }, h("span", { class: "row-label", text: "When" }), zoneSel,
        h("span", { class: "when-best", text: max ? `Busiest: ${slotText(best)} (${fmtDuration(max)})` : "No time recorded" })),
      chart);
  }

  // Person-time per zone and posture for the range, plus the busiest spots.
  _heatPanel(zones) {
    const wrap = h("div", { class: "heat-summary" });
    const d = this._heat.data;
    if (!d) {
      wrap.append(h("div", { class: "hint", text: this._heat.loading ? "Loading history…" : "No history loaded yet." }));
      return wrap;
    }
    // Unused spare zones get rows too (zone indexes must line up), but aren't shown.
    const rows = zones.map((z) => ({ label: z.label, color: z.color, unused: z.unused, per: [0, 0, 0, 0] }));
    const outside = { label: "Elsewhere", color: null, per: [0, 0, 0, 0] };
    const total = [0, 0, 0, 0];
    for (let i = 0; i < HEAT_CELLS; i++) {
      const zi = this._zoneOfHeatCell(i, zones);
      const row = zi >= 0 ? rows[zi] : outside;
      for (let p = 0; p < 4; p++) {
        const v = d.cells[p][i];
        if (v) { row.per[p] += v; total[p] += v; }
      }
    }
    const all = total.reduce((a, b) => a + b, 0);
    if (!all) {
      wrap.append(h("div", { class: "hint", text: d.samples ? "Nobody was tracked in this range." : `No heat-map history in the last ${this._heatRangeLabel()} yet.` }));
      return wrap;
    }
    const cols = [2, 1, 3, 0].filter((p) => total[p] >= 1);
    const fmt = (v) => (v >= 1 ? fmtDuration(v) : "–");
    const sum = (r) => r.per.reduce((a, b) => a + b, 0);
    const table = h("table", { class: "heat-table" },
      h("thead", {}, h("tr", {}, h("th", { text: "Zone" }), h("th", { text: "Time" }), ...cols.map((p) => h("th", { text: p ? HEAT_POSTURE_NAMES[p][0].toUpperCase() + HEAT_POSTURE_NAMES[p].slice(1) : "Unknown" })))),
      h("tbody", {}, ...[...rows, outside].filter((r) => (r === outside ? sum(r) >= 1 : !r.unused)).map((r) =>
        h("tr", {},
          h("td", {}, r.color ? h("span", { class: "zone-dot", style: { "--zc": r.color } }) : null, r.label),
          h("td", { class: "num strong", text: fmt(sum(r)) }),
          ...cols.map((p) => h("td", { class: "num", text: fmt(r.per[p]) }))))));
    wrap.append(h("div", { class: "heat-table-wrap" }, table));

    const values = this._heatValues();
    const top = [];
    for (let i = 0; i < HEAT_CELLS; i++) if (values[i] >= 1) top.push(i);
    top.sort((a, b) => values[b] - values[a]);
    if (top.length) {
      wrap.append(h("div", { class: "heat-top" },
        h("span", { class: "row-label", text: `Busiest spots${this._heat.filter === "all" ? "" : ` (${HEAT_POSTURE_NAMES[Number(this._heat.filter)]})`}` }),
        h("ol", {}, ...top.slice(0, 3).map((i) => {
          const zi = this._zoneOfHeatCell(i, zones);
          return h("li", {}, h("b", { text: fmtDuration(values[i]) }), ` ${this._heatCellPlace(i)}${zi >= 0 ? `, ${zones[zi].label}` : ""}`);
        }))));
    }
    wrap.append(this._whenChart(zones));
    const notes = ["Times are person-time: two people for an hour count as 2 h."];
    if (d.first && (d.start === null || d.first - d.start > 3600 * 1000))
      notes.push(d.source === "archive"
        ? `History starts ${new Date(d.first).toLocaleString()}.`
        : `History starts ${new Date(d.first).toLocaleString()}: the recorder only keeps its keep_days. The Aqara FP2 integration's heat-map history keeps it longer.`);
    if (!this._mapConfig?.posture_reports) notes.push("Posture reports are off on the sensor, so posture shows as unknown.");
    wrap.append(h("div", { class: "hint small", text: notes.join(" ") }));
    return wrap;
  }

  // ---------- editor ----------

  _startEdit() {
    if (!this._mapConfig) return;
    const layers = {};
    for (const k of ["edge", "interference", "exit"]) layers[k] = this._toCells(this._layerHex(this._mapConfig, LAYERS[k].key));
    // Firmware that can store zone names reports yaml_label.
    const zones = (this._mapConfig.zones || []).map((z) => ({
      cells: this._toCells(this._zoneHex(z)),
      sensitivity: z.sensitivity || 2,
      label: z.label || "",
      yamlLabel: z.yaml_label ?? "",
      canRename: "yaml_label" in z,
      slot: z.slot || 0,
      color: z.color || 0,
      type: z.type || "",
      canType: "type" in z, // firmware with zone types
      names: Object.values(z.entities || {}).filter(Boolean), // YAML names of its entities
      adding: false,
    }));
    const names = new Set((this._mapConfig.zones || []).flatMap((z) => [z.label, z.yaml_label, z.name]).filter(Boolean).map((v) => v.trim().toLowerCase()));
    this._draftZones = this._draftZones.filter((d) => !names.has(d.label.trim().toLowerCase()));
    const firstInUse = zones.findIndex((z) => !z.slot || this._slotInUse(z));
    this._edit = {
      layer: zones.length || this._draftZones.length ? "zones" : "edge",
      zone: firstInUse,
      layers,
      zones,
      drafts: this._draftZones,
      orig: {
        layers: Object.fromEntries(Object.entries(layers).map(([k, v]) => [k, cloneCells(v)])),
        zones: zones.map((z) => ({ cells: cloneCells(z.cells), sensitivity: z.sensitivity, label: z.label, color: z.color, type: z.type, inUse: !z.slot || this._slotInUse(z) })),
        objects: this._mapConfig.objects_settable ? JSON.parse(JSON.stringify(this._mapConfig.objects || [])) : null,
        mount: this._mapConfig.mount_settable ? mountName(this._mapConfig.mounting_position) : null,
        lr: !!this._mapConfig.left_right_reverse,
        settings: this._mapConfig.settings_settable && this._mapConfig.settings ? JSON.parse(JSON.stringify(this._mapConfig.settings)) : null,
      },
      rev: 0,
      saving: false,
      error: null,
      confirmReset: false,
      confirmDiscard: false,
      yaml: null,
      tool: "brush", // brush | box | move
      undo: [],
      redo: [],
      baseMap: this._mapConfig, // the map this edit started from, for the check on Save
      mount: this._mapConfig.mount_settable ? mountName(this._mapConfig.mounting_position) : null,
      lr: !!this._mapConfig.left_right_reverse,
      settings: this._mapConfig.settings_settable && this._mapConfig.settings ? JSON.parse(JSON.stringify(this._mapConfig.settings)) : null,
      objects: this._mapConfig.objects_settable ? JSON.parse(JSON.stringify(this._mapConfig.objects || [])) : null,
      objSel: -1,
      conflict: null,
      forceSave: false,
      restore: null,
      suggesting: false, // Suggest zones is reading the heat map
      suggested: null, // what it said
    };
    this._edit.restore = this._readStash();
    this._watchWindow(true);
    this._startLive();
    this._panelSig = null;
    this._renderStatic(true);
    this._renderEditor();
    this._renderPanels();
  }

  _cancelEdit() {
    this._edit = null;
    this._clearStash();
    this._watchWindow(false);
    this._renderEditor();
    this._panelSig = null;
    this._renderStatic(true);
    this._renderPanels();
  }

  // Cancel, asking first when there are unsaved changes.
  _requestCancel() {
    const e = this._edit;
    if (!e) return;
    if (!this._changes().count || e.confirmDiscard) {
      this._cancelEdit();
      return;
    }
    e.confirmDiscard = true;
    e.confirmReset = false;
    this._renderEditor();
  }

  // ---------- undo ----------

  // Everything the editor can change, for one undo step.
  _snapshot() {
    const e = this._edit;
    return {
      layer: e.layer,
      zone: e.zone,
      mount: e.mount,
      lr: e.lr,
      settings: e.settings ? JSON.parse(JSON.stringify(e.settings)) : null,
      layers: Object.fromEntries(Object.entries(e.layers).map(([k, v]) => [k, cloneCells(v)])),
      objects: e.objects ? JSON.parse(JSON.stringify(e.objects)) : null,
      objSel: e.objSel,
      zones: e.zones.map((z) => ({
        cells: cloneCells(z.cells), sensitivity: z.sensitivity, label: z.label, color: z.color || 0, type: z.type || "", adding: !!z.adding, reason: z.reason || "",
        beforeAdd: z.beforeAdd ? { label: z.beforeAdd.label, cells: cloneCells(z.beforeAdd.cells), type: z.beforeAdd.type || "", sensitivity: z.beforeAdd.sensitivity } : null,
      })),
      drafts: e.drafts.map((d) => ({ cells: cloneCells(d.cells), sensitivity: d.sensitivity, label: d.label, type: d.type || "" })),
    };
  }

  _restoreSnapshot(snap) {
    const e = this._edit;
    e.layer = snap.layer;
    e.zone = snap.zone;
    // The cells are in the snapshot's mount's columns.
    if ("mount" in snap && snap.mount !== e.mount) {
      e.mount = snap.mount;
      this._rebaseOrig();
    }
    if ("lr" in snap) e.lr = snap.lr;
    if (snap.settings && e.settings) e.settings = JSON.parse(JSON.stringify(snap.settings));
    if (snap.objects && e.objects) {
      e.objects = JSON.parse(JSON.stringify(snap.objects));
      e.objSel = snap.objSel < e.objects.length ? snap.objSel : -1;
    }
    for (const k of Object.keys(snap.layers)) e.layers[k] = cloneCells(snap.layers[k]);
    snap.zones.forEach((sz, i) => {
      const z = e.zones[i];
      if (!z) return;
      Object.assign(z, { cells: cloneCells(sz.cells), sensitivity: sz.sensitivity, label: sz.label, color: sz.color || 0, type: sz.type || "", adding: sz.adding, reason: sz.reason || "" });
      if (sz.beforeAdd) z.beforeAdd = { label: sz.beforeAdd.label, cells: cloneCells(sz.beforeAdd.cells), type: sz.beforeAdd.type || "", sensitivity: sz.beforeAdd.sensitivity };
      else delete z.beforeAdd;
    });
    // In place: the card keeps new YAML-only zones between edits in this array.
    e.drafts.splice(0, e.drafts.length, ...snap.drafts.map((d) => ({ ...d, cells: cloneCells(d.cells) })));
    e.yaml = null;
    e.error = null;
    e.conflict = null;
    e.suggested = null;
  }

  // Call just before a change: it becomes one undo step.
  _record() {
    const e = this._edit;
    e.undo.push(this._snapshot());
    if (e.undo.length > 100) e.undo.shift();
    e.redo.length = 0;
    e.conflict = null;
    this._stashSoon();
  }

  // The editor's grids hold user columns for the mount in use. Another mount
  // shows another 14 of the radar's 16 columns: read every grid back in
  // radar columns and out again for the new one, so each cell stays the same
  // cell for the radar. In the room it is then another place (_sensorPlace).
  _setMount(mount) {
    const e = this._edit, m = this._mapConfig;
    if (!e || !MOUNT_OFFSETS.hasOwnProperty(mount) || mount === e.mount) return;
    const fromOff = this._off, fromFull = this._fullGrid;
    const hasFull = typeof m.edge_grid_full === "string" && m.edge_grid_full.length >= 80;
    const toFull = mount === "wall" && hasFull;
    const toOff = toFull ? 0 : MOUNT_OFFSETS[mount];
    const toCols = toFull ? 16 : GRID, toRows = toFull ? 20 : GRID;
    // A 14-row window can't hold rows 14-19 (7-10 m). Keep them from the full
    // grid it left (or the sensor's), so they come back with the full grid
    // and a Save doesn't clear them.
    const far = e.far || (e.far = { layers: {}, zones: [] });
    const conv = (holder, key, cells, base) => {
      let hex = cellsToHex(cells, fromOff, holder[key] ?? base);
      if (fromFull) holder[key] = hex;
      const src = holder[key] ?? base;
      if (typeof src === "string" && src.length > hex.length) hex += src.slice(hex.length);
      return hexToCells(hex, toOff, toCols, toRows);
    };
    for (const k of ["edge", "interference", "exit"]) {
      const base = m[`${LAYERS[k].key}_full`] ?? m[LAYERS[k].key];
      e.layers[k] = conv(far.layers, k, e.layers[k], base);
    }
    e.zones.forEach((z, i) => {
      const base = m.zones[i].grid_full ?? m.zones[i].grid;
      const held = far.zones[i] || (far.zones[i] = {});
      z.cells = conv(held, "cells", z.cells, base);
      if (z.beforeAdd) z.beforeAdd.cells = conv(held, "beforeAdd", z.beforeAdd.cells, base);
    });
    e.drafts.forEach((d) => (d.cells = conv(d, "farHex", d.cells, null)));
    e.mount = mount;
    this._rebaseOrig();
  }

  // The map as the editor opened it, in the columns of the mount in use.
  _rebaseOrig() {
    const e = this._edit, m = this._mapConfig;
    for (const k of ["edge", "interference", "exit"]) e.orig.layers[k] = this._toCells(this._layerHex(m, LAYERS[k].key));
    e.orig.zones.forEach((oz, i) => (oz.cells = this._toCells(this._zoneHex(m.zones[i]))));
  }

  // Painted cells in radar columns this mount doesn't show (the radar ignores
  // them there), by grid name.
  _cellsOutsideMount() {
    if (this._fullGrid) return [];
    const e = this._edit, m = this._mapConfig, off = this._off;
    let mask = 0;
    for (let x = 0; x < GRID; x++) mask |= 1 << (15 - (x + off));
    const outside = (hex) => {
      let n = 0;
      if (typeof hex !== "string") return 0;
      for (let y = 0; y < GRID; y++) {
        let w = (parseInt(hex.substr(y * 4, 4), 16) || 0) & ~mask & 0xffff;
        while (w) { n += w & 1; w >>= 1; }
      }
      return n;
    };
    const out = [];
    for (const k of ["edge", "interference", "exit"]) {
      const n = outside(cellsToHex(e.layers[k], off, m[LAYERS[k].key]));
      if (n) out.push(`${LAYERS[k].label} (${n})`);
    }
    e.zones.forEach((z, i) => {
      const n = outside(cellsToHex(z.cells, off, m.zones[i].grid));
      if (n) out.push(`${z.label.trim() || m.zones[i].label || `Zone ${i + 1}`} (${n})`);
    });
    return out;
  }

  _undo(redo) {
    const e = this._edit;
    if (!e || e.saving) return;
    const from = redo ? e.redo : e.undo, to = redo ? e.undo : e.redo;
    if (!from.length) return;
    to.push(this._snapshot());
    this._restoreSnapshot(from.pop());
    e.confirmDiscard = false;
    e.rev++;
    this._stashSoon();
    this._renderStatic();
    this._renderEditor();
  }

  // ---------- unsaved edits ----------

  // An edit in progress is kept in sessionStorage while the card is away (a
  // dashboard view change, a reload), so it can be restored. Per device, and
  // only on the map it was made on.
  _stashKey() {
    const id = this._resolve().deviceId;
    return id ? `aqara-fp2-card:edit:${id}` : null;
  }

  _mapSig(map) {
    return JSON.stringify([
      map?.mounting_position ?? null, !!map?.left_right_reverse, map?.settings ?? null, map?.objects ?? null,
      ...["edge_grid", "interference_grid", "exit_grid"].map((k) => map?.[`${k}_full`] ?? map?.[k] ?? null),
      ...(map?.zones || []).map((z) => [z.grid_full ?? z.grid ?? null, z.label ?? "", z.sensitivity ?? 2]),
    ]);
  }

  _stashSoon() {
    clearTimeout(this._stashTimer);
    this._stashTimer = setTimeout(() => this._writeStash(), 500);
  }

  _writeStash() {
    clearTimeout(this._stashTimer);
    const key = this._stashKey(), e = this._edit;
    if (!key || !e) return;
    try {
      if (this._changes().count) sessionStorage.setItem(key, JSON.stringify({ at: Date.now(), base: this._mapSig(e.baseMap), snap: this._snapshot() }));
      else sessionStorage.removeItem(key);
    } catch (_) {
      // No storage (a private window, blocked site data): nothing to restore later.
    }
  }

  _readStash() {
    const key = this._stashKey();
    if (!key) return null;
    try {
      const s = JSON.parse(sessionStorage.getItem(key) || "null");
      if (s?.snap && s.base === this._mapSig(this._mapConfig) && s.snap.zones?.length === (this._mapConfig?.zones || []).length) return s;
      if (s) sessionStorage.removeItem(key);
    } catch (_) {
      // Unreadable or unavailable: start fresh.
    }
    return null;
  }

  _clearStash() {
    clearTimeout(this._stashTimer);
    const key = this._stashKey();
    try {
      if (key) sessionStorage.removeItem(key);
    } catch (_) {
      // nothing kept
    }
  }

  // While editing: Ctrl+Z / Ctrl+Shift+Z / Ctrl+Y, and a prompt before the
  // tab is closed or reloaded with changes unsaved.
  _watchWindow(on) {
    if (on && !this._winHandlers) {
      const keydown = (ev) => {
        if (!this._edit || !this.isConnected || !(ev.ctrlKey || ev.metaKey) || ev.altKey) return;
        const t = ev.composedPath()[0];
        if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName || ""))) return;
        const k = (ev.key || "").toLowerCase();
        if (k === "z" && !ev.shiftKey) this._undo(false);
        else if ((k === "z" && ev.shiftKey) || k === "y") this._undo(true);
        else return;
        ev.preventDefault();
      };
      const beforeunload = (ev) => {
        if (!this._edit || this._edit.saving || !this._changes().count) return;
        this._writeStash();
        ev.preventDefault();
        ev.returnValue = "";
      };
      window.addEventListener("keydown", keydown);
      window.addEventListener("beforeunload", beforeunload);
      this._winHandlers = { keydown, beforeunload };
    } else if (!on && this._winHandlers) {
      window.removeEventListener("keydown", this._winHandlers.keydown);
      window.removeEventListener("beforeunload", this._winHandlers.beforeunload);
      this._winHandlers = null;
    }
  }

  // ---------- guided setup ----------

  _guideTo(step) {
    const e = this._edit;
    if (!e) return;
    const g = GUIDE[step];
    e.guide = { step, name: e.guide?.name };
    if (g.tab && (g.tab !== "sensor" || e.mount || e.settings) && (g.tab !== "objects" || e.objects)) e.layer = g.tab;
    if (g.tool) e.tool = g.tool;
    e.rev++;
    this._renderStatic();
    this._renderEditor();
  }

  // The guide's bar at the top of the editor.
  _guideBar(e, btn) {
    const g = GUIDE[e.guide.step], last = e.guide.step === GUIDE.length - 1;
    const r = this._resolve();
    const kids = [h("div", {}, h("b", { text: `Setup, step ${e.guide.step + 1} of ${GUIDE.length}: ${g.title}. ` }), g.text)];
    if (g.key === "name") {
      const input = h("input", { type: "text", maxlength: 60, "aria-label": "Sensor name", placeholder: r.device?.name || "Aqara FP2" });
      input.value = e.guide.name ?? (r.device?.name_by_user || r.device?.name || "");
      input.addEventListener("input", () => (e.guide.name = input.value));
      kids.push(h("div", { class: "row zone-name-row" }, h("span", { class: "row-label", text: "Name" }), input));
    }
    kids.push(h("div", { class: "row" },
      e.guide.step ? btn({ dataset: { act: "guide-back" } }, icon("mdi:chevron-left"), "Back") : null,
      last ? h("button", { class: "btn primary", dataset: { act: "guide-finish" } }, icon("mdi:check"), this._changes().count ? "Save and finish" : "Finish")
        : h("button", { class: "btn primary", dataset: { act: "guide-next" } }, "Next", icon("mdi:chevron-right")),
      h("span", { class: "spacer" }),
      btn({ class: "btn subtle", dataset: { act: "guide-exit" } }, "Leave the setup")));
    return h("div", { class: "note guide" }, ...kids);
  }

  // The name step renames the device in Home Assistant (needs an admin).
  async _guideApplyName(e) {
    const r = this._resolve();
    const name = (e.guide?.name ?? "").trim();
    if (!r.deviceId || !this._hass.callWS || !name || name === (r.device?.name_by_user || r.device?.name)) return;
    try {
      await this._hass.callWS({ type: "config/device_registry/update", device_id: r.deviceId, name_by_user: name });
      this._toast(`Renamed to ${name}`);
    } catch (err) {
      this._toast(`Couldn't rename it: ${err?.message || err}`);
    }
  }

  // ---------- export / import ----------

  // The map saved on the sensor, as a file: grids in the radar's own
  // columns, so another sensor can take it whatever its mount.
  _exportMap() {
    const m = this._mapConfig;
    if (!m) return;
    const r = this._resolve();
    const data = {
      format: "aqara-fp2-map", version: 1, exported: new Date().toISOString(), sensor: r.device?.name_by_user || r.device?.name || "",
      mounting_position: m.mounting_position, left_right_reverse: !!m.left_right_reverse, settings: m.settings || null,
      edge_grid: m.edge_grid_full ?? m.edge_grid, exit_grid: m.exit_grid_full ?? m.exit_grid, interference_grid: m.interference_grid_full ?? m.interference_grid,
      zones: (m.zones || []).map((z, i) => ({ index: z.index ?? i, label: z.label_overridden ? z.label : "", sensitivity: z.sensitivity, color: z.color || 0, type: z.type || "", grid: z.grid_full ?? z.grid, slot: z.slot || 0 })),
      objects: m.objects || [],
    };
    const slug = (data.sensor || "fp2").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
    const a = h("a", { href: url, download: `fp2-map-${slug || "sensor"}.json` });
    this.shadowRoot.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  // A file from Export, into the editor as changes; Save stores them.
  _importMap(text) {
    const e = this._edit;
    if (!e) return;
    let d;
    try {
      d = JSON.parse(text);
    } catch (_) {
      this._toast("That file isn't a map: not JSON");
      return;
    }
    if (d?.format !== "aqara-fp2-map") {
      this._toast("That file isn't an Aqara FP2 map export");
      return;
    }
    this._record();
    if (e.mount && d.mounting_position) this._setMount(mountName(d.mounting_position));
    if (e.mount && typeof d.left_right_reverse === "boolean") e.lr = d.left_right_reverse;
    // A file with 14-row grids (from an older card, or the JSON-size fallback)
    // has no rows 14-19: those stay as they are, as set_map_config keeps them.
    const fromFile = (hex, cur) => {
      const cells = this._toCells(hex);
      for (let y = Math.floor(hex.length / 4); y < cells.length; y++) cells[y] = cur[y].slice();
      return cells;
    };
    for (const k of ["edge", "interference", "exit"]) if (typeof d[LAYERS[k].key] === "string") e.layers[k] = fromFile(d[LAYERS[k].key], e.layers[k]);
    let zones = 0, skipped = 0;
    for (const z of d.zones || []) {
      const ez = e.zones[z.index];
      if (!ez || typeof z.grid !== "string") {
        if (typeof z.grid === "string" && countCells(this._toCells(z.grid))) skipped++;
        continue;
      }
      ez.cells = fromFile(z.grid, ez.cells);
      ez.reason = "";
      if ([1, 2, 3].includes(z.sensitivity)) ez.sensitivity = z.sensitivity;
      // An empty name in the file means the zone's YAML name.
      if (ez.canRename && typeof z.label === "string") ez.label = z.label || ez.yamlLabel || ez.label;
      if (Number.isInteger(z.color) && z.color >= 0 && z.color <= 10) ez.color = z.color;
      if (ez.canType && typeof z.type === "string" && (z.type === "" || z.type in ZONE_TYPES)) ez.type = z.type;
      if (countCells(ez.cells)) zones++;
    }
    if (e.settings && d.settings) for (const k of Object.keys(e.settings)) if (k in d.settings && d.settings[k] != null) e.settings[k] = d.settings[k];
    let objects = 0;
    if (e.objects && Array.isArray(d.objects)) {
      e.objects = d.objects.filter((o) => o && OBJECT_TYPES.some(([k]) => k === o.type)).slice(0, OBJECTS_MAX)
        .map((o) => ({ type: o.type, x: o.x | 0, y: o.y | 0, w: Math.max(1, o.w | 0), h: Math.max(1, o.h | 0), rot: (o.rot | 0) % 4, label: String(o.label || "").slice(0, 15) }));
      e.objSel = -1;
      objects = e.objects.length;
    }
    e.rev++;
    this._renderStatic();
    this._renderEditor();
    this._toast(`Imported ${zones} zone${zones === 1 ? "" : "s"} and ${objects} object${objects === 1 ? "" : "s"}${skipped ? ` (${skipped} zone${skipped === 1 ? "" : "s"} this sensor has no room for)` : ""}. Press Save to store it.`);
  }

  // The Objects tab: add from the palette, pick one to rename, rotate,
  // delete, or turn into a zone, entrance or interference.
  _objectRows(e, btn) {
    const out = [];
    if (e.objects.length)
      out.push(h("div", { class: "zone-picker" },
        ...e.objects.map((o, i) => h("button", { class: `zone-pick${e.objSel === i ? " active" : ""}`, dataset: { obj: String(i) } },
          icon(objectType(o.type)[2]), h("span", { text: o.label || objectType(o.type)[1] })))));
    out.push(h("div", { class: "hint small", text: `${e.objects.length} of ${OBJECTS_MAX} objects. Add one from the row above the map, then drag it into place.` }));
    const o = e.objects[e.objSel];
    if (!o) return out;
    const input = h("input", { type: "text", maxlength: 15, placeholder: objectType(o.type)[1], "aria-label": "Object name", spellcheck: "false" });
    input.value = o.label || "";
    let recorded = false;
    input.addEventListener("focus", () => (recorded = false));
    input.addEventListener("input", () => {
      if (!recorded) {
        this._record();
        recorded = true;
      }
      o.label = input.value;
      this._stashSoon();
      this._refreshSaveButton();
    });
    // In place: a rebuild here would lose the click that took the focus.
    input.addEventListener("change", () => {
      e.rev++;
      this._renderStatic();
      const chip = this._els.editor.querySelector(`.zone-pick[data-obj="${e.objSel}"] span`);
      if (chip) chip.textContent = o.label || objectType(o.type)[1];
    });
    out.push(h("div", { class: "row zone-name-row" }, h("span", { class: "row-label", text: "Name" }), input));
    const shortcut = OBJECT_SHORTCUTS[o.type];
    out.push(h("div", { class: "row" },
      btn({ dataset: { act: "obj-rotate" } }, icon("mdi:rotate-right"), "Rotate"),
      shortcut ? btn({ dataset: { act: shortcut[0] } }, icon(shortcut[1]), shortcut[2]) : null,
      btn({ dataset: { act: "obj-delete" } }, icon("mdi:delete-outline"), "Delete")));
    return out;
  }

  // The Sensor tab's settings. Segments go through the normal click path;
  // number fields update in place on change (a rebuild would lose the click
  // that took the focus away).
  _settingsRows(e) {
    const st = e.settings, ys = this._mapConfig.yaml_settings || {};
    const row = (label, ...kids) => h("div", { class: "row" }, h("span", { class: "row-label", text: label }), ...kids);
    const seg = (key, opts) => h("div", { class: "segs small", role: "radiogroup", "aria-label": key.replace(/_/g, " ") },
      ...opts.map(([v, l]) => h("button", { class: `seg${st[key] === v ? " active" : ""}`, role: "radio", "aria-checked": String(st[key] === v), dataset: { setting: key, value: String(v) } }, l)));
    const num = (key, sub, label) => {
      const [lo, hi] = SETTING_NUMBERS[sub || key];
      const cur = sub ? st[key]?.[sub] : st[key];
      const input = h("input", { type: "number", class: "num", min: lo, max: hi, step: 1, placeholder: "not set", "aria-label": label });
      input.value = cur ?? "";
      input.addEventListener("change", () => {
        const v = Number(input.value);
        if (!Number.isInteger(v) || v < lo || v > hi) {
          input.value = cur ?? "";
          this._toast(`${label} must be ${lo}–${hi} cm`);
          return;
        }
        this._record();
        if (sub) st[key] = { width: 200, length: 200, ...(st[key] || {}), [sub]: v };  // the radar's default for the other side
        else st[key] = v;
        e.rev++;
        this._stashSoon();
        this._refreshSaveButton();
      });
      return input;
    };
    const fromYaml = (key, fmt) => (ys[key] == null ? "not set" : fmt ? fmt(ys[key]) : String(ys[key]));
    const out = [h("div", { class: "subhead", text: "Detection" }),
      row("Room sensitivity", seg("presence_sensitivity", [[1, "Low"], [2, "Medium"], [3, "High"]])),
      row("Fall sensitivity", seg("fall_detection_sensitivity", [[0, "0"], [1, "1"], [2, "2"], [3, "3"]]))];
    if (this._mapConfig.pet_filter) out.push(h("div", { class: "hint small", text: "The pet filter is on: the radar holds the room sensitivity at High, and a new one applies once the filter is off." }));
    out.push(h("div", { class: "subhead", text: "Sleep Monitoring" }),
      row("Bed size", num("sleep_zone_size", "width", "Bed width"), h("span", { text: "×" }), num("sleep_zone_size", "length", "Bed length"), h("span", { class: "row-label", text: "cm (width × length)" })),
      row("Bed position", seg("sleep_mount_position", [[0, "Centred"], [1, "Shifted 1"], [2, "Shifted 2"]])),
      row("Mattress height", num("sleep_bed_height", null, "Mattress height"), h("span", { class: "row-label", text: "cm" })),
      row("Ceiling height", num("overhead_height", null, "Ceiling height"), h("span", { class: "row-label", text: "cm" })),
      h("div", { class: "hint small", text:
        `Used in Sleep Monitoring; the ceiling height also in Fall Detection. Shifted moves the bed region a quarter of its width to one side. Blank: not set, so the radar keeps the last value it was given. In the YAML: room ${["", "low", "medium", "high"][ys.presence_sensitivity] || "?"}, fall ${fromYaml("fall_detection_sensitivity")}, bed ${fromYaml("sleep_zone_size", (z) => `${z.width} × ${z.length} cm`)}, mattress ${fromYaml("sleep_bed_height", (v) => `${v} cm`)}, ceiling ${fromYaml("overhead_height", (v) => `${v} cm`)}.` }));
    return out;
  }

  _recordRows() {
    const now = !this._unrecorded(this._resolve());
    if (this._recordSet === now) this._recordSet = undefined; // the frontend's entity list has caught up
    const on = this._recordSet ?? now;
    return [h("div", { class: "subhead", text: "Live positions" }),
      h("div", { class: "row" }, h("span", { class: "row-label", text: "Record in Home Assistant" }),
        h("div", { class: "segs small", role: "radiogroup", "aria-label": "Record live positions in Home Assistant" },
          ...[[true, "On"], [false, "Off"]].map(([v, l]) => h("button", { class: `seg${on === v ? " active" : ""}`, role: "radio", "aria-checked": String(on === v), dataset: { record: String(v) } }, l)))),
      h("div", { class: "hint small", text:
        "Off: people still show on this card, but Home Assistant stores none of their positions, which saves up to 2 database rows a second while someone moves. It disables the sensor's Targets entity, so automations can't use it. Changes at once, without Save." })];
  }

  // The editor's zone chips: live occupancy, updated in place so typing in
  // the name field keeps its focus.
  _refreshEditorLive(zones) {
    for (const el of this._els.editor.querySelectorAll(".zone-pick[data-zone] .zone-live")) {
      const pick = el.closest(".zone-pick");
      const z = zones[Number(pick.dataset.zone)];
      const text = z ? liveText(z) : "";
      if (el.textContent !== text) el.textContent = text;
      pick.classList.toggle("occupied", !!(z && (z.occupied || z.people)));
    }
  }

  // Whether what this save would write changed on the sensor since the editor
  // opened (Auto-detect, another dashboard, a new install): the names of those
  // grids and zones, and the sensor's map; else null. Can't tell: null.
  async _checkConflict(e, ch) {
    const r = this._resolve();
    let now;
    try {
      const res = await this._hass.callService("esphome", `${r.servicePrefix}_get_map_config`, {}, undefined, false, true);
      now = res?.response;
    } catch (err) {
      console.warn("[FP2 card] get_map_config before saving failed", err);
      return null;
    }
    if (!now) return null;
    const base = e.baseMap || {};
    if ((now.zones || []).length !== (base.zones || []).length) return { names: ["the list of zones"], map: now };
    const names = [];
    if (ch.mount && (now.mounting_position !== base.mounting_position || !!now.left_right_reverse !== !!base.left_right_reverse)) names.push("the mount");
    // Another mount on the sensor means other columns: the grids can't be compared.
    if (now.mounting_position !== base.mounting_position && !names.length) return { names: ["the mount"], map: now };
    for (const k of ch.settings || []) if (!sameSetting(now.settings?.[k], base.settings?.[k])) names.push(k.replace(/_/g, " "));
    if (ch.objects && !sameSetting(now.objects, base.objects)) names.push("the objects");
    for (const k of ch.layers) if ((now[LAYERS[k].key] ?? null) !== (base[LAYERS[k].key] ?? null)) names.push(LAYERS[k].label);
    for (const i of ch.zones) {
      const a = now.zones[i], b = base.zones[i];
      if (a.grid !== b.grid || (a.label || "") !== (b.label || "") || (a.sensitivity || 2) !== (b.sensitivity || 2) || (a.color || 0) !== (b.color || 0) ||
          (a.type || "") !== (b.type || ""))
        names.push(b.label || e.zones[i].label.trim() || `Zone ${i + 1}`);
    }
    return names.length ? { names, map: now } : null;
  }

  _changes() {
    const e = this._edit;
    const layers = ["edge", "interference", "exit"].filter((k) => !sameCells(e.layers[k], e.orig.layers[k]));
    const zones = e.zones
      .map((z, i) => i)
      .filter((i) => !sameCells(e.zones[i].cells, e.orig.zones[i].cells) || e.zones[i].sensitivity !== e.orig.zones[i].sensitivity ||
        e.zones[i].label.trim() !== e.orig.zones[i].label || (e.zones[i].color || 0) !== (e.orig.zones[i].color || 0) ||
        (e.zones[i].type || "") !== (e.orig.zones[i].type || ""));
    const mount = e.mount !== e.orig.mount || e.lr !== e.orig.lr;
    const settings = e.settings ? Object.keys(e.settings).filter((k) => !sameSetting(e.settings[k], e.orig.settings[k])) : [];
    const objects = !!e.objects && !sameSetting(e.objects, e.orig.objects);
    return { layers, zones, mount, settings, objects, count: layers.length + zones.length + (mount ? 1 : 0) + settings.length + (objects ? 1 : 0) };
  }

  // Suggest zones: the places where people stay, by the heat map, as new zones
  // in the sensor's spare ones. One undo step, and nothing is saved.
  async _suggestZones() {
    const e = this._edit, id = this._resolve().roles.heatmap;
    const spare = () => e.zones.filter((z) => z.slot && !this._slotInUse(z));
    const done = (suggested, focus = '[data-act="suggest-zones"]') => {
      Object.assign(e, { suggesting: false, suggested });
      if (this._edit !== e) return;
      this._renderStatic();
      this._renderEditor();
      this._els.editor.querySelector(focus)?.focus({ preventScroll: true });
    };
    if (e.suggesting || e.saving) return;
    if (!this._state(id)) return done({ missing: "heatmap" });
    if (!spare().length) return done({ missing: "slot" });
    if (this._changes().mount) return done({ missing: "mount" });
    e.suggesting = true;
    this._renderEditor();
    let days, since;
    try {
      ({ days, since } = await this._heatByDay(id));
    } catch (err) {
      return done({ error: `Couldn't load the history: ${err?.message || err}` });
    }
    while (this._paint && this.isConnected) await new Promise((next) => setTimeout(next, 100)); // not in the middle of a stroke
    if (this._edit !== e || this._paint || e.saving) return done(null);
    const cells = this._emptyCells();
    for (const z of [...e.zones, ...e.drafts]) z.cells.forEach((r, y) => r.forEach((v, x) => (cells[y][x] ||= v)));
    const free = spare();
    const { zones, ...found } = suggestZones(days, {
      cols: this._gridCols, rows: this._gridRows, off: this._off,
      zones: cells, excluded: e.layers.edge, interference: e.layers.interference, entrances: e.layers.exit,
      names: [...e.zones, ...e.drafts].map((z) => z.label), slots: free.length,
    });
    const said = { ...found, since };
    if (!zones.length) return done({ ...said, recorder: this._heat.source === "recorder" });
    this._record();
    zones.forEach((z, i) => this._addInSlot(free[i], { cells: z.cells, label: z.name, type: free[i].canType ? z.type : "", sensitivity: z.sensitivity, reason: z.reason }));
    Object.assign(e, { layer: "zones", zone: e.zones.indexOf(free[0]), yaml: null, error: null });
    e.rev++;
    done({ added: zones.length, ...said }, `[data-zone="${e.zone}"]`);
  }

  // What Suggest zones said, until the next click.
  _suggestedNote({ missing, error, note, recorder, added, more, still, span, since }) {
    const one = added === 1, text = (...kids) => h("div", { class: `note${error ? " warn-note" : ""}`, role: "status" }, h("div", {}, ...kids));
    if (missing === "heatmap")
      return text("Suggestions come from the heat map, but no occupancy heat map entity was found. Add ", h("code", { text: "occupancy_heatmap" }),
        " to the device YAML (see docs/dashboard.md in the esphome_fp2_ng repo) and try again after a few days.");
    if (missing === "slot")
      return text("This sensor has no spare zone left (", h("code", { text: "zone_slots" }), " in its YAML). Delete a zone you don't need to make room for a suggestion.");
    if (missing === "mount")
      return text("Save the new mount first. The heat map was made with the old one, so suggestions start again with the days after the change.");
    const cut = since ? ` Days before ${new Date(since - 1).toLocaleDateString(undefined, { day: "numeric", month: "long" })} don't count: the sensor's mount, mirror or position was changed then.` : "";
    const skipped = !still?.length ? ""
      : ` Skipped ${still.length > 1 ? `${still.length} spots` : "a spot"} (${still.map((c) => this._heatCellPlace(c)).join("; ")}): whatever is there hardly moves, like a fan or a plant. Mark it as interference, or add a zone if somebody sits there.`;
    if (!added)
      return text(error || `${note}${cut}${skipped}${recorder ? " The recorder only keeps its keep_days. The Aqara FP2 integration's heat-map history keeps it longer." : ""}`);
    return text(h("b", { text: `Suggested ${added} zone${one ? "" : "s"}` }),
      ` where people stayed in the last ${span} days.${cut} Check ${one ? "its" : "each one's"} name and area: a busy walkway, a curtain or a pet's bed can look the same. If the sensor was moved or mirrored in that time, delete zones where things used to be.`,
      countCells(this._edit.layers.edge) ? "" : " Nothing is excluded on this map yet, so a zone behind a wall is a reflection.",
      more ? ` ${more} more place${more > 1 ? "s have" : " has"} no spare zone left.` : "", skipped, ` Undo takes ${one ? "it" : "them"} back.`);
  }

  // The selected zone in the editor: one of the sensor's, or a new one.
  _editZone() {
    const e = this._edit;
    return e.zone < e.zones.length ? e.zones[e.zone] : e.drafts[e.zone - e.zones.length] || null;
  }

  // The cells being painted, or null on the Zones tab with no zone yet.
  _activeCells() {
    const e = this._edit;
    if (e.layer === "sensor" || e.layer === "objects") return null;
    return e.layer === "zones" ? this._editZone()?.cells || null : e.layers[e.layer];
  }

  _renderEditor() {
    const e = this._edit;
    const el = this._els.editor;
    if (!e) {
      el.hidden = true;
      this._els.editbar.hidden = true;
      return;
    }
    el.hidden = false;
    this._els.editbar.hidden = false;
    const top = [];
    const zones = this._zoneModels(true);
    const canSave = this._hasService("set_map_config");
    const ch = this._changes();
    const btn = (props, ...kids) => h("button", { class: "btn", ...props }, ...kids);
    const children = [];

    if (e.guide) top.push(this._guideBar(e, btn));
    const tabs = [["zones", "Zones", LAYERS.zones.icon], ["edge", "Excluded", LAYERS.edge.icon], ["interference", "Interference", LAYERS.interference.icon], ["exit", "Entrances", LAYERS.exit.icon]];
    if (e.objects) tabs.push(["objects", "Objects", LAYERS.objects.icon]);
    const canRecord = !!this._actionLookups.get(this._resolve().deviceId)?.live && !!this._hass.user?.is_admin;
    if (e.mount || e.settings || canRecord) tabs.push(["sensor", "Sensor", "mdi:cog-outline"]);
    top.push(h("div", { class: "segs", role: "tablist" },
      ...tabs.map(([k, label, ic]) => h("button", { class: `seg${e.layer === k ? " active" : ""}`, role: "tab", "aria-selected": String(e.layer === k), dataset: { tab: k } }, icon(ic), label))));

    const hints = {
      zones: zones.some((z) => !z.unused)
        ? "Draw the selected zone on the map: start on a painted cell to erase. Each zone is one area with its own entities: for another desk or area, use Add zone."
        : "No zones yet. Use Add zone to draw one, or Suggest zones to start from where people stay.",
      edge: "Cells the radar ignores, such as space outside the room or behind a wall. Start on a painted cell to erase. Leave empty to track everywhere. Room: drag the room's outline, and everything outside it is excluded.",
      interference: "Spots with moving objects (fans, curtains, plants) that cause false targets. Start on a painted cell to erase.",
      exit: "Doorways. People leaving through these cells are cleared faster. Start on a painted cell to erase.",
      objects: "Furniture, doors and windows, so the map is easier to read. Drag an object to move it and its corner to resize it. They are saved on the sensor.",
      sensor: "How the sensor is mounted. In a corner, the two walls beside it are the edges of the map. Zones and areas keep their cells when you change the mount, but those are then other places in the room: draw them again.",
    };
    children.push(h("div", { class: "hint", text: hints[e.layer] }));

    if (e.restore) {
      const at = new Date(e.restore.at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      children.push(h("div", { class: "note" },
        h("div", {}, h("b", { text: "Unsaved changes. " }), `You left this map with changes at ${at}, before saving them.`),
        h("div", { class: "row" },
          btn({ dataset: { act: "restore-yes" } }, icon("mdi:restore"), "Restore them"),
          btn({ dataset: { act: "restore-no" } }, "Discard"))));
    }

    if (e.layer === "sensor" && e.mount) {
      const yamlMount = mountName(this._mapConfig.yaml_mounting_position);
      const yamlLr = !!this._mapConfig.yaml_left_right_reverse;
      children.push(h("div", { class: "row" }, h("span", { class: "row-label", text: "Mounting" }),
        h("div", { class: "segs small", role: "radiogroup", "aria-label": "Mounting" },
          ...MOUNTS.map(([k, l, ic]) => h("button", { class: `seg${e.mount === k ? " active" : ""}`, role: "radio", "aria-checked": String(e.mount === k), dataset: { mount: k } }, icon(ic), l)))));
      children.push(h("div", { class: "row" }, h("span", { class: "row-label", text: "Mirror left and right" }),
        h("div", { class: "segs small", role: "radiogroup", "aria-label": "Mirror left and right" },
          ...[[false, "Off"], [true, "On"]].map(([v, l]) => h("button", { class: `seg${e.lr === v ? " active" : ""}`, role: "radio", "aria-checked": String(e.lr === v), dataset: { mirror: String(v) } }, l)))));
      children.push(h("div", { class: "hint small", text:
        `Mirror if people move the wrong way across the map. In the YAML: ${MOUNTS.find(([k]) => k === yamlMount)[1].toLowerCase()}, mirror ${yamlLr ? "on" : "off"}. A change is saved on the sensor and replaces the YAML ones until they change.` }));
      const outside = this._cellsOutsideMount();
      if (outside.length) children.push(h("div", { class: "warn", text: `Outside what this mount covers, so the radar ignores them: ${outside.join(", ")}.` }));
    }
    if (e.layer === "sensor" && e.settings) children.push(...this._settingsRows(e));
    if (e.layer === "sensor" && canRecord) children.push(...this._recordRows());
    if (e.layer === "sensor")
      children.push(h("div", { class: "subhead", text: "Copy the map" }),
        h("div", { class: "row" },
          btn({ dataset: { act: "export" }, title: "Download the map saved on the sensor as a file" }, icon("mdi:download"), "Export"),
          btn({ dataset: { act: "import" }, title: "Load a map file into the editor; Save stores it on this sensor" }, icon("mdi:upload"), "Import"),
          btn({ dataset: { act: "map-yaml" }, title: "Show the map saved on the sensor as YAML for its config" }, icon("mdi:code-braces"), "Whole map as YAML")),
        h("div", { class: "hint small", text: "Export saves the sensor's map (zones, areas, objects, mount and settings) as a file, for a backup or another sensor. Import loads one into the editor; nothing changes on the sensor until you Save. Whole map as YAML is for your device config, so that it holds what you drew here; colours and objects have no YAML." }));
    if (e.layer === "objects") children.push(...this._objectRows(e, btn));

    // Drawing tools, for every tab but Sensor. Shift while drawing does the opposite.
    const tools = [["brush", "Brush", "mdi:brush", "Paint cell by cell"], ["box", "Box", "mdi:selection-drag", "Drag a rectangle"],
      ["move", "Move", "mdi:cursor-move", e.layer === "zones" ? "Drag the whole zone" : "Drag the whole layer"]];
    if (e.layer === "edge") tools.push(["room", "Room", "mdi:floor-plan", "Drag the room's outline: everything outside it is excluded"]);
    else if (e.tool === "room") e.tool = "brush";
    // The row above the map: the drawing tools (or, on Objects, the palette),
    // then undo, redo and Save, so nothing needs a scroll while drawing.
    const full = e.objects && e.objects.length >= OBJECTS_MAX;
    const lead = e.layer === "objects"
      ? h("div", { class: "segs small obj-palette", role: "group", "aria-label": "Add an object" },
        ...OBJECT_TYPES.map(([k, l, ic]) => h("button", { class: "seg obj-add", dataset: { addObject: k }, disabled: full, title: full ? `At most ${OBJECTS_MAX} objects` : addObjectText(k, l), "aria-label": addObjectText(k, l) }, icon(ic), h("span", { text: l }))))
      : e.layer === "sensor" ? null
      : h("div", { class: "segs small", role: "radiogroup", "aria-label": "Drawing tool" },
        ...tools.map(([k, l, ic, t]) => h("button", { class: `seg${e.tool === k ? " active" : ""}`, role: "radio", "aria-checked": String(e.tool === k), title: t, dataset: { tool: k } }, icon(ic), l)));
    top.push(h("div", { class: "row draw" }, lead,
      h("div", { class: "row-end" },
        btn({ class: "btn icon", dataset: { act: "undo" }, disabled: !e.undo.length || e.saving, "aria-label": "Undo", title: "Undo (Ctrl+Z)" }, icon("mdi:undo")),
        btn({ class: "btn icon", dataset: { act: "redo" }, disabled: !e.redo.length || e.saving, "aria-label": "Redo", title: "Redo (Ctrl+Shift+Z)" }, icon("mdi:redo")),
        h("button", { class: "btn primary small", dataset: { act: "save" }, disabled: !canSave || !ch.count || e.saving }, e.saving ? "Saving…" : ch.count ? `Save ${ch.count}` : "Save"))));

    if (e.layer === "zones") {
      const spare = e.zones.filter((z) => z.slot && !this._slotInUse(z)).length;
      const full = !spare && zones.length >= MAX_ZONES;
      children.push(h("div", { class: "zone-picker" },
        ...zones.map((z, i) => (z.unused ? null : h("button", { class: `zone-pick${z.draft ? " draft" : ""}${e.zone === i ? " active" : ""}${z.occupied || z.people ? " occupied" : ""}`, style: { "--zc": z.color }, dataset: { zone: String(i) } },
          h("span", { class: "zone-dot" }), h("span", { class: "zone-name", text: z.label }),
          h("small", {}, z.draft || e.zones[i]?.adding ? `new, ${countCells(z.cells)} cells` : `${countCells(z.cells)} cells`, h("span", { class: "zone-live", text: z.draft ? "" : liveText(z) }))))).filter(Boolean),
        h("button", { class: "zone-pick add", dataset: { act: "add-zone" }, disabled: full,
          title: full ? `The radar takes at most ${MAX_ZONES} zones`
            : spare ? `Draw and name a new zone: ${spare} spare zone${spare > 1 ? "s" : ""} left on the sensor`
            : "No spare zone left on the sensor (zone_slots): a new zone is drawn here and added in YAML" },
          icon("mdi:plus"), "Add zone", h("small", { text: full ? "" : spare ? `${spare} left` : "YAML" })),
        h("button", { class: "zone-pick add", dataset: { act: "suggest-zones" }, disabled: e.suggesting || e.saving, title: "Add new zones where the heat map shows that people stay" },
          icon("mdi:lightbulb-on-outline"), e.suggesting ? "Looking…" : "Suggest zones")));
      if (e.suggested) children.push(this._suggestedNote(e.suggested));
      const ez = this._editZone();
      const isDraft = e.zone >= e.zones.length;
      if (ez && (ez.canRename || isDraft)) {
        const input = h("input", { type: "text", maxlength: 31, placeholder: isDraft || ez.adding ? "Name, e.g. Standing Desk" : ez.yamlLabel || "Zone name", "aria-label": "Zone name", spellcheck: "false" });
        input.value = ez.label;
        // Typing updates the Save button only; the map catches up on change,
        // so the field keeps focus. One undo step per edit of the name.
        let recorded = false;
        input.addEventListener("focus", () => (recorded = false));
        input.addEventListener("input", () => {
          if (!recorded) {
            this._record();
            recorded = true;
          }
          ez.label = input.value;
          this._stashSoon();
          this._refreshSaveButton();
        });
        // In place, not a rebuild: change fires as the field loses focus, so
        // rebuilding would replace the button being clicked and lose the click.
        input.addEventListener("change", () => {
          e.rev++;
          this._renderStatic();
          const z = this._zoneModels(true)[e.zone];
          const name = this._els.editor.querySelector(`.zone-pick[data-zone="${e.zone}"] .zone-name`);
          if (z && name) name.textContent = z.label;
          this._refreshSaveButton();
        });
        children.push(h("div", { class: "row zone-name-row" }, h("span", { class: "row-label", text: "Name" }), input));
      }
      // The zone type: as in the Aqara app, picking one sets Aqara's
      // recommended sensitivity (changeable after).
      if (ez && (isDraft ? (this._mapConfig.zones || []).some((z) => "type" in z) : ez.canType)) {
        const sel = h("select", { class: "sel", dataset: { ztype: "1" }, "aria-label": "Zone type" },
          h("option", { value: "", text: "None" }),
          ...ZONE_TYPE_GROUPS.map(([g, ts]) => h("optgroup", { label: g }, ...ts.map(([k, name]) => h("option", { value: k, text: name })))));
        sel.value = ez.type || "";
        children.push(h("div", { class: "row" }, h("span", { class: "row-label", text: "Type" }), sel));
        const t = ZONE_TYPES[ez.type];
        if (t) children.push(h("div", { class: "hint small", text: `Aqara recommends ${SENS_NAMES[t.sens]} sensitivity for ${t.name.toLowerCase()}.${ez.type === "bed" ? " The radar also keeps a person in a Bed zone longer." : ""} A higher zone sensitivity keeps people who sit still tracked for longer.` }));
      }
      if (ez) {
        const sens = ez.sensitivity || 2;
        children.push(h("div", { class: "row" }, h("span", { class: "row-label", text: "Sensitivity" }),
          h("div", { class: "segs small" }, ...[[1, "Low"], [2, "Medium"], [3, "High"]].map(([v, l]) =>
            h("button", { class: `seg${sens === v ? " active" : ""}`, dataset: { sens: String(v) } }, l)))));
      }
      if (ez && !isDraft && e.objects) {
        const cur = ez.color || 0;
        children.push(h("div", { class: "row" }, h("span", { class: "row-label", text: "Colour" }),
          h("div", { class: "swatches", role: "radiogroup", "aria-label": "Zone colour" },
            h("button", { class: `swatch-pick auto${cur === 0 ? " active" : ""}`, role: "radio", "aria-checked": String(cur === 0), title: "Automatic", dataset: { color: "0" } }, "Auto"),
            ...ZONE_COLORS.map((c, k) => h("button", { class: `swatch-pick${cur === k + 1 ? " active" : ""}`, role: "radio", "aria-checked": String(cur === k + 1), "aria-label": `Colour: ${ZONE_COLOR_NAMES[k]}`, title: ZONE_COLOR_NAMES[k], style: { "--sc": c }, dataset: { color: String(k + 1) } })))));
      }
      if (ez && ez.adding) {
        children.push(h("div", { class: "note" },
          h("div", {}, ...(ez.reason ? [h("b", { text: "Suggested zone" }), `: ${ez.reason}. Change its name and area as you like, then press `]
            : [h("b", { text: "New zone. " }), "Name it and paint its area, then press "]), h("b", { text: "Save" }),
            ". It is stored on the sensor, and its presence, motion and people-count entities are added to Home Assistant under that name."),
          h("div", { class: "row" }, btn({ dataset: { act: "cancel-add" } }, icon("mdi:close"), "Don't add this zone"))));
      } else if (ez && !isDraft && ez.slot) {
        children.push(h("div", { class: "row" }, btn({ dataset: { act: "delete-zone" }, title: "Remove this zone from the sensor; its entities are disabled in Home Assistant" },
          icon("mdi:delete-outline"), "Delete zone")));
      }
      if (isDraft && ez) {
        children.push(h("div", { class: "note" },
          h("div", {}, h("b", { text: "New zone. " }),
            "This sensor has no spare zone left (zone_slots in its YAML), so this one can't be saved from here. Paint and name it, then press ",
            h("b", { text: "YAML" }), " and add the result to the device's YAML under ", h("code", { text: "zones:" }),
            ", after the existing zones. Install, and it appears here with its own entities."),
          h("div", { class: "row" }, btn({ dataset: { act: "remove-zone" } }, icon("mdi:delete-outline"), "Remove this new zone"))));
      }
    }

    const calib = {
      edge: ["calibrate_edge", "One person walks to the far wall and along both side walls while it runs (about 30 s)."],
      interference: ["calibrate_interference", "Leave the room empty for 25 s: it runs for 8 s, then the radar learns what it sees as background."],
    }[e.layer];
    const calibEnt = calib && this._resolve().roles[calib[0]];
    if (e.layer !== "sensor" && e.layer !== "objects") children.push(h("div", { class: "row tools" },
      btn({ dataset: { act: "clear" } }, icon("mdi:eraser"), "Clear"),
      btn({ dataset: { act: "yaml" }, title: "Show this grid as YAML" }, icon("mdi:code-braces"), "YAML"),
      calib && this._state(calibEnt) ? btn({ dataset: { act: "calibrate" }, title: calib[1] }, icon("mdi:auto-fix"), "Auto-detect") : null));
    if (calib && this._state(calibEnt)) children.push(h("div", { class: "hint small", text: `Auto-detect: ${calib[1]} Its progress shows above the map, and the result is saved on the sensor.` }));

    if (e.yaml !== null) {
      const ta = h("textarea", { class: "yaml", readonly: true, rows: e.yaml.split("\n").length > 16 ? 24 : 16, "aria-label": "YAML" });
      ta.value = e.yaml;
      children.push(ta);
    }
    if (e.error) children.push(h("div", { class: "error", text: e.error }));
    if (e.conflict) {
      children.push(h("div", { class: "note warn-note" },
        h("div", {}, h("b", { text: "Changed on the sensor. " }),
          `${(([f, ...r]) => f.toUpperCase() + r.join(""))(e.conflict.names.join(", "))} changed since you opened the editor (Auto-detect, another dashboard or a new install). Saving now replaces that with yours.`),
        h("div", { class: "row" },
          h("button", { class: "btn danger", dataset: { act: "save-anyway" } }, "Save anyway"),
          btn({ dataset: { act: "use-sensor" } }, icon("mdi:refresh"), "Use the sensor's map"))));
    }
    if (!canSave)
      children.push(h("div", { class: "warn" }, "To save from here, add the ", h("code", { text: "set_map_config" }),
        " action to the device YAML (see docs/dashboard.md in the esphome_fp2_ng repo). Until then, use YAML to copy the grid into your config."));

    const footer = [];
    if (e.confirmDiscard) {
      footer.push(h("span", { class: "row-label", text: `Discard ${ch.count} unsaved change${ch.count > 1 ? "s" : ""}?` }), h("span", { class: "spacer" }),
        h("button", { class: "btn danger", dataset: { act: "discard-yes" } }, "Discard"), btn({ dataset: { act: "discard-no" } }, "Keep editing"));
      children.push(h("div", { class: "row footer" }, ...footer));
      el.replaceChildren(...children);
      this._els.editbar.replaceChildren(...top);
      return;
    }
    if (e.confirmReset) {
      footer.push(h("button", { class: "btn danger", dataset: { act: "reset-yes" } }, e.mount ? "Reset the map and mount to YAML" : "Reset every grid to YAML"), btn({ dataset: { act: "reset-no" } }, "Keep"));
    } else {
      footer.push(h("button", { class: "btn subtle", dataset: { act: "reset" }, disabled: !canSave, title: e.mount ? "Forget the map and mount saved on the sensor and use the YAML ones" : "Forget the map saved on the sensor and use the grids from the YAML" }, "Reset to YAML"));
    }
    if (!e.guide) footer.push(h("button", { class: "btn subtle", dataset: { act: "start-guide" }, title: "Step through the setup: name, mount, room, entrances, furniture, zones" }, "Guided setup"));
    footer.push(h("span", { class: "spacer" }));
    footer.push(btn({ dataset: { act: "cancel" } }, "Cancel"));
    const saveLabel = e.saving ? "Saving…" : ch.count ? `Save ${ch.count} change${ch.count > 1 ? "s" : ""}` : "Save";
    footer.push(h("button", { class: "btn primary", dataset: { act: "save" }, disabled: !canSave || !ch.count || e.saving }, saveLabel));
    children.push(h("div", { class: "row footer" }, ...footer));

    el.replaceChildren(...children);
    this._els.editbar.replaceChildren(...top);
  }

  _refreshSaveButton() {
    if (!this._edit) return;
    const ch = this._changes();
    const disabled = !this._hasService("set_map_config") || !ch.count || this._edit.saving;
    for (const [root, long] of [[this._els.editor, true], [this._els.editbar, false]]) {
      const btn = root.querySelector('[data-act="save"]');
      if (!btn) continue;
      btn.disabled = disabled;
      btn.textContent = ch.count ? (long ? `Save ${ch.count} change${ch.count > 1 ? "s" : ""}` : `Save ${ch.count}`) : "Save";
    }
  }

  _onEditorClick(ev) {
    const e = this._edit;
    if (!e) return;
    const b = ev.target.closest("button");
    if (!b || b.disabled) return;
    if (!["discard-yes", "discard-no"].includes(b.dataset.act)) e.confirmDiscard = false;
    e.suggested = null;
    if (b.dataset.tab) {
      e.layer = b.dataset.tab;
      e.yaml = null;
      if (e.layer !== "zones") this._layers[e.layer] = true;
    } else if (b.dataset.zone !== undefined) {
      e.zone = Number(b.dataset.zone);
      e.yaml = null;
    } else if (b.dataset.mount) {
      if (b.dataset.mount !== e.mount) {
        this._record();
        this._setMount(b.dataset.mount);
      }
    } else if (b.dataset.addObject) {
      if (e.objects && e.objects.length < OBJECTS_MAX) {
        this._record();
        const [type, , , w, hh] = objectType(b.dataset.addObject);
        // In the middle of what is shown, in the radar's quarter metres.
        const off = this._off;
        const x = Math.max(0, Math.round((this._gridCols / 2 + off) * 2 - w / 2)), y = Math.max(0, Math.round(this._gridRows - hh / 2));
        e.objects.push({ type, x, y, w, h: hh, rot: 0, label: "" });
        e.objSel = e.objects.length - 1;
      }
    } else if (b.dataset.obj !== undefined) {
      e.objSel = Number(b.dataset.obj);
    } else if (b.dataset.color !== undefined) {
      const ez = this._editZone();
      const v = Number(b.dataset.color);
      if (ez && (ez.color || 0) !== v) {
        this._record();
        ez.color = v;
      }
    } else if (b.dataset.setting) {
      const v = Number(b.dataset.value);
      if (e.settings && e.settings[b.dataset.setting] !== v) {
        this._record();
        e.settings[b.dataset.setting] = v;
      }
    } else if (b.dataset.record) {
      this._setRecorded(b.dataset.record === "true");
    } else if (b.dataset.mirror) {
      const v = b.dataset.mirror === "true";
      if (v !== e.lr) {
        this._record();
        e.lr = v;
      }
    } else if (b.dataset.tool) {
      e.tool = b.dataset.tool;
    } else if (b.dataset.sens) {
      const ez = this._editZone();
      const v = Number(b.dataset.sens);
      if (ez && ez.sensitivity !== v) {
        this._record();
        ez.sensitivity = v;
      }
    } else {
      const changes = ["add-zone", "cancel-add", "delete-zone", "remove-zone", "clear"];
      if (changes.includes(b.dataset.act)) this._record();
      switch (b.dataset.act) {
        case "undo":
        case "redo":
          this._undo(b.dataset.act === "redo");
          return;
        case "start-guide":
          this._guideTo(0);
          return;
        case "guide-next":
          if (GUIDE[e.guide.step].key === "name") this._guideApplyName(e);
          this._guideTo(Math.min(GUIDE.length - 1, e.guide.step + 1));
          return;
        case "guide-back":
          this._guideTo(Math.max(0, e.guide.step - 1));
          return;
        case "guide-exit":
          e.guide = null;
          break;
        case "guide-finish":
          e.guide = null;
          if (this._changes().count) {
            this._save(false);
            return;
          }
          this._cancelEdit();
          return;
        case "export":
          this._exportMap();
          return;
        case "map-yaml": {
          e.yaml = mapYaml(this._mapConfig);
          const unsaved = this._changes().count ? " Unsaved changes aren't in it." : "";
          if (navigator.clipboard && window.isSecureContext)
            navigator.clipboard.writeText(e.yaml).then(() => this._toast(`Copied the whole map's YAML.${unsaved}`), () => {});
          else if (unsaved) this._toast(unsaved.trim());
          break;
        }
        case "import":
          this._els.importFile.click();
          return;
        case "obj-rotate": {
          const o = e.objects?.[e.objSel];
          if (!o) break;
          this._record();
          // A quarter turn about its centre: width and height swap.
          const nx = o.x + Math.round((o.w - o.h) / 2), ny = o.y + Math.round((o.h - o.w) / 2);
          Object.assign(o, { x: Math.max(0, nx), y: Math.max(0, ny), w: o.h, h: o.w, rot: ((o.rot || 0) + 1) % 4 });
          break;
        }
        case "obj-delete":
          if (!e.objects?.[e.objSel]) break;
          this._record();
          e.objects.splice(e.objSel, 1);
          e.objSel = -1;
          break;
        case "obj-exit":
        case "obj-interference": {
          const o = e.objects?.[e.objSel];
          if (!o) break;
          this._record();
          const k = b.dataset.act === "obj-exit" ? "exit" : "interference";
          const add = k === "exit" ? this._doorCells(o) : this._objCells(o);
          e.layers[k].forEach((row, y) => row.forEach((v, x) => (row[x] = v || add[y][x])));
          e.layer = k;
          this._layers[k] = true;
          this._toast(`${countCells(add)} cells marked as ${k === "exit" ? "an entrance" : "interference"}`);
          break;
        }
        case "obj-zone": {
          const o = e.objects?.[e.objSel];
          if (!o) break;
          this._record();
          const cells = this._objCells(o);
          const label = o.label || objectType(o.type)[1];
          const free = e.zones.findIndex((z) => z.slot && !this._slotInUse(z));
          if (free >= 0) {
            const ez = e.zones[free];
            ez.beforeAdd = { label: ez.label, cells: cloneCells(ez.cells) };
            Object.assign(ez, { adding: true, label, cells });
            e.zone = free;
          } else {
            e.drafts.push({ cells, sensitivity: 2, label });
            e.zone = e.zones.length + e.drafts.length - 1;
          }
          e.layer = "zones";
          break;
        }
        case "discard-yes":
          this._cancelEdit();
          return;
        case "discard-no":
          e.confirmDiscard = false;
          break;
        case "restore-yes":
          this._record();
          this._restoreSnapshot(e.restore.snap);
          e.restore = null;
          break;
        case "restore-no":
          e.restore = null;
          this._clearStash();
          break;
        case "save-anyway":
          e.forceSave = true;
          this._save(false);
          return;
        case "use-sensor": {
          // Drop this edit and start again from the sensor's map.
          const map = e.conflict.map;
          this._cancelEdit();
          this._mapConfig = map;
          this._resolved = null;
          this._startEdit();
          return;
        }
        case "add-zone": {
          // A spare zone if there is one; otherwise a YAML draft.
          const free = e.zones.findIndex((z) => z.slot && !this._slotInUse(z));
          if (free >= 0) {
            this._addInSlot(e.zones[free], { cells: this._emptyCells() });
            e.zone = free;
          } else {
            e.drafts.push({ cells: this._emptyCells(), sensitivity: 2, label: "" });
            e.zone = e.zones.length + e.drafts.length - 1;
          }
          e.layer = "zones";
          e.yaml = null;
          e.error = null;
          break;
        }
        case "suggest-zones":
          this._suggestZones();
          return;
        case "cancel-add":
        case "delete-zone": {
          const ez = this._editZone();
          if (!ez || !ez.slot) break;
          // Empty and unnamed: the slot is free again. A cancelled add goes back
          // to how the slot was just before it; a deletion is saved with Save.
          if (b.dataset.act === "cancel-add") {
            const o = e.orig.zones[e.zone];
            const prev = ez.beforeAdd || { label: o.label, cells: o.cells, type: o.type, sensitivity: o.sensitivity };
            Object.assign(ez, { adding: false, label: prev.label, cells: cloneCells(prev.cells), type: prev.type || "", sensitivity: prev.sensitivity || ez.sensitivity });
          } else Object.assign(ez, { adding: false, label: "", cells: this._emptyCells(), type: "" });
          ez.reason = "";
          delete ez.beforeAdd;
          e.zone = this._fallbackZone(e);
          e.yaml = null;
          break;
        }
        case "remove-zone":
          if (e.zone >= e.zones.length) {
            e.drafts.splice(e.zone - e.zones.length, 1);
            // The next new zone if there is one, else a zone in use.
            e.zone = e.zone < e.zones.length + e.drafts.length ? e.zone : this._fallbackZone(e);
            e.yaml = null;
          }
          break;
        case "clear":
          this._activeCells()?.forEach((row) => row.fill(false));
          break;
        case "yaml": {
          const cells = this._activeCells();
          if (!cells) break;
          const draft = e.layer === "zones" && e.zone >= e.zones.length ? this._editZone() : null;
          if (draft) {
            e.yaml = zoneYaml(draft.label, draft.cells, draft.sensitivity, draft.type);
          } else {
            const name = e.layer === "zones" ? "grid" : LAYERS[e.layer].yaml;
            e.yaml = `${name}: |-\n${cellsToYaml(cells).replace(/^/gm, "  ")}`;
          }
          if (navigator.clipboard && window.isSecureContext)
            navigator.clipboard.writeText(e.yaml).then(() => this._toast(draft ? "Copied the new zone's YAML" : "Copied the grid YAML"), () => {});
          break;
        }
        case "calibrate":
          this._startCalibration(e.layer === "edge" ? "edge" : "interference", true);
          break;
        case "reset":
          e.confirmReset = true;
          break;
        case "reset-no":
          e.confirmReset = false;
          break;
        case "reset-yes":
          this._save(true);
          return;
        case "cancel":
          this._requestCancel();
          return;
        case "save":
          this._save(false);
          return;
        default:
          return;
      }
    }
    e.rev++;
    this._renderStatic();
    this._renderEditor();
  }

  // Brush paints or erases cell by cell, Box fills the rectangle dragged out,
  // Move drags the whole zone or layer. Each drag is one undo step.
  // The card's tooltip (see setTip): hover or keyboard focus shows an
  // element's data-tip, and so does pressing and holding on a touch screen,
  // which then doesn't count as a tap. One element, outside ha-card so its
  // overflow doesn't clip it, positioned against the viewport.
  _bindTips(root) {
    const tip = h("div", { class: "fp2-tip", role: "tooltip", hidden: true });
    root.append(tip);
    this._els.tip = tip;
    if (this._tipsBound) return;  // the listeners are on the shadow root, which outlives a rebuild
    this._tipsBound = true;
    let cur = null, timer = 0, held = false, start = null, lastHide = 0;
    const tipOf = (ev) => ev.target?.closest?.("[data-tip]") || null;
    const hide = () => {
      clearTimeout(timer);
      timer = 0;
      if (cur) lastHide = Date.now();
      cur = null;
      if (this._els.tip) this._els.tip.hidden = true;
    };
    const show = (el) => {
      const t = this._els.tip;
      if (!t || !el.isConnected || !el.dataset.tip) return hide();
      cur = el;
      t.textContent = el.dataset.tip;
      t.hidden = false;
      // Measured from where (0, 0) lands, so a transformed dashboard
      // ancestor doesn't throw it off.
      t.style.left = "0px";
      t.style.top = "0px";
      const o = t.getBoundingClientRect(), r = el.getBoundingClientRect();
      const vw = document.documentElement.clientWidth || window.innerWidth, vh = window.innerHeight;
      const x = Math.max(4, Math.min(vw - o.width - 4, r.left + r.width / 2 - o.width / 2));
      let y = r.bottom + 6;
      if (y + o.height > vh - 4) y = Math.max(4, r.top - o.height - 6);
      t.style.left = `${Math.round(x - o.left)}px`;
      t.style.top = `${Math.round(y - o.top)}px`;
    };
    const later = (el, ms) => {
      clearTimeout(timer);
      timer = setTimeout(() => show(el), ms);
    };
    root.addEventListener("pointerover", (ev) => {
      if (ev.pointerType === "touch") return;
      const el = tipOf(ev);
      if (el === cur) return;
      if (!el) return hide();
      // Straight away when moving from one icon to the next.
      later(el, cur || Date.now() - lastHide < 600 ? 0 : 350);
    });
    root.addEventListener("pointerout", (ev) => {
      if (ev.pointerType === "touch") return;
      const el = tipOf(ev);
      if (el && !el.contains(ev.relatedTarget)) hide();
    });
    root.addEventListener("focusin", (ev) => {
      const el = tipOf(ev);
      if (el && el.matches(":focus-visible")) show(el);
    });
    root.addEventListener("focusout", hide);
    root.addEventListener("pointerdown", (ev) => {
      held = false;
      if (ev.pointerType !== "touch") return hide();
      const el = tipOf(ev);
      hide();
      if (!el) return;
      start = [ev.clientX, ev.clientY];
      timer = setTimeout(() => {
        held = true;
        show(el);
      }, 450);
    });
    root.addEventListener("pointermove", (ev) => {
      if (ev.pointerType === "touch" && start && !held && Math.hypot(ev.clientX - start[0], ev.clientY - start[1]) > 10) hide();
    });
    const release = (ev) => {
      if (ev.pointerType !== "touch") return;
      start = null;
      if (held) setTimeout(hide, 1500);
      else hide();
    };
    root.addEventListener("pointerup", release);
    root.addEventListener("pointercancel", release);
    // A press and hold that showed a tooltip isn't a tap.
    root.addEventListener("click", (ev) => {
      if (held) {
        held = false;
        ev.preventDefault();
        ev.stopPropagation();
      } else hide();
    }, true);
    root.addEventListener("contextmenu", (ev) => {
      if (tipOf(ev)) ev.preventDefault();
    });
    root.addEventListener("wheel", hide, { passive: true });
    this._hideTip = hide;
  }

  _bindPainting() {
    const svg = this._els.svg;
    // The cell under the pointer: null off the grid, or (clamp) the nearest.
    const cellAt = (ev, clamp) => {
      const ctm = svg.getScreenCTM();
      if (!ctm) return null;
      const p = new DOMPoint(ev.clientX, ev.clientY).matrixTransform(ctm.inverse());
      let x = Math.floor(p.x), y = Math.floor(p.y);
      const cols = this._gridCols, rows = this._gridRows;
      if (clamp) {
        x = Math.max(0, Math.min(cols - 1, x));
        y = Math.max(0, Math.min(rows - 1, y));
      }
      return x >= 0 && y >= 0 && x < cols && y < rows ? [x, y] : null;
    };
    const changed = () => {
      this._edit.rev++;
      this._renderStatic();
      this._renderEditor();
    };
    const step = (ev) => {
      const pt = this._paint;
      const cells = this._edit && this._activeCells();
      if (!pt || !cells) return;
      if (pt.tool === "brush") {
        const c = cellAt(ev);
        if (!c || cells[c[1]][c[0]] === pt.value) return;
        cells[c[1]][c[0]] = pt.value;
        changed();
        return;
      }
      const c = cellAt(ev, true);
      const next = pt.tool === "box" ? rectCells(pt.base, pt.start, c, pt.value)
        : pt.tool === "room" ? rectCells(this._emptyCells().map((r) => r.fill(true)), pt.start, c, false)
        : shiftCells(pt.base, c[0] - pt.start[0], c[1] - pt.start[1]);
      if (sameCells(cells, next)) return;
      copyCellsInto(cells, next);
      changed();
    };
    // Live map: a click on a zone opens its entity's details in Home
    // Assistant, as its row in the zone list does. People keep their own
    // details (they sit above the map); the heat map keeps its square info.
    svg.addEventListener("click", (ev) => {
      if (this._edit || this._view !== "live") return;
      const c = cellAt(ev);
      if (!c) return;
      const zone = this._zoneModels().find((z) => !z.unused && z.cells?.[c[1]]?.[c[0]]);
      const ent = zone && (zone.entities.presence || zone.entities.people);
      if (ent) this._moreInfo(ent);
    });

    // The pointer in grid cells (not rounded), for moving objects.
    const ptAt = (ev) => {
      const ctm = svg.getScreenCTM();
      if (!ctm) return null;
      const p = new DOMPoint(ev.clientX, ev.clientY).matrixTransform(ctm.inverse());
      return [p.x, p.y];
    };
    const objStep = (ev) => {
      const pt = this._paint, e = this._edit;
      const p = ptAt(ev);
      if (!pt || !p || !e) return;
      // Quarter metres: two per cell.
      const dx = Math.round((p[0] - pt.start[0]) * 2), dy = Math.round((p[1] - pt.start[1]) * 2);
      const o = e.objects[pt.idx], b = pt.orig, minX = this._off * 2, maxX = (this._off + this._gridCols) * 2, maxY = this._gridRows * 2;
      const next = pt.tool === "obj-resize"
        ? { w: Math.max(1, Math.min(maxX - b.x, b.w + dx)), h: Math.max(1, Math.min(maxY - b.y, b.h + dy)) }
        : { x: Math.max(minX, Math.min(maxX - b.w, b.x + dx)), y: Math.max(0, Math.min(maxY - b.h, b.y + dy)) };
      if (Object.keys(next).every((k) => o[k] === next[k])) return;
      Object.assign(o, next);
      changed();
    };
    svg.addEventListener("pointerdown", (ev) => {
      const e = this._edit;
      if (!e || e.saving) return;
      if (e.layer === "objects" && e.objects) {
        const p = ptAt(ev);
        if (!p) return;
        ev.preventDefault();
        const sel = e.objects[e.objSel];
        const box = sel && this._objBox(sel);
        let idx = -1, tool = "obj-move";
        if (box && Math.abs(p[0] - (box.x + box.w)) < 0.35 && Math.abs(p[1] - (box.y + box.h)) < 0.35) {
          idx = e.objSel;
          tool = "obj-resize";
        } else {
          for (let i = e.objects.length - 1; i >= 0; i--) {
            const bb = this._objBox(e.objects[i]);
            if (p[0] >= bb.x && p[0] <= bb.x + bb.w && p[1] >= bb.y && p[1] <= bb.y + bb.h) {
              idx = i;
              break;
            }
          }
        }
        if (idx < 0) {
          if (e.objSel !== -1) {
            e.objSel = -1;
            changed();
          }
          return;
        }
        const redo = e.redo.slice();
        this._record();
        e.objSel = idx;
        this._paint = { tool, idx, start: p, orig: { ...e.objects[idx] }, redo, base: null };
        if (svg.setPointerCapture) svg.setPointerCapture(ev.pointerId);
        changed();
        return;
      }
      const c = cellAt(ev);
      const cells = this._activeCells();
      if (!c || !cells) return;
      ev.preventDefault();
      const redo = e.redo.slice();
      this._record();
      // The cell a stroke starts on decides, as before: on a painted cell it
      // erases, on an empty one it paints. Shift does the opposite.
      this._paint = { tool: e.tool, value: !cells[c[1]][c[0]] !== ev.shiftKey, start: c, base: cloneCells(cells), redo };
      if (svg.setPointerCapture) svg.setPointerCapture(ev.pointerId);
      step(ev);
    });
    svg.addEventListener("pointermove", (ev) => {
      if (!this._paint) return;
      if (this._paint.tool === "obj-move" || this._paint.tool === "obj-resize") objStep(ev);
      else step(ev);
    });
    const end = () => {
      const pt = this._paint, e = this._edit;
      this._paint = null;
      if (!pt || !e) return;
      if (pt.tool === "obj-move" || pt.tool === "obj-resize") {
        const o = e.objects[pt.idx];
        if (o && ["x", "y", "w", "h"].some((k) => o[k] !== pt.orig[k])) {
          this._stashSoon();
          return;
        }
        e.undo.pop();
        e.redo.splice(0, e.redo.length, ...pt.redo);
        this._renderEditor();
        return;
      }
      const cells = this._activeCells();
      if (cells && !sameCells(pt.base, cells)) {
        this._stashSoon();
        return;
      }
      // Nothing changed: no undo step after all.
      e.undo.pop();
      e.redo.splice(0, e.redo.length, ...pt.redo);
      this._renderEditor();
    };
    svg.addEventListener("pointerup", end);
    svg.addEventListener("pointercancel", end);

    // Keyboard: arrows move a cursor cell, Space or Enter paints or erases
    // there (Box: once at each corner), Shift+arrows paint as they go. On
    // Objects: arrows move the selected object, Shift+arrows resize it,
    // R rotates it, Delete removes it. Each key is one undo step.
    // Focus changes don't re-render: a blur from clicking the object toolbar
    // would replace its button between press and release. CSS hides the
    // cursor while the map isn't focused.
    svg.addEventListener("keydown", (ev) => {
      const e = this._edit;
      if (!e || e.saving || ev.ctrlKey || ev.metaKey || ev.altKey) return;
      const dirs = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] };
      const d = dirs[ev.key];
      if (e.layer === "objects") {
        const o = e.objects?.[e.objSel];
        if (!o) return;
        if (d) {
          this._record();
          const minX = this._off * 2, maxX = (this._off + this._gridCols) * 2, maxY = this._gridRows * 2;
          if (ev.shiftKey) Object.assign(o, { w: Math.max(1, Math.min(maxX - o.x, o.w + d[0])), h: Math.max(1, Math.min(maxY - o.y, o.h + d[1])) });
          else Object.assign(o, { x: Math.max(minX, Math.min(maxX - o.w, o.x + d[0])), y: Math.max(0, Math.min(maxY - o.h, o.y + d[1])) });
        } else if (ev.key === "Delete" || ev.key === "Backspace") {
          this._record();
          e.objects.splice(e.objSel, 1);
          e.objSel = -1;
        } else if (ev.key === "r" || ev.key === "R") {
          (this._els.editor.querySelector('[data-act="obj-rotate"]') || this._els.overlay.querySelector('[data-act="obj-rotate"]'))?.click();
          ev.preventDefault();
          return;
        } else return;
        ev.preventDefault();
        changed();
        return;
      }
      const cells = this._activeCells();
      if (!cells) return;
      e.cursor ||= [Math.floor(this._gridCols / 2), Math.floor(this._gridRows / 2)];
      const here = () => cells[e.cursor[1]][e.cursor[0]];
      if (d) {
        if (e.tool === "move") {
          this._record();
          copyCellsInto(cells, shiftCells(cloneCells(cells), d[0], d[1]));
        } else {
          e.cursor = [Math.max(0, Math.min(this._gridCols - 1, e.cursor[0] + d[0])), Math.max(0, Math.min(this._gridRows - 1, e.cursor[1] + d[1]))];
          if (ev.shiftKey && e.tool === "brush") {
            this._record();
            cells[e.cursor[1]][e.cursor[0]] = e.kbdValue ?? true;
          }
        }
      } else if (ev.key === " " || ev.key === "Enter") {
        if (e.tool === "box" || e.tool === "room") {
          if (!e.kbdStart) {
            e.kbdStart = e.cursor.slice();
            e.kbdValue = !here();
          } else {
            this._record();
            const next = e.tool === "room" ? rectCells(this._emptyCells().map((r) => r.fill(true)), e.kbdStart, e.cursor, false) : rectCells(cells, e.kbdStart, e.cursor, e.kbdValue);
            copyCellsInto(cells, next);
            e.kbdStart = null;
          }
        } else if (e.tool === "brush") {
          this._record();
          e.kbdValue = !here();
          cells[e.cursor[1]][e.cursor[0]] = e.kbdValue;
        }
      } else if (ev.key === "Escape" && e.kbdStart) {
        e.kbdStart = null;
      } else return;
      ev.preventDefault();
      changed();
    });
  }

  // What the saved edit means for each zone's Home Assistant entities: a spare
  // zone taken (name, enable, entity IDs after the name), freed (names back,
  // disabled), or any zone renamed (names only: entity IDs stay, so
  // automations keep working).
  _zoneNaming(e) {
    const out = [];
    for (const i of this._changes().zones) {
      const ez = e.zones[i], oz = e.orig.zones[i];
      const base = { yamlLabel: ez.yamlLabel, names: ez.names };
      const inUse = !ez.slot || this._slotInUse(ez);
      if (ez.slot && !oz.inUse && inUse) out.push({ ...base, label: ez.label.trim(), enabled: true, renameIds: true });
      else if (ez.slot && oz.inUse && !inUse) out.push({ ...base, label: null, enabled: false });
      else if (inUse && ez.label.trim() !== oz.label) out.push({ ...base, label: ez.label.trim() || null });
    }
    return out.filter((n) => n.names.length);
  }

  // Reset to YAML empties the spare zones and drops names set in the card:
  // their entities follow (spare zones' disabled, every name back to YAML).
  _zoneNamingForReset(e) {
    return e.zones
      .map((ez, i) => {
        const oz = e.orig.zones[i], base = { yamlLabel: ez.yamlLabel, names: ez.names };
        if (ez.slot && oz.inUse) return { ...base, label: null, enabled: false };
        if (!ez.slot && oz.label && oz.label !== ez.yamlLabel) return { ...base, label: null };
        return null;
      })
      .filter((n) => n && n.names.length);
  }

  async _nameZones(deviceId, naming) {
    if (!deviceId || !this._hass.callWS) return;
    let failed = null;
    for (const n of naming) {
      try {
        await this._hass.callWS({
          type: "aqara_fp2/name_zone", device_id: deviceId, yaml_label: n.yamlLabel, names: n.names, label: n.label,
          ...(n.enabled === undefined ? {} : { enabled: n.enabled }), rename_entity_ids: !!n.renameIds,
        });
      } catch (err) {
        failed = err;
      }
    }
    this._lookupZoneEntities(deviceId, true);
    if (failed?.code === "unknown_command")
      this._toast("Saved on the sensor. To name and enable the zone's entities automatically, install the Aqara FP2 integration; or do it in Home Assistant.");
    else if (failed?.code === "unauthorized") this._toast("Saved on the sensor. Naming its entities in Home Assistant needs an administrator.");
    else if (failed) this._toast(`Saved on the sensor, but its entities weren't renamed: ${failed.message || failed}`);
    else if (naming.some((n) => n.enabled === true)) this._toast("Zone added. Its entities appear in Home Assistant within a minute.");
    else if (naming.some((n) => n.enabled === false)) this._toast("Zone deleted. Its entities are disabled in Home Assistant.");
  }

  async _save(reset) {
    const e = this._edit;
    const r = this._resolve();
    const off = this._off;
    let payload;
    if (reset) {
      payload = { reset: true };
    } else {
      const ch = this._changes();
      payload = {};
      if (ch.mount) {
        if (e.mount !== e.orig.mount) payload.mounting_position = e.mount;
        if (e.lr !== e.orig.lr) payload.left_right_reverse = e.lr;
      }
      if (ch.settings.length) payload.settings = Object.fromEntries(ch.settings.map((k) => [k, e.settings[k]]));
      if (ch.objects) payload.objects = e.objects;
      for (const k of ch.layers) payload[LAYERS[k].key] = cellsToHex(e.layers[k], off, this._layerHex(this._mapConfig, LAYERS[k].key));
      // Only what changed, so a rename doesn't resend the radar's zone map.
      if (ch.zones.length)
        payload.zones = ch.zones.map((i) => {
          const ez = e.zones[i], oz = e.orig.zones[i];
          const out = { index: this._mapConfig.zones[i].index ?? i };
          if (!sameCells(ez.cells, oz.cells)) out.grid = cellsToHex(ez.cells, off, this._zoneHex(this._mapConfig.zones[i]));
          if (ez.sensitivity !== oz.sensitivity) out.sensitivity = ez.sensitivity;
          if (ez.label.trim() !== oz.label) out.label = ez.label.trim();
          if ((ez.color || 0) !== (oz.color || 0)) out.color = ez.color || 0;
          if ((ez.type || "") !== (oz.type || "")) out.type = ez.type || "";
          return out;
        });
      const unfinished = e.zones.find((z) => z.adding && (!z.label.trim() || !countCells(z.cells)));
      if (unfinished) {
        e.error = "Name the new zone and paint its area, or press Don't add this zone.";
        this._renderEditor();
        return;
      }
      const long = (payload.zones || []).find((z) => z.label && new TextEncoder().encode(z.label).length > 31);
      if (long) {
        e.error = `"${long.label}" is too long: zone names can be at most 31 bytes.`;
        this._renderEditor();
        return;
      }
    }
    e.saving = true;
    e.error = null;
    e.conflict = null;
    e.confirmReset = false;
    this._renderEditor();
    if (!reset && !e.forceSave) {
      const conflict = await this._checkConflict(e, this._changes());
      if (this._edit !== e) return;
      if (conflict) {
        e.saving = false;
        e.conflict = conflict;
        this._renderEditor();
        return;
      }
    }
    e.forceSave = false;
    try {
      const res = await this._hass.callService("esphome", `${r.servicePrefix}_set_map_config`, { config: JSON.stringify(payload) }, undefined, false, true);
      const out = res?.response || {};
      if (!out.success) throw new Error(out.error || "the sensor didn't accept the map");
      const naming = reset ? this._zoneNamingForReset(e) : this._zoneNaming(e);
      this._mapConfig = out.map || null;
      this._resolved = null;
      this._edit = null;
      this._clearStash();
      this._watchWindow(false);
      this._renderEditor();
      this._panelSig = null;
      this._toast(reset ? "Map reset to the YAML grids" : "Map saved to the sensor");
      if (naming.length) this._nameZones(r.deviceId, naming);
      if (!this._mapConfig) this._fetchMap();
      this._renderStatic(true);
      this._renderPanels();
    } catch (err) {
      e.saving = false;
      e.forceSave = false;
      e.error = `Couldn't save: ${err?.message || err}`;
      this._renderEditor();
    }
  }
}

const STYLES = `
  :host { --fp2-floor: rgba(127,127,127,0.07); --fp2-line: rgba(127,127,127,0.16); --fp2-text2: var(--secondary-text-color); }
  ha-card { overflow: hidden; padding: 12px 12px 8px; container-type: inline-size; }
  button { font: inherit; color: inherit; }
  [hidden] { display: none !important; }
  .header { display: flex; align-items: center; gap: 8px; padding: 2px 4px 6px; }
  .titles { flex: 1; min-width: 0; }
  .title { font-size: 1.15rem; font-weight: 500; color: var(--primary-text-color); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .subtitle { font-size: 0.85rem; color: var(--warning-color, #ffa000); }
  .actions { display: flex; gap: 6px; }
  .icon-btn { width: 40px; height: 40px; border-radius: 12px; border: none; cursor: pointer; display: grid; place-items: center;
    background: var(--secondary-background-color, rgba(127,127,127,0.12)); color: var(--primary-text-color); transition: background .2s, color .2s; }
  .icon-btn:hover { background: rgba(var(--rgb-primary-color, 3,169,244), 0.18); }
  .icon-btn.on { background: var(--primary-color); color: var(--text-primary-color, #fff); }
  .icon-btn:focus-visible, .chip:focus-visible, .btn:focus-visible, .seg:focus-visible, .legend-item:focus-visible, .zone-row:focus-visible, .target:focus-visible {
    outline: 2px solid var(--primary-color); outline-offset: 2px; }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; padding: 0 4px 10px; }
  .chip { display: inline-flex; align-items: center; gap: 4px; height: 28px; padding: 0 10px 0 8px; border-radius: 14px; border: 1px solid var(--divider-color);
    background: transparent; cursor: pointer; font-size: 0.85rem; color: var(--primary-text-color); --mdc-icon-size: 16px; }
  .chip.good { border-color: transparent; background: rgba(76,175,80,0.18); color: var(--success-color, #43a047); }
  .chip.accent { border-color: transparent; background: rgba(var(--rgb-primary-color, 3,169,244), 0.16); color: var(--primary-color); }
  .chip.warn { border-color: transparent; background: rgba(255,152,0,0.18); color: var(--warning-color, #ef6c00); }
  .chip.bad { border-color: transparent; background: rgba(244,67,54,0.2); color: var(--error-color, #e53935); }
  .banner { margin: 0 4px 10px; padding: 8px 12px; border-radius: 10px; background: rgba(var(--rgb-primary-color, 3,169,244), 0.1); font-size: 0.85rem;
    color: var(--primary-text-color); --mdc-icon-size: 16px; }
  .banner > div + div { margin-top: 4px; }
  .map-wrap { position: relative; touch-action: pan-y; user-select: none; -webkit-user-select: none;
    width: 100%; max-width: var(--fp2-maxw, none); aspect-ratio: var(--fp2-ar, 1); margin: 0 auto; container-type: inline-size; }
  .map-wrap.editing { touch-action: none; }
  svg.map { display: block; width: 100%; height: 100%; overflow: visible; }
  .map-wrap.zoomed { overflow: hidden; }
  .map-wrap.zoomed svg.map { overflow: hidden; }
  .floor { fill: var(--fp2-floor); }
  .fov { fill: rgba(var(--rgb-primary-color, 3,169,244), 0.07); }
  .ring { fill: none; stroke: rgba(var(--rgb-primary-color, 3,169,244), 0.18); stroke-width: 0.03; stroke-dasharray: 0.12 0.12; }
  .gridline { stroke: var(--fp2-line); stroke-width: 0.02; }
  .tick { font-size: 0.4px; fill: var(--fp2-text2); }
  .hatch-bg { fill: rgba(0,0,0,0.12); } .hatch-line { stroke: rgba(127,127,127,0.45); stroke-width: 0.06; }
  .edge { fill: url(#hatch); }
  .walls { fill: none; stroke: var(--fp2-text, var(--primary-text-color)); stroke-width: 0.07; stroke-linecap: square; opacity: 0.55; }
  .icon-btn.zoom[hidden] { display: none; }
  .interference { fill: rgba(239,83,80,0.18); }
  .interference-x { stroke: rgba(239,83,80,0.65); stroke-width: 0.05; stroke-linecap: round; }
  .exit { fill: rgba(76,175,80,0.16); }
  .exit-line { stroke: rgba(76,175,80,0.8); stroke-width: 0.06; fill: none; }
  .exit.learned { fill: rgba(76,175,80,0.08); }
  .exit-line.learned { stroke-dasharray: 0.15 0.12; stroke-opacity: 0.7; }
  .zone .zone-fill { fill: var(--zc); fill-opacity: 0.12; transition: fill-opacity .3s; }
  .map-wrap:not(.editing):not(.heat) .zone .zone-fill { cursor: pointer; }
  .map-wrap:not(.editing):not(.heat) .zone:hover .zone-fill { fill-opacity: 0.24; }
  .zone .zone-line { stroke: var(--zc); stroke-width: 0.06; stroke-opacity: 0.6; fill: none; stroke-linecap: round; }
  .zone.occupied .zone-fill { fill-opacity: 0.3; }
  .zone.occupied .zone-line { stroke-opacity: 1; stroke-width: 0.09; }
  .zone.selected .zone-fill { fill-opacity: 0.32; }
  .zone.selected .zone-line { stroke-opacity: 1; stroke-width: 0.1; stroke-dasharray: 0.2 0.12; }
  .dimmed { opacity: 0.35; }
  .labels { position: absolute; inset: 0; }
  .zone-tag { position: absolute; transform: translate(-50%,-50%); display: inline-flex; align-items: center; gap: clamp(3px, 1.2cqw, 5px);
    padding: 2px clamp(5px, 2.2cqw, 9px); border-radius: 11px; font-size: clamp(0.62rem, 3.4cqw, 0.75rem); font-weight: 600; white-space: nowrap; background: var(--card-background-color, #1c1c1c); color: var(--primary-text-color);
    border: 1.5px solid var(--zc); box-shadow: 0 1px 3px rgba(0,0,0,.2); transition: background .3s, color .3s; }
  .zone-tag.occupied { background: var(--zc); color: #fff; border-color: var(--zc); }
  .zone-tag .count { display: inline-grid; place-items: center; min-width: clamp(12px, 4cqw, 16px); height: clamp(12px, 4cqw, 16px); border-radius: 8px;
    font-size: clamp(0.58rem, 3cqw, 0.7rem); background: rgba(255,255,255,.25); }
  .trails polyline { fill: none; stroke: var(--tc); stroke-width: 0.08; stroke-opacity: 0.45; stroke-linecap: round; stroke-linejoin: round; }
  .sensor rect { fill: var(--primary-color); }
  .sensor text { font-size: 0.38px; font-weight: 700; fill: var(--text-primary-color, #fff); }
  .hit { fill: transparent; cursor: crosshair; }
  .overlay { position: absolute; inset: 0; pointer-events: none; --fp2-dot: clamp(16px, 7.5cqw, 30px); }
  .target { position: absolute; width: 0; height: 0; pointer-events: auto; transition: left .45s linear, top .45s linear; z-index: 1; cursor: pointer; }
  .target .dot { position: absolute; width: var(--fp2-dot); height: var(--fp2-dot); transform: translate(-50%,-50%); border-radius: 50%; display: grid; place-items: center;
    background: var(--tc); color: #111; box-shadow: 0 0 0 3px color-mix(in srgb, var(--tc) 30%, transparent), 0 2px 6px rgba(0,0,0,0.35);
    transition: transform .3s, opacity .3s; --mdc-icon-size: calc(var(--fp2-dot) * 0.6); }
  .target.entering .dot { transform: translate(-50%,-50%) scale(0.2); opacity: 0; }
  .target .ping { position: absolute; width: var(--fp2-dot); height: var(--fp2-dot); transform: translate(-50%,-50%); border-radius: 50%; background: var(--tc); opacity: 0; }
  .target.moving .ping { animation: ping 1.6s ease-out infinite; }
  @keyframes ping { 0% { transform: translate(-50%,-50%) scale(1); opacity: .45; } 100% { transform: translate(-50%,-50%) scale(2.2); opacity: 0; } }
  .target .tip { position: absolute; left: 0; bottom: 20px; transform: translateX(-50%); display: none; flex-direction: column; gap: 1px; white-space: nowrap;
    background: var(--card-background-color, #222); color: var(--primary-text-color); border: 1px solid var(--divider-color); border-radius: 8px;
    padding: 6px 9px; font-size: 0.8rem; box-shadow: 0 4px 12px rgba(0,0,0,.25); }
  .target .tip span { color: var(--fp2-text2); }
  .target:hover .tip, .target.selected .tip, .target:focus-visible .tip { display: flex; }
  .map-wrap.editing .target { pointer-events: none; opacity: 0.9; }
  .map-wrap.editing[data-draw-tool="move"] .hit { cursor: move; }
  @media (prefers-reduced-motion: reduce) { .target { transition: none; } .target.moving .ping { animation: none; } }
  .legend { display: flex; flex-wrap: wrap; gap: 4px 12px; padding: 8px 4px 2px; }
  .legend-item { display: inline-flex; align-items: center; gap: 6px; border: none; background: none; cursor: pointer; padding: 2px 0; font-size: 0.8rem; color: var(--fp2-text2); }
  .legend-item.off { opacity: 0.45; text-decoration: line-through; }
  .swatch { width: 12px; height: 12px; border-radius: 3px; display: inline-block; }
  .legend-item.l-zones .swatch { background: ${ZONE_COLORS[0]}; }
  .legend-item.l-edge .swatch { background: repeating-linear-gradient(45deg, rgba(127,127,127,.55) 0 2px, rgba(0,0,0,.12) 2px 4px); }
  .legend-item.l-interference .swatch { background: rgba(239,83,80,0.55); }
  .legend-item.l-exit .swatch { background: rgba(76,175,80,0.6); }
  .legend-item.l-objects .swatch { background: rgba(150,150,160,0.25); border: 1px solid rgba(170,170,180,0.85); }
  .legend-item.l-targets .swatch { background: ${TARGET_COLORS[0]}; border-radius: 50%; }
  .legend-item.l-trails .swatch { background: linear-gradient(90deg, transparent, ${TARGET_COLORS[0]}); height: 3px; }
  .panel:empty { display: none; }
  .panel { padding: 8px 0 2px; }
  .zones { display: flex; flex-direction: column; gap: 4px; }
  .zone-row { display: flex; align-items: center; gap: 10px; width: 100%; padding: 9px 10px; border: none; border-radius: 10px; cursor: pointer;
    background: var(--secondary-background-color, rgba(127,127,127,0.08)); text-align: left; }
  .zone-row.occupied { background: color-mix(in srgb, var(--zc) 16%, transparent); }
  .zone-dot { width: 10px; height: 10px; border-radius: 50%; background: var(--zc); flex: none; }
  .zone-name { font-weight: 500; }
  .zone-detail { flex: 1; color: var(--fp2-text2); font-size: 0.85rem; }
  .zone-state { font-size: 0.8rem; color: var(--fp2-text2); }
  .zone-row.occupied .zone-state { color: var(--zc); font-weight: 600; }
  .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(110px, 1fr)); gap: 6px; }
  .stat { display: grid; grid-template-columns: auto 1fr; grid-template-rows: auto auto; column-gap: 8px; align-items: center; padding: 10px; border: none;
    border-radius: 12px; background: var(--secondary-background-color, rgba(127,127,127,0.08)); cursor: pointer; text-align: left; }
  .stat ha-icon { grid-row: span 2; color: var(--state-icon-color, var(--primary-color)); }
  .stat .v { font-size: 1.1rem; font-weight: 500; }
  .stat .v small { font-size: 0.75rem; color: var(--fp2-text2); margin-left: 2px; }
  .stat .l { font-size: 0.75rem; color: var(--fp2-text2); }
  .editor { margin-top: 8px; padding: 10px; border-radius: 12px; background: var(--secondary-background-color, rgba(127,127,127,0.08));
    display: flex; flex-direction: column; gap: 10px; }
  .segs { display: flex; flex-wrap: wrap; gap: 4px; }
  .seg { display: inline-flex; align-items: center; gap: 4px; padding: 6px 10px; border-radius: 8px; border: 1px solid var(--divider-color);
    background: var(--card-background-color); cursor: pointer; font-size: 0.85rem; --mdc-icon-size: 16px; }
  .seg.active { background: var(--primary-color); color: var(--text-primary-color, #fff); border-color: var(--primary-color); }
  .segs.small .seg { padding: 4px 10px; }
  .hint { font-size: 0.85rem; color: var(--fp2-text2); }
  .hint.small { font-size: 0.78rem; margin-top: -4px; }
  .zone-picker { display: flex; flex-wrap: wrap; gap: 6px; }
  .zone-pick { display: inline-flex; align-items: center; gap: 6px; padding: 5px 10px; border-radius: 16px; border: 1px solid var(--divider-color);
    background: var(--card-background-color); cursor: pointer; font-size: 0.85rem; }
  .zone-pick small { color: var(--fp2-text2); }
  .zone-pick.occupied .zone-live { color: var(--zc); font-weight: 500; }
  .zone-pick.add small { color: inherit; opacity: 0.75; }
  .row.draw { column-gap: 14px; row-gap: 6px; }
  .subhead { font-weight: 500; font-size: 0.9rem; margin-top: 4px; }
  .note.guide { border-color: var(--primary-color); }
  .btn.small { padding: 4px 10px; font-size: 0.85rem; }
  .guide-offer { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .kbd-cursor { fill: none; stroke: var(--primary-color); stroke-width: 0.08; }
  .kbd-box { fill: color-mix(in srgb, var(--primary-color) 18%, transparent); stroke: var(--primary-color); stroke-width: 0.04; stroke-dasharray: 0.12 0.08; }
  svg.map:focus-visible { outline: 2px solid var(--primary-color); outline-offset: 2px; }
  svg.map:not(:focus) .kbd-cursor, svg.map:not(:focus) .kbd-box { display: none; }
  .obj { --oc: color-mix(in srgb, var(--primary-text-color, #ddd) 62%, transparent);
    --of: color-mix(in srgb, var(--primary-text-color, #ddd) 7%, transparent);
    --os: color-mix(in srgb, var(--primary-text-color, #ddd) 20%, transparent); }
  .obj .o-body { fill: var(--of); stroke: var(--oc); stroke-width: 0.035; }
  .obj .o-solid { fill: var(--os); stroke: var(--oc); stroke-width: 0.03; }
  .obj .o-soft { fill: color-mix(in srgb, var(--primary-text-color, #ddd) 13%, transparent); stroke: var(--oc); stroke-width: 0.025; }
  .obj .o-swing { fill: color-mix(in srgb, var(--primary-text-color, #ddd) 4%, transparent); }
  .obj .o-line { fill: none; stroke: var(--oc); stroke-width: 0.025; }
  .obj .o-gap { fill: var(--card-background-color, #1c1c1c); stroke: none; }
  .obj .o-leaf { fill: none; stroke: var(--oc); stroke-width: 0.05; stroke-linecap: round; }
  .obj .o-swing { stroke: var(--oc); stroke-width: 0.02; stroke-dasharray: 0.06 0.05; }
  .obj .o-glass { fill: rgba(120,180,230,0.22); stroke: rgba(140,190,235,0.9); stroke-width: 0.03; }
  .obj .o-wave { fill: none; stroke: var(--oc); stroke-width: 0.035; stroke-linecap: round; }
  .obj .o-leafy { fill: rgba(102,187,106,0.45); stroke: rgba(129,199,132,0.9); stroke-width: 0.02; }
  .heat-outline .obj .o-body, .heat-outline .obj .o-solid, .heat-outline .obj .o-soft, .heat-outline .obj .o-swing { fill: none; }
  .obj.selected { --oc: var(--primary-color); }
  .obj-sel { fill: none; stroke: var(--primary-color); stroke-width: 0.03; stroke-dasharray: 0.08 0.06; }
  .obj-handle { fill: var(--primary-color); stroke: var(--card-background-color, #fff); stroke-width: 0.04; }
  .obj-tag { position: absolute; display: flex; align-items: center; gap: 2px; overflow: hidden; text-shadow: 0 0 3px var(--card-background-color, #000);
    color: var(--fp2-text2, var(--secondary-text-color)); font-size: clamp(9px, 2.4cqw, 11px); line-height: 1.1; pointer-events: none; white-space: nowrap; }
  .obj-tag span { overflow: hidden; text-overflow: ellipsis; }
  .obj-tag ha-icon { flex: none; --mdc-icon-size: clamp(12px, 3.6cqw, 18px); }
  .obj-tag.selected { color: var(--primary-color); }
  .obj-palette { display: flex; flex-wrap: wrap; gap: 4px; }
  .obj-palette .seg.obj-add { flex-direction: column; gap: 0; padding: 3px 4px 2px; min-width: 46px; font-size: 10px; line-height: 1.2; }
  .obj-palette .seg.obj-add ha-icon { --mdc-icon-size: 20px; }
  .obj-tag.typed { opacity: 0.75; }
  .fp2-tip { position: fixed; z-index: 10; max-width: min(260px, 80vw); padding: 5px 8px; border-radius: 6px; pointer-events: none;
    background: var(--primary-text-color, #222); color: var(--card-background-color, #fff); font-size: 12px; line-height: 1.35;
    box-shadow: 0 2px 8px rgba(0,0,0,0.3); white-space: normal; }
  .fp2-tip[hidden] { display: none; }
  .editbar { margin-bottom: 6px; }
  .calib { margin: 0 0 8px; padding: 10px 12px; border-radius: 12px; border: 1px solid var(--primary-color);
    background: color-mix(in srgb, var(--primary-color) 10%, var(--card-background-color, #fff)); display: flex; flex-direction: column; gap: 6px; }
  .calib.done { border-color: var(--success-color, #43a047); background: color-mix(in srgb, var(--success-color, #43a047) 10%, var(--card-background-color, #fff)); }
  .calib.failed { border-color: var(--warning-color, #ffa600); background: color-mix(in srgb, var(--warning-color, #ffa600) 10%, var(--card-background-color, #fff)); }
  .calib-head { display: flex; align-items: center; gap: 8px; }
  .calib-head ha-icon { --mdc-icon-size: 20px; color: var(--primary-color); }
  .calib.done .calib-head ha-icon { color: var(--success-color, #43a047); }
  .calib.failed .calib-head ha-icon { color: var(--warning-color, #ffa600); }
  .calib-time { font-size: 0.85rem; color: var(--secondary-text-color); font-variant-numeric: tabular-nums; }
  .calib-text { font-size: 0.88rem; color: var(--secondary-text-color); }
  .calib-bar { height: 6px; border-radius: 3px; background: color-mix(in srgb, var(--primary-color) 20%, transparent); overflow: hidden; }
  .calib-fill { height: 100%; background: var(--primary-color); border-radius: 3px; transition: width 0.9s linear; }
  .calib-bar.indeterminate .calib-fill { animation: calib-slide 1.4s ease-in-out infinite; }
  @keyframes calib-slide { 0% { transform: translateX(-100%); } 100% { transform: translateX(340%); } }
  .calib-new { fill: color-mix(in srgb, var(--primary-color) 35%, transparent); stroke: var(--primary-color); stroke-width: 0.06; animation: calib-pulse 1.6s ease-in-out 3; }
  @keyframes calib-pulse { 50% { fill: color-mix(in srgb, var(--primary-color) 10%, transparent); } }
  .row-end { display: flex; align-items: center; gap: 8px; margin-left: auto; }
  .obj-tools { position: absolute; display: flex; gap: 4px; padding: 3px; border-radius: 10px; z-index: 3; pointer-events: auto;
    background: var(--card-background-color, #222); box-shadow: 0 1px 6px rgba(0,0,0,0.35); border: 1px solid var(--divider-color); }
  .obj-tools.above { transform: translate(-50%, calc(-100% - 6px)); }
  .obj-tools.below { transform: translate(-50%, 6px); }
  .obj-tools .icon-btn { width: 34px; height: 34px; }
  .zone-pick ha-icon { --mdc-icon-size: 18px; }
  .obj-palette .seg { padding: 4px 8px; font-size: 0.85rem; }
  .obj-palette .seg.icon-only { padding: 5px 7px; }
  .swatches { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }
  .swatch-pick { width: 24px; height: 24px; border-radius: 50%; border: 2px solid transparent; background: var(--sc); cursor: pointer; padding: 0; }
  .swatch-pick.auto { width: auto; height: 24px; border-radius: 12px; padding: 0 8px; background: none; border: 1px solid var(--divider-color); color: var(--primary-text-color); font: inherit; font-size: 0.8rem; }
  .swatch-pick.active { border-color: var(--primary-text-color); box-shadow: 0 0 0 2px var(--card-background-color) inset; }
  .swatch-pick.auto.active { border-color: var(--primary-color); color: var(--primary-color); }
  input.num { width: 5.5em; padding: 6px 8px; border-radius: 8px; border: 1px solid var(--divider-color); background: var(--card-background-color); color: var(--primary-text-color); font: inherit; }
  .btn.icon { padding: 6px 8px; }
  .note.warn-note { border-color: var(--warning-color, #ffa000); }
  .zone-pick.active { border-color: var(--zc); box-shadow: inset 0 0 0 1px var(--zc); }
  .zone-pick.draft { border-style: dashed; }
  .zone-pick.add { color: var(--primary-color); border-style: dashed; }
  .zone-pick.add:disabled { color: var(--fp2-text2); cursor: default; }
  .zone.draft .zone-line { stroke-dasharray: 0.18 0.12; }
  .note { display: flex; flex-direction: column; gap: 6px; font-size: 0.85rem; line-height: 1.35; padding: 8px 10px; border-radius: 8px;
    background: rgba(var(--rgb-primary-color, 3, 169, 244), 0.08); border: 1px solid rgba(var(--rgb-primary-color, 3, 169, 244), 0.25); }
  .row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .row-label { font-size: 0.85rem; color: var(--fp2-text2); }
  .spacer { flex: 1; }
  .btn { display: inline-flex; align-items: center; gap: 4px; padding: 7px 12px; border-radius: 8px; border: 1px solid var(--divider-color);
    background: var(--card-background-color); cursor: pointer; font-size: 0.85rem; --mdc-icon-size: 16px; }
  .btn.primary { background: var(--primary-color); border-color: var(--primary-color); color: var(--text-primary-color, #fff); font-weight: 500; }
  .btn.danger { background: var(--error-color, #e53935); border-color: transparent; color: #fff; }
  .btn.subtle { border-color: transparent; background: none; color: var(--fp2-text2); }
  .btn[disabled] { opacity: 0.45; cursor: default; }
  .yaml { width: 100%; box-sizing: border-box; font-family: var(--code-font-family, monospace); font-size: 0.8rem; border-radius: 8px;
    border: 1px solid var(--divider-color); background: var(--card-background-color); color: var(--primary-text-color); padding: 8px; resize: vertical; }
  .error { color: var(--error-color, #e53935); font-size: 0.85rem; }
  .warn { font-size: 0.8rem; color: var(--warning-color, #ffa000); }
  code { font-family: var(--code-font-family, monospace); font-size: 0.9em; }
  .zone-name-row input { flex: 1; min-width: 140px; font: inherit; font-size: 0.9rem; padding: 6px 8px; border-radius: 8px;
    border: 1px solid var(--divider-color); background: var(--card-background-color); color: var(--primary-text-color); }
  .legend.heat .swatch { box-sizing: border-box; }
  .legend.heat .l-zones .swatch { background: none; border: 1.5px dashed var(--primary-text-color); opacity: 0.7; }
  .legend.heat .l-interference .swatch { background: none; border: 1.5px solid rgba(239,83,80,0.75); }
  .legend.heat .l-exit .swatch { background: none; border: 1.5px solid rgba(76,175,80,0.8); }
  .heat-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; padding: 0 4px 10px; }
  .map-wrap.heat .target, .map-wrap.heat .zone-tag { pointer-events: none; }
  .map-wrap.heat .target .ping { display: none; }
  .map-wrap.heat .zone-tag { opacity: 0.85; }
  .map-wrap.loading .heat-cells { opacity: 0.5; transition: opacity .2s; }
  .zone.heat-outline .zone-fill { fill: none; }
  .zone.heat-outline .zone-line { stroke: var(--primary-text-color); stroke-opacity: 0.55; stroke-width: 0.05; stroke-dasharray: 0.16 0.1; }
  .interference-line { stroke: rgba(239,83,80,0.75); stroke-width: 0.05; fill: none; }
  .heat-hover { fill: none; stroke: var(--primary-text-color); stroke-width: 0.05; pointer-events: none; }
  .heat-tip { position: absolute; transform: translate(-50%, calc(-100% - 6px)); display: flex; flex-direction: column; gap: 1px; white-space: nowrap;
    background: var(--card-background-color, #222); color: var(--primary-text-color); border: 1px solid var(--divider-color); border-radius: 8px;
    padding: 6px 9px; font-size: 0.8rem; box-shadow: 0 4px 12px rgba(0,0,0,.25); pointer-events: none; z-index: 2; }
  .heat-tip span { color: var(--fp2-text2); }
  .heat-scale { display: inline-flex; align-items: center; gap: 6px; font-size: 0.8rem; color: var(--fp2-text2); margin-right: 8px; }
  .heat-scale-title { color: var(--primary-text-color); }
  .heat-ramp { display: inline-flex; gap: 2px; }
  .heat-ramp span { width: 14px; height: 10px; border-radius: 2px; }
  .heat-summary { display: flex; flex-direction: column; gap: 8px; }
  .heat-table-wrap { overflow-x: auto; }
  .heat-table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
  @container (max-width: 420px) { .heat-table th, .heat-table td { padding: 5px 3px; font-size: 0.8rem; } }
  @container (max-width: 300px) {
    .header { gap: 4px; padding: 0 2px 4px; flex-wrap: wrap; }
    .titles { flex: 1 1 8em; }
    .title { font-size: 1rem; }
    .actions { gap: 4px; }
    .icon-btn { width: 32px; height: 32px; border-radius: 10px; --mdc-icon-size: 18px; }
    .chips { gap: 4px; padding: 0 2px 8px; }
    .chip { height: 24px; padding: 0 8px 0 6px; font-size: 0.75rem; --mdc-icon-size: 14px; }
    .legend { gap: 2px 8px; padding: 6px 2px 2px; }
    .legend-item { font-size: 0.72rem; gap: 4px; }
    .zone-row { flex-wrap: wrap; gap: 2px 8px; padding: 7px 8px; }
    .zone-detail { flex-basis: 100%; order: 3; padding-left: 18px; font-size: 0.78rem; }
    .zone-state { margin-left: auto; }
  }
  .heat-table th { text-align: left; font-weight: 500; color: var(--fp2-text2); padding: 4px 6px; border-bottom: 1px solid var(--divider-color); }
  .heat-table td { padding: 6px; border-bottom: 1px solid var(--fp2-line); }
  .heat-table td .zone-dot { display: inline-block; margin-right: 6px; vertical-align: middle; }
  .heat-table .num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
  .heat-table th:not(:first-child) { text-align: right; }
  .heat-table .strong { font-weight: 600; }
  .sel { font: inherit; font-size: 0.85rem; padding: 5px 8px; border-radius: 8px; border: 1px solid var(--divider-color);
    background: var(--card-background-color); color: var(--primary-text-color); }
  .when { display: flex; flex-direction: column; gap: 6px; }
  .when-best { font-size: 0.8rem; color: var(--fp2-text2); }
  .when-chart { position: relative; }
  .when-svg { display: block; width: 100%; height: auto; }
  .when-label { font-size: 0.55px; fill: var(--fp2-text2); }
  .when-cell.empty { fill: var(--fp2-floor); }
  .when-tip { position: absolute; transform: translate(-50%, calc(-100% - 4px)); display: flex; flex-direction: column; white-space: nowrap; pointer-events: none;
    background: var(--card-background-color, #222); color: var(--primary-text-color); border: 1px solid var(--divider-color); border-radius: 8px;
    padding: 5px 8px; font-size: 0.8rem; box-shadow: 0 4px 12px rgba(0,0,0,.25); z-index: 2; }
  .when-tip span { color: var(--fp2-text2); }
  .heat-top { font-size: 0.85rem; }
  .heat-top ol { margin: 4px 0 0; padding-left: 20px; }
  .heat-top li { margin: 2px 0; color: var(--fp2-text2); }
  .heat-top li b { color: var(--primary-text-color); font-weight: 600; }
`;

// ---------- radar viewer ----------

// What the radar's tracker does, from its own debug text: the component's
// radar_debug_switch turns the text on, and the integration hands it to the
// cards that are watching. A radar frame, every 150 ms, looks like this:
//
//   FrameCount=2780
//   dynamic point num=4 static point num=24            moving and still points
//   TID:  3 UID:2 x:-0.68 y:2.26 snr=  1612,zone= 1    a track's position
//   TID:  3 UID:2 Dynamic:  4 Static:  3 State:255     the points it got
//   Deleted a target at an entrance                    the component's English
//   usetime=115.854858                                 always the last line
//
// A new track prints where it starts ("Dynamic:9 Static:9 snr:… x:… y:…", then
// "TID: 24 UID:3"), and its next position once it is confirmed, two seconds
// later. x and y are metres in the coordinates of the Targets positions.
const RADAR_FRAME_MS = 150;
const RADAR_LINES = 20000; // kept for the log view: about six minutes
const RADAR_ROWS = 400; // of those, shown at once
const RADAR_HISTORY_MS = 60000; // the chart
const RADAR_ENDED_MS = 8000; // how long the map shows where a track ended
const RADAR_KEEP_MS = 15 * 60000; // the timeline
const RADAR_SAMPLES = 400; // of a track, for its charts: the last minute
// The tracker's own limits, in radar frames (docs/firmware.md): how long a new
// track has, and how long somebody without points is kept.
const RADAR_TRIAL = 15;
const RADAR_LIMITS = { entrance: 20, others: 50, alone: 80 };
const COVER_M = 0.25; // the coverage map's cells, and those of the sources
const COVER_STEPS = [300, 1000, 3000, 10000, 30000]; // signal strength, weak to strong
const RADAR_TABS = [
  ["map", "mdi:radar", "Map"], ["time", "mdi:chart-gantt", "Timeline"], ["steps", "mdi:format-list-numbered", "Steps"],
  ["cover", "mdi:signal-variant", "Coverage"], ["echo", "mdi:access-point", "Echoes"], ["log", "mdi:text-long", "Log"],
];
// The raw points (radar_debug_points), drawn in four ways.
const RADAR_ECHOES = [["screen", "Radar screen"], ["speed", "Doppler"], ["side", "From the side"], ["src", "Sources"]];
const RADAR_GLOWS = [[1, "1 s"], [5, "5 s"], [30, "30 s"]];
const RADAR_POINTS_MS = 30000; // how long a point is kept
const RADAR_SPEED = 0.168; // m/s: the radar measures speed in steps of this size
const RADAR_STILL = RADAR_SPEED / 2;
const SOURCE_STEPS = [0.05, 0.15, 0.3, 0.6]; // share of the frames with an echo from a cell
const RADAR_RANGES = [[1, "1 min"], [5, "5 min"], [15, "15 min"]];
const RADAR_KINDS = [
  ["event", "What happened", "Tracks that start or end, and why"],
  ["track", "Tracks", "Position, signal strength and points of each track"],
  ["points", "Points", "The number of moving and still points in each radar frame"],
  ["raw", "Raw points", "Every single point: distance, place, speed and strength"],
  ["detail", "Details", "Everything else the radar prints, such as times and angles"],
];
// What to make of a deletion, for the tooltip in the list.
const RADAR_REASONS = [
  [/moved too few times/, "The radar saw something here for two seconds, but it didn't move enough to count as a person. Somebody who sits down before the radar has taken them up has to get up and move about half a metre."],
  [/at an entrance/, "The track ended next to an entrance, so the radar takes it that the person left."],
  [/interference source/, "The track was inside an area marked as interference."],
  [/still for a long time/, "The track hadn't moved for about an hour, so the radar takes it for an object."],
  [/hidden by another/, "Another track was between this one and the sensor."],
];

// The component packs a point into six bytes: distance in cm, the angles to the
// side and up in 1/80 rad, speed in 1/20 m/s, and 32 times the strength's
// logarithm. x runs to the map's left like the positions of the tracks, y
// straight ahead and z up, in metres from the sensor.
function decodePoints(text, moving) {
  let bytes;
  try {
    bytes = Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
  } catch (_) {
    return null;
  }
  const v = new DataView(bytes.buffer), out = [];
  for (let i = 0; i + 6 <= bytes.length; i += 6) {
    const r = v.getUint16(i, true) / 100, side = v.getInt8(i + 2) / 80, up = v.getInt8(i + 3) / 80, flat = r * Math.cos(up);
    out.push({ r, x: flat * Math.sin(side), y: flat * Math.cos(side), z: r * Math.sin(up), v: Math.round(v.getInt8(i + 4) / 20 / RADAR_SPEED) * RADAR_SPEED, snr: 10 ** (v.getUint8(i + 5) / 32), moving: out.length < moving });
  }
  return out;
}

class RadarModel {
  constructor() {
    this.lines = [];
    this.id = 0; // of the next line: lines go at the other end
    this.events = []; // newest first, the same thing again counted
    this.history = [];
    this.missing = 0;
    this.at = 0; // when the last text came
    this.lives = []; // every track of the last quarter of an hour, oldest first
    this.heard = []; // [from, to]: when there was text
    this.echoes = []; // the raw points of the last half minute: {at, points}
    this.clearCover();
    this.clearSources();
    this.resume();
  }

  clearSources() {
    this.sources = new Map(); // "col,row" of a cell: {n, moving, sum}, in frames
    this.echoFrames = 0;
  }

  clearCover() {
    this.cover = new Map(); // "col,row" of a cell: {n, sum, quiet}
    this.coverMarks = []; // where the radar found and lost people
  }

  // The text starts (again): what came before doesn't connect to it.
  resume() {
    this.frame = null;
    for (const t of this.tracks?.values() || []) this._endLife(t, this.at, "");
    this.tracks = new Map();
    this.ended = [];
    this._cur = this._last = null;
    this._start = null;
  }

  add(text, now) {
    this.at = now;
    const last = this.heard[this.heard.length - 1];
    if (last && now - last[1] < 2000) last[1] = now;
    else this.heard.push([now, now]);
    while (this.heard.length && now - this.heard[0][1] > RADAR_KEEP_MS) this.heard.shift();
    while (this.lives.length && this.lives[0].end && now - this.lives[0].end > RADAR_KEEP_MS) this.lives.shift();
    for (const line of text.split("\n")) if (line.trim()) this._line(line.trim(), now);
  }

  note(text, now) {
    this._log("note", text, now);
  }

  // Radar frames per second, over the last five seconds.
  rate(now) {
    const n = this.history.filter((p) => now - p.at < 5000).length;
    return n / 5;
  }

  _log(kind, text, at) {
    this.lines.push({ id: this.id++, at, frame: this.frame, kind, text });
    if (this.lines.length > RADAR_LINES * 1.1) this.lines.splice(0, this.lines.length - RADAR_LINES);
  }

  _event(text, at) {
    const same = this.events.find((e) => e.text === text && at - e.last < 60000);
    if (same) {
      same.n++;
      same.last = at;
      this.events.splice(this.events.indexOf(same), 1);
      this.events.unshift(same);
    } else this.events.unshift({ text, n: 1, last: at });
    this.events.length = Math.min(this.events.length, 30);
  }

  _track(tid) {
    let t = this.tracks.get(tid);
    if (!t) {
      t = { tid, x: null, y: null, snr: null, zone: 0, moving: 0, still: 0, confirmed: false, born: this._cur.at, echo: this.frame, trail: [] };
      t.life = { tid, key: `${tid}-${t.born}`, born: t.born, confirmed: null, end: null, why: "", quiet: [], frames: 0, hits: 0, samples: [], x: null, y: null };
      this.lives.push(t.life);
      this.tracks.set(tid, t);
    }
    if (t.seen !== this.frame) t.life.frames++;
    t.seen = this.frame;
    return t;
  }

  _endLife(t, at, why) {
    const l = t.life;
    l.end = at;
    l.why = why;
    if (l.confirmed && t.x !== null) this._mark("end", t, why);
  }

  _mark(kind, t, why) {
    this.coverMarks.push({ id: (this.marks = (this.marks || 0) + 1), kind, x: t.x, y: t.y, tid: t.tid, why });
    if (this.coverMarks.length > 100) this.coverMarks.shift();
  }

  // A position of a confirmed track: for its charts and the coverage map.
  _sample(t, at) {
    const l = t.life, n = t.moving + t.still;
    l.samples.push({ at, x: t.x, y: t.y, snr: t.snr, points: n });
    if (l.samples.length > RADAR_SAMPLES) l.samples.shift();
    const key = `${Math.floor(t.x / COVER_M)},${Math.floor(t.y / COVER_M)}`;
    let c = this.cover.get(key);
    if (!c) this.cover.set(key, (c = { n: 0, sum: 0, quiet: 0 }));
    if (n) {
      c.n++;
      c.sum += Math.log10(Math.max(1, t.snr));
    } else c.quiet++;
  }

  _points(points, at) {
    this.echoes.push({ at, points });
    while (at - this.echoes[0].at > RADAR_POINTS_MS) this.echoes.shift();
    this.echoFrames++;
    const cells = new Map();
    for (const p of points) {
      const key = `${Math.floor(p.x / COVER_M)},${Math.floor(p.y / COVER_M)}`, c = cells.get(key) || { moving: false, snr: 0 };
      cells.set(key, { moving: c.moving || Math.abs(p.v) >= RADAR_STILL, snr: Math.max(c.snr, p.snr) });
    }
    for (const [key, c] of cells) {
      let q = this.sources.get(key);
      if (!q) this.sources.set(key, (q = { n: 0, moving: 0, sum: 0 }));
      q.n++;
      q.moving += c.moving;
      q.sum += Math.log10(Math.max(1, c.snr));
    }
  }

  _line(s, at) {
    let m;
    if ((m = /^Points (\d+) (\d+) (\d+) ?(\S*)$/.exec(s))) {
      const points = decodePoints(m[4], Number(m[2]));
      if (!points) return;
      this._points(points, at);
      if (points.length) this._log("raw", points.map((p) => echoText(p)).join("; "), at);
      return;
    }
    if ((m = /^FrameCount=(\d+)/.exec(s))) {
      this._endFrame();
      const n = Number(m[1]), before = this.frame;
      this.frame = n;
      if (before !== null && n <= before) {
        for (const t of this.tracks.values()) this._endLife(t, at, "The radar restarted");
        this.tracks.clear();
        this._log("note", "The radar restarted", at);
        this._event("The radar restarted", at);
      } else if (before !== null && n > before + 1) {
        const k = n - before - 1;
        this.missing += k;
        this._log("note", `${k} radar ${k === 1 ? "frame" : "frames"} didn't arrive`, at);
      }
      this._cur = { at, moving: 0, still: 0, why: [] };
      this._log("detail", s, at);
      return;
    }
    if (!this._cur) return; // joined in the middle of a frame
    if ((m = /^dynamic point num=\s*(\d+)\s+static point num=\s*(\d+)/.exec(s))) {
      this._cur.moving = Number(m[1]);
      this._cur.still = Number(m[2]);
      this.history.push({ at, moving: this._cur.moving, still: this._cur.still, kept: null });
      while (at - this.history[0].at > RADAR_HISTORY_MS) this.history.shift();
      this._log("points", s, at);
    } else if ((m = /background point dnum=\s*(\d+),\s*dnum=\s*(\d+),\s*snum=\s*(\d+),\s*snum=\s*(\d+)/.exec(s))) {
      // Moving points before and after the background filter, then the still ones.
      const p = this.history[this.history.length - 1];
      if (p?.at === at || p?.kept === null) Object.assign(p, { kept: Number(m[2]) + Number(m[4]), of: Number(m[1]) + Number(m[3]) });
      this._log("points", s, at);
    } else if ((m = /^Dynamic:\s*(\d+)\s+Static:\s*(\d+)\s+snr:\s*([\d.]+).*?\bx:\s*(-?[\d.]+)\s+y:\s*(-?[\d.]+)/.exec(s))) {
      this._start = { moving: Number(m[1]), still: Number(m[2]), snr: Number(m[3]), x: Number(m[4]), y: Number(m[5]) };
      this._log("event", s, at);
    } else if ((m = /^TID:\s*(\d+)\s+UID:\s*(\d+)(.*)$/.exec(s))) {
      const t = this._track(Number(m[1]));
      const pos = /x:\s*(-?[\d.]+)\s+y:\s*(-?[\d.]+)\s+snr=\s*([\d.]+),\s*zone=\s*(-?\d+)/.exec(m[3]);
      const pts = /Dynamic:\s*(\d+)\s+Static:\s*(\d+)/.exec(m[3]);
      if (pos) {
        [t.x, t.y, t.snr, t.zone] = pos.slice(1).map(Number);
        if (!t.confirmed) {
          t.confirmed = true;
          t.life.confirmed = at;
          // Accepted before the text began: it is older than we know.
          if (t.life.x === null) t.life.early = true;
          else this._mark("start", t, "");
        }
        this._sample(t, at);
        t.trail.push({ x: t.x, y: t.y, at });
        while (t.trail.length > 100) t.trail.shift();
      } else if (pts) {
        [t.moving, t.still] = pts.slice(1).map(Number);
        if (t.moving + t.still > 0) {
          t.echo = this.frame;
          t.life.hits++;
        } else {
          const q = t.life.quiet[t.life.quiet.length - 1];
          if (q && at - q[1] < RADAR_FRAME_MS * 3) q[1] = at;
          else t.life.quiet.push([at, at]);
        }
      } else if (this._start) {
        Object.assign(t, this._start);
        Object.assign(t.life, { x: t.x, y: t.y, snr: t.snr, moving: t.moving, still: t.still });
        this._event("A new track started", at);
      }
      this._start = null;
      this._log(pos || pts ? "track" : "event", s, at);
    } else if (/^(Deleted|A track joined|A target is hidden|No free track|Somebody is|Factory test)/.test(s)) {
      if (/^Deleted/.test(s)) this._cur.why.push(s);
      this._event(s, at);
      this._log("event", s, at);
    } else this._log("detail", s, at);
    if (/^usetime=/.test(s)) this._endFrame();
  }

  // Tracks the radar printed until the frame before this one have ended. The
  // reason is in their last frame.
  _endFrame() {
    const cur = this._cur;
    if (!cur || cur.done) return;
    cur.done = true;
    for (const [tid, t] of this.tracks) {
      if (t.seen === this.frame) continue;
      this.tracks.delete(tid);
      const why = [...new Set(this._last?.why.length ? this._last.why : cur.why)].join("; ");
      this._endLife(t, cur.at, why);
      if (t.x !== null) this.ended.push({ tid, x: t.x, y: t.y, at: cur.at, confirmed: t.confirmed, why });
    }
    this.ended = this.ended.filter((e) => cur.at - e.at < RADAR_ENDED_MS);
    const p = this.history[this.history.length - 1];
    if (p) {
      p.people = [...this.tracks.values()].filter((t) => t.confirmed).length;
      p.trial = this.tracks.size - p.people;
    }
    this._last = cur;
  }

  // A copy that stays as it is, for a paused card.
  hold() {
    const lives = new Map(this.lives.map((l) => [l, { ...l, quiet: l.quiet.map((q) => [...q]), samples: l.samples.slice() }]));
    return Object.assign(new RadarModel(), this, {
      lives: [...lives.values()], heard: this.heard.map((x) => [...x]), coverMarks: this.coverMarks.slice(),
      cover: new Map([...this.cover].map(([k, c]) => [k, { ...c }])),
      echoes: this.echoes.slice(), sources: new Map([...this.sources].map(([k, c]) => [k, { ...c }])),
      lines: this.lines.slice(), events: this.events.map((e) => ({ ...e })), history: this.history.slice(), ended: this.ended.slice(),
      tracks: new Map([...this.tracks].map(([k, t]) => [k, { ...t, life: lives.get(t.life), trail: t.trail.slice() }])),
    });
  }

  // For how long a track has had no points, in seconds.
  quiet(t) {
    return ((this.frame - t.echo) * RADAR_FRAME_MS) / 1000;
  }

  // Metres a second, from where a track was about a second ago.
  speed(life) {
    const a = life.samples, b = a[a.length - 1];
    if (!b) return null;
    const p = a.find((q) => b.at - q.at <= 1100);
    return p === b || b.at - p.at < 400 ? null : Math.hypot(b.x - p.x, b.y - p.y) / ((b.at - p.at) / 1000);
  }
}

const pad = (n, w = 2) => String(n).padStart(w, "0");
const clock = (at, ms) => {
  const d = new Date(at);
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}${ms ? `.${pad(d.getMilliseconds(), 3)}` : ""}`;
};
// "1.0 m left, 1.5 m ahead" as you look at the map (x runs to the map's left).
const sidePlace = (x, y) => `${Math.abs(x) < 0.05 ? "" : `${Math.abs(x).toFixed(1)} m ${x > 0 ? "left" : "right"}, `}${y.toFixed(1)} m ahead`;

const echoSpeed = (v) => (Math.abs(v) < RADAR_STILL ? "not moving" : `${Math.abs(v).toFixed(1)} m/s ${v > 0 ? "away" : "towards"}`);
const echoText = (p) => `${p.r.toFixed(2)} m (${sidePlace(p.x, p.y)}, ${Math.abs(p.z).toFixed(1)} m ${p.z < 0 ? "below" : "above"}), ${echoSpeed(p.v)}, strength ${Math.round(p.snr)}`;

// An entity that exists but says nothing about the room right now.
const unsure = (ent) => !!ent && ["unknown", "unavailable"].includes(ent.state);

// The radar viewer: the same map as the main card with what the radar's
// tracker makes of it, and the text itself. Only while the card is on screen.
class AqaraFP2RadarCard extends AqaraFP2Card {
  static getConfigElement() {
    return document.createElement("aqara-fp2-radar-card-editor");
  }

  constructor() {
    super();
    this._model = new RadarModel();
    this._tab = null;
    this._kinds = new Set(["event", "track"]);
    this._find = "";
    this._held = null; // while paused: the model as it was
    this._blocked = false; // the Radar Debug Data entity is enabled
    this._liveAt = 0; // when the subscription or the last text came
    this._past = new Map(); // entity: what it was and since when, for the timeline
    this._range = 5; // minutes on the timeline
    this._pick = null; // the followed track's life
    this._slowAt = 0;
    this._trackEls = new Map();
    this._echo = "screen"; // which of the four ways to draw the raw points
    this._glow = 5; // seconds a point stays on the radar screen
  }

  setConfig(config) {
    super.setConfig(config);
    this._tab ??= RADAR_TABS.some(([k]) => k === config.view) ? config.view : "map";
  }

  getCardSize() {
    return 12;
  }

  // Text that stops coming changes nothing in Home Assistant, so look by the clock too.
  connectedCallback() {
    super.connectedCallback();
    this._tick ??= setInterval(() => {
      if (!this._built) return;
      this._renderPanels();
      if (this._held) return;
      this._renderTargets();
      if (this._tab === "time" || this._tab === "steps") this._renderRadar();
    }, 1000);
  }

  disconnectedCallback() {
    super.disconnectedCallback();
    clearInterval(this._tick);
    this._tick = null;
  }

  // What the card shows: the newest, or what was there when it was paused.
  get _shown() {
    return this._held || this._model;
  }

  // ---------- the text ----------

  get _liveCommand() {
    return "aqara_fp2/subscribe_radar_text";
  }

  _syncLive() {
    if (!this._hass) return;
    const r = this._resolve();
    const wants = this.isConnected && !document.hidden && !this._pageGone;
    const lookup = r.deviceId ? this._actionLookups.get(r.deviceId) : null;
    const device = lookup?.radarText && this._hass.connection ? r.deviceId : null;
    if (this._liveSub && (!wants || (!lookup?.pending && this._liveSub.device !== device))) this._unsubscribeLive();
    if (!wants || !device || this._liveSub || Date.now() < (this._liveRetryAt || 0)) return;
    this._model.resume();
    this._liveAt = Date.now();
    this._subscribeLive(device);
  }

  _onLive(ev) {
    this._blocked = ev?.text === null;
    if (!ev?.text) return;
    const now = Date.now();
    this._liveAt = now;
    this._model.add(ev.text, now);
    if (!this._held) this._renderRadar();
  }

  // What keeps the text from coming, or how it is going: [kind, text, button].
  _status() {
    const r = this._resolve();
    const lookup = r.deviceId ? this._actionLookups.get(r.deviceId) : null;
    if (!r.deviceId) return ["warn", "Pick the FP2's device in this card's settings."];
    if (!lookup || lookup.pending) return ["wait", "Connecting"];
    if (!lookup.answered || lookup.radarText === undefined)
      return ["warn", "The radar viewer needs the Aqara FP2 integration, in the same version as this card. Update it, then restart Home Assistant."];
    if (!lookup.radarText)
      return ["warn", "This sensor can't send the radar's debug text yet. Add radar_debug_switch and radar_debug_sensor to its ESPHome configuration, and install it.", "docs"];
    const sw = this._state(r.roles.radar_debug)?.state;
    if (sw === "unavailable") return ["warn", "The sensor is offline."];
    if (this._blocked) return ["warn", "Disable the entity Radar Debug Data on the sensor's device page. While it is enabled, Home Assistant keeps the text to itself."];
    const since = Date.now() - this._liveAt;
    const mode = this._mode();
    if (mode && mode !== "Zone Detection" && since > 4000) return ["warn", `The viewer needs the operating mode Zone Detection. This sensor runs ${mode}.`];
    if (sw === "off" && since > 4000) return ["warn", "The switch Radar Debug Text is off. It needs radar firmware build 99 or 100.", "start"];
    if (since > 4000) return ["warn", "No text from the radar."];
    return this._model.frame === null ? ["wait", "Waiting for the radar"] : ["live", "Live"];
  }

  // ---------- rendering ----------

  _startCalibration() {}
  _renderCalib() {}

  _update(force) {
    super._update(force);
    this._noteStates();
    // Ask again now and then: the sensor may have got its new firmware.
    const r = this._resolve(), lookup = r.deviceId ? this._actionLookups.get(r.deviceId) : null;
    if (lookup && !lookup.pending && !lookup.radarText && this._forgetLookup(r.deviceId, 60000)) this._lookupActions(this._resolve());
  }

  _build() {
    this._built = true;
    const root = this.shadowRoot, els = {};
    root.replaceChildren();
    els.title = h("div", { class: "title" });
    els.state = h("div", { class: "rv-state", role: "status" });
    els.zoom = h("button", { class: "icon-btn zoom", hidden: true, title: "Zoom to the room", onclick: () => this._setZoom(!this._zoomed()) }, icon("mdi:fit-to-page-outline"));
    els.pause = h("button", { class: "icon-btn", onclick: () => this._setPaused(!this._held) });
    els.tabs = h("div", { class: "segs rv-tabs", role: "tablist", "aria-label": "View" }, ...RADAR_TABS.map(([key, name, text]) =>
      h("button", { class: "seg", role: "tab", dataset: { tab: key }, onclick: () => this._setTab(key) }, icon(name), text)));
    els.chips = h("div", { class: "chips" });
    els.banner = h("div", { class: "banner", hidden: true });

    els.svg = sv("svg", { class: "map", role: "img", "aria-label": "Radar map" });
    els.labels = h("div", { class: "labels" });
    els.overlay = h("div", { class: "overlay" }, els.labels);
    els.wrap = h("div", { class: "map-wrap" }, els.svg, els.overlay);
    els.legend = h("div", { class: "legend" });
    els.chart = h("div", { class: "rv-chart" });
    els.tracks = h("div", { class: "rv-tracks" });
    els.events = h("div", { class: "rv-events" });
    els.follow = h("section", { class: "rv-follow", hidden: true });
    els.coverScale = h("div", { class: "heat-scale" });
    els.coverText = h("div", { class: "rv-cover" });
    els.coverSide = h("div", { class: "rv-side" }, h("section", {}, h("h3", { text: "Where the radar sees well" }), els.coverText),
      h("button", { class: "btn", onclick: () => this._clearCover() }, icon("mdi:restart"), "Start again"));
    els.coverNote = h("div", { class: "rv-cell", role: "status" });
    els.mapView = h("div", { class: "rv-map", role: "tabpanel" },
      h("div", {}, els.wrap, h("div", { class: "rv-coverkey" }, els.coverScale, els.coverNote), els.legend),
      els.coverSide,
      els.mapSide = h("div", { class: "rv-side" }, els.follow,
        h("section", {}, h("h3", { text: "Tracks" }), els.tracks),
        h("section", {}, h("h3", { text: "Points the radar sees" }), els.chart),
        h("section", {}, h("h3", { text: "What happened" }), els.events)));

    els.ranges = h("div", { class: "segs small", role: "group", "aria-label": "Time shown" }, ...RADAR_RANGES.map(([min, text]) =>
      h("button", { class: "seg", dataset: { range: String(min) }, onclick: () => this._setRange(min) }, text)));
    els.lanes = h("div", { class: "rv-lanes" });
    els.laneTip = h("div", { class: "rv-charttip rv-lanetip", hidden: true });
    els.laneCross = h("div", { class: "rv-lanecross", hidden: true });
    els.laneAxis = h("div", { class: "rv-laneaxis" });
    els.laneBox = h("div", { class: "rv-lanebox" }, els.lanes, els.laneCross, els.laneTip, els.laneAxis);
    els.timeEvents = h("div", { class: "rv-events" });
    els.timeView = h("div", { class: "rv-time", role: "tabpanel" }, els.ranges, els.laneBox,
      h("div", { class: "rv-key-row rv-lanekey" }, ...[["trial", "On trial"], ["ok", "Followed"], ["quiet", "No echoes"], ["gap", "No text from the radar"]].map(([k, text]) =>
        h("span", {}, h("i", { class: k }), text))),
      h("section", {}, h("h3", { text: "What happened" }), els.timeEvents));
    els.steps = h("ol", { class: "rv-steps" });
    els.stepsSay = h("p", { class: "rv-say", role: "status" });
    els.stepsView = h("div", { class: "rv-stepsview", role: "tabpanel" }, els.stepsSay, els.steps);

    const segs = (list, key, label, set) => h("div", { class: "segs small", role: "group", "aria-label": label }, ...list.map(([v, text]) => h("button", { class: "seg", dataset: { [key]: String(v) }, onclick: () => set(v) }, text)));
    els.echoes = segs(RADAR_ECHOES, "echo", "How to draw the points", (v) => { this._echo = v; this._applyTab(); this._renderRadar(); });
    els.glows = segs(RADAR_GLOWS, "glow", "Afterglow", (v) => { this._glow = v; this._applyTab(); this._renderRadar(); });
    els.glowBox = h("div", { class: "rv-glow" }, h("span", { text: "Afterglow" }), els.glows);
    els.canvas = h("canvas", { class: "rv-canvas", role: "img" });
    els.echoTip = h("div", { class: "rv-charttip rv-echotip", hidden: true });
    els.echoKey = h("div", { class: "rv-key-row rv-echokey" }, ...[["toward", "Towards the sensor"], ["away", "Away from it"], ["none", "Not moving"]].map(([k, text]) => h("span", {}, h("i", { class: k }), text)));
    els.srcKey = h("div", { class: "heat-scale" });
    els.echoSay = h("p", {});
    els.echoList = h("div", {});
    els.echoAgain = h("button", { class: "btn", onclick: () => this._clearSources() }, icon("mdi:restart"), "Start again");
    els.echoNone = h("p", { class: "rv-say", hidden: true });
    els.echoBox = h("div", { class: "rv-map" },
      h("div", {}, h("div", { class: "rv-canvasbox" }, els.canvas, els.echoTip), els.echoKey, els.srcKey),
      h("div", { class: "rv-side rv-echoside" }, els.echoSay, els.echoList, els.echoAgain));
    els.echoView = h("div", { class: "rv-echo", role: "tabpanel" }, h("div", { class: "rv-tools" }, els.echoes, els.glowBox), els.echoNone, els.echoBox);

    els.kinds = h("div", { class: "segs rv-kinds", role: "group", "aria-label": "Lines to show" },
      ...RADAR_KINDS.map(([k, name, tip]) => h("button", { class: "seg", dataset: { kind: k }, title: tip, onclick: () => this._toggleKind(k) }, name)));
    els.find = h("input", { type: "search", class: "rv-find", placeholder: "Find", "aria-label": "Show only lines with this text", value: this._find,
      oninput: (ev) => { this._find = ev.target.value.trim().toLowerCase(); this._renderLog(true); } });
    const tool = (name, tip, run) => h("button", { class: "icon-btn", title: tip, onclick: run }, icon(name));
    els.log = h("div", { class: "rv-log", role: "log", "aria-live": "off", tabindex: 0, onscroll: () => this._onLogScroll() });
    els.jump = h("button", { class: "btn rv-jump", hidden: true, onclick: () => this._logToEnd() }, icon("mdi:arrow-down"), "Newest");
    els.logView = h("div", { class: "rv-logview", role: "tabpanel" },
      h("div", { class: "rv-tools" }, els.kinds, els.find,
        h("div", { class: "actions" },
          tool("mdi:content-copy", "Copy the lines shown here", () => this._copyLog()),
          tool("mdi:download", "Save every line, whatever is shown here", () => this._saveLog()),
          tool("mdi:delete-sweep-outline", "Clear", () => this._clearLog()))),
      h("div", { class: "rv-logbox" }, els.log, els.jump));

    root.append(h("style", { text: STYLES + RADAR_STYLES }),
      h("ha-card", {},
        h("div", { class: "header" }, h("div", { class: "titles" }, els.title, els.state), h("div", { class: "actions" }, els.zoom, els.pause)),
        h("div", { class: "rv-top" }, els.tabs, els.chips), els.banner, els.mapView, els.timeView, els.stepsView, els.echoView, els.logView));
    this._els = els;
    this._bindTips(root);
    els.chips.addEventListener("click", (ev) => this._moreInfo(ev.target.closest("[data-entity]")?.dataset.entity));
    els.legend.addEventListener("click", (ev) => {
      const b = ev.target.closest("[data-layer]");
      if (!b) return;
      this._layers[b.dataset.layer] = !this._layers[b.dataset.layer];
      this._renderStatic(true);
      this._renderTargets();
    });
    els.banner.addEventListener("click", (ev) => {
      if (ev.target.closest("button")) this._hass.callService("switch", "turn_on", { entity_id: this._resolve().roles.radar_debug });
    });
    this._bindChart();
    this._bindLanes();
    this._bindPick();
    this._bindCover();
    this._bindEcho();
    this._stepEls = null;
    this._followSig = null;
    this._staticSig = this._panelSig = this._chipSig = null;
    this._trackEls.clear();
    this._chartParts = null;
    this._applyTab();
  }

  _setTab(tab) {
    this._tab = tab;
    this._applyTab();
    this._renderRadar();
  }

  _applyTab() {
    const els = this._els, tab = this._tab, cover = tab === "cover";
    els.mapView.hidden = tab !== "map" && !cover;
    els.mapView.classList.toggle("cover", cover);
    els.mapSide.hidden = cover;
    els.coverSide.hidden = !cover;
    els.coverScale.parentElement.hidden = !cover;
    els.timeView.hidden = tab !== "time";
    els.stepsView.hidden = tab !== "steps";
    els.echoView.hidden = tab !== "echo";
    els.logView.hidden = tab !== "log";
    for (const [box, key, now] of [[els.echoes, "echo", this._echo], [els.glows, "glow", String(this._glow)]])
      for (const b of box.children) {
        b.classList.toggle("active", b.dataset[key] === now);
        b.setAttribute("aria-pressed", String(b.dataset[key] === now));
      }
    els.glowBox.hidden = this._echo === "speed" || this._echo === "src";
    els.echoKey.hidden = this._echo === "src";
    els.srcKey.hidden = els.echoAgain.hidden = this._echo !== "src";
    this._echoSig = null;
    for (const b of els.tabs.children) {
      b.classList.toggle("active", b.dataset.tab === tab);
      b.setAttribute("aria-selected", String(b.dataset.tab === tab));
    }
    for (const b of els.ranges.children) {
      b.classList.toggle("active", Number(b.dataset.range) === this._range);
      b.setAttribute("aria-pressed", String(Number(b.dataset.range) === this._range));
    }
    this._slowAt = 0;
    this._drawCover();
    for (const b of els.kinds.children) {
      b.classList.toggle("active", this._kinds.has(b.dataset.kind));
      b.setAttribute("aria-pressed", String(this._kinds.has(b.dataset.kind)));
    }
    this._logShown = null;
    this._follow = true;
  }

  _setPaused(paused) {
    this._held = paused ? this._model.hold() : null;
    this._panelSig = null;
    this._renderPanels();
    this._renderRadar();
  }

  _renderPanels() {
    if (!this._els) return;
    this._syncLive();
    const r = this._resolve(), els = this._els;
    this.toggleAttribute("dark", this._dark());
    els.title.textContent = this._config.title || `${r.device?.name_by_user || r.device?.name || "Aqara FP2"} radar`;
    const hasRoom = !!this._mapConfig && countCells(this._toCells(this._layerHex(this._mapConfig, "edge_grid"))) > 0;
    els.zoom.hidden = !hasRoom || !this._onMap;
    els.zoom.classList.toggle("on", hasRoom && this._zoomed());
    els.zoom.setAttribute("aria-pressed", String(hasRoom && this._zoomed()));

    const [kind, text, button] = this._status();
    const m = this._model, rate = m.rate(Date.now());
    const state = kind === "warn" ? "No data" : this._held ? `Paused at ${clock(this._held.at)}` : kind === "live" ? `Live, ${rate.toFixed(1)} radar frames a second` : text;
    const sig = JSON.stringify([kind, text, button, state, !!this._held]);
    if (sig !== this._panelSig) {
      this._panelSig = sig;
      els.state.className = `rv-state ${this._held && kind !== "warn" ? "paused" : kind}`;
      els.state.replaceChildren(h("span", { class: "rv-dot" }), state);
      els.banner.hidden = kind !== "warn";
      els.banner.replaceChildren(h("span", { text }, button === "docs" ? h("a", { href: RADAR_DOCS, target: "_blank", rel: "noreferrer", text: "How to" }) : null,
        button === "start" ? h("button", { class: "btn small", text: "Turn it on" }) : null));
      els.pause.replaceChildren(icon(this._held ? "mdi:play" : "mdi:pause"));
      els.pause.classList.toggle("on", !!this._held);
      setTip(els.pause, this._held ? "Go on. Lines that came meanwhile are in the log." : "Hold the picture. The log keeps collecting.");
      els.pause.setAttribute("aria-label", this._held ? "Go on" : "Pause");
    }
    this._renderSensorChips(r);
  }

  // What the sensor reports to Home Assistant, to compare with the radar's text.
  _renderSensorChips(r) {
    const st = (role) => this._state(r.roles[role]);
    const presence = st("presence"), people = st("people"), radar = st("radar_state"), mode = st("mode");
    const sig = JSON.stringify([presence, people, radar, mode].map((s) => s?.state));
    if (sig === this._chipSig) return;
    this._chipSig = sig;
    const on = presence?.state === "on", n = parseFloat(people?.state);
    this._els.chips.replaceChildren(...[
      presence && this._chip(presence, on ? "mdi:home-account" : "mdi:home-outline", unsure(presence) ? "Unknown" : on ? "Occupied" : "Clear", on ? "good" : ""),
      people && !isNaN(n) && this._chip(people, "mdi:account-group", `${n} ${n === 1 ? "person" : "people"}`),
      radar && this._chip(radar, "mdi:radar", `Radar: ${radar.state}`),
      mode && this._chip(mode, "mdi:tune-variant", mode.state),
    ].filter(Boolean));
  }

  _renderRadar() {
    if (!this._built || !this._els) return;
    if (this._tab === "log") return this._renderLog();
    if (this._tab === "echo") return this._renderEcho();
    if (this._onMap) this._renderTargets();
    if (this._tab === "map") {
      this._renderTable();
      this._renderChart();
      this._renderEvents(this._els.events, 6);
    }
    // The rest is drawn twice a second: nobody reads faster.
    const now = Date.now();
    if (now - this._slowAt < 480) return;
    this._slowAt = now;
    if (this._tab === "map") this._renderFollow();
    else if (this._tab === "time") this._renderTimeline();
    else if (this._tab === "steps") this._renderSteps();
    else this._renderCover();
  }

  get _onMap() {
    return this._tab === "map" || this._tab === "cover";
  }

  // Called by the main card's code after it has drawn the map, and for every frame.
  _renderTargets() {
    if (!this._els || !this._vb || !this._onMap) return;
    const m = this._shown, cover = this._tab === "cover", now = this._held ? this._held.at : Date.now(), seen = new Set(), off = this._off;
    const place = (key, x, y, cls, tip, make) => {
      seen.add(key);
      let el = this._trackEls.get(key);
      if (!el) {
        el = make();
        this._els.overlay.append(el);
        this._trackEls.set(key, el);
      }
      const [px, py] = this._toPct((4 - x) * 2 - off, y * 2);
      el.style.left = `${px}%`;
      el.style.top = `${py}%`;
      el.className = `rv-track ${cls}`;
      if (el.dataset.tip !== tip) setTip(el, tip);
      return el;
    };
    this._trails.clear();
    if (this._layers.targets) {
      for (const t of m.tracks.values()) {
        if (t.x === null) continue;
        const quiet = m.quiet(t), held = quiet >= 0.3;
        const el = place(`t${t.tid}`, t.x, t.y, `${t.confirmed ? "confirmed" : "trial"}${held ? " held" : ""}`,
          `Track ${t.tid}${t.confirmed ? "" : ", on trial"}: ${sidePlace(t.x, t.y)}. ${held ? `No points for ${quiet.toFixed(1)} s` : `${t.moving} moving and ${t.still} still points`}.`,
          () => h("div", { tabindex: 0, role: "img" }, h("span", { text: String(t.tid) })));
        el.style.setProperty("--tc", TARGET_COLORS[t.tid % TARGET_COLORS.length]);
        el.dataset.tid = String(t.tid);
        el.classList.toggle("picked", !cover && this._pick === t.life.key);
        if (t.confirmed && !cover) this._trails.set(String(t.tid), t.trail.map((p) => ({ col: (4 - p.x) * 2, y: p.y * 2 })));
      }
      if (cover)
        for (const c of m.coverMarks) {
          const found = c.kind === "start";
          place(`c${c.id}`, c.x, c.y, found ? "found" : "lost", found ? `Track ${c.tid} was accepted here` : `The radar lost track ${c.tid} here. ${c.why || "It gave no reason"}.`,
            () => h("div", { tabindex: 0, role: "img" }, icon(found ? "mdi:plus-circle-outline" : "mdi:close-thick")));
        }
      for (const e of cover ? [] : m.ended) {
        const age = now - e.at;
        if (age > RADAR_ENDED_MS) continue;
        const el = place(`e${e.tid}-${e.at}`, e.x, e.y, "ended", `Track ${e.tid} ended here. ${e.why || "The radar gave no reason"}.`,
          () => h("div", { tabindex: 0, role: "img" }, icon("mdi:close-thick")));
        el.style.opacity = String(Math.max(0.15, 1 - age / RADAR_ENDED_MS));
      }
    }
    for (const [key, el] of this._trackEls)
      if (!seen.has(key)) {
        el.remove();
        this._trackEls.delete(key);
      }
    this._renderTrails();
  }

  // Rows stay the same elements from frame to frame, so that one can be tapped.
  _renderTable() {
    const m = this._shown, box = this._els.tracks, tracks = [...m.tracks.values()];
    const zone = (id) => (this._mapConfig?.zones || []).find((z) => z.id === id)?.label || (id ? `Zone ${id}` : "None");
    if (!tracks.length) {
      box.replaceChildren(h("p", { class: "rv-none", text: m.frame === null ? "Nothing yet." : "The radar is following nobody." }));
      return;
    }
    let body = box.querySelector("tbody");
    if (!body) {
      box.replaceChildren(h("table", {}, h("thead", {}, h("tr", {}, ...["Track", "Where", "Points", "Signal", "Zone", "For"].map((c) => h("th", { scope: "col", text: c })))), (body = h("tbody", {}))));
      this._rowEls = new Map();
    }
    for (const [key, el] of this._rowEls)
      if (!tracks.some((t) => t.life.key === key)) {
        el.remove();
        this._rowEls.delete(key);
      }
    for (const t of tracks) {
      let row = this._rowEls.get(t.life.key);
      if (!row) {
        row = h("tr", { dataset: { tid: String(t.tid) }, tabindex: 0, "aria-label": `Follow track ${t.tid}` },
          h("td", {}, h("span", { class: "rv-key", style: { "--tc": TARGET_COLORS[t.tid % TARGET_COLORS.length] } }), String(t.tid), h("small", {})), ...Array.from({ length: 5 }, () => h("td", {})));
        this._rowEls.set(t.life.key, row);
        body.append(row);
      }
      const quiet = m.quiet(t), held = quiet >= 0.3, [first, ...rest] = row.children;
      row.classList.toggle("picked", this._pick === t.life.key);
      first.firstChild.classList.toggle("trial", !t.confirmed);
      first.lastChild.textContent = t.confirmed ? "" : " on trial";
      const text = [t.x === null ? "Unknown" : sidePlace(t.x, t.y), held ? `None for ${quiet.toFixed(1)} s` : `${t.moving} + ${t.still}`, t.snr === null ? "" : Math.round(t.snr).toLocaleString(),
        t.confirmed ? zone(t.zone) : "", `${t.life.early ? "Over " : ""}${fmtDuration(Math.max(0, Math.round((m.at - t.born) / 1000)))}`];
      rest.forEach((td, k) => td.textContent !== text[k] && (td.textContent = text[k]));
      setTip(rest[1], held ? "" : `${t.moving} moving and ${t.still} still`);
    }
  }

  _renderEvents(box, most) {
    const events = this._shown.events.slice(0, most);
    if (!events.length) {
      box.replaceChildren(h("p", { class: "rv-none", text: "Nothing yet." }));
      return;
    }
    box.replaceChildren(h("ul", {}, ...events.map((e) => {
      const why = RADAR_REASONS.find(([re]) => re.test(e.text))?.[1];
      return h("li", {}, h("time", { text: clock(e.last) }),
        h("span", {}, e.text, e.n > 1 ? h("b", { text: ` ×${e.n}` }) : null, why ? h("small", { text: why }) : null));
    })));
  }

  // ---------- the points chart: the last minute ----------

  _renderChart() {
    const data = this._shown.history;
    if (!data.length) {
      this._els.chart.replaceChildren(h("p", { class: "rv-none", text: "Nothing yet." }));
      this._chartParts = null;
      return;
    }
    const end = data[data.length - 1].at;
    const peak = Math.max(...data.map((p) => Math.max(p.moving, p.still)));
    const top = [10, 20, 30, 50, 100, 200].find((v) => v >= peak) || Math.ceil(peak / 100) * 100;
    if (!this._chartParts) {
      const line = (cls) => sv("path", { class: cls });
      const parts = { moving: line("moving"), still: line("still"), cross: sv("line", { class: "cross", y1: 0, y2: 100, visibility: "hidden" }),
        svg: null, max: h("span", { class: "rv-max" }), tip: h("div", { class: "rv-charttip", hidden: true }), legend: h("div", { class: "rv-key-row" }) };
      parts.svg = sv("svg", { viewBox: "0 0 600 100", preserveAspectRatio: "none", role: "img", "aria-label": "Points in each radar frame over the last minute" },
        sv("line", { class: "grid", x1: 0, x2: 600, y1: 0.5, y2: 0.5 }), sv("line", { class: "grid", x1: 0, x2: 600, y1: 50, y2: 50 }), sv("line", { class: "base", x1: 0, x2: 600, y1: 99.5, y2: 99.5 }),
        parts.still, parts.moving, parts.cross);
      this._els.chart.replaceChildren(parts.legend, h("div", { class: "rv-plot" }, parts.svg, parts.max, parts.tip),
        h("div", { class: "rv-axis" }, h("span", { text: "1 minute ago" }), h("span", { text: "now" })));
      this._chartParts = parts;
    }
    const parts = this._chartParts, x = (at) => 600 - ((end - at) / RADAR_HISTORY_MS) * 600, y = (v) => 99 - (v / top) * 98;
    for (const k of ["moving", "still"]) {
      let d = "", last = -Infinity;
      for (const p of data) {
        d += `${p.at - last > 1000 ? "M" : "L"}${x(p.at).toFixed(1)} ${y(p[k]).toFixed(1)}`;
        last = p.at;
      }
      parts[k].setAttribute("d", d);
    }
    parts.max.textContent = String(top);
    parts.scale = { end, x };
    const cur = data[data.length - 1];
    parts.legend.replaceChildren(
      h("span", {}, h("i", { class: "moving" }), "Moving ", h("b", { text: String(cur.moving) })),
      h("span", {}, h("i", { class: "still" }), "Still ", h("b", { text: String(cur.still) })));
    this._renderChartTip();
  }

  _bindChart() {
    const el = this._els.chart;
    el.addEventListener("pointermove", (ev) => {
      const box = this._chartParts?.svg.getBoundingClientRect();
      if (!box?.width) return;
      const f = (ev.clientX - box.left) / box.width;
      this._chartAt = f >= 0 && f <= 1 ? f : null;
      this._renderChartTip();
    });
    el.addEventListener("pointerleave", () => {
      this._chartAt = null;
      this._renderChartTip();
    });
  }

  _renderChartTip() {
    const parts = this._chartParts;
    if (!parts) return;
    const data = this._shown.history, f = this._chartAt;
    const show = f !== null && f !== undefined && data.length;
    parts.tip.hidden = !show;
    parts.cross.setAttribute("visibility", show ? "visible" : "hidden");
    if (!show) return;
    const at = parts.scale.end - (1 - f) * RADAR_HISTORY_MS;
    const p = data.reduce((a, b) => (Math.abs(b.at - at) < Math.abs(a.at - at) ? b : a));
    const px = parts.scale.x(p.at);
    parts.cross.setAttribute("x1", px);
    parts.cross.setAttribute("x2", px);
    parts.tip.replaceChildren(h("b", { text: clock(p.at) }), `${p.moving} moving`, h("br"), `${p.still} still`);
    parts.tip.style.left = `${Math.min(88, Math.max(12, px / 6))}%`;
  }

  // ---------- one track ----------

  _bindPick() {
    const pick = (ev) => {
      const el = ev.target.closest("[data-tid]");
      if (!el || this._tab !== "map") return;
      const t = this._shown.tracks.get(Number(el.dataset.tid));
      if (!t) return;
      this._pick = this._pick === t.life.key ? null : t.life.key;
      this._slowAt = 0;
      this._followSig = null;
      this._renderRadar();
    };
    for (const el of [this._els.overlay, this._els.tracks]) {
      el.addEventListener("click", pick);
      el.addEventListener("keydown", (ev) => ["Enter", " "].includes(ev.key) && (ev.preventDefault(), pick(ev)));
    }
  }

  _inEntrance(t) {
    const col = Math.floor((4 - t.x) * 2 - this._off), row = Math.floor(t.y * 2);
    return !!this._layerCells("exit")?.[row]?.[col];
  }

  // What keeps a track or is about to end it: [sentence, done, of].
  _trackNote(t) {
    const m = this._shown, secs = (frames) => `${((frames * RADAR_FRAME_MS) / 1000).toFixed(0)} s`;
    if (!t.confirmed) {
      const need = t.life.frames >= 8 ? 7 : 3;
      return [`On trial. To be accepted it needs echoes in ${need} frames (it has ${t.life.hits}) and has to move at least 0.5 m, within ${RADAR_TRIAL} frames (${secs(RADAR_TRIAL)}). The radar doesn't say how far it has moved.`, t.life.frames, RADAR_TRIAL];
    }
    const quiet = m.frame - t.echo;
    if (quiet < 2) return ["Followed: the radar gets echoes from it.", 0, 0];
    const people = [...m.tracks.values()].filter((o) => o.confirmed).length;
    const door = this._inEntrance(t), limit = door ? RADAR_LIMITS.entrance : people > 1 ? RADAR_LIMITS.others : RADAR_LIMITS.alone;
    const where = door ? "In an entrance" : people > 1 ? "With somebody else in the room" : "Alone in the room";
    return [`No echoes for ${((quiet * RADAR_FRAME_MS) / 1000).toFixed(1)} s. ${where}, the radar usually drops a person after about ${secs(limit)}.${quiet > limit + 3 ? " It is keeping this one longer." : !door && t.zone ? " It can wait longer in a zone." : ""}`, quiet, limit];
  }

  _renderFollow() {
    const box = this._els.follow, m = this._shown;
    const life = this._pick && m.lives.find((l) => l.key === this._pick);
    box.hidden = !life;
    if (!life) return;
    const t = m.tracks.get(life.tid)?.life === life ? m.tracks.get(life.tid) : null;
    if (this._followSig !== life.key) {
      this._followSig = life.key;
      const chart = (key, name, fmt) => {
        const line = sv("path", {}), cross = sv("line", { class: "cross", y1: 0, y2: 40, visibility: "hidden" }), val = h("b", {});
        const svg = sv("svg", { viewBox: "0 0 600 40", preserveAspectRatio: "none", role: "img", "aria-label": `${name} over the last minute` }, sv("line", { class: "base", x1: 0, x2: 600, y1: 39.5, y2: 39.5 }), line, cross);
        return { key, fmt, line, cross, val, svg, top: h("small", {}), name };
      };
      const num = (v) => Math.round(v).toLocaleString();
      this._followParts = {
        say: h("p", {}), bar: h("span", {}), at: h("span", { class: "rv-followat" }),
        charts: [chart("points", "Echoes in a frame", num), chart("snr", "Signal", num), chart("dist", "Distance", (v) => `${v.toFixed(1)} m`), chart("speed", "Speed", (v) => `${v.toFixed(1)} m/s`)],
      };
      const p = this._followParts;
      p.meter = h("div", { class: "rv-meter" }, p.bar);
      const grid = h("div", { class: "rv-minis" }, ...p.charts.map((c) => h("div", {}, h("div", { class: "rv-mini-head" }, h("span", {}, c.name, c.top), c.val), h("div", { class: "rv-plot mini" }, c.svg))));
      const aim = (ev) => {
        const r = p.charts[0].svg.getBoundingClientRect(), own = ev.target.closest(".rv-plot")?.querySelector("svg").getBoundingClientRect() || r;
        const f = (ev.clientX - own.left) / own.width;
        this._followAt = f >= 0 && f <= 1 ? f : null;
        this._drawFollow();
      };
      grid.addEventListener("pointermove", aim);
      grid.addEventListener("pointerdown", aim);
      grid.addEventListener("pointerleave", () => { this._followAt = null; this._drawFollow(); });
      box.style.setProperty("--tc", TARGET_COLORS[life.tid % TARGET_COLORS.length]);
      box.replaceChildren(h("h3", {}, h("span", { class: "rv-key" }), `Track ${life.tid}`, h("button", { class: "icon-btn", title: "Stop following", onclick: () => { this._pick = null; this._renderFollow(); this._renderTargets(); this._renderTable(); } }, icon("mdi:close"))),
        p.say, p.meter, grid, p.at);
    }
    const p = this._followParts;
    const [say, done, of] = t ? this._trackNote(t) : [`${life.confirmed ? "Ended" : "Not accepted"} at ${clock(life.end)}. ${life.why || "The radar gave no reason"}.`, 0, 0];
    p.say.textContent = say;
    p.meter.hidden = !of;
    p.meter.classList.toggle("warn", !!t?.confirmed);
    p.bar.style.width = `${Math.min(100, (done / (of || 1)) * 100)}%`;
    const sensorX = 4 - (this._sensorPlace.x + this._off) / 2, a = life.samples;
    let j = 0;
    this._followData = a.map((q, i) => {
      while (q.at - a[j].at > 1100) j++;
      const b = a[j], dt = (q.at - b.at) / 1000;
      return { at: q.at, points: q.points, snr: q.points ? q.snr : null, dist: Math.hypot(q.x - sensorX, q.y), speed: i === j || dt < 0.4 ? null : Math.hypot(q.x - b.x, q.y - b.y) / dt };
    });
    this._drawFollow();
  }

  _drawFollow() {
    const p = this._followParts, data = this._followData || [];
    if (!p) return;
    const end = data.length ? data[data.length - 1].at : 0, x = (at) => 600 - ((end - at) / RADAR_HISTORY_MS) * 600;
    const f = this._followAt, at = f === null || f === undefined ? null : end - (1 - f) * RADAR_HISTORY_MS;
    const aimed = at === null || !data.length ? null : data.reduce((b, q) => (Math.abs(q.at - at) < Math.abs(b.at - at) ? q : b));
    for (const c of p.charts) {
      const vals = data.filter((q) => q[c.key] !== null && end - q.at <= RADAR_HISTORY_MS);
      const log = c.key === "snr", y0 = (v) => (log ? Math.log10(Math.max(10, v)) - 1 : v);
      const most = Math.max(...vals.map((q) => q[c.key]), c.key === "speed" ? 1 : c.key === "dist" ? 2 : log ? 1000 : 5);
      let d = "", last = -Infinity;
      for (const q of vals) {
        d += `${q.at - last > 1000 ? "M" : "L"}${x(q.at).toFixed(1)} ${(39 - (y0(q[c.key]) / y0(most)) * 38).toFixed(1)}`;
        last = q.at;
      }
      c.line.setAttribute("d", d);
      c.top.textContent = vals.length ? `, up to ${c.fmt(Math.max(...vals.map((q) => q[c.key])))}` : "";
      const q = aimed || data[data.length - 1];
      c.val.textContent = !q ? "–" : q[c.key] === null ? (log ? "no echo" : "–") : c.fmt(q[c.key]);
      c.cross.setAttribute("visibility", aimed ? "visible" : "hidden");
      if (aimed) for (const k of ["x1", "x2"]) c.cross.setAttribute(k, x(aimed.at));
    }
    p.at.textContent = !data.length ? "Charts start once the radar accepts it." : aimed ? `At ${clock(aimed.at)}` : "The last minute";
  }

  // ---------- the timeline ----------

  // What the sensor told Home Assistant, as far as this card has seen it.
  _noteStates() {
    const r = this._resolve(), now = Date.now();
    for (const id of [r.roles.presence, r.roles.people, ...r.zones.map((z) => z.presence)]) {
      const st = id && this._state(id);
      if (!st) continue;
      let list = this._past.get(id);
      if (!list) this._past.set(id, (list = []));
      if (list[list.length - 1]?.state === st.state) continue;
      // Home Assistant's clock and this one may differ a little.
      const at = Date.parse(st.last_changed);
      list.push({ at: !(Math.abs(at - now) > 3000) ? now : Math.min(at, now), state: st.state });
      while (list.length > 1 && now - list[1].at > RADAR_KEEP_MS) list.shift();
    }
  }

  _setRange(min) {
    this._range = min;
    this._applyTab();
    this._renderRadar();
  }

  _renderTimeline() {
    const m = this._shown, end = this._held ? this._held.at : Date.now(), from = end - this._range * 60000, els = this._els;
    const pct = (at) => Math.min(100, Math.max(0, ((at - from) / (end - from)) * 100));
    const bar = (a, b, cls, text) => (b < from || a > end ? null : h("span", { class: cls, style: { left: `${pct(a).toFixed(2)}%`, width: `${(pct(b) - pct(a)).toFixed(2)}%` } }, text ? h("span", { text }) : null));
    const secs = (ms) => `${(ms / 1000).toFixed(ms < 9950 ? 1 : 0)} s`;
    const why = (l) => l.why || "The radar gave no reason";
    const lanes = [];
    const lane = (name, bars, info, cls = "", color) => lanes.push({ info, el: h("div", { class: `rv-lane ${cls}`, style: color ? { "--tc": color } : undefined }, h("span", { class: "rv-lanename", text: name }), h("div", { class: "rv-lanebars" }, ...bars)) });
    const seen = m.lives.filter((l) => (l.end || end) >= from);
    const kept = seen.filter((l) => l.confirmed).reverse();
    for (const l of kept.slice(0, 12)) {
      const stop = l.end || end, holes = l.quiet.filter((q) => q[1] - q[0] >= 900);
      lane(`Track ${l.tid}`, [
        l.early ? null : bar(l.born, l.confirmed, "trial"),
        bar(l.confirmed, stop, "ok"),
        ...holes.map((q) => bar(q[0], q[1], "quiet")),
        l.end && l.end >= from ? h("span", { class: "over", style: { left: `${pct(l.end).toFixed(2)}%` } }, icon("mdi:close-thick")) : null,
      ], (at) => {
        if (at < l.born) return l.early ? "Not known: the text began later" : "Not there yet";
        if (at < l.confirmed) return `On trial for ${secs(l.confirmed - l.born)}, then accepted`;
        if (l.end && at >= l.end - (end - from) * 0.01) return `Ended at ${clock(l.end)}. ${why(l)}`;
        const q = holes.find((g) => at >= g[0] && at <= g[1]);
        return q ? `No echoes for ${secs(q[1] - q[0])}` : "Followed";
      }, "", TARGET_COLORS[l.tid % TARGET_COLORS.length]);
    }
    const tries = seen.filter((l) => !l.confirmed);
    lane("Not accepted", tries.map((l) => bar(l.born, l.end || end, "trial")), (at) => {
      const l = tries.find((q) => at >= q.born && at <= (q.end || end));
      return !l ? "No new track" : l.end ? `Track ${l.tid} was tried for ${secs(l.end - l.born)}. ${why(l)}` : `Track ${l.tid} is on trial`;
    });
    const r = this._resolve();
    const states = (name, id, show, cls) => {
      const list = (this._past.get(id) || []).map((p, i, a) => ({ ...p, to: a[i + 1]?.at ?? end })).filter((p) => p.to >= from && p.at <= end);
      if (!list.length) return;
      lane(name, list.map((p) => bar(p.at, p.to, `${["unknown", "unavailable"].includes(p.state) ? "unsure" : p.state === "off" || p.state === "0" ? "off" : cls}`, show?.(p.state))),
        (at) => {
          const p = list.find((q) => at >= q.at && at <= q.to);
          if (!p) return "Before this card was open";
          const text = ["unknown", "unavailable"].includes(p.state) ? "Unknown" : show ? `${show(p.state) || "0"} people` : p.state === "on" ? "Occupied" : "Clear";
          return `${text} since ${clock(p.at)}`;
        }, "state");
    };
    lanes.push({ info: null, el: h("div", { class: "rv-lanehead", text: "What the sensor reports" }) });
    states("Room", r.roles.presence, null, "on");
    states("People", r.roles.people, (v) => (parseFloat(v) > 0 ? String(parseFloat(v)) : ""), "on");
    this._zoneModels().forEach((z) => !z.unused && z.entities.presence && states(z.label, z.entities.presence, null, "on"));
    els.lanes.replaceChildren(...lanes.map((l) => l.el));
    this._lanes = lanes;
    this._laneSpan = { from, end };
    // Where there was no text, nothing is known about the tracks.
    const gaps = [];
    let last = from;
    for (const [a, b] of m.heard) {
      if (a - last > 2000) gaps.push([last, a]);
      last = Math.max(last, b);
    }
    if (end - last > 2000) gaps.push([last, end]);
    lanes.forEach((l) => l.el.classList.contains("state") || l.el.querySelector(".rv-lanebars")?.append(...gaps.map(([a, b]) => bar(a, b, "gap")).filter(Boolean)));
    const step = this._range === 1 ? 15000 : this._range === 5 ? 60000 : 180000, ticks = [];
    for (let at = Math.ceil(from / step) * step; at <= end; at += step) ticks.push(h("span", { style: { left: `${pct(at).toFixed(2)}%` }, text: this._range === 1 ? clock(at) : clock(at).slice(0, 5) }));
    els.laneAxis.replaceChildren(h("div", {}, ...ticks));
    if (kept.length > 12) els.laneAxis.append(h("small", { text: `${kept.length - 12} older tracks aren't shown` }));
    this._renderEvents(els.timeEvents, 15);
    this._renderLaneTip();
  }

  _bindLanes() {
    const box = this._els.laneBox;
    const aim = (ev) => {
      const el = ev.target.closest(".rv-lane"), bars = (el || this._els.lanes).querySelector(".rv-lanebars")?.getBoundingClientRect();
      const row = el ? [...this._els.lanes.children].indexOf(el) : -1, f = bars ? (ev.clientX - bars.left) / bars.width : -1;
      this._laneAt = row >= 0 && f >= 0 && f <= 1 ? { row, f } : null;
      this._renderLaneTip();
    };
    box.addEventListener("pointermove", aim);
    box.addEventListener("pointerdown", aim);
    box.addEventListener("pointerleave", () => { this._laneAt = null; this._renderLaneTip(); });
  }

  _renderLaneTip() {
    const { laneTip: tip, laneCross: cross, laneBox: box, lanes } = this._els, aim = this._laneAt, lane = aim && this._lanes?.[aim.row];
    const show = !!lane?.info;
    tip.hidden = cross.hidden = !show;
    if (!show) return;
    const bars = lane.el.querySelector(".rv-lanebars").getBoundingClientRect(), outer = box.getBoundingClientRect();
    const { from, end } = this._laneSpan, at = from + aim.f * (end - from), x = bars.left - outer.left + aim.f * bars.width;
    tip.replaceChildren(h("b", { text: clock(at) }), lane.info(at));
    cross.style.left = `${x}px`;
    cross.style.height = `${lanes.offsetHeight}px`;
    tip.style.top = `${bars.bottom - outer.top + 6}px`;
    tip.style.left = "0px";
    tip.style.left = `${Math.max(0, Math.min(outer.width - tip.offsetWidth, x - tip.offsetWidth / 2))}px`;
  }

  // ---------- how the radar decides ----------

  // In one sentence: what it comes to, and what to do about it.
  _sayWhy() {
    const m = this._shown, r = this._resolve(), now = this._held ? this._held.at : Date.now();
    if (m.frame === null) return "Waiting for the radar.";
    const on = this._state(r.roles.presence)?.state === "on";
    const people = [...m.tracks.values()].filter((t) => t.confirmed), tries = m.lives.filter((l) => !l.confirmed && l.end && now - l.end < 60000);
    if (people.length) {
      const held = people.filter((t) => m.quiet(t) >= 1);
      const first = `The radar follows ${people.length === 1 ? "one person" : `${people.length} people`}${on ? "" : ", but the room doesn't read occupied yet"}.`;
      return held.length ? `${first} Track ${held[0].tid}: ${this._trackNote(held[0])[0].replace(/^No/, "no")}` : first;
    }
    const stay = on ? " The room still reads occupied: the sensor waits for the radar to report it empty." : "";
    const moved = tries.filter((l) => /moved too few times/.test(l.why)).length;
    if (moved >= 3) return `Something in the room sends echoes but doesn't move enough to count as a person: ${moved} tries in the last minute. If that is you, get up and move about half a metre.${stay}`;
    const recent = m.history.slice(-30);
    if (recent.length && recent.reduce((a, p) => a + (p.kept ?? p.moving + p.still), 0) / recent.length < 2) return `Almost no echoes are left after the background filter, so there is nobody to follow.${stay}`;
    return `The radar follows nobody.${stay}`;
  }

  _renderSteps() {
    const m = this._shown, now = this._held ? this._held.at : Date.now(), els = this._els, r = this._resolve();
    if (!this._stepEls) {
      const step = (key, name, text, spark = true) => {
        const e = { key, val: h("b", {}), more: h("span", { class: "rv-stepmore" }), path: spark ? sv("path", {}) : null, top: h("small", {}) };
        e.el = h("li", {}, h("div", { class: "rv-stephead" }, h("span", { text: name }), e.val, e.top), h("div", { class: "rv-stepbody" }, h("p", { text }), e.more),
          spark ? h("div", { class: "rv-plot mini" }, sv("svg", { viewBox: "0 0 600 40", preserveAspectRatio: "none", role: "img", "aria-label": `${name} over the last minute` }, sv("line", { class: "base", x1: 0, x2: 600, y1: 39.5, y2: 39.5 }), e.path)) : null);
        return e;
      };
      this._stepEls = [
        step("all", "Echoes", "Points the radar picks out of a frame, moving and still."),
        step("kept", "After the background filter", "Still points that match the empty room it learned are thrown away."),
        step("trial", "Tracks on trial", `A new spot has ${RADAR_TRIAL} frames (about 2 s) to prove itself: echoes again and again, and a move of 0.5 m.`),
        step("people", "People", "Tracks it accepted. They stay while there are echoes, and for a while without."),
        step("zones", "Zones", "Which zone each person is in.", false),
        step("presence", "Room", "What the sensor tells Home Assistant.", false),
      ];
      els.steps.replaceChildren(...this._stepEls.map((e) => e.el));
    }
    els.stepsSay.textContent = this._sayWhy();
    const data = m.history, tail = data.slice(-7), end = data.length ? data[data.length - 1].at : 0;
    const val = { all: (p) => p.moving + p.still, kept: (p) => p.kept, trial: (p) => p.trial ?? null, people: (p) => p.people ?? null };
    const mean = (f) => {
      const a = tail.map(f).filter((v) => v !== null && v !== undefined);
      return a.length ? a.reduce((x, y) => x + y, 0) / a.length : null;
    };
    const tracks = [...m.tracks.values()], people = tracks.filter((t) => t.confirmed), trial = tracks.filter((t) => !t.confirmed);
    const zones = this._zoneModels().filter((z) => !z.unused), presence = this._state(r.roles.presence);
    const since = (this._past.get(r.roles.presence) || []).slice(-1)[0];
    const round = (v) => (v === null ? "–" : String(Math.round(v)));
    const text = {
      all: [round(mean(val.all)), tail.length ? `${round(mean((p) => p.moving))} moving, ${round(mean((p) => p.still))} still` : ""],
      kept: [round(mean(val.kept)), mean(val.kept) === null ? "" : `${Math.max(0, Math.round(mean(val.all)) - Math.round(mean(val.kept)))} thrown away`],
      trial: [String(trial.length), trial.length ? trial.map((t) => `Track ${t.tid}: frame ${Math.min(t.life.frames, RADAR_TRIAL)} of ${RADAR_TRIAL}, echoes in ${t.life.hits}`).join(". ") : (() => {
        const l = m.lives.filter((q) => !q.confirmed && q.end).slice(-1)[0];
        return l ? `Last: track ${l.tid} at ${clock(l.end)}, not accepted` : "";
      })()],
      people: [String(people.length), people.map((t) => `Track ${t.tid}: ${m.quiet(t) >= 0.3 ? `no echoes for ${m.quiet(t).toFixed(1)} s` : "echoes"}`).join(". ")],
      zones: [String(new Set(people.filter((t) => t.zone).map((t) => t.zone)).size), people.map((t) => `Track ${t.tid}: ${zones.find((z) => z.id === t.zone)?.label || (t.zone ? `zone ${t.zone}` : "in no zone")}`).join(". ")],
      presence: [!presence || unsure(presence) ? "Unknown" : presence.state === "on" ? "Occupied" : "Clear", since ? `Since ${clock(since.at)}` : ""],
    };
    for (const e of this._stepEls) {
      [e.val.textContent, e.more.textContent] = text[e.key];
      if (!e.path) continue;
      const top = Math.max(e.key === "trial" || e.key === "people" ? 2 : 10, ...data.map((p) => val[e.key](p) ?? 0));
      let d = "", last = -Infinity;
      for (const p of data) {
        const v = val[e.key](p);
        if (v === null || v === undefined) continue;
        d += `${p.at - last > 1000 ? "M" : "L"}${(600 - ((end - p.at) / RADAR_HISTORY_MS) * 600).toFixed(1)} ${(39 - (v / top) * 38).toFixed(1)}`;
        last = p.at;
      }
      e.path.setAttribute("d", d);
      e.top.textContent = data.length ? `up to ${Math.max(0, ...data.map((p) => val[e.key](p) ?? 0))} in the last minute` : "";
    }
  }

  // ---------- coverage ----------

  _clearCover() {
    this._model.clearCover();
    if (this._held) this._held = this._model.hold();
    this._slowAt = 0;
    this._renderRadar();
  }

  _renderStatic(force) {
    super._renderStatic(force);
    this._drawCover();
  }

  _coverStep(c) {
    return COVER_STEPS.filter((v) => c.sum / c.n >= Math.log10(v)).length;
  }

  // The cells, under the zones' outlines. Drawn again whenever the map is.
  _drawCover() {
    const svg = this._els?.svg, on = this._tab === "cover";
    if (!svg) return;
    svg.querySelector(".cover-cells")?.remove();
    if (!on || !this._vb) return;
    const ramp = HEAT_RAMP[this._dark() ? "dark" : "light"], size = COVER_M * 2, g = sv("g", { class: "cover-cells" });
    for (const [key, c] of this._shown.cover) {
      const [i, j] = key.split(",").map(Number), x = (4 - (i + 1) * COVER_M) * 2 - this._off, y = j * size;
      g.append(sv("rect", { x, y, width: size, height: size, style: c.n ? { fill: ramp[this._coverStep(c)] } : undefined, class: c.n ? "" : "none" }));
      if (c.quiet >= c.n) g.append(sv("path", { d: `M${x} ${y + size}l${size} ${-size}` }));
    }
    svg.insertBefore(g, svg.querySelector(".zone, .trails"));
  }

  _renderCover() {
    this._drawCover();
    const m = this._shown, els = this._els, ramp = HEAT_RAMP[this._dark() ? "dark" : "light"], cells = [...m.cover.values()];
    els.coverScale.replaceChildren(h("span", { class: "heat-scale-title", text: "Signal" }), h("span", { class: "heat-scale-end", text: "Weak" }),
      h("span", { class: "heat-ramp" }, ...ramp.map((c) => h("span", { style: { background: c } }))), h("span", { class: "heat-scale-end", text: "Strong" }),
      h("span", { class: "rv-slash" }), h("span", { class: "heat-scale-end", text: "Often no echoes" }));
    const found = m.coverMarks.filter((c) => c.kind === "start").length, lost = m.coverMarks.length - found;
    const area = cells.length * COVER_M * COVER_M, bad = cells.filter((c) => c.quiet >= c.n).length;
    const sig = JSON.stringify([cells.length, bad, found, lost]);
    if (sig === this._coverSig && els.coverText.childElementCount) return this._renderCell();
    this._coverSig = sig;
    els.coverText.replaceChildren(
      h("p", { text: "Walk slowly around the room with this view open. Every place the radar follows you to is coloured by how strong its signal is there." }),
      h("dl", {}, ...[["Covered so far", `${area.toFixed(1)} m²`], ["Often without echoes", cells.length ? `${Math.round((bad / cells.length) * 100)}% of it` : "–"], ["People found", String(found)], ["People lost", String(lost)]]
        .flatMap(([k, v]) => [h("dt", { text: k }), h("dd", { text: v })])),
      h("p", { class: "rv-none", text: "Weak spots are normal far away, to the sides and behind furniture. Where people are lost in the middle of the room, try another place or angle for the sensor. Where they are lost at a door, mark it as an entrance." }));
    this._renderCell();
  }

  _bindCover() {
    const wrap = this._els.wrap;
    const aim = (ev) => {
      if (this._tab !== "cover" || !this._vb) return;
      const b = this._els.svg.getBoundingClientRect();
      const col = this._vb.x + ((ev.clientX - b.left) / b.width) * this._vb.w, row = this._vb.y + ((ev.clientY - b.top) / b.height) * this._vb.h;
      this._coverAt = [Math.floor((4 - (col + this._off) / 2) / COVER_M), Math.floor(row / 2 / COVER_M)];
      this._renderCell();
    };
    wrap.addEventListener("pointermove", aim);
    wrap.addEventListener("pointerdown", aim);
    wrap.addEventListener("pointerleave", () => { this._coverAt = null; this._renderCell(); });
  }

  _renderCell() {
    const at = this._coverAt, c = at && this._shown.cover.get(at.join(","));
    this._els.coverNote.textContent = !c ? "Point at a coloured cell to read it." :
      `${sidePlace((at[0] + 0.5) * COVER_M, (at[1] + 0.5) * COVER_M)}: ${c.n ? `signal ${Math.round(10 ** (c.sum / c.n)).toLocaleString()}, ` : ""}${c.quiet ? `no echoes in ${Math.round((c.quiet / (c.n + c.quiet)) * 100)}% of ${c.n + c.quiet} frames` : `echoes in all ${c.n} frames`}`;
  }

  // ---------- the raw points ----------

  _clearSources() {
    this._model.clearSources();
    if (this._held) this._held = this._model.hold();
    this._renderRadar();
  }

  // From the map's positions to the radar's own view, which its points keep: on
  // a corner mount it turns only what it tracks.
  _fromSensor(x, y) {
    const { turn } = this._sensorPlace, k = Math.SQRT1_2;
    if (!turn) return [x, y];
    return turn < 0 ? [(x - 4 + y) * k, (y - x + 4) * k] : [(x + 4 - y) * k, (x + 4 + y) * k];
  }

  _renderEcho() {
    const els = this._els, m = this._shown, some = m.echoFrames > 0 || m.echoes.length > 0;
    els.echoBox.hidden = !some;
    els.echoNone.hidden = some;
    if (!some) {
      const old = m.history.length > 20; // there is text, but without points
      const sig = `none${old}`;
      if (sig === this._echoSig) return;
      this._echoSig = sig;
      els.echoNone.replaceChildren(old ? "This sensor sends the radar's text without its raw points. Add radar_debug_points: true to its ESPHome configuration, and install it. " : "Waiting for the radar's points.",
        old ? h("a", { href: RADAR_DOCS, target: "_blank", rel: "noreferrer", text: "How to" }) : "");
      return;
    }
    const now = Date.now();
    this._drawEcho();
    if (this._echoSig === this._echo && now - this._slowAt < 480) return;
    this._echoSig = this._echo;
    this._slowAt = now;
    this._renderEchoSide();
  }

  _drawEcho() {
    const els = this._els, c = els.canvas, w = c.clientWidth, kind = this._echo;
    if (!w) return;
    const m = this._shown, now = this._held ? this._held.at : Date.now(), plan = kind === "screen" || kind === "src";
    const tracks = [...m.tracks.values()].filter((t) => t.x !== null).map((t) => [t, ...this._fromSensor(t.x, t.y)]);
    // The scale fits everything there was in the last half minute.
    let most = 2.5;
    if (kind === "src") for (const [key, q] of m.sources) q.n / m.echoFrames >= SOURCE_STEPS[0] && (most = Math.max(most, Math.hypot(...key.split(",").map((v) => (Number(v) + 0.5) * COVER_M))));
    else for (const e of m.echoes) for (const p of e.points) most = Math.max(most, p.r);
    for (const [, x, y] of tracks) most = Math.max(most, Math.hypot(x, y));
    const far = [3, 4, 5, 6, 8, 10, 12].find((v) => v >= most) || Math.ceil(most), step = far > 5 ? 2 : 1;
    const H = Math.round(plan ? w * 0.6 : kind === "side" ? Math.max(200, w * 0.5) : Math.max(380, w * 0.85));
    const dpr = window.devicePixelRatio || 1;
    if (c.width !== Math.round(w * dpr) || c.height !== Math.round(H * dpr)) {
      c.width = Math.round(w * dpr);
      c.height = Math.round(H * dpr);
      c.style.height = `${H}px`;
    }
    const css = (el, prop = "backgroundColor") => getComputedStyle(el)[prop], [toward, away, none] = [...els.echoKey.children].map((el) => css(el.firstChild));
    const ink = css(els.echoSay, "color"), dim = css(els.glowBox, "color"), g = c.getContext("2d");
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    g.clearRect(0, 0, w, H);
    g.font = `11px ${css(els.echoSay, "fontFamily")}`;
    g.lineWidth = 1;
    this._plot = [];
    const line = (...pts) => {
      g.beginPath();
      pts.forEach(([x, y], i) => g[i ? "lineTo" : "moveTo"](x, y));
      g.stroke();
    };
    const grid = (strong) => { g.strokeStyle = dim; g.globalAlpha = strong ? 0.5 : 0.2; };
    const text = (str, x, y, align = "left") => {
      g.globalAlpha = 1;
      g.fillStyle = dim;
      g.textAlign = align;
      g.fillText(str, x, y);
    };
    const dot = (p, x, y, alpha) => {
      g.globalAlpha = alpha;
      g.fillStyle = Math.abs(p.v) < RADAR_STILL ? none : p.v > 0 ? away : toward;
      g.beginPath();
      g.arc(x, y, 1.5 + Math.log10(Math.max(1, p.snr)) * 1.1, 0, 7);
      g.fill();
      this._plot.push({ x, y, p });
    };
    const fresh = (age, over) => 0.85 * (1 - age / over) ** 1.5 + 0.06;
    const each = (over, draw) => {
      for (const e of m.echoes) if (now - e.at < over) for (const p of e.points) draw(p, now - e.at);
    };

    if (plan) {
      // As the map shows it: the sensor at the top, the room below it.
      const k = Math.min((w / 2 - 6) / (far * 0.87), (H - 26) / far), cx = w / 2, top = 14, at = (x, y) => [cx - x * k, top + y * k];
      g.save();
      g.beginPath();
      g.moveTo(cx, top);
      g.arc(cx, top, far * k, Math.PI / 6, (Math.PI * 5) / 6);
      g.closePath();
      g.globalAlpha = 0.06;
      g.fillStyle = dim;
      g.fill();
      grid(true);
      g.stroke();
      g.restore();
      grid();
      for (let r = step; r < far; r += step) {
        g.beginPath();
        g.arc(cx, top, r * k, Math.PI / 6, (Math.PI * 5) / 6);
        g.stroke();
      }
      for (const a of [-30, 0, 30]) line([cx, top], at(Math.sin((a * Math.PI) / 180) * far, Math.cos((a * Math.PI) / 180) * far));
      if (kind === "src") {
        const ramp = HEAT_RAMP[this._dark() ? "dark" : "light"], size = COVER_M * k;
        for (const [key, q] of m.sources) {
          const share = q.n / m.echoFrames;
          if (share < SOURCE_STEPS[0] / 2) continue;
          const [i, j] = key.split(",").map(Number), [x, y] = at((i + 1) * COVER_M, j * COVER_M);
          g.globalAlpha = 0.92;
          g.fillStyle = ramp[SOURCE_STEPS.filter((v) => share >= v).length];
          g.fillRect(x + 0.5, y + 0.5, size - 1, size - 1);
          this._plot.push({ x: x + size / 2, y: y + size / 2, cell: [i, j], q });
        }
        g.globalAlpha = 1;
        g.strokeStyle = ink;
        g.fillStyle = ink;
        g.textAlign = "center";
        this._sourceList().forEach(({ i, j }, n) => {
          const [x, y] = at((i + 1) * COVER_M, j * COVER_M), side = x > cx ? 1 : -1;
          g.strokeRect(x, y, size, size);
          g.font = `600 ${g.font.replace(/^600 /, "")}`;
          g.fillText(String(n + 1), x + size / 2 + side * (size / 2 + 8), y + size / 2 + 4);
        });
        g.font = g.font.replace(/^600 /, "");
      } else each(this._glow * 1000, (p, age) => dot(p, ...at(p.x, p.y), fresh(age, this._glow * 1000)));
      for (let r = step; r <= far; r += step) text(`${r} m`, cx + 4, top + r * k - 4);
      g.fillStyle = ink;
      g.beginPath();
      g.arc(cx, top, 4, 0, 7);
      g.fill();
      for (const [t, x, y] of tracks) this._drawTrack(g, t, ...at(x, y), ink, kind === "screen");
    } else if (kind === "side") {
      const low = Math.min(-2, ...m.echoes.flatMap((e) => e.points.map((p) => p.z))), high = Math.max(1, ...m.echoes.flatMap((e) => e.points.map((p) => p.z)));
      const left = 34, k = Math.min((w - left - 8) / far, (H - 34) / (high - low + 0.4)), top = 10, at = (y, z) => [left + y * k, top + (high + 0.2 - z) * k], floor = top + (high - low + 0.4) * k;
      grid();
      for (let d = 0; d <= far; d += step) line([at(d, 0)[0], top], [at(d, 0)[0], floor]);
      for (let z = Math.ceil(low); z <= high; z++) if (z) line([left, at(0, z)[1]], [left + far * k, at(0, z)[1]]);
      grid(true);
      line([left, at(0, 0)[1]], [left + far * k, at(0, 0)[1]]);
      each(this._glow * 1000, (p, age) => dot(p, ...at(p.y, p.z), fresh(age, this._glow * 1000)));
      for (let d = step; d <= far; d += step) text(`${d} m`, at(d, 0)[0], floor + 14, at(d, 0)[0] > w - 24 ? "right" : "center");
      for (let z = Math.ceil(low); z <= high; z++) text(z ? `${z > 0 ? "+" : "−"}${Math.abs(z)} m` : "0", left - 5, at(0, z)[1] + 4, "right");
      text("Height of the sensor", left + far * k - 2, at(0, 0)[1] - 5, "right");
      g.fillStyle = ink;
      g.beginPath();
      g.arc(...at(0, 0), 4, 0, 7);
      g.fill();
    } else {
      // Speed against distance now, and speed against time as a spectrogram.
      const quick = Math.max(0, ...m.echoes.flatMap((e) => e.points.map((p) => Math.abs(p.v)))), vmax = [1, 2, 3, 5.4].find((v) => v >= quick) || 6, vs = vmax > 3 ? 2 : 1;
      const left = 34, right = w - 8, half = Math.round((H - 100) / 2), a = 20, b = a + half + 62;
      const sx = (v) => (left + right) / 2 + (v / vmax) * ((right - left) / 2), ry = (r) => a + half - (r / far) * half;
      const tx = (age) => right - (age / RADAR_POINTS_MS) * (right - left), vy = (v) => b + half / 2 + (v / vmax) * (half / 2);
      const speeds = [];
      for (let v = -vs * Math.floor(vmax / vs); v <= vmax; v += vs) speeds.push(v);
      grid();
      for (let r = 0; r <= far; r += step) line([left, ry(r)], [right, ry(r)]);
      for (const v of speeds) if (v) { line([sx(v), a], [sx(v), a + half]); line([left, vy(v)], [right, vy(v)]); }
      for (let t = 0; t <= RADAR_POINTS_MS; t += 10000) line([tx(t), b], [tx(t), b + half]);
      grid(true);
      line([sx(0), a], [sx(0), a + half]);
      line([left, vy(0)], [right, vy(0)]);
      each(2000, (p, age) => dot(p, sx(p.v), ry(p.r), fresh(age, 2000)));
      // One column for each frame, and in it one cell for each step of speed.
      const wide = Math.max(1.5, ((right - left) * RADAR_FRAME_MS) / RADAR_POINTS_MS), tall = Math.max(2, vy(RADAR_SPEED) - vy(0) - 0.5);
      for (const e of m.echoes) {
        const age = now - e.at, cells = new Map();
        if (age >= RADAR_POINTS_MS) continue;
        for (const p of e.points) if (!(cells.get(p.v)?.snr >= p.snr)) cells.set(p.v, p);
        for (const p of cells.values()) {
          const x = Math.max(left, tx(age) - wide);
          g.globalAlpha = Math.min(1, 0.25 + Math.log10(Math.max(1, p.snr)) * 0.22);
          g.fillStyle = Math.abs(p.v) < RADAR_STILL ? none : p.v > 0 ? away : toward;
          g.fillRect(x, vy(p.v) - tall / 2, Math.min(wide, right - x), tall);
          this._plot.push({ x: x + wide / 2, y: vy(p.v), p });
        }
      }
      for (let r = step; r <= far; r += step) text(`${r} m`, left - 5, ry(r) + 4, "right");
      for (const v of speeds) {
        text(String(Math.abs(v)), sx(v), a + half + 13, sx(v) > right - 8 ? "right" : sx(v) < left + 8 ? "left" : "center");
        text(String(Math.abs(v)), left - 5, vy(v) + 4, "right");
      }
      text("Distance and speed now, in m/s", left, a - 8);
      text("← towards", left, a + half + 28);
      text("away →", right, a + half + 28, "right");
      text("Speed in the last half minute", left, b - 8);
      text("towards ↑  away ↓", right, b - 8, "right");
      text("30 s ago", left, b + half + 14);
      text("now", right, b + half + 14, "right");
    }
    g.globalAlpha = 1;
    this._renderEchoTip();
  }

  // Who the tracker makes of the points, as on the map.
  _drawTrack(g, t, x, y, ink, numbered) {
    g.globalAlpha = 1;
    g.strokeStyle = t.confirmed ? TARGET_COLORS[t.tid % TARGET_COLORS.length] : ink;
    g.lineWidth = 2;
    g.setLineDash(t.confirmed ? [] : [4, 3]);
    g.beginPath();
    g.arc(x, y, 15, 0, 7);
    g.stroke();
    g.setLineDash([]);
    g.lineWidth = 1;
    if (!numbered) return; // the sources have numbers of their own
    g.fillStyle = ink;
    g.textAlign = "left";
    g.fillText(String(t.tid), x + 18, y + 4);
  }

  // The cells with the most echoes, without the neighbours of one already in.
  _sourceList() {
    const m = this._shown, out = [];
    const all = [...m.sources].map(([key, q]) => ({ q, share: q.n / m.echoFrames, i: Number(key.split(",")[0]), j: Number(key.split(",")[1]) }));
    for (const c of all.sort((a, b) => b.share - a.share)) {
      if (c.share < SOURCE_STEPS[1] || out.length === 6) break;
      if (!out.some((o) => Math.abs(o.i - c.i) < 2 && Math.abs(o.j - c.j) < 2)) out.push(c);
    }
    return out;
  }

  _renderEchoSide() {
    const els = this._els, m = this._shown, kind = this._echo;
    els.echoSay.textContent = {
      screen: "Every echo the radar picks up, seen from above with the sensor at the top, as on the map. Bigger dots are stronger echoes. The rings show where the radar says a person is.",
      speed: "How fast each echo moves towards the sensor or away from it. Somebody walking makes a cloud, because arms and legs are faster or slower than the body. A fan makes a band that doesn't end. Walking across the room, at the same distance, hardly shows.",
      side: "The same echoes from the side, with the sensor on the left. Height is what this radar measures worst, so expect a cloud and not an outline.",
      src: "Where echoes keep coming from, since this page was opened. With nobody in the room, what shows here are things: furniture, a fan, a curtain, a screen. If a ring, which is a person to the radar, sits on one of them, mark its place as interference in the map card.",
    }[kind];
    els.canvas.setAttribute("aria-label", RADAR_ECHOES.find(([k]) => k === kind)[1]);
    if (kind === "src") {
      const list = this._sourceList(), ramp = HEAT_RAMP[this._dark() ? "dark" : "light"];
      els.srcKey.replaceChildren(h("span", { class: "heat-scale-title", text: "Echoes" }), h("span", { class: "heat-scale-end", text: "Rarely" }),
        h("span", { class: "heat-ramp" }, ...ramp.map((c) => h("span", { style: { background: c } }))), h("span", { class: "heat-scale-end", text: "Always" }));
      els.echoList.replaceChildren(h("h3", { text: `Strongest sources in ${fmtDuration(Math.round((m.echoFrames * RADAR_FRAME_MS) / 1000))}` }), list.length ? h("ol", { class: "rv-sources" }, ...list.map(({ q, share, i, j }) => {
        const often = q.moving / q.n;
        return h("li", {}, h("b", { text: sidePlace((i + 0.5) * COVER_M, (j + 0.5) * COVER_M) }),
          h("span", { text: `In ${Math.round(share * 100)}% of the frames. ${often > 0.6 ? "It moves most of the time" : often > 0.2 ? "It moves now and then" : "It doesn't move"}. Strength ${Math.round(10 ** (q.sum / q.n)).toLocaleString()}.` }));
      })) : h("p", { class: "rv-none", text: "No place has steady echoes." }));
      return;
    }
    const e = m.echoes[m.echoes.length - 1], ago = Math.round(((this._held ? this._held.at : Date.now()) - (e?.at ?? 0)) / 1000);
    if (!e || ago > 2) { // every frame brings a line with its points, also when there are none
      els.echoList.replaceChildren(h("p", { class: "rv-none", text: e ? `No points for ${ago} s.` : "No points for more than half a minute." }));
      return;
    }
    const last = e.points, n = (f) => last.filter(f).length, still = (p) => Math.abs(p.v) < RADAR_STILL;
    const top = []; // one for each place, not four of the same person
    for (const p of [...last].sort((a, b) => b.snr - a.snr)) if (top.length < 4 && !top.some((q) => Math.hypot(q.x - p.x, q.y - p.y) < 0.6)) top.push(p);
    els.echoList.replaceChildren(h("h3", { text: "In the newest frame" }),
      h("dl", {}, ...[["Towards the sensor", n((p) => !still(p) && p.v < 0)], ["Away from it", n((p) => !still(p) && p.v > 0)], ["Not moving", n(still)]].flatMap(([a, b]) => [h("dt", { text: a }), h("dd", { text: String(b) })])),
      h("h3", { text: "Strongest" }), top.length ? h("ul", { class: "rv-sources" }, ...top.map((p) =>
        h("li", {}, h("b", { text: sidePlace(p.x, p.y) }), h("span", { text: `${echoSpeed(p.v)[0].toUpperCase()}${echoSpeed(p.v).slice(1)}. Strength ${Math.round(p.snr).toLocaleString()}.` })))) : h("p", { class: "rv-none", text: "No echoes." }));
  }

  _bindEcho() {
    const c = this._els.canvas;
    const aim = (ev) => {
      const b = c.getBoundingClientRect();
      this._echoAt = [ev.clientX - b.left, ev.clientY - b.top];
      this._renderEchoTip();
    };
    c.addEventListener("pointermove", aim);
    c.addEventListener("pointerdown", aim);
    c.addEventListener("pointerleave", () => { this._echoAt = null; this._renderEchoTip(); });
  }

  _renderEchoTip() {
    const tip = this._els.echoTip, at = this._echoAt;
    let best = null, near = 14;
    if (at) for (const q of this._plot || []) {
      const d = Math.hypot(q.x - at[0], q.y - at[1]);
      if (d <= near) [best, near] = [q, d];
    }
    tip.hidden = !best;
    if (!best) return;
    const { p, q, cell } = best;
    tip.replaceChildren(...(p ? [h("b", { text: `${p.r.toFixed(2)} m away` }), `${sidePlace(p.x, p.y)}, ${Math.abs(p.z).toFixed(1)} m ${p.z < 0 ? "below" : "above"} the sensor`, h("br"), `${echoSpeed(p.v)}, strength ${Math.round(p.snr).toLocaleString()}`]
      : [h("b", { text: sidePlace((cell[0] + 0.5) * COVER_M, (cell[1] + 0.5) * COVER_M) }), `Echoes in ${Math.round((q.n / this._shown.echoFrames) * 100)}% of the frames`]));
    const w = this._els.canvas.clientWidth;
    tip.style.top = `${best.y + 12}px`;
    tip.style.left = "0px";
    tip.style.left = `${Math.max(0, Math.min(w - tip.offsetWidth, best.x - tip.offsetWidth / 2))}px`;
  }

  // ---------- the log ----------

  _toggleKind(k) {
    this._kinds[this._kinds.has(k) ? "delete" : "add"](k);
    this._applyTab();
    this._renderLog(true);
  }

  _matches(l) {
    return (l.kind === "note" || this._kinds.has(l.kind)) && (!this._find || l.text.toLowerCase().includes(this._find));
  }

  // Adds what came since the last time; everything again when the choice of
  // lines has changed.
  _renderLog(again) {
    const box = this._els?.log;
    if (!box || this._tab !== "log") return;
    const lines = this._shown.lines;
    if (again || this._logShown === null) {
      box.replaceChildren();
      this._logShown = -1;
    }
    const fresh = [];
    for (let i = lines.length - 1; i >= 0 && lines[i].id > this._logShown && fresh.length < RADAR_ROWS; i--) if (this._matches(lines[i])) fresh.unshift(lines[i]);
    if (lines.length) this._logShown = lines[lines.length - 1].id;
    if (fresh.length) {
      box.querySelector(".rv-none")?.remove();
      box.append(...fresh.map((l) => h("div", { class: `rv-row k-${l.kind}` },
        h("time", { text: clock(l.at, true) }), h("span", { class: "rv-frame", text: l.frame === null ? "" : String(l.frame) }), h("span", { class: "rv-text", text: l.text }))));
      // While reading further up, rows stay where they are.
      if (this._follow) while (box.children.length > RADAR_ROWS) box.firstChild.remove();
      else while (box.children.length > RADAR_ROWS * 4) box.firstChild.remove();
    } else if (!box.children.length) {
      box.append(h("p", { class: "rv-none", text: lines.length ? "None of the lines so far match." : "Nothing yet." }));
    }
    if (this._follow) box.scrollTop = box.scrollHeight;
    this._els.jump.hidden = this._follow;
  }

  _onLogScroll() {
    const box = this._els.log;
    this._follow = box.scrollHeight - box.scrollTop - box.clientHeight < 30;
    this._els.jump.hidden = this._follow;
  }

  _logToEnd() {
    this._follow = true;
    this._renderLog(true);
  }

  _logText(lines) {
    return lines.map((l) => `${clock(l.at, true)}\t${l.frame ?? ""}\t${l.text}`).join("\n") + "\n";
  }

  async _copyLog() {
    const lines = this._shown.lines.filter((l) => this._matches(l));
    const text = this._logText(lines);
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      // The Clipboard API needs HTTPS, which Home Assistant often isn't on.
      const area = h("textarea", { style: { position: "fixed", opacity: "0" } });
      area.value = text;
      document.body.append(area);
      area.select();
      const ok = document.execCommand("copy");
      area.remove();
      if (!ok) return this._toast("Couldn't copy. Use the download button.");
    }
    this._toast(`Copied ${lines.length.toLocaleString()} ${lines.length === 1 ? "line" : "lines"}`);
  }

  _saveLog() {
    const url = URL.createObjectURL(new Blob([this._logText(this._model.lines)], { type: "text/plain" }));
    const d = new Date();
    h("a", { href: url, download: `fp2-radar-${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}-${clock(d).replace(/:/g, "")}.txt` }).click();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  _clearLog() {
    this._model.lines = [];
    this._model.events = [];
    if (this._held) this._held = this._model.hold();
    this._renderLog(true);
  }
}

const RADAR_DOCS = "https://github.com/JameZUK/esphome_fp2_ng/blob/main/docs/dashboard.md#radar-viewer";
const RADAR_STYLES = `
  ha-card { --rv-moving: #2a78d6; --rv-still: #c4641a; --rv-toward: #2a78d6; --rv-away: #e34948; }
  :host([dark]) ha-card { --rv-moving: #4a8cf0; --rv-still: #d07a2e; --rv-toward: #4a8cf0; --rv-away: #e5605f; }
  .rv-state { display: flex; align-items: center; gap: 6px; font-size: 0.85rem; color: var(--fp2-text2); }
  .rv-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--fp2-text2); flex: none; }
  .rv-state.live .rv-dot { background: var(--success-color, #43a047); }
  .rv-state.warn .rv-dot { background: var(--warning-color, #ffa000); }
  .rv-top { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; padding: 0 4px 10px; }
  .rv-top .chips { padding: 0; }
  .rv-tabs .seg { display: inline-flex; align-items: center; gap: 6px; --mdc-icon-size: 18px; }
  .banner .btn, .banner a { margin-left: 8px; } .banner a { color: var(--primary-color); }
  .rv-map { display: grid; gap: 16px; grid-template-columns: minmax(0, 1fr); }
  @container (min-width: 760px) { .rv-map { grid-template-columns: minmax(0, 1.15fr) minmax(0, 1fr); } }
  .rv-side { display: flex; flex-direction: column; gap: 16px; padding: 0 4px 6px; min-width: 0; }
  .rv-side h3 { margin: 0 0 6px; font-size: 0.9rem; font-weight: 500; color: var(--primary-text-color); }
  .rv-none { margin: 0; font-size: 0.85rem; color: var(--fp2-text2); }
  .rv-track { position: absolute; display: grid; place-items: center; width: var(--fp2-dot); height: var(--fp2-dot); transform: translate(-50%,-50%); border-radius: 50%;
    pointer-events: auto; box-sizing: border-box; font-size: calc(var(--fp2-dot) * 0.5); font-weight: 700; transition: left .15s linear, top .15s linear; }
  .rv-track:focus-visible { outline: 2px solid var(--primary-color); outline-offset: 2px; }
  .rv-track.confirmed { background: var(--tc); color: #111; box-shadow: 0 2px 6px rgba(0,0,0,.35); z-index: 2; }
  .rv-track.trial { border: 2px dashed var(--primary-text-color); color: var(--primary-text-color); background: color-mix(in srgb, var(--card-background-color, #fff) 75%, transparent); z-index: 1; }
  .rv-track.confirmed.held { background: color-mix(in srgb, var(--tc) 35%, var(--card-background-color, #fff)); color: var(--primary-text-color); border: 2px solid var(--tc); }
  .rv-track.ended { color: var(--error-color, #db4437); --mdc-icon-size: calc(var(--fp2-dot) * 0.8); }
  @media (prefers-reduced-motion: reduce) { .rv-track { transition: none; } }
  .rv-tracks { overflow-x: auto; }
  .rv-tracks table { width: 100%; border-collapse: collapse; font-size: 0.82rem; font-variant-numeric: tabular-nums; }
  .rv-tracks th { text-align: left; font-weight: 400; color: var(--fp2-text2); padding: 0 8px 4px 0; }
  .rv-tracks td { padding: 4px 8px 4px 0; border-top: 1px solid var(--divider-color); white-space: nowrap; }
  .rv-tracks td:nth-child(2) { white-space: normal; }
  @container (max-width: 480px) { .rv-tracks :is(th, td):nth-child(4) { display: none; } .rv-row .rv-text { white-space: normal; } }
  .rv-tracks small { color: var(--fp2-text2); }
  .rv-key { display: inline-block; width: 10px; height: 10px; border-radius: 50%; background: var(--tc); margin-right: 6px; }
  .rv-key.trial { background: none; border: 1.5px dashed var(--primary-text-color); box-sizing: border-box; }
  .rv-key-row { display: flex; gap: 16px; font-size: 0.82rem; color: var(--primary-text-color); padding-bottom: 4px; font-variant-numeric: tabular-nums; }
  .rv-key-row i { display: inline-block; width: 14px; height: 2px; border-radius: 1px; vertical-align: middle; margin-right: 6px; }
  .rv-key-row i.moving { background: var(--rv-moving); } .rv-key-row i.still { background: var(--rv-still); }
  .rv-plot { position: relative; height: 110px; padding-left: 26px; }
  .rv-plot svg { display: block; width: 100%; height: 100%; overflow: visible; }
  .rv-plot path { fill: none; stroke-width: 2; stroke-linejoin: round; vector-effect: non-scaling-stroke; }
  .rv-plot path.moving { stroke: var(--rv-moving); } .rv-plot path.still { stroke: var(--rv-still); }
  .rv-plot line { vector-effect: non-scaling-stroke; stroke: var(--fp2-line); } .rv-plot .base { stroke: var(--divider-color); }
  .rv-plot .cross { stroke: var(--fp2-text2); }
  .rv-max { position: absolute; left: 0; top: -6px; width: 20px; text-align: right; font-size: 0.72rem; color: var(--fp2-text2); }
  .rv-axis { display: flex; justify-content: space-between; padding: 2px 0 0 26px; font-size: 0.72rem; color: var(--fp2-text2); }
  .rv-charttip { position: absolute; bottom: 100%; transform: translateX(-50%); pointer-events: none; white-space: nowrap; font-size: 0.78rem; padding: 5px 8px; border-radius: 8px;
    background: var(--card-background-color, #222); color: var(--primary-text-color); border: 1px solid var(--divider-color); box-shadow: 0 4px 12px rgba(0,0,0,.25); }
  .rv-charttip b { display: block; }
  .rv-events ul { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 6px; font-size: 0.85rem; color: var(--primary-text-color); }
  .rv-events li { display: grid; grid-template-columns: auto 1fr; gap: 10px; }
  .rv-events time { color: var(--fp2-text2); font-variant-numeric: tabular-nums; }
  .rv-events small { display: block; color: var(--fp2-text2); font-size: 0.78rem; line-height: 1.35; margin-top: 1px; }
  @container (max-width: 560px) { .rv-tabs .seg ha-icon { display: none; } .rv-tabs .seg { padding: 6px 9px; } }
  .rv-side h3 .icon-btn { margin-left: auto; } .rv-follow h3 { display: flex; align-items: center; }
  .rv-track.picked { outline: 2px solid var(--primary-text-color); outline-offset: 2px; } .rv-track[data-tid], .rv-tracks tbody tr { cursor: pointer; }
  .rv-tracks tr.picked td { background: rgba(var(--rgb-primary-color, 3,169,244), 0.12); }
  .rv-track.found { color: var(--success-color, #43a047); --mdc-icon-size: calc(var(--fp2-dot) * 0.7); } .rv-track.lost { color: var(--error-color, #db4437); --mdc-icon-size: calc(var(--fp2-dot) * 0.7); }
  .rv-follow { border: 1px solid var(--divider-color); border-left: 3px solid var(--tc); border-radius: 10px; padding: 8px 12px 10px; }
  .rv-follow p, .rv-cover p { margin: 0 0 8px; font-size: 0.85rem; line-height: 1.4; color: var(--primary-text-color); }
  .rv-meter { height: 6px; border-radius: 3px; background: var(--fp2-line); overflow: hidden; margin-bottom: 10px; }
  .rv-meter span { display: block; height: 100%; border-radius: 3px; background: var(--primary-color); } .rv-meter.warn span { background: var(--warning-color, #ffa000); }
  .rv-minis { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px 16px; }
  .rv-mini-head { display: flex; justify-content: space-between; gap: 8px; font-size: 0.78rem; color: var(--fp2-text2); margin-bottom: 4px; } .rv-mini-head b { color: var(--primary-text-color); font-variant-numeric: tabular-nums; white-space: nowrap; }
  .rv-plot.mini { height: 40px; padding-left: 0; } .rv-plot.mini path { stroke: var(--rv-moving); }
  .rv-followat { display: block; margin-top: 6px; font-size: 0.75rem; color: var(--fp2-text2); }
  .rv-time, .rv-stepsview { display: flex; flex-direction: column; gap: 12px; padding: 0 4px 6px; }
  .rv-time h3 { margin: 4px 0 6px; font-size: 0.9rem; font-weight: 500; color: var(--primary-text-color); }
  .rv-lanebox { position: relative; --rv-name: 120px; } @container (max-width: 480px) { .rv-lanebox { --rv-name: 84px; } }
  .rv-lane { display: grid; grid-template-columns: var(--rv-name) minmax(0, 1fr); align-items: center; height: 26px; }
  .rv-lanename { font-size: 0.8rem; color: var(--primary-text-color); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; padding-right: 8px; }
  .rv-lanehead { font-size: 0.75rem; color: var(--fp2-text2); padding: 8px 0 2px; }
  .rv-lanebars { position: relative; height: 18px; background: linear-gradient(var(--fp2-line), var(--fp2-line)) 0 50% / 100% 1px no-repeat; }
  .rv-lanebars > span { position: absolute; top: 0; height: 18px; min-width: 2px; box-sizing: border-box; border-radius: 3px; overflow: hidden; }
  .rv-lanebars .ok { background: var(--tc); } .rv-lanebars .quiet { background: color-mix(in srgb, var(--tc) 30%, var(--card-background-color, #fff)); border-block: 1.5px solid var(--tc); border-radius: 0; }
  .rv-lanebars .trial { border: 1.5px dashed var(--fp2-text2); }
  .rv-lanebars .gap { border-radius: 0; background: repeating-linear-gradient(135deg, transparent 0 4px, var(--fp2-line) 4px 6px); }
  .rv-lanebars .over { width: auto; min-width: 0; overflow: visible; transform: translateX(-50%); color: var(--error-color, #db4437); --mdc-icon-size: 18px; display: grid; place-items: center; background: none; }
  .rv-lanebars .on { background: color-mix(in srgb, var(--success-color, #43a047) 55%, var(--card-background-color, #fff)); font-size: 0.72rem; color: var(--primary-text-color); } .rv-lanebars .on > span { padding-left: 6px; line-height: 18px; }
  .rv-lanebars .off { background: none; } .rv-lanebars .unsure { background: repeating-linear-gradient(90deg, var(--fp2-text2) 0 4px, transparent 4px 8px) 0 50% / 100% 2px no-repeat; }
  .rv-laneaxis { padding-left: var(--rv-name); font-size: 0.72rem; color: var(--fp2-text2); font-variant-numeric: tabular-nums; } .rv-laneaxis > div { position: relative; height: 18px; }
  .rv-laneaxis > div span { position: absolute; top: 3px; transform: translateX(-50%); white-space: nowrap; } .rv-laneaxis > div span:last-child:not(:first-child) { transform: translateX(min(-50%, 0px)); }
  .rv-lanecross { position: absolute; top: 0; width: 1px; background: var(--fp2-text2); pointer-events: none; } .rv-lanetip { bottom: auto; transform: none; z-index: 3; white-space: normal; max-width: min(280px, 90%); }
  .rv-lanekey { flex-wrap: wrap; gap: 6px 16px; } .rv-key-row.rv-lanekey i { width: 16px; height: 10px; border-radius: 2px; box-sizing: border-box; }
  .rv-lanekey i.trial { border: 1.5px dashed var(--fp2-text2); } .rv-lanekey i.ok { background: var(--fp2-text2); } .rv-lanekey i.quiet { border-block: 1.5px solid var(--fp2-text2); }
  .rv-lanekey i.gap { background: repeating-linear-gradient(135deg, transparent 0 3px, var(--fp2-text2) 3px 4px); }
  .rv-say { margin: 0; padding: 10px 14px; border-radius: 10px; background: rgba(var(--rgb-primary-color, 3,169,244), 0.12); color: var(--primary-text-color); font-size: 0.92rem; line-height: 1.45; }
  .rv-steps { list-style: none; counter-reset: s; margin: 0; padding: 0; display: flex; flex-direction: column; }
  .rv-steps li { counter-increment: s; position: relative; display: grid; grid-template-columns: minmax(0, 1fr); gap: 2px 20px; padding: 0 0 18px 44px; }
  .rv-steps li::before { content: counter(s); position: absolute; left: 0; top: 0; width: 26px; height: 26px; border-radius: 50%; display: grid; place-items: center; font-size: 0.8rem; font-weight: 600; background: var(--card-background-color, #fff); border: 1.5px solid var(--primary-color); color: var(--primary-text-color); z-index: 1; }
  .rv-steps li:not(:last-child)::after { content: ""; position: absolute; left: 13px; top: 28px; bottom: 0; width: 1.5px; background: var(--divider-color); }
  @container (min-width: 640px) { .rv-steps li { grid-template-columns: minmax(0, 1fr) 240px; } .rv-stephead, .rv-stepbody { grid-column: 1; } .rv-steps .rv-plot { grid-column: 2; grid-row: 1 / span 2; align-self: start; } }
  .rv-stephead { display: flex; align-items: baseline; gap: 10px; min-height: 26px; font-size: 0.92rem; color: var(--primary-text-color); } .rv-stephead b { font-size: 1.15rem; font-variant-numeric: tabular-nums; }
  .rv-stephead small { color: var(--fp2-text2); font-size: 0.75rem; }
  .rv-stepbody p { margin: 0; font-size: 0.82rem; line-height: 1.4; color: var(--fp2-text2); } .rv-stepmore { font-size: 0.82rem; color: var(--primary-text-color); font-variant-numeric: tabular-nums; }
  .rv-coverkey { padding: 6px 4px 0; } .rv-coverkey .heat-scale { flex-wrap: wrap; } .rv-cell { font-size: 0.82rem; color: var(--fp2-text2); padding-top: 4px; min-height: 1.3em; }
  .rv-slash { width: 12px; height: 12px; margin-left: 10px; background: linear-gradient(to top left, transparent 44%, var(--primary-text-color) 44% 56%, transparent 56%); border: 1px solid var(--divider-color); }
  .cover-cells rect { stroke: none; fill-opacity: 0.9; } .cover-cells rect.none { fill: var(--fp2-line); } .cover-cells path { stroke: var(--primary-text-color); stroke-width: 0.035; stroke-opacity: 0.8; }
  .rv-map.cover .zone-fill { fill-opacity: 0; } .rv-map.cover .zone-label { opacity: 0.85; }
  .rv-cover dl { display: grid; grid-template-columns: auto auto; justify-content: start; gap: 4px 20px; margin: 0 0 10px; font-size: 0.85rem; } .rv-cover dt { color: var(--fp2-text2); } .rv-cover dd { margin: 0; color: var(--primary-text-color); font-variant-numeric: tabular-nums; }
  .rv-side > .btn { align-self: flex-start; display: inline-flex; align-items: center; gap: 6px; --mdc-icon-size: 18px; }
  .rv-tools { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; padding: 0 4px 8px; }
  .rv-tools .actions { margin-left: auto; }
  .rv-echo { padding: 0 4px 6px; } .rv-echo .rv-tools { padding: 0 0 10px; gap: 8px 16px; } .rv-echo .rv-say a { color: var(--primary-color); }
  .rv-glow { display: flex; align-items: center; gap: 8px; font-size: 0.82rem; color: var(--fp2-text2); } .rv-glow[hidden] { display: none; }
  .rv-canvasbox { position: relative; } .rv-canvas { display: block; width: 100%; touch-action: pan-y; }
  .rv-echotip { bottom: auto; transform: none; z-index: 3; white-space: normal; max-width: min(260px, 90%); }
  .rv-echokey { flex-wrap: wrap; gap: 4px 16px; padding-top: 8px; } .rv-echokey[hidden], .rv-echo .heat-scale[hidden], .rv-side > .btn[hidden] { display: none; }
  .rv-key-row.rv-echokey i { width: 10px; height: 10px; border-radius: 50%; } .rv-echokey .toward { background: var(--rv-toward); } .rv-echokey .away { background: var(--rv-away); } .rv-echokey .none { background: var(--fp2-text2); }
  .rv-echoside { gap: 12px; } .rv-echoside p { margin: 0; font-size: 0.85rem; line-height: 1.45; color: var(--primary-text-color); } .rv-echoside .rv-none { color: var(--fp2-text2); }
  .rv-echoside dl { display: grid; grid-template-columns: auto auto; justify-content: start; gap: 4px 20px; margin: 0 0 12px; font-size: 0.85rem; } .rv-echoside dt { color: var(--fp2-text2); } .rv-echoside dd { margin: 0; color: var(--primary-text-color); font-variant-numeric: tabular-nums; }
  .rv-sources { margin: 0; padding: 0 0 0 1.5em; display: flex; flex-direction: column; gap: 8px; font-size: 0.85rem; color: var(--primary-text-color); } ul.rv-sources { list-style: none; padding: 0; }
  .rv-sources b { display: block; font-weight: 500; } .rv-sources span { color: var(--fp2-text2); font-size: 0.8rem; }
  .rv-find { flex: 1 1 110px; min-width: 90px; max-width: 240px; height: 34px; box-sizing: border-box; padding: 0 10px; font: inherit; font-size: 0.85rem; border-radius: 8px;
    border: 1px solid var(--divider-color); background: transparent; color: var(--primary-text-color); }
  .rv-logbox { position: relative; }
  .rv-log { height: min(60vh, 520px); overflow: auto; overscroll-behavior: contain; border: 1px solid var(--divider-color); border-radius: 10px; padding: 6px 0;
    font: 12px/1.5 ui-monospace, "Roboto Mono", Menlo, Consolas, monospace; color: var(--primary-text-color); }
  .rv-log:focus-visible { outline: 2px solid var(--primary-color); }
  .rv-log .rv-none { padding: 6px 12px; font-family: inherit; }
  .rv-row { display: grid; grid-template-columns: 12ch 6ch minmax(0, 1fr); gap: 8px; padding: 0 12px; }
  .rv-row time, .rv-row .rv-frame { color: var(--fp2-text2); }
  .rv-row .rv-frame { text-align: right; }
  .rv-row .rv-text { white-space: pre-wrap; overflow-wrap: anywhere; }
  .rv-row.k-event { background: rgba(var(--rgb-primary-color, 3,169,244), 0.12); }
  .rv-row.k-event .rv-text { font-weight: 600; }
  .rv-row.k-note { font-style: italic; color: var(--fp2-text2); }
  .rv-row.k-detail .rv-text { color: var(--fp2-text2); }
  .rv-jump { position: absolute; right: 16px; bottom: 12px; display: inline-flex; align-items: center; gap: 4px; --mdc-icon-size: 16px; }
  .rv-jump[hidden] { display: none; }
  @container (max-width: 480px) { .rv-row { grid-template-columns: 8ch minmax(0, 1fr); } .rv-row .rv-frame { display: none; } .rv-row time { overflow: hidden; white-space: nowrap; } }
`;

const MAP_AREA_FIELD = {
  name: "display_mode",
  selector: {
    select: {
      mode: "dropdown",
      options: [
        { value: "full", label: "Whole radar area" },
        { value: "zoomed", label: "Room only (crop excluded cells)" },
      ],
    },
  },
};

class AqaraFP2CardEditor extends HTMLElement {
  setConfig(config) {
    this._config = { ...config };
    this._render();
  }

  set hass(hass) {
    this._hass = hass;
    if (this._form) this._form.hass = hass;
    else this._render();
  }

  _render() {
    if (!this._hass || !this._config) return;
    if (!this._form) {
      this._form = document.createElement("ha-form");
      this._form.computeLabel = (s) =>
        ({
          device: "FP2 device",
          title: "Title (default: the device name)",
          auto_tracking: "Live tracking while the card is visible",
          show_trails: "Movement trails",
          show_zone_list: "Zone list",
          show_grid: "Grid lines",
          show_zone_labels: "Zone labels",
          display_mode: "Map area",
          view: "First view",
        })[s.name] || s.name;
      this._form.addEventListener("value-changed", (ev) => {
        const config = { ...this._config, ...ev.detail.value };
        if (config.device) delete config.entity_prefix;
        for (const k of Object.keys(config)) if (config[k] === "" || config[k] === undefined) delete config[k];
        this._config = config;
        this.dispatchEvent(new CustomEvent("config-changed", { detail: { config }, bubbles: true, composed: true }));
      });
      this.append(this._form);
    }
    this._form.hass = this._hass;
    this._form.schema = this._schema();
    this._form.data = { ...this._defaults(), ...this._config };
  }

  _defaults() {
    return { show_trails: true, show_zone_list: true, show_zone_labels: true, show_grid: true, display_mode: "full" };
  }

  _schema() {
    return [
      { name: "device", selector: { device: { filter: { integration: "esphome" } } } },
      { name: "title", selector: { text: {} } },
      {
        type: "grid",
        name: "",
        schema: [
          { name: "auto_tracking", selector: { boolean: {} } },
          { name: "show_trails", selector: { boolean: {} } },
          { name: "show_zone_list", selector: { boolean: {} } },
          { name: "show_zone_labels", selector: { boolean: {} } },
          { name: "show_grid", selector: { boolean: {} } },
        ],
      },
      MAP_AREA_FIELD,
    ];
  }
}

class AqaraFP2RadarCardEditor extends AqaraFP2CardEditor {
  _defaults() {
    return { view: "map", display_mode: "full" };
  }

  _schema() {
    return [
      { name: "device", selector: { device: { filter: { integration: "esphome" } } } },
      { name: "title", selector: { text: {} } },
      { name: "view", selector: { select: { mode: "dropdown", options: RADAR_TABS.map(([value, , label]) => ({ value, label })) } } },
      MAP_AREA_FIELD,
    ];
  }
}

// Lets a second copy of the card tell which version is already loaded.
AqaraFP2Card.version = CARD_VERSION;

const loadedCard = customElements.get("aqara-fp2-card");
if (loadedCard) {
  // Another copy (an older separate download, or the integration's bundled
  // copy) registered first. The browser keeps that one.
  if (loadedCard.version !== CARD_VERSION) {
    console.warn(
      `AQARA-FP2-CARD: card ${loadedCard.version || "2.0 or older"} is already loaded from another copy, so this ${CARD_VERSION} copy is not used. ` +
        "Remove the separate card download (Marketplace, category Dashboard) or its dashboard resource, then reload: " +
        "https://github.com/JameZUK/esphome_fp2_ng/blob/main/docs/home-assistant.md#install"
    );
  }
} else {
  customElements.define("aqara-fp2-card", AqaraFP2Card);
  customElements.define("aqara-fp2-card-editor", AqaraFP2CardEditor);
  customElements.define("aqara-fp2-radar-card", AqaraFP2RadarCard);
  customElements.define("aqara-fp2-radar-card-editor", AqaraFP2RadarCardEditor);
  window.customCards = window.customCards || [];
  window.customCards.push({
    type: "aqara-fp2-card",
    name: "Aqara FP2",
    description: "Live radar map of an Aqara FP2 (esphome_fp2_ng) with zones, people and a map editor",
    preview: false,
    documentationURL: "https://github.com/JameZUK/esphome_fp2_ng/blob/main/docs/dashboard.md",
  });
  window.customCards.push({
    type: "aqara-fp2-radar-card",
    name: "Aqara FP2 radar viewer",
    description: "What the FP2's radar is doing: its tracks, points and debug text, as a map and as a log",
    preview: false,
    documentationURL: RADAR_DOCS,
  });
  console.info(`%c AQARA-FP2-CARD %c ${CARD_VERSION} `, "background:#4f8ef7;color:#fff;border-radius:3px 0 0 3px", "background:#444;color:#fff;border-radius:0 3px 3px 0");
}
