// Tests of suggestZones() in card.js, behind Suggest zones in the map editor,
// on made-up heat maps. They need only Node.js:
//
//   node --test tests/card/test_suggest_zones.mjs

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

// card.js is a browser script without exports, so it is loaded with just enough
// of a browser. Its answers come from another context: compare them as JSON.
const elements = {};
const browser = vm.createContext({
  HTMLElement: class {}, customElements: { get() {}, define: (name, element) => (elements[name] = element) }, window: {}, console: { info() {} }, atob,
});
vm.runInContext(readFileSync(new URL("../../card.js", import.meta.url), "utf8"), browser);
const json = (v) => JSON.parse(JSON.stringify(v));

const COLS = 32; // heat cells of 25 cm, two to a map cell each way
const SITTING = 1, STANDING = 2, LYING = 3;
const SEEDS = Array.from({ length: 25 }, (_, i) => i + 1);

const layer = (map, cells = []) => {
  const g = Array.from({ length: map.rows }, () => Array(map.cols).fill(false));
  for (const [x, y] of cells) g[y][x] = true;
  return g;
};

// A wall mount's map with nothing on it. The layers are lists of [x, y] cells.
function makeMap({ cols = 16, rows = 20, off = 0, names = [], slots = 8, ...layers } = {}) {
  const map = { cols, rows, off, names, slots };
  for (const k of ["zones", "excluded", "interference", "entrances"]) map[k] = layer(map, layers[k]);
  return map;
}

const cellsOf = (zone) => zone.cells.flatMap((r, y) => r.map((v, x) => (v ? [x, y] : null)).filter(Boolean));

// Asks for zones, and checks what holds for every answer.
function suggest(days, map = makeMap()) {
  const before = JSON.stringify([days, map]);
  const res = json(browser.suggestZones(days, map));
  assert.equal(JSON.stringify([days, map]), before, "the input is left alone");
  assert.ok(res.zones.length <= map.slots, "no more than the spare zones");
  assert.equal(!!res.note, !res.zones.length, "a note when there is nothing to suggest, and only then");
  const used = layer(map), names = map.names.map((n) => n.toLowerCase());
  for (const z of res.zones) {
    const cells = cellsOf(z), left = new Set(cells.map(String));
    assert.ok(cells.length >= 4, "big enough for a seated person");
    for (const [x, y] of cells) {
      assert.ok(!["zones", "excluded", "interference", "entrances"].some((k) => map[k][y][x]), "only free cells");
      assert.ok(!used[y][x], "no overlap");
      used[y][x] = true;
    }
    const part = [cells[0]];
    left.delete(String(cells[0]));
    for (const [x, y] of part) for (const n of [[x + 1, y], [x - 1, y], [x, y + 1], [x, y - 1]]) if (left.delete(String(n))) part.push(n);
    assert.equal(left.size, 0, "one connected area");
    assert.ok(!names.includes(z.name.toLowerCase()), "a name of its own");
    names.push(z.name.toLowerCase());
  }
  return res;
}

// ---------- hand-painted heat maps ----------

// The heat cells of a block, and a day on which each got the same time.
const block = (col, row, w = 3, h = 3) => Array.from({ length: w * h }, (_, k) => (row + Math.floor(k / w)) * COLS + col + (k % w));
const day = (cells, posture, secs) => cells.map((c) => [c, posture, secs]);
const times = (n, d) => Array.from({ length: n }, () => d);

test("ten minutes in one spot on three days make a place, sitting counts tenfold", () => {
  const found = (n, posture, secs) => suggest(times(n, day(block(10, 10), posture, secs))).zones.length;
  assert.equal(found(3, STANDING, 600), 1);
  assert.equal(found(3, STANDING, 599), 0);
  assert.equal(found(3, SITTING, 60), 1);
  assert.equal(found(3, SITTING, 59), 0);
  assert.equal(found(3, LYING, 60), 1);
  assert.equal(found(2, STANDING, 36000), 0);
});

test("the zone covers the place with a margin of 25 cm", () => {
  // Heat cells 10-12 by 10-12 with one more all around: 9-13, map cells 4-6.
  const { zones } = suggest(times(3, day(block(10, 10), STANDING, 600)));
  assert.deepEqual(cellsOf(zones[0]), [4, 5, 6].flatMap((y) => [4, 5, 6].map((x) => [x, y])));
  // The 14-column grids start one cell in on a wall, none and two in a corner.
  for (const off of [0, 1, 2]) {
    const corner = suggest(times(3, day(block(10, 10), STANDING, 600)), makeMap({ cols: 14, rows: 14, off })).zones;
    assert.equal(Math.min(...cellsOf(corner[0]).map(([x]) => x)), 4 - off);
  }
});

const label = ({ name, type, sensitivity, reason }) => [name, type, sensitivity, reason];
// As many days as heat cells: somebody stands in each for ten minutes on one
// of them, and for some seconds on the others.
const standing = (cells, secs) => cells.map((_, d) => cells.map((c, i) => [c, STANDING, i === d ? 600 : secs]));

test("people who stay 15 minutes have a seat there, whatever the radar calls them", () => {
  const one = (...entries) => label(suggest(times(4, entries.flat())).zones[0]);
  const cells = block(10, 10); // 9 heat cells
  assert.deepEqual(one(day(cells, STANDING, 600)), ["Seat", "", 3, "6 h on 4 days"]);
  assert.deepEqual(one(day(cells, 0, 600)), ["Seat", "", 3, "6 h on 4 days"]);
  assert.deepEqual(one(day(cells, STANDING, 580), day(cells, SITTING, 20)), ["Seat", "", 3, "6 h on 4 days"]); // 3% of it
  assert.deepEqual(one(day(cells, STANDING, 480), day(cells, SITTING, 120)), ["Seat", "", 3, "6 h on 4 days, partly sitting"]);
  assert.deepEqual(one(day(cells, LYING, 600)), ["Bed", "bed", 3, "6 h on 4 days, mostly lying"]);
  // Under 15 minutes a day, it takes sitting for at least half of the time.
  const line = block(10, 10, 1, 4);
  assert.deepEqual(suggest(standing(line, 100)).zones.map(label), [["Seat", "", 3, "1 h on 4 days"]]);
  assert.deepEqual(suggest(standing(line, 99)).zones.map(label), [["Place", "", 2, "1 h on 4 days"]]);
  assert.deepEqual(one(day(line, STANDING, 160), day(line, SITTING, 60)), ["Place", "", 2, "59 min on 4 days, partly sitting"]);
  assert.deepEqual(one(day(line, STANDING, 100), day(line, SITTING, 100)), ["Seat", "", 3, "53 min on 4 days, mostly sitting"]);
  assert.deepEqual(one(day(cells, SITTING, 60)), ["Seat", "", 3, "36 min on 4 days, mostly sitting"]);
});

test("only the days that count make a stay long", () => {
  // Twelve minutes on three days, and somebody passing on all the others.
  const cells = block(10, 10, 1, 3), passing = day(cells, STANDING, 60);
  assert.deepEqual(suggest([...times(27, passing), ...standing(cells, 60)]).zones.map(label), [["Place", "", 2, "36 min on 3 days"]]);
});

test("names in use are not used again", () => {
  const days = times(3, [...day(block(4, 10), SITTING, 600), ...day(block(20, 10), SITTING, 900)]);
  assert.deepEqual(suggest(days).zones.map((z) => z.name), ["Seat", "Seat 2"]);
  assert.deepEqual(suggest(days, makeMap({ names: ["seat ", "Desk", "", "Seat 3"] })).zones.map((z) => z.name), ["Seat 2", "Seat 4"]);
});

test("too few spare zones: the most used places come first, the rest is counted", () => {
  const days = times(5, [...day(block(4, 10), STANDING, 700), ...day(block(14, 10), STANDING, 900), ...day(block(24, 10), STANDING, 800)]);
  const { zones, more } = suggest(days, makeMap({ slots: 2 }));
  assert.deepEqual(zones.map((z) => Math.min(...cellsOf(z).map(([x]) => x))), [6, 11]);
  assert.equal(more, 1);
});

test("nothing goes on zones, excluded cells, interference or entrances", () => {
  const days = times(3, day(block(10, 10), STANDING, 600)); // map cells 4-6 by 4-6
  const rows = (...ys) => ys.flatMap((y) => [4, 5, 6].map((x) => [x, y]));
  for (const k of ["zones", "interference", "entrances"]) {
    // One row taken: the zone takes the other two. All but one: nothing.
    assert.deepEqual(cellsOf(suggest(days, makeMap({ [k]: rows(4) })).zones[0]), rows(5, 6));
    assert.match(suggest(days, makeMap({ [k]: rows(5, 6) })).note, /^Every place where people stay already has a zone/);
  }
  // Time from before a cell was excluded doesn't count at all.
  assert.match(suggest(days, makeMap({ excluded: rows(4, 5, 6) })).note, /^The heat map has only 3|^Nothing to suggest/);
});

test("what hardly moves is named, not suggested", () => {
  // Ten hours a day in four heat cells, and some of the time next to them.
  const spot = (secs) => suggest(times(5, [...day(block(10, 10, 2, 2), STANDING, 9000), ...day([12 * COLS + 10], STANDING, secs)]));
  assert.deepEqual([spot(0).zones.length, spot(0).still, spot(0).note], [0, [10 * COLS + 10], "Nothing to suggest."]);
  assert.equal(spot(1000).zones.length, 0); // 2.7% of it
  assert.equal(spot(1300).zones.length, 1); // 3.5%
  // Once it has a zone or is marked as interference, there is nothing to say.
  for (const k of ["zones", "interference"]) assert.deepEqual(suggest(times(5, day(block(10, 10, 2, 2), STANDING, 9000)), makeMap({ [k]: [4, 5, 6].flatMap((y) => [4, 5, 6].map((x) => [x, y])) })).still, []);
});

test("too little data: it says what is missing", () => {
  const d = day(block(10, 10), SITTING, 3000), none = [];
  assert.match(suggest(times(30, none)).note, /^The heat map has no data yet\. Suggestions need 3 different days/);
  assert.match(suggest([...times(29, none), d]).note, /^The heat map has only 1 day of data yet\./);
  assert.match(suggest([...times(28, none), d, d]).note, /^The heat map has only 2 days of data yet\./);
  assert.equal(suggest([...times(27, none), d, d, d]).span, 3);
  // Three days, each spent somewhere else.
  assert.match(suggest([...times(20, none), ...[2, 12, 22].map((c) => day(block(c, 10), SITTING, 3000)), ...times(7, none)]).note, /^Nothing to suggest: in the last 10 days,.* Walking through doesn't count\.$/);
});

// ---------- made-up rooms ----------

// A month in a made-up room, the way the radar puts it on the heat map. The
// same seed gives the same month. Positions are in cm, x to both sides of the
// sensor and y away from it.
class Month {
  constructor(seed) {
    this.seed = seed * 7919;
    this.heat = Array.from({ length: 30 }, () => new Map());
    this.seconds = new Map(); // of each cause, per heat cell
  }

  random() {
    this.seed = (this.seed + 0x6d2b79f5) | 0;
    let t = Math.imul(this.seed ^ (this.seed >>> 15), this.seed | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  between(lo, hi) {
    return lo + (hi - lo) * this.random();
  }

  normal(sd) {
    let sum = -6;
    for (let i = 0; i < 12; i++) sum += this.random();
    return sd * sum;
  }

  // A place somewhere near here.
  place(name, x, y) {
    return { name, x: x + this.between(-40, 40), y: y + this.between(-40, 40) };
  }

  add(d, cause, x, y, posture, secs) {
    const col = Math.floor((400 - x) / 25), row = Math.floor(y / 25);
    if (d >= 30 || col < 0 || col >= COLS || row < 0 || row >= 28) return;
    const cell = row * COLS + col, key = cell * 4 + posture;
    this.heat[d].set(key, (this.heat[d].get(key) || 0) + secs);
    if (!this.seconds.has(cause)) this.seconds.set(cause, new Map());
    const c = this.seconds.get(cause);
    c.set(cell, (c.get(cell) || 0) + secs);
  }

  // Somebody stays: never in exactly the same spot as the last time, and the
  // radar's position wanders around it.
  stay(d, place, hours, { sitting = 0.6, lying = 0, spread = 14, wander = 12 } = {}) {
    const x = place.x + this.normal(spread), y = place.y + this.normal(spread);
    for (let t = 0; t < hours * 3600; t += 40) {
      const r = this.random(), posture = r < lying ? LYING : r < lying + sitting ? SITTING : STANDING;
      this.add(d, place.name, x + this.normal(wander), y + this.normal(wander), posture, 40);
    }
  }

  // Somebody walks from door to door at about 1 m/s. The radar loses them
  // around the second one and keeps the track there for about 10 s.
  cross(d, from, to, posture = STANDING) {
    const n = Math.round(Math.hypot(to[0] - from[0], to[1] - from[1]) / 25), end = 1 - this.between(-0.02, 0.15);
    const at = (f) => [from[0] + (to[0] - from[0]) * f + this.normal(12), from[1] + (to[1] - from[1]) * f + this.normal(12)];
    for (let i = 0; i / n < end; i++) this.add(d, "walking", ...at(i / n), posture, 0.25);
    this.add(d, "doors", ...at(end), posture, this.between(7.6, 12.1));
  }

  // Per day [[heat cell, posture, seconds]], as the card gets it.
  days() {
    return this.heat.map((m) => [...m].map(([k, s]) => [k >> 2, k & 3, Math.round(s)]));
  }

  total(cause) {
    return [...this.seconds.get(cause).values()].reduce((a, b) => a + b, 0);
  }

  // The share of a cause's time that a zone holds.
  held(zone, cause) {
    let sum = 0;
    for (const [cell, s] of this.seconds.get(cause)) if (zone.cells[Math.floor(cell / COLS / 2)][Math.floor((cell % COLS) / 2)]) sum += s;
    return sum / this.total(cause);
  }
}

const DOORS = [[-330, 300], [330, 380]];

// A desk all day from Monday to Friday, a sofa for an hour on Saturdays, and
// people passing through.
function study(seed, how) {
  const m = new Month(seed), desk = m.place("desk", -130, 220), sofa = m.place("sofa", 90, 300);
  for (let d = 0; d < 30; d++) {
    if (d % 7 < 5) m.stay(d, desk, m.between(6, 8), how);
    if (d % 7 === 5) m.stay(d, sofa, 1, how);
    for (let i = 0; i < 20; i++) m.cross(d, ...(i % 2 ? DOORS : [...DOORS].reverse()));
  }
  return m;
}

test("a desk used all day doesn't hide a sofa used an hour a week", () => {
  // Also when people sit or the radar measures less or more exactly, and when
  // the radar says for only 3% of the time that they sit.
  for (const how of [{}, { spread: 11, wander: 9 }, { spread: 20, wander: 18 }, { sitting: 0.03 }]) for (const seed of SEEDS) {
    const m = study(seed, how), { zones } = suggest(m.days()), here = `seed ${seed}, ${JSON.stringify(how)}`;
    assert.equal(zones.length, 2, here);
    assert.ok(m.held(zones[0], "desk") > 0.8 && m.held(zones[1], "sofa") > 0.7, `${here}: the desk, then the sofa`);
    assert.ok(zones.every((z) => cellsOf(z).length <= 25), here);
    assert.ok(zones.every((z) => z.name.startsWith("Seat") && z.sensitivity === 3), here);
  }
});

test("a corridor crossed 170 times a day is not a place, nor are its doors", () => {
  for (const seed of SEEDS) {
    const m = new Month(seed);
    for (let d = 0; d < 30; d++) for (let i = 0; i < 170; i++) m.cross(d, ...(i % 2 ? DOORS : [...DOORS].reverse()));
    assert.ok(m.total("doors") > 2 * study(seed).total("sofa"), "although the doors collect more hours than a sofa");
    assert.match(suggest(m.days()).note, /Walking through doesn't count/, `seed ${seed}`);
  }
});

test("a busy way where people stop can show up, as a place; a desk used 3 hours on 7 days is a seat", () => {
  for (const seed of SEEDS) {
    const m = new Month(seed), desk = m.place("desk", 0, 150), way = m.place("way", 180, 340);
    for (let d = 0; d < 30; d++) {
      for (let i = 0; i < 60; i++) m.cross(d, ...(i % 2 ? DOORS : [...DOORS].reverse()));
      // People stop on it for a minute or two, and the radar calls one in six
      // of them sitting. At the desk, it says so for 3% of the time.
      for (let i = 0; i < 6; i++) m.stay(d, way, m.between(1, 2) / 60, { sitting: m.random() < 1 / 6 ? 1 : 0, spread: 20, wander: 8 });
      if (d % 4 === 1) m.stay(d, desk, 0.45, { sitting: 0.03 });
    }
    const { zones } = suggest(m.days()), found = (name) => zones.find((z) => m.held(z, name) > 0.5);
    assert.equal(zones.length, 2, `seed ${seed}`);
    assert.deepEqual(label(found("way")).slice(0, 3), ["Place", "", 2], `seed ${seed}`);
    assert.deepEqual(label(found("desk")).slice(0, 3), ["Seat", "", 3], `seed ${seed}`);
  }
});

test("guests on one evening leave no zones", () => {
  for (const seed of SEEDS) {
    const m = study(seed), guests = [[-250, 420], [-60, 440], [200, 480]].map(([x, y], i) => m.place(`guest ${i}`, x, y));
    for (const g of guests) m.stay(19, g, 4);
    const { zones } = suggest(m.days());
    assert.equal(zones.length, 2, `seed ${seed}`);
    for (const g of guests) for (const z of zones) assert.ok(m.held(z, g.name) < 0.5, `seed ${seed}`);
  }
});

test("a fan that is taken for a person every day is not a place", () => {
  for (const seed of SEEDS) {
    const m = study(seed), fan = m.place("fan", 0, 480);
    // The radar calls a ghost sitting after some minutes, like a person.
    for (let d = 0; d < 30; d++) m.stay(d, fan, m.between(3, 8), { sitting: 0.9, spread: 3, wander: 3 });
    const { zones, still } = suggest(m.days());
    assert.equal(zones.length, 2, `seed ${seed}`);
    assert.ok(zones.every((z) => m.held(z, "fan") < 0.1), `seed ${seed}`);
    assert.equal(still.length, 1, `seed ${seed}: the spot is named`);
    assert.ok(m.seconds.get("fan").has(still[0]), `seed ${seed}`);
  }
});

test("a bed for two is one zone, and a counter where people stand for long is called a seat", () => {
  // Not two zones: the edge of a bed used every night is no place of its own.
  for (const seed of SEEDS) {
    const m = new Month(seed), left = m.place("left", 60, 200), right = { name: "right", x: left.x + 75, y: left.y }, counter = m.place("counter", -180, 330);
    for (let d = 0; d < 30; d++) {
      for (const p of [left, right]) m.stay(d, p, 7.5, { lying: 0.9, sitting: 0.05, spread: 18 });
      for (let i = 0; i < 3; i++) m.stay(d, counter, 0.4, { sitting: 0, spread: 25 });
    }
    const { zones } = suggest(m.days());
    assert.deepEqual(zones.map((z) => [z.name, z.type, z.sensitivity]), [["Bed", "bed", 3], ["Seat", "", 3]], `seed ${seed}`);
    assert.ok(m.held(zones[0], "left") > 0.8 && m.held(zones[0], "right") > 0.8 && m.held(zones[1], "counter") > 0.8, `seed ${seed}`);
  }
});

test("a place that has a zone is left alone, and asking again adds nothing", () => {
  for (const seed of SEEDS) {
    const days = study(seed).days(), first = suggest(days).zones;
    const again = suggest(days, makeMap({ zones: cellsOf(first[0]) })).zones;
    assert.deepEqual(again.map(cellsOf), [cellsOf(first[1])], `seed ${seed}: only the sofa is left`);
    assert.match(suggest(days, makeMap({ zones: first.flatMap(cellsOf) })).note, /^Every place where people stay already has a zone/, `seed ${seed}`);
  }
});

// ---------- a sensor that was moved ----------

const HOUR = 3600e3, DAY = 24 * HOUR;
const HEAT = "sensor.fp2_office_occupancy_heatmap", MOUNT = "sensor.fp2_office_mounting_position", CONFIRM = "button.fp2_office_confirm_position";
const THEN = block(4, 6), NOW = block(20, 14); // where the same seat was on the map before the move, and where it is now

// A summary as the sensor publishes it.
const summary = (entries) => btoa(String.fromCharCode(1, 0, 0, 60, ...entries.flatMap(([cell, posture, secs]) => {
  const w = (cell << 14) | (posture << 12) | secs;
  return [(w >> 16) & 255, (w >> 8) & 255, w & 255];
})));

// The card in a Home Assistant with 30 days of history, in which somebody sat
// down for a minute an hour and the sensor was moved at some time. What tells it so:
// since, the integration's answer; mount, the recorder's rows of the mounting
// position; confirmed, the last press of Confirm Position.
function movedCard({ moved, archive = true, since, mount = [], confirmed = "unknown" }) {
  const seat = (t) => day(t < moved ? THEN : NOW, SITTING, 60);
  const hours = (msg, from, to) => { const list = []; for (let t = Math.floor(Date.parse(msg[from]) / HOUR) * HOUR; t <= Date.parse(msg[to]); t += HOUR) list.push(t); return list; };
  return Object.assign(Object.create(elements["aqara-fp2-card"].prototype), {
    _config: { device: "fp2" }, _mapConfig: null, _zoneEntities: new Map(), _actionLookups: new Map(), _heat: { source: null },
    _hass: {
      config: { time_zone: "Europe/London" }, services: {}, devices: { fp2: { name: "FP2 Office" } },
      entities: Object.fromEntries([HEAT, MOUNT, CONFIRM].map((id) => [id, { entity_id: id, device_id: "fp2" }])),
      states: { [HEAT]: { state: "" }, [MOUNT]: { state: "wall" }, [CONFIRM]: { state: confirmed } },
      callWS: async (msg) => {
        if (msg.type === "aqara_fp2/heatmap" && archive) return { cells: hours(msg, "start", "end").flatMap(seat) };
        if (msg.type === "aqara_fp2/mount_since" && since !== undefined) return { since };
        if (msg.type !== "history/history_during_period") throw { code: "unknown_command" };
        return { [msg.entity_ids[0]]: msg.entity_ids[0] === MOUNT ? mount : hours(msg, "start_time", "end_time").map((t) => ({ s: summary(seat(t)), lu: t / 1000 + 60 })) };
      },
    },
  });
}

test("a restart or a lost connection is no change of the mount, nor is the first state known", () => {
  const last = (...states) => browser.lastChange(states.map((s, i) => ({ s, lu: i + 1 })));
  assert.equal(browser.lastChange(undefined), 0);
  assert.equal(last("left_upper_corner"), 0);
  assert.equal(last("unavailable", "wall", "unavailable", "unknown", "wall", "wall"), 0);
  assert.equal(last("wall", "unavailable", "left_upper_corner", "unavailable", "left_upper_corner"), 3000);
  assert.equal(last("wall", "left_upper_corner", "wall", "right_upper_corner"), 4000);
  const long = ["wall", "left_upper_corner"].map((state, i) => ({ state, last_updated: `2026-12-0${i + 1}T10:00:00+00:00` }));
  assert.equal(browser.lastChange(long), Date.parse("2026-12-02T10:00:00Z"));
});

test("nothing is suggested where things were before the sensor was moved", async () => {
  const hour = Math.floor(Date.now() / HOUR) * HOUR, moved = hour - 10 * DAY - 20 * 60e3, next = hour - 10 * DAY;
  const iso = (t) => new Date(t).toISOString(), row = (s, t) => ({ s, lu: t / 1000 });
  const mount = [row("wall", hour - 25 * DAY), row("unavailable", hour - 20 * DAY), row("wall", hour - 20 * DAY + 60e3), row("left_upper_corner", moved),
    row("unavailable", hour - 2 * DAY), row("left_upper_corner", hour - 2 * DAY + 60e3)];
  for (const [how, known] of Object.entries({
    "the integration noticed a new mount or mirror": { since: iso(next) },
    "an integration from before it did": { mount },
    "without the integration": { archive: false, mount },
    "Confirm Position was pressed": { since: null, confirmed: iso(moved) },
    "Confirm Position, without the integration": { archive: false, confirmed: iso(moved) },
    "the last of two changes": { since: iso(hour - 15 * DAY), mount, confirmed: iso(hour - 12 * DAY) },
  })) {
    const { days, since } = json(await movedCard({ moved, ...known })._heatByDay(HEAT)), { zones, span } = suggest(days);
    assert.equal(since, next, how);
    assert.equal(days.flat().length, NOW.length * 241, `${how}: all of the time since, and no more`);
    assert.deepEqual(zones.map((z) => [z.name, cellsOf(z)[0]]), [["Seat", [9, 6]]], how);
    assert.ok(span === 10 || span === 11, `${how}: it says how many days it used`);
  }
});

test("every day counts when the sensor was not moved, or nothing says so", async () => {
  const now = Date.now(), moved = now - 10 * DAY, row = (s, t) => ({ s, lu: t / 1000 });
  for (const [how, known] of Object.entries({
    "no change known": { since: null },
    "without the integration": { archive: false },
    "only restarts": { archive: false, mount: [row("wall", now - 9 * DAY), row("unavailable", now - 5 * DAY), row("wall", now - 5 * DAY)] },
    "only the newest state known": { archive: false, mount: [row("left_upper_corner", now - 5 * DAY)] },
    "changed before those 30 days": { since: new Date(now - 40 * DAY).toISOString(), confirmed: new Date(now - 50 * DAY).toISOString() },
    "a sensor that is offline": { since: null, confirmed: "unavailable" },
  })) {
    const { days, since } = json(await movedCard({ moved, ...known })._heatByDay(HEAT)), { zones, span } = suggest(days);
    assert.deepEqual([since, span, zones.length], [0, 30, 2], how);
  }
});

test("a mount that changed just now leaves no day to go by", async () => {
  const card = movedCard({ moved: 0, since: new Date(Date.now() + HOUR).toISOString() }), { days, since } = json(await card._heatByDay(HEAT));
  assert.ok(since > Date.now());
  assert.match(suggest(days).note, /^The heat map has no data yet\./);
});

// ---------- the docs ----------

test("docs/dashboard.md says what the code does", () => {
  const docs = readFileSync(new URL("../../docs/dashboard.md", import.meta.url), "utf8").split("\n### Suggest zones\n")[1].split("\n### ")[0].replace(/\s+/g, " ");
  const [stay, days, seat, metres] = vm.runInContext("[STAY_SECS / 60, STAY_DAYS, SEAT_SECS / 60, HEAT_ROWS / 4]", browser);
  for (const says of [`for ${stay} minutes in a day`, `on ${days} different days`, `for ${seat} minutes or more on a day of use`, `the first ${metres} m from the sensor`,
    "A busy walkway can show up", "until you press **Save**", "After the sensor was moved"]) assert.ok(docs.includes(says), says);
  assert.doesNotMatch(docs, /corridor/);
});
