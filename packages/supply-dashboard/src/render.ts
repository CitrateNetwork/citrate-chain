// Framework-free renderer: the dashboard as one escaped HTML fragment plus its CSS. A host page
// (the explorer's /supply route) inserts it server-side; every printed text goes through `esc`.
// Copy rules: neutral bucket identifiers and amounts only.
import type { Source } from "./economics.ts";
import type { SupplyView } from "./view.ts";

const esc = (v: unknown): string =>
  String(v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c] as string);

const MS_PER_SECOND = 1000; // unit, not an amount
const date = (secs: string | null): string => (secs === null ? "" : new Date(Number(secs) * MS_PER_SECOND).toISOString().slice(0, 10));

export function describeSource(s: Source): string {
  switch (s.kind) {
    case "constant":
      return s.ref;
    case "eth_getBalance":
      return `eth_getBalance ${s.address} @ ${s.block}`;
    case "eth_call":
      return `eth_call ${s.address} ${s.method} @ ${s.block}`;
    case "eth_getBlockByNumber":
      return `${s.ref} (eth_getBlockByNumber ${s.block})`;
    case "indexer":
      return `${s.ref} (indexer, through ${s.throughBlock})`;
    case "derived":
      return `${s.ref}`;
  }
}

const BANNER: Record<string, string> = {
  fixture: "Fixture data, not chain state. Addresses come from a test book; no figure below describes a live chain.",
  rehearsal: "Rehearsal genesis (N1-6) data, not the beta chain.",
};

export const SUPPLY_DASHBOARD_CSS = `
.tsd{font:14px/1.45 system-ui,sans-serif;color:var(--tsd-fg,#1b1b1b);background:var(--tsd-bg,transparent);max-width:1100px;margin:0 auto;padding:0 16px}
.tsd h2{font-size:18px;margin:24px 0 8px}
.tsd h3{font-size:15px;margin:18px 0 6px}
.tsd .tsd-banner{border:1px solid #b45309;background:#fef3c7;color:#78350f;padding:8px 12px;border-radius:6px;margin:12px 0}
.tsd .tsd-meta{color:var(--tsd-muted,#555);font-size:12px}
.tsd .tsd-tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:12px 0}
.tsd .tsd-tile{border:1px solid var(--tsd-line,#ddd);border-radius:8px;padding:10px 12px}
.tsd .tsd-tile b{display:block;font-size:20px;font-variant-numeric:tabular-nums;word-break:break-all}
.tsd .tsd-scroll{overflow-x:auto}
.tsd table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}
.tsd th,.tsd td{border-bottom:1px solid var(--tsd-line,#ddd);padding:4px 8px;text-align:right;white-space:nowrap}
.tsd th:first-child,.tsd td:first-child{text-align:left}
.tsd td.tsd-src{text-align:left;color:var(--tsd-muted,#555);font-size:12px;white-space:normal}
@media (prefers-color-scheme:dark){.tsd{--tsd-fg:#e8e8e8;--tsd-muted:#a0a0a0;--tsd-line:#333}.tsd .tsd-banner{background:#3b2a07;color:#fde68a}}
`;

function table(head: string[], rows: string[][]): string {
  const th = head.map((h) => `<th>${esc(h)}</th>`).join("");
  const tr = rows.map((r) => `<tr>${r.join("")}</tr>`).join("");
  return `<div class="tsd-scroll"><table><thead><tr>${th}</tr></thead><tbody>${tr}</tbody></table></div>`;
}
const td = (v: unknown) => `<td>${esc(v)}</td>`;
const src = (s: Source) => `<td class="tsd-src">${esc(describeSource(s))}</td>`;

const MEMO_LABEL: Record<string, string> = {
  maxSupply: "Max supply (block 0)",
  "NODE_GRANT_POOL.totalGranted": "Granted node stake (inside NODE_GRANT_POOL, non-circulating)",
  "NODE_GRANT_POOL.totalSelfStake": "Member self-stake held by the NodeGrantPool contract (circulating)",
  burnerBalance: "Burned via the Burner contract",
  baseFeeBurned: "Base fees burned",
};

/** The dashboard as an HTML fragment (wrap with SUPPLY_DASHBOARD_CSS). */
export function renderSupplyDashboard(v: SupplyView): string {
  const banner = BANNER[v.book.status];
  const parts: string[] = [];
  parts.push(`<section class="tsd" data-format="${esc(v.format)}">`);
  if (banner !== undefined) parts.push(`<div class="tsd-banner" role="note">${esc(banner)}</div>`);
  parts.push(`<h2>SALT supply</h2>`);
  parts.push(
    `<p class="tsd-meta">Chain ${esc(v.chainId)}, block ${esc(v.blockNumber)} (${esc(date(v.blockTimestamp))} UTC), address book: ${esc(v.book.status)}${
      v.book.genesisHash === null ? "" : `, genesis ${esc(v.book.genesisHash)}`
    }. ${esc(v.book.note)}</p>`,
  );
  const tile = (label: string, f: { salt: string; source: Source }) =>
    `<div class="tsd-tile">${esc(label)}<b>${esc(f.salt)} SALT</b><span class="tsd-meta">${esc(describeSource(f.source))}</span></div>`;
  parts.push(`<div class="tsd-tiles">${tile("Circulating supply", v.circulating)}${tile("Total supply", v.totalSupply)}${tile("Burned", v.burned)}</div>`);

  parts.push(`<h3>Genesis buckets (non-circulating)</h3>`);
  parts.push(
    table(
      ["Bucket", "At genesis (SALT)", "Now (SALT)", "Source"],
      v.buckets.map((b) => [td(b.id), td(b.genesisSalt), td(b.salt), src(b.source)]),
    ),
  );
  parts.push(`<h3>Readings</h3>`);
  parts.push(table(["Item", "SALT", "Source"], v.memo.map((m) => [td(MEMO_LABEL[m.id] ?? m.id), td(m.salt), src(m.source)])));

  parts.push(`<h2>Release calendar</h2>`);
  parts.push(
    `<p class="tsd-meta">Emission clock: ${esc(date(v.clock.clock))} UTC (${esc(describeSource(v.clock.source))}). Beta start: ${esc(
      date(v.clock.betaStart),
    )} UTC. Mainnet T0: ${v.emission.t0 === null ? "not set" : esc(date(v.emission.t0)) + " UTC"}. The participation share of base emission is held in EMISSION_POOL, unpaid, until its duties exist.</p>`,
  );
  parts.push(
    table(
      ["Month", "From (UTC)", "Beta release", "Base emission", "Consensus share paid", "Participation share held", "Released, cumulative"],
      v.emission.rows.map((r) => [
        td(r.month),
        td(date(String(r.from))),
        td(r.betaSalt),
        td(r.baseSalt),
        td(r.consensusPaidSalt),
        td(r.participationHeldSalt),
        td(r.cumulativeReleasedSalt),
      ]),
    ),
  );
  parts.push(`<h3>Halvings (emission clock)</h3>`);
  parts.push(
    table(
      ["Halving", "Date (UTC)", "Base emission of the epoch (SALT)"],
      v.emission.halvings.map((h) => [td(h.index), td(h.at === null ? `T0 + ${h.offsetFromT0Months} months` : date(h.at)), td(h.epochSalt)]),
    ),
  );
  parts.push(
    `<h3>TEAM_VESTING (${esc(v.vesting.vestMonths)}-month vest, ${esc(v.vesting.cliffMonths)}-month cliff)</h3><p class="tsd-meta">Start ${esc(
      date(v.vesting.start),
    )} UTC (${esc(describeSource(v.vesting.startSource))}).</p>`,
  );
  parts.push(
    table(
      ["Month", "Date (UTC)", "Vested (SALT)", "Locked (SALT)", "Event"],
      v.vesting.rows.map((r) => [td(r.month), td(date(r.at)), td(r.vestedSalt), td(r.lockedSalt), td(r.event)]),
    ),
  );
  parts.push(
    `<p class="tsd-meta">Constants: ${esc(v.economics.file)} (source sha256 ${esc(v.economics.sourceSha256)}). Calendar sources: ${esc(
      v.emission.sources.map(describeSource).join("; "),
    )}; ${esc(describeSource(v.vesting.source))}.</p>`,
  );
  parts.push(`</section>`);
  return parts.join("\n");
}
