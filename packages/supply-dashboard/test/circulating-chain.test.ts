import { test } from "node:test";
import assert from "node:assert/strict";
import canonical from "../src/canonical.json" with { type: "json" };
import fixtureBook from "./fixture-book.json" with { type: "json" };
import { loadBook } from "../src/book.ts";
import { loadEconomics } from "../src/economics.ts";
import { circulatingSupply } from "../src/circulating.ts";
import { readSupplySnapshot } from "../src/adapter.ts";
import { FixtureChain, MEMBER_A, MEMBER_B, burnViaBurner, grant, release, selfStake } from "./fixture-chain.ts";

const econ = loadEconomics(canonical);
const book = loadBook(fixtureBook, econ);
const GENESIS_TS = econ.secondsPerYear; // any positive start; derived, not a literal
const H = book.holders;

async function snap(chain: FixtureChain) {
  return readSupplySnapshot(chain.transport(), book, econ, { allowFixture: true, baseFeeBurned: chain.baseFeeBurned() });
}

test("chain: fixture block 0 holds exactly 1e27 grains and nothing circulates", async () => {
  const chain = new FixtureChain(econ, book, GENESIS_TS);
  assert.equal(chain.totalBalances(0n), econ.maxSupplyGrains);
  assert.equal(chain.totalBalances(0n).toString(), "1" + "0".repeat(27));
  const r = circulatingSupply(await snap(chain), econ);
  assert.equal(r.circulating.grains, 0n);
  assert.equal(r.totalSupply.grains, econ.maxSupplyGrains);
});

test("chain: circulating supply excludes granted stake (INV-G1) and counts member self-stake", async () => {
  const chain = new FixtureChain(econ, book, GENESIS_TS);
  const paid = econ.beta.perMonthGrains;
  const own = econ.grantGrains; // member bonds one grant's worth of its own SALT
  chain.mine(econ.secondsPerMonth, [release(H.EMISSION_POOL, MEMBER_A, paid)]);
  const before = circulatingSupply(await snap(chain), econ).circulating.grains;
  assert.equal(before, paid);

  // Grants bind pool SALT to nodes: the pool balance is unchanged and nothing enters circulation.
  chain.mine(1n, [grant(econ, 3n)]);
  const afterGrant = circulatingSupply(await snap(chain), econ);
  assert.equal(afterGrant.circulating.grains, paid);
  const ngp = afterGrant.nonCirculating.find((f) => f.id === "NODE_GRANT_POOL");
  assert.ok(ngp);
  assert.equal(ngp.grains, econ.allocationGrains.NODE_GRANT_POOL);
  const granted = afterGrant.memo.find((f) => f.id === "NODE_GRANT_POOL.totalGranted");
  assert.equal(granted?.grains, econ.grantGrains * 3n);

  // Self-stake sits in the pool contract but belongs to the member: still circulating.
  chain.mine(1n, [selfStake(H.NODE_GRANT_POOL, MEMBER_A, own)]);
  const afterStake = circulatingSupply(await snap(chain), econ);
  assert.equal(afterStake.circulating.grains, paid);
  assert.equal(afterStake.memo.find((f) => f.id === "NODE_GRANT_POOL.totalSelfStake")?.grains, own);
});

test("chain: burned SALT (Burner balance and base fees) leaves total and circulating supply", async () => {
  const chain = new FixtureChain(econ, book, GENESIS_TS);
  const paid = econ.beta.perMonthGrains;
  const viaBurner = econ.grantGrains;
  chain.mine(econ.secondsPerMonth, [release(H.EMISSION_POOL, MEMBER_B, paid)]);
  chain.mine(1n, [burnViaBurner(book.burner, MEMBER_B, viaBurner)]);
  const gas = econ.emission.clockMedianWindow; // small derived numbers for one fee
  chain.mine(1n, [], { baseFeePerGas: econ.grantGrains, gasUsed: BigInt(gas), payer: MEMBER_B });
  const fee = econ.grantGrains * BigInt(gas);

  const s = await snap(chain);
  const r = circulatingSupply(s, econ);
  assert.equal(r.burned.grains, viaBurner + fee);
  assert.equal(r.totalSupply.grains, econ.maxSupplyGrains - viaBurner - fee);
  assert.equal(r.circulating.grains, paid - viaBurner - fee);
  // Conservation: balances plus base fees destroyed equal exactly the max supply.
  assert.equal(chain.totalBalances(chain.head.number) + fee, econ.maxSupplyGrains);
});

test("chain: every figure names its source", async () => {
  const chain = new FixtureChain(econ, book, GENESIS_TS);
  const r = circulatingSupply(await snap(chain), econ);
  for (const f of [r.circulating, r.totalSupply, r.burned, ...r.nonCirculating, ...r.memo]) {
    assert.ok(f.source, f.id);
    if (f.source.kind === "eth_getBalance" || f.source.kind === "eth_call") {
      assert.match(f.source.address, /^0x[0-9a-f]{40}$/, f.id);
      assert.match(f.source.block, /^0x[0-9a-f]+$/, f.id);
    } else if (f.source.kind === "derived") {
      assert.ok(f.source.from.length > 0, f.id);
    } else {
      assert.ok(f.source.ref.length > 0, f.id);
    }
  }
});

test("chain: an inconsistent pool read (bonded above balance) is refused, not shown", async () => {
  const chain = new FixtureChain(econ, book, GENESIS_TS);
  const s = await snap(chain);
  const bad = { ...s, nodeGrantPool: { ...s.nodeGrantPool, totalGranted: { ...s.nodeGrantPool.totalGranted, grains: econ.maxSupplyGrains } } };
  assert.throws(() => circulatingSupply(bad, econ), /NodeGrantPool/);
});

test("chain: a read where non-circulating plus burned exceeds the max supply is refused", async () => {
  const chain = new FixtureChain(econ, book, GENESIS_TS);
  const s = await snap(chain);
  const bad = { ...s, burnerBalance: { ...s.burnerBalance, grains: 1n } };
  assert.throws(() => circulatingSupply(bad, econ), /exceeds/);
});
