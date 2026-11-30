-------------------------- MODULE GenesisCheckSmall --------------------------
(* Hand-written genesis values for GenesisCheck (T2-6) until ECON-S0 E0-3 and   *)
(* GEN-S1 N1-1 emit the generated module. Bucket amounts are the white paper    *)
(* G.2 shares under the neutral identifiers. The prior-signer snapshot here is  *)
(* illustrative (two addresses); the generated module carries the real one.    *)
EXTENDS GenesisCheck

SmallBuckets == {"EMISSION_POOL", "NODE_GRANT_POOL", "TEAM_VESTING", "TREASURY",
                 "RESERVE_A", "RESERVE_B", "RESERVE_C"}
SmallBucket ==
    [b \in SmallBuckets |->
        CASE b = "EMISSION_POOL"   -> 500000000
          [] b = "NODE_GRANT_POOL" -> 30000000
          [] b = "TEAM_VESTING"    -> 50000000
          [] b = "TREASURY"        -> 190000000
          [] b = "RESERVE_A"       -> 170000000
          [] b = "RESERVE_B"       -> 40000000
          [] b = "RESERVE_C"       -> 20000000]
SmallHolder ==
    [b \in SmallBuckets |->
        CASE b = "EMISSION_POOL"   -> "protocol"
          [] b = "NODE_GRANT_POOL" -> "grant_pool"
          [] b = "TEAM_VESTING"    -> "vesting"
          [] b = "TREASURY"        -> "timelock"
          [] OTHER                 -> "reserve_contract"]
SmallPriorAddrs == {"addr1", "addr2"}
SmallPriorNonce == [a \in SmallPriorAddrs |-> IF a = "addr1" THEN 7 ELSE 0]
SmallNonceFloor == [a \in SmallPriorAddrs |-> SmallPriorNonce[a] + 1000]

\* One block-0 account per bucket (the generated module lists the builder's alloc).
SmallAccounts == SmallBuckets
SmallAlloc == [a \in SmallAccounts |-> SmallBucket[a]]
SmallAccountBucket == [a \in SmallAccounts |-> a]

\* Mutations for the negative configs.
\* A testnet EOA balance carried into block 0.
CarryAccounts == SmallBuckets \cup {"testnet_eoa"}
CarryAlloc == [a \in CarryAccounts |-> IF a = "testnet_eoa" THEN 5 ELSE SmallBucket[a]]
CarryAccountBucket == [a \in CarryAccounts |-> IF a = "testnet_eoa" THEN None ELSE a]
\* The treasury held by an EOA.
EoaTreasuryHolder == [SmallHolder EXCEPT !["TREASURY"] = "eoa"]
BadNonceFloor == [a \in SmallPriorAddrs |-> IF a = "addr1" THEN 7 ELSE 1000]
BadBucket == [SmallBucket EXCEPT !["RESERVE_C"] = 20000001]
=============================================================================
