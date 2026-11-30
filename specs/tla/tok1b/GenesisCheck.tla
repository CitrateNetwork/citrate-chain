---------------------------- MODULE GenesisCheck ----------------------------
(***************************************************************************)
(* TOK1B SPEC-S2 T2-6. Init-only check of the generated TOK1B genesis (GEN-S1 *)
(* N1-4, gate g2-genesis). Source: white paper v0.4 Parts G.2, G.3, G.7, H.2 *)
(* and Internal annex 1; planset 02_ARCHITECTURE section 6, 03_TLA_SPECS,   *)
(* 04_FEATURES_BDD F7.                                                     *)
(*                                                                         *)
(* The genesis is a constant: this module has one state, the block-0 state *)
(* the builder emits, and TLC evaluates every invariant on it. Values come  *)
(* from a model module that EXTENDS this one and defines the constants:     *)
(*   GenesisCheckSmall.tla  hand-written values (this WP, T2-6)             *)
(*   generated module       emitted from salt-economics.toml and the        *)
(*                          carry-over snapshot (ECON-S0 E0-3, GEN-S1 N1-1) *)
(* Amounts are whole SALT (TLC integers are 32-bit; 1e9 SALT fits). The     *)
(* 18-decimal grain total (1e27) is the Rust and Solidity parity test's job. *)
(* Bucket identifiers are the neutral names approved for code.             *)
(* Not covered here: the EIP-155 admission half of INV-S4 (a node admission *)
(* test, 03); the real carry-over snapshot (beta, empty at the rehearsal)   *)
(* and the generated module (E0-3, N1-1) are not wired yet.                 *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    MaxSupply,          \* 1,000,000,000 SALT
    BucketIds,          \* neutral bucket identifiers
    Bucket,             \* [BucketIds -> Nat]: genesis amount per bucket
    Holder,             \* [BucketIds -> holder kind]: who holds the bucket at block 0
    EmissionId, GrantPoolId, TreasuryId, TeamId,
    PriorAddrs,         \* every address that signed on any earlier 40204 genesis
    PriorNonce,         \* [PriorAddrs -> Nat]: highest nonce seen (snapshot of every earlier chain)
    NonceFloor,         \* [PriorAddrs -> Nat]: starting nonce at the new genesis
    NonceMargin,        \* margin above the snapshot for signed-but-unmined txs (1,000)
    RequireChainId,     \* admission rejects transactions without an EIP-155 chain id
    GenesisHash, PriorGenesisHashes,
    DomainVersion, PriorDomainVersions,   \* forwarder and EIP-712 domain version
    Create2Salt, PriorSalts,              \* system-contract CREATE2 salt
    GrantedAtGenesis,   \* granted stake outstanding at block 0
    TeamVestedAtGenesis,\* team tokens vested at block 0 (cliff: 0)
    EmissionStarted,    \* the halving clock (T0) has started at block 0
    GenesisChainKinds,  \* kinds of identity-related value in block-0 contract storage
    Accounts,           \* every funded account in the block-0 alloc
    Alloc,              \* [Accounts -> Nat]: balance in whole SALT
    AccountBucket,      \* [Accounts -> BucketIds \cup {None}]: the bucket an account holds
    AccountKind,        \* [Accounts -> holder kind]: what the account is (contract kind or "eoa")
    None

RECURSIVE SumB(_)
SumB(S) == IF S = {} THEN 0 ELSE LET x == CHOOSE y \in S : TRUE IN Bucket[x] + SumB(S \ {x})

RECURSIVE SumA(_)
SumA(S) == IF S = {} THEN 0 ELSE LET x == CHOOSE y \in S : TRUE IN Alloc[x] + SumA(S \ {x})

AllowedIdentityKinds == {"commitment", "root", "nullifier", "token", "revocation"}

VARIABLE g   \* the genesis, a constant tuple; the only state

Init == g = <<"genesis">>
Next == UNCHANGED g
Spec == Init /\ [][Next]_g

TypeOK ==
    /\ MaxSupply \in Nat
    /\ Bucket \in [BucketIds -> Nat]
    /\ {EmissionId, GrantPoolId, TreasuryId, TeamId} \subseteq BucketIds
    /\ PriorNonce \in [PriorAddrs -> Nat] /\ NonceFloor \in [PriorAddrs -> Nat]
    /\ RequireChainId \in BOOLEAN /\ EmissionStarted \in BOOLEAN
    /\ Alloc \in [Accounts -> Nat] /\ AccountBucket \in [Accounts -> BucketIds \cup {None}]

\* INV-S2: genesis buckets (the emission pool among them) sum to MAX_SUPPLY.
INV_S2 == SumB(BucketIds) = MaxSupply

\* INV-S1 at block 0: the alloc creates nothing outside the buckets. Every funded
\* account holds a bucket, each bucket's accounts sum to its amount, and the whole
\* alloc sums to MAX_SUPPLY, so no earlier testnet balance is carried (H.2).
INV_S1 ==
    /\ SumA(Accounts) = MaxSupply
    /\ \A a \in Accounts : Alloc[a] > 0 => AccountBucket[a] # None
    /\ \A b \in BucketIds : SumA({a \in Accounts : AccountBucket[a] = b}) = Bucket[b]

\* INV-S4: every earlier signer starts above its highest prior nonce plus the margin;
\* transactions without an EIP-155 chain id are rejected. Companion (H.2): a genesis
\* hash, signing-domain version and CREATE2 salt unused by any earlier genesis.
INV_S4 ==
    /\ NonceMargin >= 1
    /\ \A a \in PriorAddrs : NonceFloor[a] >= PriorNonce[a] + NonceMargin
    /\ RequireChainId
INV_S4_Domains ==
    /\ GenesisHash \notin PriorGenesisHashes
    /\ DomainVersion \notin PriorDomainVersions
    /\ Create2Salt \notin PriorSalts

\* INV-T2: the treasury bucket sits in a timelocked contract, never an EOA; every
\* funded account is of its bucket's holder kind, so no EOA holds bucket SALT.
INV_T2 ==
    /\ Holder[TreasuryId] = "timelock"
    /\ \A b \in BucketIds : Holder[b] # "eoa" \/ Bucket[b] = 0
    /\ \A a \in Accounts : Alloc[a] > 0 /\ AccountBucket[a] # None =>
          AccountKind[a] = Holder[AccountBucket[a]]
    /\ \A a \in Accounts : Alloc[a] > 0 => AccountKind[a] # "eoa"

\* INV-G1: the grant pool is held by the pool contract; no granted stake at block 0.
INV_G1 == Holder[GrantPoolId] = "grant_pool" /\ GrantedAtGenesis = 0

\* INV-V1 at block 0: team tokens sit in the vesting contract, nothing vested.
INV_V1 == Holder[TeamId] = "vesting" /\ TeamVestedAtGenesis = 0

\* INV-E2: no halving-epoch emission before T0; the emission pool is protocol-held.
INV_E2 == ~EmissionStarted /\ Holder[EmissionId] = "protocol"

\* INV-I1 at block 0: identity contracts hold only commitments, roots, nullifiers, tokens.
INV_I1 == GenesisChainKinds \subseteq AllowedIdentityKinds

=============================================================================
