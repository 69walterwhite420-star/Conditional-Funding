#!/usr/bin/env bash
# G4 e2e (docs/build-plan.md): canister verdicts against the real devnet.
#
# One local replica runs both crown-index (reading the real devnet) and the
# game canister (the replica's threshold key). Acts:
#   1. a direct donate gives the donor the reputation they later vote with;
#   2. collection K2 (refund): expires with no «ready» → refund verdict;
#      escrow E3, derivable to it, gets the refund signature; the refund
#      signature does not open settle (a negative against the contract);
#      claim(1) — the money returns, no Settled;
#   3. escrow E4 (outside the game, short deadline): refund() — no Settled;
#   4. collection K1 (settle): three contributions — the donor (E1) and
#      donor2 (E2, E5) — «ready» → vote → settle verdict → on-demand
#      signatures → claim(0) on E1 and E2 → 2 × Settled → the book
#      credits EACH donor their gross; E1's signature does not claim
#      E2 (a negative);
#   5. the partial claim: E5 is never claimed. The book counts executed
#      claims, not signed verdicts — donor2 gets E2's payout and nothing
#      for E5; the escrow stays open with its whole gross, and its verdict
#      is still issued on demand;
#   6. the late escrow E6, born AFTER the verdict was recorded (§13.5):
#      the standing verdict is settle for it too — the money goes to the
#      recipient and the book credits the donor;
#   7. refund() beats an unexecuted settle (§13.6, §13.13): E7 is born with
#      a 45 s DEADLINE, its settle signature is taken and deliberately not
#      executed; after the deadline refund() returns the gross to the donor
#      and the valid signature is then worthless;
#   8. the book deltas are exact for both donors, stable after the refunds,
#      zero anomalies;
#   9. E5's money is not stranded: after the book is settled its DEADLINE
#      has long passed, and refund() gives donor2 the whole gross back.
#
# Every book assertion is a DELTA from the baseline read at startup: the
# local replica is shared and never wiped, so what earlier runs credited
# these wallets is still there.
#
# With the testnet profile (voting_period = 120 s) the full run is ~10 min.
#
# Usage: scripts/e2e-devnet.sh
set -euo pipefail
cd "$(dirname "$0")/.."

SOL_RPC_URL=${SOL_RPC_URL:-https://api.devnet.solana.com}
SOL_DONOR_KEYPAIR=${SOL_DONOR_KEYPAIR:-$HOME/.cache/crown-e2e/donor.json}
# The RECIPIENT's permanent key (the same recipient as the tasks e2e): payouts and
# its ATA rent stay recoverable between runs.
SOL_RECIPIENT_KEYPAIR=${SOL_RECIPIENT_KEYPAIR:-$HOME/.cache/crown-e2e/recipient.json}
# The permanent second donor; funded from the donor as needed.
SOL_DONOR2_KEYPAIR=${SOL_DONOR2_KEYPAIR:-$HOME/.cache/crown-e2e/donor2.json}
CORE=$(cd ../../Crown-Core && pwd)
INDEX=$(cd ../../Crown-Index && pwd)
RELAY=$(cd ../../Crown-Relay && pwd)

VOTING_PERIOD=$(grep "^voting_period" config/testnet.toml | cut -d"=" -f2 | tr -d " ")
FEE_BPS=$(grep "^fee_bps" config/testnet.toml | cut -d"=" -f2 | tr -d " ")
FEE_WALLET=$(grep "^fee_wallet" config/testnet.toml | cut -d'"' -f2)
MARGIN=259200
# Amounts are sized to the devnet wallet; the donate covers the testnet
# quorum of 150000 with a margin.
SOL_DONATE=200000
E1_GROSS=30000
E2_GROSS=20000
E3_GROSS=10000
E4_GROSS=5000
# The contribution nobody ever claims (act 5) and the two escrows born after
# K1's verdict: the late one (act 6) and the one whose DEADLINE beats its own
# settle (act 7).
E5_GROSS=3000
E6_GROSS=7000
E7_GROSS=4000
# Short DEADLINEs, in seconds from birth. E5's must expire well before act 9
# and E7's before act 7; both are far shorter than what the UI would set
# (§13.6), which is exactly the case under test.
E5_DEADLINE=60
E7_DEADLINE=45
K1_DURATION=1800
K2_DURATION=60
GOAL=1000000
NONCE=$(date +%s)

# ---- tooling ------------------------------------------------------------

participant() { cargo run -q -p conditional-funding --example participant -- "$@"; }
driver() { (cd e2e/solana-driver && cargo run -q -- "$@"); }

blob_hex() { # hex -> candid-блоб \xx
    python3 -c "import sys; h=sys.argv[1]; print(''.join(f'\\\\{h[i:i+2]}' for i in range(0,len(h),2)))" "$1"
}
b58_hex() { # base58 -> hex
    python3 - "$1" <<'EOF'
import sys
A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
s = sys.argv[1]; n = 0
for c in s: n = n * 58 + A.index(c)
b = n.to_bytes(32, "big")
print(b.hex())
EOF
}
opt_blob_hex() { # candid json (opt blob) со stdin -> hex или пусто
    python3 -c "
import json, sys
v = json.load(sys.stdin)
while isinstance(v, list) and len(v) == 1 and isinstance(v[0], (list, dict)): v = v[0]
if not v: print(); sys.exit()
if isinstance(v, list) and all(isinstance(b, int) for b in v):
    print(''.join(f'{b:02x}' for b in v))
elif isinstance(v, str):
    print(v.removeprefix('0x'))
else:
    print()
"
}
verdict_field() { # field со stdin (json ответа request_signature) -> hex/имя
    python3 -c "
import json, sys
field = sys.argv[1]
v = json.load(sys.stdin)
while isinstance(v, list) and len(v) == 1: v = v[0]
ok = v.get('Ok') if isinstance(v, dict) else None
if not ok: print(); sys.exit()
value = ok.get(field)
if field == 'outcome':
    print(next(iter(value)) if isinstance(value, dict) and value else '')
elif isinstance(value, list) and value and all(isinstance(b, int) for b in value):
    print(''.join(f'{b:02x}' for b in value))
elif isinstance(value, str):
    print(value.removeprefix('0x'))
else:
    print()
" "$1"
}

game_call() { dfx canister call conditional-funding "$@"; }
resolver_of() { # collection_id_hex
    game_call get_resolver "(\"solana-devnet\", blob \"$(blob_hex "$1")\")" --query --output json | opt_blob_hex
}
reputation() { # donor_blob recipient_blob
    dfx canister call crown-index get_reputation "(\"solana-devnet\", blob \"$1\", blob \"$2\")" \
        --query | tr -d '(_ )' | sed 's/:nat//'
}
request_sig_json() { # collection_id_hex donor_hex gross deadline nonce
    game_call request_signature "(record {
        chain = \"solana-devnet\";
        collection_id = blob \"$(blob_hex "$1")\";
        donor = blob \"$(blob_hex "$2")\";
        gross = $3;
        deadline = $4;
        nonce = $5 })" --output json
}

create_collection() { # recipient_nonce goal duration -> collection_id hex на stdout
    local nonce=$1 goal=$2 duration=$3 cid msg sig
    cid=$(participant collection-id "$GAME_ID" "$RECIPIENT_HEX" "$nonce")
    # The protocol message is UTF-8 text with newlines (auth.rs), so it travels
    # by file: a shell argument would mangle it.
    msg=$(mktemp); trap 'rm -f "$msg"' RETURN
    participant collection-message solana-devnet "$GAME_ID" "$cid" create "$goal" "$duration" > "$msg"
    sig=$(participant sol-sign "$SOL_RECIPIENT_KEYPAIR" "$msg")
    game_call create_collection "(record {
        chain = \"solana-devnet\";
        recipient = blob \"$(blob_hex "$RECIPIENT_HEX")\";
        recipient_nonce = $nonce;
        goal = $goal;
        duration = $duration;
        signature = blob \"$(blob_hex "$sig")\" })" | tee /dev/stderr | grep -q Ok
    echo "$cid"
}
ready() { # collection_id_hex
    local msg sig
    msg=$(mktemp); trap 'rm -f "$msg"' RETURN
    participant collection-message solana-devnet "$GAME_ID" "$1" ready > "$msg"
    sig=$(participant sol-sign "$SOL_RECIPIENT_KEYPAIR" "$msg")
    game_call ready "(record { chain = \"solana-devnet\";
        collection_id = blob \"$(blob_hex "$1")\";
        signature = blob \"$(blob_hex "$sig")\" })" | tee /dev/stderr | grep -q Ok
}
vote_done() { # collection_id_hex voter_keypair voter_hex
    local msg sig
    msg=$(mktemp); trap 'rm -f "$msg"' RETURN
    participant collection-message solana-devnet "$GAME_ID" "$1" vote done > "$msg"
    sig=$(participant sol-sign "$2" "$msg")
    game_call vote "(record { chain = \"solana-devnet\";
        collection_id = blob \"$(blob_hex "$1")\";
        voter = blob \"$(blob_hex "$3")\";
        choice = variant { done };
        signature = blob \"$(blob_hex "$sig")\" })" | tee /dev/stderr | grep -q Ok
}
await_signature() { # collection_id_hex donor_hex gross deadline nonce expected_outcome -> sig hex
    local json outcome sig
    for _ in $(seq 1 30); do
        json=$(request_sig_json "$1" "$2" "$3" "$4" "$5" 2>/dev/null) || { sleep 10; continue; }
        outcome=$(echo "$json" | verdict_field outcome)
        sig=$(echo "$json" | verdict_field signature)
        if [ -n "$sig" ]; then
            [ "$outcome" = "$6" ] || { echo "FAIL: outcome $outcome, expected $6" >&2; exit 1; }
            echo "$json" | verdict_field escrow >&2
            echo "$sig"
            return
        fi
        sleep 10
    done
    echo "FAIL: signature for $1 never appeared" >&2
    exit 1
}

# ---- config -------------------------------------------------------------

core_value() { grep "^$1" "$CORE/config/testnet.toml" | head -1 | cut -d'=' -f2- | tr -d ' "' ; }
SPLITTER=$(core_value splitter)
USDC=$(core_value usdc)

DONOR=$(solana-keygen pubkey "$SOL_DONOR_KEYPAIR")
[ -f "$SOL_RECIPIENT_KEYPAIR" ] || solana-keygen new --no-bip39-passphrase --silent -o "$SOL_RECIPIENT_KEYPAIR"
RECIPIENT=$(solana-keygen pubkey "$SOL_RECIPIENT_KEYPAIR")
[ -f "$SOL_DONOR2_KEYPAIR" ] || solana-keygen new --no-bip39-passphrase --silent -o "$SOL_DONOR2_KEYPAIR"
DONOR2=$(solana-keygen pubkey "$SOL_DONOR2_KEYPAIR")
DONOR_HEX=$(b58_hex "$DONOR")
RECIPIENT_HEX=$(b58_hex "$RECIPIENT")
DONOR2_HEX=$(b58_hex "$DONOR2")

echo "donor=$DONOR recipient=$RECIPIENT donor2=$DONOR2"

echo "== fund donor2 if needed"
SOL_BAL=$(solana balance "$DONOR2" -u "$SOL_RPC_URL" | awk '{print $1}')
# donor2 now births two escrows a run, and the escrow account's rent is never
# refunded (the indexer's seam is never closed) — so the floor is per-run
# consumption, not one transaction's worth.
if python3 -c "import sys; sys.exit(0 if float('$SOL_BAL') < 0.05 else 1)"; then
    solana transfer -u "$SOL_RPC_URL" --keypair "$SOL_DONOR_KEYPAIR" \
        --allow-unfunded-recipient "$DONOR2" 0.1
fi
USDC_BAL=$(driver balance "$SOL_RPC_URL" "$DONOR2")
if [ "$USDC_BAL" -lt "$((E2_GROSS + E5_GROSS))" ]; then
    spl-token transfer -u "$SOL_RPC_URL" --owner "$SOL_DONOR_KEYPAIR" \
        --fee-payer "$SOL_DONOR_KEYPAIR" --fund-recipient --allow-unfunded-recipient \
        "$USDC" 0.03 "$DONOR2"
fi

# ---- replica and canisters ------------------------------------------------

echo "== build crown-index + crown-relay (local profile) and start the replica"
# No cursor seed: Crown-Index does not poll — the book is filled by paid pushes
# through crown-relay (this run pushes each donate/claim signature below).
cat > "$INDEX/config/local.toml" <<EOF
# Generated by conditional-funding/scripts/e2e-devnet.sh; never committed.
ingest_price  = 10_000_000_000
min_gross     = 1
attach_cycles = 10_000_000_000
cycle_floor   = 1_000_000_000
max_attributions = 1

[[chain]]
id        = "solana-devnet"
source    = "Custom:$SOL_RPC_URL"
consensus = "equality"
splitter  = "$SPLITTER"
usdc      = "$USDC"
$(grep '^factories' "$INDEX/config/testnet.toml")
EOF
(cd "$INDEX" && CROWN_PROFILE=local \
    CC_wasm32_unknown_unknown="$INDEX/scripts/wasm-cc.sh" \
    AR_wasm32_unknown_unknown="${AR_WASM32:-$(command -v llvm-ar || ls -d "$HOME"/.cache/solana/*/platform-tools/llvm/bin/llvm-ar 2>/dev/null | sort -V | tail -1 | grep . || echo "$HOME/.cache/zig/zig-ar")}" \
    cargo build --target wasm32-unknown-unknown --release -p crown-index)
(cd "$RELAY" && cargo build --target wasm32-unknown-unknown --release -p crown-relay)

# THE LOCAL REPLICA IS SHARED AND IS NEVER WIPED HERE: threshold keys born by
# earlier runs may still resolve live devnet escrows. Reuse a running replica
# or start one over the existing state, and leave it up.
if ! dfx ping >/dev/null 2>&1; then
    echo "== starting the local replica over the EXISTING state (no --clean)"
    dfx start --background >/dev/null 2>&1
    for _ in $(seq 1 30); do dfx ping >/dev/null 2>&1 && break; sleep 1; done
fi
dfx ping >/dev/null 2>&1 || { echo "FAIL: replica did not come up" >&2; exit 1; }

dfx deploy sol_rpc
if dfx canister id crown-index >/dev/null 2>&1; then
    # A live crown-index may be the old polling one (incompatible stable layout)
    # or already Crown-Index; the book is derived either way, so reinstall fresh.
    dfx canister install crown-index --mode reinstall --yes \
        --wasm "$INDEX/target/wasm32-unknown-unknown/release/crown_index.wasm" \
        --argument "(opt record { sol_rpc = opt principal \"$(dfx canister id sol_rpc)\" })"
else
    dfx deploy crown-index --argument "(opt record {
        sol_rpc = opt principal \"$(dfx canister id sol_rpc)\" })"
fi
dfx ledger fabricate-cycles --canister crown-index --t 100 >/dev/null
dfx deploy conditional-funding --argument "(opt record {
    crown_index = opt principal \"$(dfx canister id crown-index)\" })"
dfx ledger fabricate-cycles --canister conditional-funding --t 100 >/dev/null
GAME_ID=$(dfx canister id conditional-funding)

# The paid pusher: this run submits each settlement signature through it with an
# ordinary call (no cycles), and it forwards to crown-index with cycles.
dfx deploy crown-relay --argument "(opt record {
    index = opt principal \"$(dfx canister id crown-index)\";
    allowlist = opt vec { principal \"$(dfx identity get-principal)\" } })"
dfx ledger fabricate-cycles --canister crown-relay --t 100 >/dev/null
push() { dfx canister call crown-relay submit "(\"$1\")" >/dev/null 2>&1 || true; }

DONOR_BLOB=$(blob_hex "$DONOR_HEX")
RECIPIENT_BLOB=$(blob_hex "$RECIPIENT_HEX")
DONOR2_BLOB=$(blob_hex "$DONOR2_HEX")

# The book survives an upgrade of crown-index and the replica is never wiped,
# so what earlier runs credited these wallets is the baseline of this one.
# Every assertion below is a delta from it.
BASE_REP=$(reputation "$DONOR_BLOB" "$RECIPIENT_BLOB")
BASE_REP2=$(reputation "$DONOR2_BLOB" "$RECIPIENT_BLOB")
echo "book baseline: donor $BASE_REP, donor2 $BASE_REP2"

# ---- acts -----------------------------------------------------------------

echo "== direct donate: the reputation the donor will vote with"
DONATE_TX=$(driver donate "$SOL_RPC_URL" "$SOL_DONOR_KEYPAIR" "$RECIPIENT" "$SOL_DONATE" 2>&1 | sed -n 's/^tx: //p')
echo "donate tx: $DONATE_TX"

DEADLINE_LONG=$(($(date +%s) + K1_DURATION + VOTING_PERIOD + MARGIN + 600))

echo "== act K2 (refund): the collection expires without a release"
K2=$(create_collection "$NONCE" "$GOAL" "$K2_DURATION")
R2=$(resolver_of "$K2")
echo "collection K2=$K2 resolver=$R2"
E3=$(driver create "$SOL_RPC_URL" "$SOL_DONOR_KEYPAIR" "$RECIPIENT" "$E3_GROSS" "$DEADLINE_LONG" "$R2" "$FEE_BPS" "$FEE_WALLET" "$NONCE")
E3_HEX=$(b58_hex "$E3")
echo "escrow E3=$E3"

echo "== act E4, outside the game: refund() moves money, never the book"
E4=$(driver create "$SOL_RPC_URL" "$SOL_DONOR_KEYPAIR" "$RECIPIENT" "$E4_GROSS" $(($(date +%s) + 25)) "$R2" "$FEE_BPS" "$FEE_WALLET" $((NONCE + 1)))
echo "escrow E4=$E4"
sleep 30
driver refund "$SOL_RPC_URL" "$SOL_DONOR_KEYPAIR" "$E4"

echo "== K2 verdict: refund by expiry, the signature on demand"
SIG_E3=$(await_signature "$K2" "$DONOR_HEX" "$E3_GROSS" "$DEADLINE_LONG" "$NONCE" refund)

echo "== negative: the refund signature does not open settle, on the real contract"
if driver claim "$SOL_RPC_URL" "$SOL_DONOR_KEYPAIR" "$E3" 0 "$SIG_E3" "$R2" >/dev/null 2>&1; then
    echo "FAIL: the refund signature opened outcome 0"; exit 1
fi

echo "== claim(1): the money returns, no Settled"
BEFORE=$(driver balance "$SOL_RPC_URL" "$DONOR")
driver claim "$SOL_RPC_URL" "$SOL_DONOR_KEYPAIR" "$E3" 1 "$SIG_E3" "$R2"
[ "$(driver balance "$SOL_RPC_URL" "$DONOR")" = "$((BEFORE + E3_GROSS))" ] || { echo "FAIL: refund claim"; exit 1; }

echo "== the donate ingest must land before the vote"
DONATED=$((BASE_REP + SOL_DONATE))
REP=""
for _ in $(seq 1 90); do
    push "$DONATE_TX"
    REP=$(reputation "$DONOR_BLOB" "$RECIPIENT_BLOB")
    echo "reputation: $REP/$DONATED"
    [ "$REP" = "$DONATED" ] && break
    sleep 10
done
[ "$REP" = "$DONATED" ] || { echo "FAIL: donate not ingested"; exit 1; }

echo "== act K1 (settle): two donors, one verdict"
K1=$(create_collection $((NONCE + 2)) "$GOAL" "$K1_DURATION")
R1=$(resolver_of "$K1")
echo "collection K1=$K1 resolver=$R1"
[ "$R1" != "$R2" ] || { echo "FAIL: resolvers must differ per collection"; exit 1; }
E1=$(driver create "$SOL_RPC_URL" "$SOL_DONOR_KEYPAIR" "$RECIPIENT" "$E1_GROSS" "$DEADLINE_LONG" "$R1" "$FEE_BPS" "$FEE_WALLET" $((NONCE + 3)))
echo "escrow E1=$E1 (donor)"
E2=$(driver create "$SOL_RPC_URL" "$SOL_DONOR2_KEYPAIR" "$RECIPIENT" "$E2_GROSS" "$DEADLINE_LONG" "$R1" "$FEE_BPS" "$FEE_WALLET" $((NONCE + 4)))
echo "escrow E2=$E2 (donor2)"
# donor2's second contribution: nobody will ever claim it (act 5). Its
# DEADLINE is short so act 9 can hand the money back without a three-day wait.
E5_DEADLINE_AT=$(($(date +%s) + E5_DEADLINE))
E5=$(driver create "$SOL_RPC_URL" "$SOL_DONOR2_KEYPAIR" "$RECIPIENT" "$E5_GROSS" "$E5_DEADLINE_AT" "$R1" "$FEE_BPS" "$FEE_WALLET" $((NONCE + 5)))
echo "escrow E5=$E5 (donor2, never claimed)"

ready "$K1"
VOTING_STARTED=$(date +%s)
vote_done "$K1" "$SOL_DONOR_KEYPAIR" "$DONOR_HEX"

echo "== wait out the voting period, then the settle signatures"
ELAPSED=$(($(date +%s) - VOTING_STARTED))
[ "$ELAPSED" -lt "$VOTING_PERIOD" ] && { echo "sleeping $((VOTING_PERIOD - ELAPSED + 60))s"; sleep $((VOTING_PERIOD - ELAPSED + 60)); }
SIG_E1=$(await_signature "$K1" "$DONOR_HEX" "$E1_GROSS" "$DEADLINE_LONG" $((NONCE + 3)) settle)
SIG_E2=$(await_signature "$K1" "$DONOR2_HEX" "$E2_GROSS" "$DEADLINE_LONG" $((NONCE + 4)) settle)

echo "== negative: E1's signature does not claim E2"
if driver claim "$SOL_RPC_URL" "$SOL_DONOR_KEYPAIR" "$E2" 0 "$SIG_E1" "$R1" >/dev/null 2>&1; then
    echo "FAIL: a foreign escrow accepted the signature"; exit 1
fi

echo "== claim(0) on E1 and E2: one verdict moves both, through the splitter"
RECIPIENT_BEFORE=$(driver balance "$SOL_RPC_URL" "$RECIPIENT")
E1_TX=$(driver claim "$SOL_RPC_URL" "$SOL_DONOR_KEYPAIR" "$E1" 0 "$SIG_E1" "$R1" 2>&1 | sed -n 's/^tx: //p')
E2_TX=$(driver claim "$SOL_RPC_URL" "$SOL_DONOR_KEYPAIR" "$E2" 0 "$SIG_E2" "$R1" 2>&1 | sed -n 's/^tx: //p')
echo "claim(E1,0) tx: $E1_TX ; claim(E2,0) tx: $E2_TX"
E1_PAYOUT=$((E1_GROSS - E1_GROSS * FEE_BPS / 10000))
E2_PAYOUT=$((E2_GROSS - E2_GROSS * FEE_BPS / 10000))
EXPECTED=$((RECIPIENT_BEFORE + E1_PAYOUT + E2_PAYOUT))
[ "$(driver balance "$SOL_RPC_URL" "$RECIPIENT")" = "$EXPECTED" ] || { echo "FAIL: recipient payout"; exit 1; }

echo "== act 5: the partial claim — E5 is signed for, never executed"
# The verdict is a signature, not a payment: nobody is obliged to send the
# transaction. E5's contribution must therefore be invisible to the book
# (asserted in act 8) while staying whole and live on-chain.
read -r E5_CLOSED E5_STATE_GROSS <<<"$(driver state "$SOL_RPC_URL" "$E5")"
[ "$E5_CLOSED" = "false" ] || { echo "FAIL: E5 closed without a claim"; exit 1; }
[ "$E5_STATE_GROSS" = "$E5_GROSS" ] || { echo "FAIL: E5 gross $E5_STATE_GROSS"; exit 1; }
[ "$(driver balance "$SOL_RPC_URL" "$E5")" = "$E5_GROSS" ] \
    || { echo "FAIL: E5's money left its ATA"; exit 1; }
# The money is one transaction away from moving: the canister keeps issuing
# the same standing verdict for it.
SIG_E5=$(await_signature "$K1" "$DONOR2_HEX" "$E5_GROSS" "$E5_DEADLINE_AT" $((NONCE + 5)) settle)
[ -n "$SIG_E5" ] || { echo "FAIL: no standing verdict for the unclaimed E5"; exit 1; }

echo "== act 6: an escrow born AFTER the verdict gets the same outcome (§13.5)"
E6=$(driver create "$SOL_RPC_URL" "$SOL_DONOR_KEYPAIR" "$RECIPIENT" "$E6_GROSS" "$DEADLINE_LONG" "$R1" "$FEE_BPS" "$FEE_WALLET" $((NONCE + 6)))
echo "escrow E6=$E6 (born after the verdict)"
SIG_E6=$(await_signature "$K1" "$DONOR_HEX" "$E6_GROSS" "$DEADLINE_LONG" $((NONCE + 6)) settle)
E6_PAYOUT=$((E6_GROSS - E6_GROSS * FEE_BPS / 10000))
RECIPIENT_BEFORE=$(driver balance "$SOL_RPC_URL" "$RECIPIENT")
E6_TX=$(driver claim "$SOL_RPC_URL" "$SOL_DONOR_KEYPAIR" "$E6" 0 "$SIG_E6" "$R1" 2>&1 | sed -n 's/^tx: //p')
echo "claim(E6,0) tx: $E6_TX"
[ "$(driver balance "$SOL_RPC_URL" "$RECIPIENT")" = "$((RECIPIENT_BEFORE + E6_PAYOUT))" ] \
    || { echo "FAIL: the late escrow did not follow the collection's outcome"; exit 1; }

echo "== act 7: refund() beats an unexecuted settle (§13.6, §13.13)"
E7_DEADLINE_AT=$(($(date +%s) + E7_DEADLINE))
E7=$(driver create "$SOL_RPC_URL" "$SOL_DONOR_KEYPAIR" "$RECIPIENT" "$E7_GROSS" "$E7_DEADLINE_AT" "$R1" "$FEE_BPS" "$FEE_WALLET" $((NONCE + 7)))
echo "escrow E7=$E7 (DEADLINE in ${E7_DEADLINE}s)"
# A valid settle signature, taken and deliberately not executed: the canister
# cannot revoke it — it stores no escrow to revoke it against.
STALE_SIG=$(await_signature "$K1" "$DONOR_HEX" "$E7_GROSS" "$E7_DEADLINE_AT" $((NONCE + 7)) settle)
NOW=$(date +%s)
if [ "$NOW" -le "$E7_DEADLINE_AT" ]; then sleep $((E7_DEADLINE_AT - NOW + 5)); fi
DONOR_BEFORE=$(driver balance "$SOL_RPC_URL" "$DONOR")
driver refund "$SOL_RPC_URL" "$SOL_DONOR_KEYPAIR" "$E7"
DONOR_AFTER=$(driver balance "$SOL_RPC_URL" "$DONOR")
[ "$DONOR_AFTER" = "$((DONOR_BEFORE + E7_GROSS))" ] \
    || { echo "FAIL: refund did not return E7's gross"; exit 1; }
read -r E7_CLOSED _ <<<"$(driver state "$SOL_RPC_URL" "$E7")"
[ "$E7_CLOSED" = "true" ] || { echo "FAIL: E7 not terminal after refund"; exit 1; }
if driver claim "$SOL_RPC_URL" "$SOL_DONOR_KEYPAIR" "$E7" 0 "$STALE_SIG" "$R1" >/dev/null 2>&1; then
    echo "FAIL: the settle signature still executed after the refund"; exit 1
fi
[ "$(driver balance "$SOL_RPC_URL" "$DONOR")" = "$DONOR_AFTER" ] \
    || { echo "FAIL: the stale settle signature moved money"; exit 1; }

echo "== act 8: the book credits EACH donor separately, for executed claims only"
# The book sees what reached the RECIPIENT: the direct donate whole, each
# settlement net of the game's fee. E5 was never claimed and E7 was refunded,
# so neither may show up anywhere.
DONOR_TOTAL=$((BASE_REP + SOL_DONATE + E1_PAYOUT + E6_PAYOUT))
DONOR2_TOTAL=$((BASE_REP2 + E2_PAYOUT))
REP=""
REP2=""
for _ in $(seq 1 90); do
    push "$DONATE_TX"; push "$E1_TX"; push "$E2_TX"; push "$E6_TX"
    REP=$(reputation "$DONOR_BLOB" "$RECIPIENT_BLOB")
    REP2=$(reputation "$DONOR2_BLOB" "$RECIPIENT_BLOB")
    echo "book: donor $REP/$DONOR_TOTAL donor2 $REP2/$DONOR2_TOTAL"
    [ "$REP" = "$DONOR_TOTAL" ] && [ "$REP2" = "$DONOR2_TOTAL" ] && break
    sleep 10
done
[ "$REP" = "$DONOR_TOTAL" ] || { echo "FAIL: donor attribution"; exit 1; }
[ "$REP2" = "$DONOR2_TOTAL" ] || { echo "FAIL: donor2 attribution"; exit 1; }

echo "== act 9: E5's money is not stranded — refund() gives it back to donor2"
DONOR2_BEFORE=$(driver balance "$SOL_RPC_URL" "$DONOR2")
driver refund "$SOL_RPC_URL" "$SOL_DONOR2_KEYPAIR" "$E5"
[ "$(driver balance "$SOL_RPC_URL" "$DONOR2")" = "$((DONOR2_BEFORE + E5_GROSS))" ] \
    || { echo "FAIL: E5's gross did not come back"; exit 1; }
read -r E5_CLOSED _ <<<"$(driver state "$SOL_RPC_URL" "$E5")"
[ "$E5_CLOSED" = "true" ] || { echo "FAIL: E5 not terminal after refund"; exit 1; }

echo "== the refunds left the book untouched; zero anomalies"
sleep 30
[ "$(reputation "$DONOR_BLOB" "$RECIPIENT_BLOB")" = "$DONOR_TOTAL" ] \
    || { echo "FAIL: the book moved after the refunds"; exit 1; }
[ "$(reputation "$DONOR2_BLOB" "$RECIPIENT_BLOB")" = "$DONOR2_TOTAL" ] \
    || { echo "FAIL: donor2's book moved after the refunds"; exit 1; }
ANOMALIES=$(dfx canister call crown-index get_anomaly_count --query | tr -d '(_ )' | sed 's/:nat64//')
[ "$ANOMALIES" = "0" ] || { echo "FAIL: anomaly count = $ANOMALIES"; exit 1; }

echo "e2e devnet OK"
