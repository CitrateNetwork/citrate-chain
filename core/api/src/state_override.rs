// citrate/core/api/src/state_override.rs
//
// RPC-AA: the state-override parameter of `eth_call` and `eth_estimateGas`
// (the third positional parameter, geth's `StateOverride`).
//
// WHY
//
// A stock ERC-4337 v0.7 bundler (eth-infinitism) estimates and validates every
// UserOperation with `eth_call` to the EntryPoint, its code replaced by
// `EntryPointSimulations` through this parameter. The node used to ignore it
// silently (the override returning 42 answered `0x`), so the bundler could not
// process any UserOperation.
//
// FORMAT (geth `internal/ethapi/override`)
//
//   { "0x<20-byte address>": {
//       "balance":   "0x<quantity>",       // up to 256 bits
//       "nonce":     "0x<quantity>",       // u64
//       "code":      "0x<bytes>",
//       "state":     { "0x<slot>": "0x<value>", ... },   // replace all storage
//       "stateDiff": { "0x<slot>": "0x<value>", ... }    // change these slots
//   } }
//
// `state` and `stateDiff` together is an error (as in geth). Slots and values
// are 32-byte words; shorter hex is left-padded. Any other field (including
// geth's `movePrecompileToAddress`) is refused rather than ignored: silently
// dropping a field is how the original bug hid.
//
// DATA SOURCE: the request itself. The parsed overrides are applied by
// `citrate_execution::Executor::simulate_rpc_call` to the
// simulation's isolated copy only; bounds in `citrate_execution::sim_override`.

use citrate_execution::sim_override::{AccountOverride, StateOverrides, StorageOverride};
use primitive_types::U256;
use serde_json::Value;
use std::collections::BTreeMap;

fn invalid(msg: impl Into<String>) -> jsonrpc_core::Error {
    jsonrpc_core::Error::invalid_params(msg.into())
}

fn hex_body<'a>(s: &'a str, what: &str) -> Result<&'a str, jsonrpc_core::Error> {
    s.trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .ok_or_else(|| invalid(format!("state override {what}: expected 0x-prefixed hex")))
}

fn parse_word(v: &Value, what: &str) -> Result<[u8; 32], jsonrpc_core::Error> {
    let s = v
        .as_str()
        .ok_or_else(|| invalid(format!("state override {what}: expected a hex string")))?;
    let body = hex_body(s, what)?;
    if body.len() > 64 {
        return Err(invalid(format!(
            "state override {what}: longer than 32 bytes"
        )));
    }
    let padded = format!("{body:0>64}");
    let bytes =
        hex::decode(&padded).map_err(|_| invalid(format!("state override {what}: invalid hex")))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_quantity_u256(v: &Value, what: &str) -> Result<U256, jsonrpc_core::Error> {
    let s = v
        .as_str()
        .ok_or_else(|| invalid(format!("state override {what}: expected a hex quantity")))?;
    let body = hex_body(s, what)?;
    if body.is_empty() || body.len() > 64 {
        return Err(invalid(format!("state override {what}: invalid quantity")));
    }
    U256::from_str_radix(body, 16)
        .map_err(|_| invalid(format!("state override {what}: invalid quantity")))
}

fn parse_quantity_u64(v: &Value, what: &str) -> Result<u64, jsonrpc_core::Error> {
    let s = v
        .as_str()
        .ok_or_else(|| invalid(format!("state override {what}: expected a hex quantity")))?;
    let body = hex_body(s, what)?;
    if body.is_empty() || body.len() > 16 {
        return Err(invalid(format!("state override {what}: invalid quantity")));
    }
    u64::from_str_radix(body, 16)
        .map_err(|_| invalid(format!("state override {what}: invalid quantity")))
}

fn parse_slots(v: &Value, what: &str) -> Result<BTreeMap<[u8; 32], [u8; 32]>, jsonrpc_core::Error> {
    let map = v
        .as_object()
        .ok_or_else(|| invalid(format!("state override {what}: expected an object")))?;
    // Bound before allocating: the per-request total is checked again by
    // `StateOverrides::validate`.
    if map.len() > citrate_execution::sim_override::MAX_OVERRIDE_SLOTS {
        return Err(invalid(format!(
            "state override {what}: at most {} slots are allowed",
            citrate_execution::sim_override::MAX_OVERRIDE_SLOTS
        )));
    }
    let mut out = BTreeMap::new();
    for (k, val) in map {
        let key = parse_word(&Value::String(k.clone()), &format!("{what} slot"))?;
        let word = parse_word(val, &format!("{what} value"))?;
        out.insert(key, word);
    }
    Ok(out)
}

/// Parse the state-override parameter. `None` / `null` / absent = no
/// overrides. Bounds are enforced (`StateOverrides::validate`).
pub fn parse_state_overrides(v: Option<&Value>) -> Result<StateOverrides, jsonrpc_core::Error> {
    let map = match v {
        None | Some(Value::Null) => return Ok(StateOverrides::default()),
        Some(Value::Object(m)) => m,
        Some(_) => {
            return Err(invalid(
                "state override: expected an object keyed by address",
            ))
        }
    };
    if map.len() > citrate_execution::sim_override::MAX_OVERRIDE_ACCOUNTS {
        return Err(invalid(format!(
            "state override names {} accounts; at most {} are allowed",
            map.len(),
            citrate_execution::sim_override::MAX_OVERRIDE_ACCOUNTS
        )));
    }
    let mut out = StateOverrides::default();
    for (addr_s, acct) in map {
        let body = hex_body(addr_s, "address")?;
        let raw = hex::decode(body).map_err(|_| invalid("state override address: invalid hex"))?;
        let addr: [u8; 20] = raw
            .as_slice()
            .try_into()
            .map_err(|_| invalid("state override address: expected 20 bytes"))?;
        let fields = acct
            .as_object()
            .ok_or_else(|| invalid("state override account: expected an object"))?;
        let mut o = AccountOverride::default();
        for (field, val) in fields {
            match field.as_str() {
                "balance" => {
                    if !val.is_null() {
                        o.balance = Some(parse_quantity_u256(val, "balance")?);
                    }
                }
                "nonce" => {
                    if !val.is_null() {
                        o.nonce = Some(parse_quantity_u64(val, "nonce")?);
                    }
                }
                "code" => {
                    if !val.is_null() {
                        let s = val
                            .as_str()
                            .ok_or_else(|| invalid("state override code: expected hex bytes"))?;
                        let body = hex_body(s, "code")?;
                        // Bound before decoding.
                        if body.len()
                            > citrate_execution::sim_override::MAX_OVERRIDE_CODE_BYTES
                                .saturating_mul(2)
                        {
                            return Err(invalid(format!(
                                "state override code for 0x{}: at most {} bytes are allowed",
                                hex::encode(addr),
                                citrate_execution::sim_override::MAX_OVERRIDE_CODE_BYTES
                            )));
                        }
                        o.code = Some(
                            hex::decode(body)
                                .map_err(|_| invalid("state override code: invalid hex"))?,
                        );
                    }
                }
                "state" | "stateDiff" => {
                    if val.is_null() {
                        continue;
                    }
                    if o.storage.is_some() {
                        return Err(invalid(format!(
                            "state override for 0x{}: both state and stateDiff are set",
                            hex::encode(addr)
                        )));
                    }
                    let slots = parse_slots(val, field)?;
                    o.storage = Some(if field == "state" {
                        StorageOverride::Replace(slots)
                    } else {
                        StorageOverride::Diff(slots)
                    });
                }
                other => {
                    return Err(invalid(format!(
                        "state override field '{other}' is not supported"
                    )));
                }
            }
        }
        if out.accounts.insert(addr, o).is_some() {
            return Err(invalid(format!(
                "state override names 0x{} twice",
                hex::encode(addr)
            )));
        }
    }
    out.validate().map_err(|e| invalid(e.to_string()))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const A: &str = "0x00000000000000000000000000000000000000aa";

    #[test]
    fn absent_or_null_is_no_override() {
        assert!(parse_state_overrides(None).unwrap().is_empty());
        assert!(parse_state_overrides(Some(&Value::Null))
            .unwrap()
            .is_empty());
        assert!(parse_state_overrides(Some(&json!({}))).unwrap().is_empty());
    }

    #[test]
    fn parses_every_geth_field() {
        let v = json!({ A: {
            "balance": "0xde0b6b3a7640000",
            "nonce": "0x7",
            "code": "0x602a60005260206000f3",
            "stateDiff": { "0x01": "0x02" }
        }});
        let o = parse_state_overrides(Some(&v)).unwrap();
        let a = o.accounts.get(&[
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xaa,
        ]);
        let a = a.unwrap();
        assert_eq!(a.balance, Some(U256::from(1_000_000_000_000_000_000u64)));
        assert_eq!(a.nonce, Some(7));
        assert_eq!(
            a.code.as_deref(),
            Some(&hex::decode("602a60005260206000f3").unwrap()[..])
        );
        let mut k = [0u8; 32];
        k[31] = 1;
        let mut w = [0u8; 32];
        w[31] = 2;
        assert_eq!(
            a.storage,
            Some(StorageOverride::Diff([(k, w)].into_iter().collect()))
        );

        let v = json!({ A: { "state": {
            "0x0000000000000000000000000000000000000000000000000000000000000003": "0x05"
        }}});
        let o = parse_state_overrides(Some(&v)).unwrap();
        assert!(matches!(
            o.accounts.values().next().unwrap().storage,
            Some(StorageOverride::Replace(_))
        ));
    }

    #[test]
    fn refuses_what_geth_refuses_and_unknown_fields() {
        for bad in [
            json!({ A: { "state": {}, "stateDiff": {} } }),
            json!({ A: { "movePrecompileToAddress": A } }),
            json!({ A: { "balanc": "0x1" } }),
            json!({ "0x1234": {} }),
            json!({ A: { "nonce": "0x10000000000000000" } }),
            json!({ A: { "balance": "12" } }),
            json!({ A: { "stateDiff": { "0x01": "0x0000000000000000000000000000000000000000000000000000000000000000ff" } } }),
            json!([1]),
        ] {
            assert!(parse_state_overrides(Some(&bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn refuses_oversized_code_before_decoding() {
        let big = format!(
            "0x{}",
            "00".repeat(citrate_execution::sim_override::MAX_OVERRIDE_CODE_BYTES + 1)
        );
        let v = json!({ A: { "code": big } });
        assert!(parse_state_overrides(Some(&v)).is_err());
    }
}
