//! JSON-RPC calls shared by network diagnostics, model reads and transaction preflight.

use crate::config::Config;
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::time::Duration;

pub(super) fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()?)
}

pub(super) async fn call(
    client: &reqwest::Client,
    config: &Config,
    method: &str,
    params: Value,
) -> Result<Value> {
    let response = client
        .post(&config.rpc_endpoint)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}))
        .send()
        .await
        .map_err(reqwest::Error::without_url)
        .with_context(|| format!("{method} request failed"))?;
    ensure!(
        response.status().is_success(),
        "{method} HTTP {}",
        response.status()
    );
    let mut body: Value = response
        .json()
        .await
        .map_err(reqwest::Error::without_url)
        .with_context(|| format!("{method} returned invalid JSON"))?;
    ensure!(
        body.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
            && body.get("id").and_then(Value::as_u64) == Some(1),
        "{method} returned an inconsistent JSON-RPC response"
    );
    if let Some(err) = body.get("error") {
        let message = err
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("unknown error");
        anyhow::bail!("{method}: {message}");
    }
    body.get_mut("result")
        .map(Value::take)
        .with_context(|| format!("{method} missing result"))
}

pub(super) fn hex_u64(v: &Value, what: &str) -> Result<u64> {
    let digits = v
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .with_context(|| format!("{what} expected a hex quantity"))?;
    u64::from_str_radix(digits, 16).with_context(|| format!("{what} invalid quantity"))
}

/// Source: the configured node's eth_chainId and block zero, independent of local defaults.
pub(super) async fn chain(client: &reqwest::Client, config: &Config) -> Result<(u64, String)> {
    let id = hex_u64(
        &call(client, config, "eth_chainId", json!([])).await?,
        "eth_chainId",
    )?;
    let block = call(
        client,
        config,
        "eth_getBlockByNumber",
        json!(["0x0", false]),
    )
    .await?;
    let genesis = block
        .get("hash")
        .and_then(Value::as_str)
        .filter(|h| {
            h.strip_prefix("0x")
                .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        .context("the node did not return a valid block-zero genesis hash")?;
    Ok((id, genesis.to_ascii_lowercase()))
}

/// A configured development profile uses its own chain ID. Chain 40204 always requires the final book.
pub(super) async fn configured_chain(
    client: &reqwest::Client,
    config: &Config,
) -> Result<(u64, String)> {
    let (id, genesis) = chain(client, config).await?;
    ensure!(
        config.chain_id == id,
        "expected configured chain {}, received {}",
        config.chain_id,
        id
    );
    let expected = super::signer::expected_genesis()?;
    if id == super::signer::EXPECTED_CHAIN_ID {
        ensure!(
            genesis == expected,
            "chain {id} genesis {genesis} differs from the TOK1B book ({expected})"
        );
    } else {
        ensure!(
            genesis != expected,
            "TOK1B genesis with inconsistent chain ID {id}"
        );
    }
    Ok((id, genesis))
}
