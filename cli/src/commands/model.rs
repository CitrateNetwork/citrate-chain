//citrate/cli/src/commands/model.rs

use super::rpc;
use anyhow::{Context, Result};
use clap::Subcommand;
use colored::Colorize;
use serde::Deserialize;
use serde_json::json;
use sha2::Digest as Sha2Digest;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use crate::config::Config;

/// HuggingFace API base URL
const HF_API_BASE: &str = "https://huggingface.co/api";

/// Default models directory (~/.citrate/models)
fn default_models_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")))
        .join("citrate")
        .join("models")
}

/// Minimal model info from HuggingFace search API
#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct HFSearchResult {
    #[serde(rename = "modelId")]
    model_id: Option<String>,
    id: String,
    author: Option<String>,
    downloads: Option<u64>,
    likes: Option<u64>,
    pipeline_tag: Option<String>,
    tags: Option<Vec<String>>,
    siblings: Option<Vec<HFSibling>>,
}

#[derive(Debug, Deserialize)]
struct HFSibling {
    rfilename: String,
    size: Option<u64>,
    lfs: Option<HFLfs>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct HFLfs {
    size: u64,
    sha256: Option<String>,
}

#[derive(Subcommand)]
pub enum ModelCommands {
    /// Retired. See the CLI migration guide.
    #[command(hide = true)]
    Deploy {
        /// Path to model file (ONNX, PyTorch, TensorFlow)
        model: PathBuf,

        /// Model metadata JSON file
        #[arg(short, long)]
        metadata: Option<PathBuf>,

        /// Model name
        #[arg(short, long)]
        name: Option<String>,

        /// Model version
        #[arg(long)]
        version: Option<String>,

        /// Account to deploy from
        #[arg(short, long)]
        account: Option<String>,

        /// Access policy (public | private | restricted | payPerUse)
        #[arg(long, default_value = "public")]
        access_policy: String,

        /// Inference price (only for payPerUse policy)
        #[arg(long)]
        price: Option<String>,
    },

    /// Preview inference on a deployed model via the configured RPC
    Inference {
        /// Model ID (hex)
        #[arg(long)]
        model_id: String,

        /// Input data file (JSON)
        #[arg(short, long)]
        input: PathBuf,

        /// Output file path
        #[arg(short, long)]
        output: Option<PathBuf>,

        /// Request proof of inference
        #[arg(long)]
        with_proof: bool,
    },

    /// List deployed models
    List {
        /// Filter by owner address
        #[arg(short, long)]
        owner: Option<String>,

        /// Retired filter. The node cannot filter by model type.
        #[arg(short, long, hide = true)]
        model_type: Option<String>,

        /// Maximum number of results
        #[arg(short, long, default_value = "10")]
        limit: usize,
    },

    /// Get model details
    Info {
        /// Model ID (hex)
        model_id: String,
    },

    /// Retired. See the CLI migration guide.
    #[command(hide = true)]
    Update {
        /// Model ID (hex)
        model_id: String,

        /// New metadata JSON file
        metadata: PathBuf,

        /// Account to update from
        #[arg(short, long)]
        account: Option<String>,

        /// Optional updated model file (ONNX/weights)
        #[arg(long)]
        model: Option<PathBuf>,

        /// Provide existing artifact CID instead of uploading
        #[arg(long)]
        cid: Option<String>,
    },

    /// Retired. See the CLI migration guide.
    #[command(hide = true)]
    Verify {
        /// Proof file path
        proof: PathBuf,

        /// Expected output hash (optional)
        #[arg(long)]
        output_hash: Option<String>,
    },

    /// Search for models on HuggingFace Hub
    Search {
        /// Search query (e.g. "code llama GGUF", "mistral instruct")
        query: String,

        /// Maximum number of results
        #[arg(short, long, default_value = "10")]
        limit: usize,

        /// Only show models with GGUF files
        #[arg(long, default_value = "true")]
        gguf: bool,
    },

    /// Download a model from HuggingFace Hub
    Download {
        /// HuggingFace repo ID (e.g. "TheBloke/CodeLlama-7B-GGUF")
        repo_id: String,

        /// Specific filename to download (if omitted, lists available GGUF files)
        #[arg(short, long)]
        file: Option<String>,

        /// Output directory (default: ~/.citrate/models)
        #[arg(short, long)]
        output_dir: Option<PathBuf>,

        /// HuggingFace API token for gated models
        #[arg(long, env = "HF_TOKEN", hide_env_values = true)]
        token: Option<String>,
    },
}

pub async fn execute(cmd: ModelCommands, config: &Config) -> Result<()> {
    match cmd {
        ModelCommands::Deploy { .. } | ModelCommands::Update { .. } => {
            anyhow::bail!(MODEL_MUTATION_RETIRED)
        }
        ModelCommands::Inference {
            model_id,
            input,
            output,
            with_proof,
        } => {
            run_inference(config, &model_id, input, output, with_proof).await?;
        }
        ModelCommands::List {
            owner,
            model_type,
            limit,
        } => {
            list_models(config, owner, model_type, limit).await?;
        }
        ModelCommands::Info { model_id } => {
            get_model_info(config, &model_id).await?;
        }
        ModelCommands::Verify { .. } => anyhow::bail!(
            "Model proof verification is unavailable on this RPC. No proof was submitted."
        ),
        ModelCommands::Search { query, limit, gguf } => {
            search_hf_models(&query, limit, gguf).await?;
        }
        ModelCommands::Download {
            repo_id,
            file,
            output_dir,
            token,
        } => {
            download_hf_model(&repo_id, file, output_dir, token).await?;
        }
    }
    Ok(())
}

// server.rs requires operator authentication for both mutations. A returned
// model ID cannot serve as a transaction receipt.
pub(super) const MODEL_MUTATION_RETIRED: &str = "Model deployment and updates are operator-only. \
    Use the authenticated node operator workflow. No model was uploaded.";

async fn run_inference(
    config: &Config,
    model_id: &str,
    input_path: PathBuf,
    output_path: Option<PathBuf>,
    with_proof: bool,
) -> Result<()> {
    // Check the configured chain before opening user input or sharing it with a node.
    let client = rpc::client()?;
    rpc::configured_chain(&client, config).await?;
    println!("{}", "Previewing inference...".cyan());

    // Read input data
    let input_data = fs::read_to_string(&input_path)
        .with_context(|| format!("Failed to read input file {:?}", input_path))?;

    let input_json: serde_json::Value =
        serde_json::from_str(&input_data).context("Invalid JSON input")?;

    // Source: core/api/src/server.rs citrate_runInference, a synchronous preview.
    let result = rpc::call(
        &client,
        config,
        "citrate_runInference",
        json!({
            "model_id":model_id,"input":input_json,"with_proof":with_proof,
        }),
    )
    .await?;
    let output = result
        .get("output")
        .context("inference response missing output")?;
    let serialized = serde_json::to_string_pretty(output)?;
    if let Some(path) = output_path {
        fs::write(&path, serialized)
            .with_context(|| format!("Failed to write output to {path:?}"))?;
        println!("Output saved to {path:?}");
    } else {
        println!("{serialized}");
    }
    if let Some(encoding) = result.get("encoding").and_then(|v| v.as_str()) {
        println!("Encoding: {encoding}");
    }
    if with_proof {
        match result.get("proof").and_then(|v| v.as_str()) {
            Some(proof) => println!("Proof: {proof}"),
            None => println!("The node returned no proof."),
        }
    }
    if let Some(ms) = result.get("execution_time_ms").and_then(|v| v.as_u64()) {
        println!("Execution time: {ms}ms");
    }
    Ok(())
}

#[derive(Deserialize)]
struct Summary {
    model_id: String,
    name: String,
    owner: String,
    version: String,
}

/// Source: core/api/src/server.rs citrate_listModels. A malformed owner silently
/// disables filtering on the server, so validate both the arguments and results.
async fn list_models(
    config: &Config,
    owner: Option<String>,
    model_type: Option<String>,
    limit: usize,
) -> Result<()> {
    anyhow::ensure!(
        model_type.is_none(),
        "--model-type is unsupported. Use model info <id> for metadata."
    );
    if let Some(addr) = &owner {
        let digits = addr.strip_prefix("0x").unwrap_or(addr);
        anyhow::ensure!(
            digits.len() == 40 && digits.bytes().all(|b| b.is_ascii_hexdigit()),
            "--owner must be a 20-byte hex address"
        );
    }
    let result = rpc::call(
        &rpc::client()?,
        config,
        "citrate_listModels",
        json!([owner, limit]),
    )
    .await?;
    let models = result
        .get("models")
        .and_then(|v| v.as_array())
        .context("missing model list")?;
    anyhow::ensure!(
        models.len() <= limit,
        "node did not respect the model limit"
    );
    let summaries: Vec<Summary> = models
        .iter()
        .map(Summary::deserialize)
        .collect::<Result<_, _>>()?;
    if let Some(addr) = owner {
        let digits = addr.strip_prefix("0x").unwrap_or(&addr);
        anyhow::ensure!(
            summaries.iter().all(|model| model
                .owner
                .strip_prefix("0x")
                .is_some_and(|v| v.eq_ignore_ascii_case(digits))),
            "node did not respect the owner filter"
        );
    }
    if summaries.is_empty() {
        println!("No models found");
    } else {
        println!("Found {} model(s)", summaries.len());
        for model in summaries {
            println!(
                "Model ID: {}\n  Name: {}\n  Version: {}\n  Owner: {}",
                model.model_id, model.name, model.version, model.owner
            );
        }
    }
    Ok(())
}

async fn get_model_info(config: &Config, model_id: &str) -> Result<()> {
    let result = rpc::call(
        &rpc::client()?,
        config,
        "citrate_getModel",
        json!([model_id]),
    )
    .await?;
    anyhow::ensure!(!result.is_null(), "Model not found");
    let model = result
        .get("model")
        .filter(|v| v.is_object())
        .context("missing model detail")?;
    println!("{}", serde_json::to_string_pretty(model)?);
    Ok(())
}

// =============================================================================
// HuggingFace Hub Integration
// =============================================================================

fn format_size(bytes: u64) -> String {
    if bytes >= 1_000_000_000 {
        format!("{:.1} GB", bytes as f64 / 1_000_000_000.0)
    } else if bytes >= 1_000_000 {
        format!("{:.1} MB", bytes as f64 / 1_000_000.0)
    } else if bytes >= 1_000 {
        format!("{:.1} KB", bytes as f64 / 1_000.0)
    } else {
        format!("{} B", bytes)
    }
}

/// Extract GGUF quantization from filename (e.g. "model.Q4_K_M.gguf" -> "Q4_K_M")
fn extract_quantization(filename: &str) -> Option<String> {
    let lower = filename.to_lowercase();
    let patterns = [
        "q4_k_m", "q4_k_s", "q5_k_m", "q5_k_s", "q6_k", "q8_0", "q4_0", "q4_1", "q5_0", "q5_1",
        "q2_k", "q3_k_s", "q3_k_m", "q3_k_l", "iq2_xs", "iq2_s", "iq3_xs", "iq3_s", "f16", "f32",
    ];
    for pattern in &patterns {
        if lower.contains(pattern) {
            return Some(pattern.to_uppercase());
        }
    }
    None
}

async fn search_hf_models(query: &str, limit: usize, gguf_only: bool) -> Result<()> {
    println!(
        "{}",
        format!("Searching HuggingFace for \"{}\"...", query).cyan()
    );

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;

    let search_query = if gguf_only && !query.to_lowercase().contains("gguf") {
        format!("{} gguf", query)
    } else {
        query.to_string()
    };

    let response = client
        .get(format!("{}/models", HF_API_BASE))
        .query(&[
            ("search", search_query.as_str()),
            ("limit", &limit.to_string()),
            ("sort", "downloads"),
            ("direction", "-1"),
        ])
        .header("User-Agent", "citrate-cli/0.1.0")
        .send()
        .await
        .context("Failed to connect to HuggingFace API")?;

    if !response.status().is_success() {
        anyhow::bail!("HuggingFace API error: {}", response.status());
    }

    let models: Vec<HFSearchResult> = response
        .json()
        .await
        .context("Failed to parse HuggingFace response")?;

    if models.is_empty() {
        println!("{}", "No models found".yellow());
        return Ok(());
    }

    // Filter to only models with GGUF tag if requested
    let filtered: Vec<&HFSearchResult> = if gguf_only {
        models
            .iter()
            .filter(|m| {
                m.tags
                    .as_ref()
                    .is_some_and(|tags| tags.iter().any(|t| t.eq_ignore_ascii_case("gguf")))
            })
            .collect()
    } else {
        models.iter().collect()
    };

    if filtered.is_empty() {
        println!(
            "{}",
            "No GGUF models found. Try a different query or use --gguf false.".yellow()
        );
        return Ok(());
    }

    println!("{}", format!("Found {} model(s):", filtered.len()).bold());
    println!();

    for model in &filtered {
        let id = model.model_id.as_deref().unwrap_or(&model.id);
        println!("  {} {}", "Repo:".bold(), id.cyan());
        if let Some(author) = &model.author {
            println!("  {} {}", "Author:".bold(), author);
        }
        if let Some(tag) = &model.pipeline_tag {
            println!("  {} {}", "Type:".bold(), tag);
        }
        println!(
            "  {} {}  {} {}",
            "Downloads:".bold(),
            model.downloads.unwrap_or(0),
            "Likes:".bold(),
            model.likes.unwrap_or(0)
        );
        println!("  {} citrate model download {}", "Download:".bold(), id);
        println!();
    }

    Ok(())
}

async fn download_hf_model(
    repo_id: &str,
    filename: Option<String>,
    output_dir: Option<PathBuf>,
    token: Option<String>,
) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3600)) // 1 hour for large models
        .build()?;

    let models_dir = output_dir.unwrap_or_else(default_models_dir);

    // If no filename specified, fetch model info and list available GGUF files
    if filename.is_none() {
        println!(
            "{}",
            format!("Fetching file list for {}...", repo_id).cyan()
        );

        let mut request = client
            .get(format!("{}/models/{}", HF_API_BASE, repo_id))
            .header("User-Agent", "citrate-cli/0.1.0");

        if let Some(ref tok) = token {
            request = request.bearer_auth(tok);
        }

        let response = request
            .send()
            .await
            .context("Failed to connect to HuggingFace API")?;

        if !response.status().is_success() {
            let status = response.status();
            if status.as_u16() == 401 || status.as_u16() == 403 {
                anyhow::bail!(
                    "Access denied. This model may be gated. Use --token <HF_TOKEN> to authenticate."
                );
            }
            anyhow::bail!("HuggingFace API error: {}", status);
        }

        let model: HFSearchResult = response
            .json()
            .await
            .context("Failed to parse model info")?;

        let gguf_files: Vec<&HFSibling> = model
            .siblings
            .as_ref()
            .map(|s| {
                s.iter()
                    .filter(|f| f.rfilename.ends_with(".gguf"))
                    .collect()
            })
            .unwrap_or_default();

        if gguf_files.is_empty() {
            println!("{}", "No GGUF files found in this repository.".yellow());
            println!("Available files (showing first 20):");
            if let Some(siblings) = &model.siblings {
                for f in siblings.iter().take(20) {
                    let size = f
                        .lfs
                        .as_ref()
                        .map(|l| l.size)
                        .or(f.size)
                        .map(format_size)
                        .unwrap_or_else(|| "?".to_string());
                    println!("  {} ({})", f.rfilename, size);
                }
            }
        } else {
            println!(
                "{}",
                format!("Available GGUF files for {}:", repo_id).bold()
            );
            println!();
            for (i, file) in gguf_files.iter().enumerate() {
                let size = file
                    .lfs
                    .as_ref()
                    .map(|l| l.size)
                    .or(file.size)
                    .map(format_size)
                    .unwrap_or_else(|| "?".to_string());
                let quant = extract_quantization(&file.rfilename)
                    .map(|q| format!(" [{}]", q))
                    .unwrap_or_default();
                let recommended = if quant.contains("Q4_K_M") {
                    " (recommended)".green().to_string()
                } else {
                    String::new()
                };
                println!(
                    "  {} {} ({}){}{}",
                    format!("{}.", i.saturating_add(1)).bold(),
                    file.rfilename.cyan(),
                    size,
                    quant.green(),
                    recommended
                );
            }
            println!();
            println!("{}", "To download, run:".bold());
            println!("  citrate model download {} --file <FILENAME>", repo_id);
        }

        return Ok(());
    }

    let filename = filename.ok_or_else(|| anyhow::anyhow!("cannot extract filename from path"))?;

    // Create output directory
    let model_dir = models_dir.join(repo_id.replace('/', "__"));
    fs::create_dir_all(&model_dir)
        .with_context(|| format!("Failed to create directory {:?}", model_dir))?;

    let file_path = model_dir.join(&filename);

    // Check if already downloaded
    if file_path.exists() {
        let metadata = fs::metadata(&file_path)?;
        println!(
            "{}",
            format!(
                "File already exists: {} ({})",
                file_path.display(),
                format_size(metadata.len())
            )
            .yellow()
        );
        return Ok(());
    }

    println!(
        "{}",
        format!("Downloading {}/{}...", repo_id, filename).cyan()
    );
    println!("  Saving to: {}", file_path.display());

    let url = format!(
        "https://huggingface.co/{}/resolve/main/{}",
        repo_id, filename
    );

    let mut request = client.get(&url).header("User-Agent", "citrate-cli/0.1.0");

    if let Some(ref tok) = token {
        request = request.bearer_auth(tok);
    }

    let response = request.send().await.context("Failed to start download")?;

    if !response.status().is_success() {
        let status = response.status();
        if status.as_u16() == 401 || status.as_u16() == 403 {
            anyhow::bail!("Access denied. Use --token <HF_TOKEN> for gated models.");
        }
        anyhow::bail!("Download failed: HTTP {}", status);
    }

    let total_size = response.content_length().unwrap_or(0);
    if total_size > 0 {
        println!("  Total size: {}", format_size(total_size));
    }

    // Stream to temporary file, then rename
    let temp_path = file_path.with_extension("part");
    let mut file = fs::File::create(&temp_path)
        .with_context(|| format!("Failed to create {:?}", temp_path))?;

    let mut hasher = sha2::Sha256::new();
    let mut downloaded: u64 = 0;
    let mut last_report: u64 = 0;
    let mut stream = response.bytes_stream();

    use futures_util::StreamExt;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.context("Download interrupted")?;
        file.write_all(&chunk).context("Failed to write to disk")?;
        hasher.update(&chunk);

        downloaded = downloaded.saturating_add(chunk.len() as u64);

        // Report progress every 10MB
        if downloaded.saturating_sub(last_report) >= 10_000_000 || downloaded == total_size {
            if total_size > 0 {
                let pct = (downloaded as f64 / total_size as f64 * 100.0) as u64;
                print!(
                    "\r  Progress: {} / {} ({}%)",
                    format_size(downloaded),
                    format_size(total_size),
                    pct
                );
            } else {
                print!("\r  Downloaded: {}", format_size(downloaded));
            }
            std::io::stdout().flush().ok();
            last_report = downloaded;
        }
    }
    println!();

    drop(file); // Close file before rename

    // Rename temp file to final path
    fs::rename(&temp_path, &file_path)
        .with_context(|| format!("Failed to finalize download at {:?}", file_path))?;

    let hash = hex::encode(hasher.finalize());
    println!("{}", "Download complete!".green().bold());
    println!("  File: {}", file_path.display());
    println!("  Size: {}", format_size(downloaded));
    println!("  SHA256: {}", hash.get(..16).unwrap_or(&hash));

    // Try to auto-pin to IPFS if daemon is running
    if let Ok(ipfs_response) = client
        .post("http://127.0.0.1:5001/api/v0/id")
        .timeout(Duration::from_secs(2))
        .send()
        .await
    {
        if ipfs_response.status().is_success() {
            println!("{}", "IPFS daemon detected, pinning model...".cyan());
            match auto_pin_to_ipfs(&client, &file_path).await {
                Ok(cid) => {
                    println!("{}", format!("Pinned to IPFS: {}", cid).green());
                }
                Err(e) => {
                    println!("{}", format!("IPFS pin failed (non-fatal): {}", e).yellow());
                }
            }
        }
    }

    Ok(())
}

async fn auto_pin_to_ipfs(client: &reqwest::Client, file_path: &PathBuf) -> Result<String> {
    let file_data = fs::read(file_path)
        .with_context(|| format!("Failed to read file for IPFS pin: {:?}", file_path))?;

    let file_name = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("model.gguf");

    let form = reqwest::multipart::Form::new().part(
        "file",
        reqwest::multipart::Part::bytes(file_data).file_name(file_name.to_string()),
    );

    let response = client
        .post("http://127.0.0.1:5001/api/v0/add?pin=true")
        .multipart(form)
        .timeout(Duration::from_secs(300))
        .send()
        .await
        .context("IPFS add request failed")?;

    if !response.status().is_success() {
        anyhow::bail!("IPFS returned status {}", response.status());
    }

    let result: serde_json::Value = response
        .json()
        .await
        .context("Failed to parse IPFS response")?;

    let cid = result
        .get("Hash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("No CID in IPFS response"))?
        .to_string();

    Ok(cid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_size_bytes() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(500), "500 B");
        assert_eq!(format_size(999), "999 B");
    }

    #[test]
    fn test_format_size_kilobytes() {
        assert_eq!(format_size(1_000), "1.0 KB");
        assert_eq!(format_size(1_500), "1.5 KB");
        assert_eq!(format_size(999_999), "1000.0 KB");
    }

    #[test]
    fn test_format_size_megabytes() {
        assert_eq!(format_size(1_000_000), "1.0 MB");
        assert_eq!(format_size(500_000_000), "500.0 MB");
    }

    #[test]
    fn test_format_size_gigabytes() {
        assert_eq!(format_size(1_000_000_000), "1.0 GB");
        assert_eq!(format_size(4_700_000_000), "4.7 GB");
    }

    #[test]
    fn test_extract_quantization_common() {
        assert_eq!(
            extract_quantization("model.Q4_K_M.gguf"),
            Some("Q4_K_M".to_string())
        );
        assert_eq!(
            extract_quantization("model.Q5_K_S.gguf"),
            Some("Q5_K_S".to_string())
        );
        assert_eq!(
            extract_quantization("model.Q8_0.gguf"),
            Some("Q8_0".to_string())
        );
        assert_eq!(
            extract_quantization("model.F16.gguf"),
            Some("F16".to_string())
        );
    }

    #[test]
    fn test_extract_quantization_case_insensitive() {
        assert_eq!(
            extract_quantization("Model.q4_k_m.GGUF"),
            Some("Q4_K_M".to_string())
        );
    }

    #[test]
    fn test_extract_quantization_none() {
        assert_eq!(extract_quantization("model.gguf"), None);
        assert_eq!(extract_quantization("random_file.bin"), None);
    }
}
