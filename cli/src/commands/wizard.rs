//citrate/cli/src/commands/wizard.rs

use anyhow::Result;
use clap::Subcommand;
use colored::Colorize;
use dialoguer::{theme::ColorfulTheme, Confirm, Input, Select};
use std::fs;

use crate::config::Config;

#[derive(Subcommand)]
pub enum WizardCommands {
    /// Retired. Model registration requires operator authentication.
    #[command(hide = true)]
    ModelDeploy,

    /// Setup development environment
    DevSetup,

    /// Create smart contract project
    Contract,

    /// Network configuration wizard
    Network,
}

pub async fn execute(cmd: WizardCommands, config: &Config) -> Result<()> {
    match cmd {
        WizardCommands::ModelDeploy => anyhow::bail!(super::model::MODEL_MUTATION_RETIRED),
        WizardCommands::DevSetup => dev_setup_wizard(config).await?,
        WizardCommands::Contract => contract_wizard(config).await?,
        WizardCommands::Network => network_wizard(config).await?,
    }
    Ok(())
}

async fn dev_setup_wizard(_config: &Config) -> Result<()> {
    println!("{}", "🛠️  Development Environment Setup".cyan().bold());
    println!("This wizard will help you set up a Citrate development environment.");
    println!();

    let theme = ColorfulTheme::default();

    // Project type
    let project_types = &[
        "Smart Contract (Solidity)",
        "Model Training (Python)",
        "Frontend dApp (React/TypeScript)",
        "CLI Tool (Rust)",
        "Full Stack Application",
    ];

    let project_selection = Select::with_theme(&theme)
        .with_prompt("What type of project are you building?")
        .items(project_types)
        .interact()?;

    let project_name: String = Input::with_theme(&theme)
        .with_prompt("Project name")
        .with_initial_text("my-citrate-project")
        .interact()?;

    let use_templates = Confirm::with_theme(&theme)
        .with_prompt("Use project templates?")
        .default(true)
        .interact()?;

    println!("{}", "🏗️  Setting up project...".cyan());

    // Create project directory
    fs::create_dir_all(&project_name)?;

    match project_selection {
        0 => setup_contract_project(&project_name, use_templates)?,
        1 => setup_python_project(&project_name, use_templates)?,
        2 => setup_frontend_project(&project_name, use_templates)?,
        3 => setup_rust_project(&project_name, use_templates)?,
        4 => setup_fullstack_project(&project_name, use_templates)?,
        _ => {}
    }

    println!(
        "{}",
        "✅ Development environment setup complete!".green().bold()
    );
    println!("Project created in: {}", project_name.cyan());
    println!();
    println!("{}", "Next steps:".bold());
    println!("• cd {}", project_name);
    println!("• Check the configured network with citrate-cli network doctor");

    Ok(())
}

async fn contract_wizard(_config: &Config) -> Result<()> {
    println!("{}", "📄 Smart Contract Wizard".cyan().bold());

    let theme = ColorfulTheme::default();

    let contract_types = &[
        "ERC-20 Token",
        "ERC-721 NFT",
        "Model Registry",
        "Payment Processor",
        "Governance Contract",
        "Custom Contract",
    ];

    let contract_selection = Select::with_theme(&theme)
        .with_prompt("Select contract type")
        .items(contract_types)
        .interact()?;

    let contract_name: String = Input::with_theme(&theme)
        .with_prompt("Contract name")
        .with_initial_text("MyContract")
        .interact()?;

    println!("{}", "📝 Generating contract...".cyan());

    // Generate contract template based on selection
    let contract_code = match contract_selection {
        0 => generate_erc20_template(&contract_name),
        1 => generate_erc721_template(&contract_name),
        2 => generate_model_registry_template(&contract_name),
        3 => generate_payment_processor_template(&contract_name),
        4 => generate_governance_template(&contract_name),
        5 => generate_custom_template(&contract_name),
        _ => String::new(),
    };

    // Save contract
    let filename = format!("{}.sol", contract_name);
    fs::write(&filename, contract_code)?;

    println!("{}", "✅ Contract generated successfully!".green().bold());
    println!("File: {}", filename.cyan());

    Ok(())
}

async fn network_wizard(config: &Config) -> Result<()> {
    let theme = ColorfulTheme::default();
    let selection = Select::with_theme(&theme)
        .with_prompt("Select a network to check")
        .items(&[
            "Local development (localhost:8545)",
            "Citrate TOK1B",
            "Custom RPC endpoint",
        ])
        .interact()?;
    let mut selected = config.clone();
    selected.rpc_endpoint = match selection {
        0 => "http://localhost:8545".to_owned(),
        1 => super::rpc_hint::PUBLIC_RPC.to_owned(),
        _ => Input::with_theme(&theme)
            .with_prompt("Custom RPC URL")
            .interact()?,
    };
    let (id, genesis) = super::rpc::chain(&super::rpc::client()?, &selected).await?;
    if selection == 1 || id == super::signer::EXPECTED_CHAIN_ID {
        anyhow::ensure!(
            id == super::signer::EXPECTED_CHAIN_ID && genesis == super::signer::expected_genesis()?,
            "RPC does not match the current TOK1B network"
        );
    }
    println!("Chain ID {id}, genesis {genesis}. Configuration unchanged.");
    Ok(())
}

// Helper functions for project setup
fn setup_contract_project(name: &str, _use_templates: bool) -> Result<()> {
    fs::create_dir_all(format!("{}/contracts", name))?;
    fs::create_dir_all(format!("{}/scripts", name))?;
    fs::create_dir_all(format!("{}/test", name))?;

    let readme = format!(
        r#"---
created: {created}
branch: uninitialized
author: citrate-cli
status: active
---

# {name}

Build contracts locally with `forge build` and run `forge test`.
Check the selected profile with `citrate-cli network doctor` before using a public deployment.
Direct account deployments are unavailable on TOK1B.
"#,
        created = chrono::Utc::now().to_rfc3339()
    );

    fs::write(format!("{}/README.md", name), readme)?;
    Ok(())
}

fn setup_python_project(name: &str, _use_templates: bool) -> Result<()> {
    fs::create_dir_all(format!("{}/src", name))?;
    fs::create_dir_all(format!("{}/tests", name))?;
    fs::create_dir_all(format!("{}/models", name))?;

    let requirements = r#"# Pin a reviewed citrate-labs-sdk release matching your node genesis before use.
torch>=1.9.0
numpy>=1.21.0
onnx>=1.10.0
"#;

    fs::write(format!("{}/requirements.txt", name), requirements)?;
    Ok(())
}

fn setup_frontend_project(name: &str, _use_templates: bool) -> Result<()> {
    fs::create_dir_all(format!("{}/src", name))?;
    fs::create_dir_all(format!("{}/public", name))?;

    let package_json = format!(
        r#"{{
  "name": "{}",
  "version": "0.1.0",
  "dependencies": {{
    "react": "^18.0.0",
    "ethers": "^5.7.0"
  }}
}}
"#,
        name
    );

    fs::write(format!("{}/package.json", name), package_json)?;
    println!(
        "Before using the SDK, pin a reviewed @citratelabs/sdk release matching your node genesis."
    );
    Ok(())
}

fn setup_rust_project(name: &str, _use_templates: bool) -> Result<()> {
    fs::create_dir_all(format!("{}/src", name))?;

    let cargo_toml = format!(
        r#"[package]
name = "{}"
version = "0.1.0"
edition = "2021"

[dependencies]
tokio = {{ version = "1.0", features = ["full"] }}
serde = {{ version = "1.0", features = ["derive"] }}
reqwest = {{ version = "0.11", features = ["json"] }}
"#,
        name
    );

    fs::write(format!("{}/Cargo.toml", name), cargo_toml)?;
    Ok(())
}

fn setup_fullstack_project(name: &str, use_templates: bool) -> Result<()> {
    setup_contract_project(&format!("{}/contracts", name), use_templates)?;
    setup_frontend_project(&format!("{}/frontend", name), use_templates)?;
    setup_python_project(&format!("{}/backend", name), use_templates)?;
    Ok(())
}

// Contract template generators
fn generate_erc20_template(name: &str) -> String {
    format!(
        r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import "@openzeppelin/contracts/access/Ownable.sol";

contract {} is ERC20, Ownable {{
    constructor() ERC20("{}", "{}")  {{
        _mint(msg.sender, 1000000 * 10**decimals());
    }}

    function mint(address to, uint256 amount) public onlyOwner {{
        _mint(to, amount);
    }}
}}
"#,
        name,
        name,
        name.to_uppercase()
    )
}

fn generate_erc721_template(name: &str) -> String {
    format!(
        r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "@openzeppelin/contracts/token/ERC721/ERC721.sol";
import "@openzeppelin/contracts/access/Ownable.sol";

contract {} is ERC721, Ownable {{
    uint256 private _nextTokenId;

    constructor() ERC721("{}", "{}") {{}}

    function safeMint(address to) public onlyOwner {{
        uint256 tokenId = _nextTokenId++;
        _safeMint(to, tokenId);
    }}
}}
"#,
        name, name, name
    )
}

fn generate_model_registry_template(name: &str) -> String {
    format!(
        r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

contract {} {{
    struct Model {{
        address owner;
        string ipfsHash;
        uint256 price;
        bool active;
        uint256 timestamp;
    }}

    mapping(bytes32 => Model) public models;
    mapping(address => bytes32[]) public ownerModels;

    event ModelRegistered(bytes32 indexed modelId, address indexed owner, string ipfsHash);

    function registerModel(
        bytes32 modelId,
        string memory ipfsHash,
        uint256 price
    ) external {{
        require(models[modelId].owner == address(0), "Model already exists");

        models[modelId] = Model({{
            owner: msg.sender,
            ipfsHash: ipfsHash,
            price: price,
            active: true,
            timestamp: block.timestamp
        }});

        ownerModels[msg.sender].push(modelId);
        emit ModelRegistered(modelId, msg.sender, ipfsHash);
    }}
}}
"#,
        name
    )
}

fn generate_payment_processor_template(name: &str) -> String {
    format!(
        r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

contract {} {{
    mapping(bytes32 => uint256) public modelPrices;
    mapping(bytes32 => address) public modelOwners;
    mapping(address => uint256) public balances;

    event PaymentProcessed(bytes32 indexed modelId, address indexed user, uint256 amount);

    function setModelPrice(bytes32 modelId, uint256 price) external {{
        modelPrices[modelId] = price;
        modelOwners[modelId] = msg.sender;
    }}

    function payForInference(bytes32 modelId) external payable {{
        require(msg.value >= modelPrices[modelId], "Insufficient payment");

        address owner = modelOwners[modelId];
        balances[owner] += msg.value;

        emit PaymentProcessed(modelId, msg.sender, msg.value);
    }}

    function withdraw() external {{
        uint256 amount = balances[msg.sender];
        require(amount > 0, "No balance to withdraw");

        balances[msg.sender] = 0;
        payable(msg.sender).transfer(amount);
    }}
}}
"#,
        name
    )
}

fn generate_governance_template(name: &str) -> String {
    format!(
        r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

contract {} {{
    struct Proposal {{
        string description;
        uint256 voteCount;
        uint256 deadline;
        bool executed;
        mapping(address => bool) hasVoted;
    }}

    mapping(uint256 => Proposal) public proposals;
    uint256 public proposalCount;
    uint256 public votingPeriod = 7 days;

    event ProposalCreated(uint256 indexed proposalId, string description);
    event VoteCast(uint256 indexed proposalId, address indexed voter);

    function createProposal(string memory description) external {{
        uint256 proposalId = proposalCount++;
        Proposal storage proposal = proposals[proposalId];
        proposal.description = description;
        proposal.deadline = block.timestamp + votingPeriod;

        emit ProposalCreated(proposalId, description);
    }}

    function vote(uint256 proposalId) external {{
        Proposal storage proposal = proposals[proposalId];
        require(block.timestamp < proposal.deadline, "Voting period ended");
        require(!proposal.hasVoted[msg.sender], "Already voted");

        proposal.hasVoted[msg.sender] = true;
        proposal.voteCount++;

        emit VoteCast(proposalId, msg.sender);
    }}
}}
"#,
        name
    )
}

fn generate_custom_template(name: &str) -> String {
    format!(
        r#"// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

contract {} {{
    address public owner;

    modifier onlyOwner() {{
        require(msg.sender == owner, "Not the owner");
        _;
    }}

    constructor() {{
        owner = msg.sender;
    }}

    // Add your custom contract logic here
}}
"#,
        name
    )
}
