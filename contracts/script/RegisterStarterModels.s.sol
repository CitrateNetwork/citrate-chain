// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {Script, console} from "forge-std/Script.sol";
import {IModelRegistry} from "../src/interfaces/IModelRegistry.sol";

/// @notice The ModelRegistry reads this script needs beyond IModelRegistry: the fee it charges
///         and the models a registrar already holds (so a re-run registers nothing twice).
interface IModelRegistryStarterReads {
    function REGISTRATION_FEE() external view returns (uint256);
    function getModelsByOwner(address owner) external view returns (bytes32[] memory);
}

/**
 * @title RegisterStarterModels
 * @notice Batch-registers the curated set of "starter" models + LoRAs so a fresh
 *         wallet sees real options. On the reroll day (0.6.0, owner decision
 *         2026-11-30, crosswalk X20) it registers the two base models Citrate Core
 *         downloads at onboarding: Gemma 4 E4B and E2B, Q4_0, at the Hugging Face
 *         commits and SHA-256 pins in citrate-core `src-tauri/src/model.rs`
 *         (`DEFAULT_PIN`, `SMALL_PIN`).
 *
 * Data sources (Rule 7):
 *  - registry address: the address book `addresses/40204.json`
 *    `.contracts.ModelRegistry` (follows the reroll without an edit);
 *  - fee: `ModelRegistry.REGISTRATION_FEE()` read from the deployed contract
 *    before each call (never a literal here: the fee follows the supply scale);
 *  - already registered: `ModelRegistry.getModelsByOwner(registrar)` +
 *    `getModel(hash).ipfsCID`;
 *  - CIDs: `ipfs add --only-hash --cid-version=0` (kubo 0.40.1 defaults:
 *    chunker size-262144, balanced DAG, sha2-256) over the exact bytes whose
 *    SHA-256 equals the app's pin. A pinning node MUST add the file with the
 *    same defaults (`ipfs add --cid-version=0 <file>`) and get the same CID.
 *
 * Run order:
 *
 *  1. Pin each artifact with a CID to the team's IPFS node and check the CID
 *     printed equals the one below.
 *  2. Fund the registrar with `REGISTRATION_FEE()` per artifact with a CID.
 *  3. Dry run (no broadcast; prints the fee read from the chain and what
 *     would be registered):
 *
 *       forge script script/RegisterStarterModels.s.sol:RegisterStarterModels \
 *         --rpc-url https://rpc.citrate.ai --sender <registrar address>
 *
 *  4. Broadcast only with the owner's go on the reroll-day checklist.
 *
 * Re-running is safe: an artifact whose CID the registrar already registered is
 * skipped (ModelRegistry's hash includes the block time, so it would otherwise
 * register a second copy and charge a second fee). An entry with an empty CID
 * is skipped with a console log.
 */
contract RegisterStarterModels is Script {
    /// @notice ModelRegistry on chain id 40204, read from the canonical
    ///         address book so the script never pins a pre-reroll address.
    ///   jq -r '.contracts.ModelRegistry' contracts/addresses/40204.json
    function registryAddr() public view returns (address) {
        string memory book = vm.readFile(string.concat(vm.projectRoot(), "/addresses/40204.json"));
        return vm.parseJsonAddress(book, ".contracts.ModelRegistry");
    }

    /// @notice The fee the deployed registry charges per registerModel call, read
    ///         from the contract. Reverts when the registry does not answer.
    function registrationFee(address registry) public view returns (uint256) {
        return IModelRegistryStarterReads(registry).REGISTRATION_FEE();
    }

    /// @notice Whether `registrar` already holds a model with `ipfsCID` in `registry`.
    function alreadyRegistered(address registry, address registrar, string memory ipfsCID)
        public
        view
        returns (bool)
    {
        bytes32[] memory owned = IModelRegistryStarterReads(registry).getModelsByOwner(registrar);
        for (uint256 i = 0; i < owned.length; i++) {
            (,,,, string memory cid,,,) = IModelRegistry(registry).getModel(owned[i]);
            if (keccak256(bytes(cid)) == keccak256(bytes(ipfsCID))) return true;
        }
        return false;
    }

    /// @notice Compact description of one artifact to register. We use this
    ///         shape (rather than the full ModelMetadata struct) because the
    ///         metadata's nested string arrays are awkward to declare inline
    ///         and we want the array of starters readable at a glance.
    struct StarterModel {
        string  name;            // e.g. "gemma-4-E4B-it-Q4_K_M"
        string  framework;       // "llama.cpp" / "transformers" / "ggml"
        string  version;         // upstream version tag
        string  ipfsCID;         // bafy… — fill in after pinning
        uint256 sizeBytes;       // file size (for UI / quota / billing)
        uint256 inferencePrice;  // wei per inference; 0 = free / pay-by-other
        string  description;     // short human-readable
        string  license;         // SPDX-style identifier
        string[] tags;           // ["chat","code","multimodal",…]
    }

    // The Gemma pins. Sizes equal core model.rs; CIDs were computed over the
    // bytes whose SHA-256 equals the core pin (E4B from a verified local copy,
    // E2B streamed from the pinned Hugging Face commit), 2026-11-30.
    string  public constant GEMMA_E4B_CID   = "QmPDPu1PiGGToVcJEviGg8XMLT6EffPPFaLri6mnev6yRB";
    uint256 public constant GEMMA_E4B_BYTES = 4_590_807_392;
    string  public constant GEMMA_E2B_CID   = "QmRDDnx3QArkchKyiNZxMeFfcRhotSKnnGCAed8CmTzuxL";
    uint256 public constant GEMMA_E2B_BYTES = 2_841_481_184;

    // ──────────────────────────────────────────────────────────────────
    // Curated starter set
    //
    // CIDs are EMPTY here on purpose. Fill them in after pinning each
    // artifact to the team IPFS node. Empty CID → skipped at registration
    // time with a console log, so partial pinning is safe.
    // ──────────────────────────────────────────────────────────────────

    function _models() internal pure returns (StarterModel[] memory list) {
        list = new StarterModel[](6);

        // 1. Default: the model Citrate Core downloads at onboarding (core
        //    model.rs DEFAULT_PIN): ggml-org/gemma-4-E4B-it-GGUF at commit
        //    8903cb408c7df39cde2ed15fac397e6d7be92951.
        list[0] = StarterModel({
            name:           "gemma-4-E4B-it-Q4_0",
            framework:      "llama.cpp",
            version:        "8903cb408c7df39cde2ed15fac397e6d7be92951",
            ipfsCID:        GEMMA_E4B_CID,
            sizeBytes:      GEMMA_E4B_BYTES,
            inferencePrice: 0,
            description:    "Google Gemma 4 E4B-it, Q4_0 GGUF (ggml-org/gemma-4-E4B-it-GGUF@8903cb40). sha256 a555b900214b477d8880e7832e0b8925e139b0159640036b09fe472b6f2097f2. Default local model in Citrate Core.",
            license:        "Apache-2.0",
            tags:           _tags3("chat", "multimodal", "default")
        });

        // 2. The smaller option (core model.rs SMALL_PIN):
        //    ggml-org/gemma-4-E2B-it-GGUF at commit 2a8538c2e2d4687953a86c422c7c623cfd022880.
        list[1] = StarterModel({
            name:           "gemma-4-E2B-it-Q4_0",
            framework:      "llama.cpp",
            version:        "2a8538c2e2d4687953a86c422c7c623cfd022880",
            ipfsCID:        GEMMA_E2B_CID,
            sizeBytes:      GEMMA_E2B_BYTES,
            inferencePrice: 0,
            description:    "Google Gemma 4 E2B-it, Q4_0 GGUF (ggml-org/gemma-4-E2B-it-GGUF@2a8538c2). sha256 8e30dff3ac4c8434c49a7036fa15564bdbb6044e42bf04550bf1a096ad7e6a52. Smaller local model in Citrate Core.",
            license:        "Apache-2.0",
            tags:           _tags3("chat", "multimodal", "small")
        });

        // 3. Smaller, faster fallback for low-spec machines.
        list[2] = StarterModel({
            name:           "qwen2.5-1.5b-instruct-q4_0",
            framework:      "llama.cpp",
            version:        "2.5",
            ipfsCID:        "", // not pinned yet: skipped at registration
            sizeBytes:      1075000000,                       // ~1.0 GB
            inferencePrice: 0,
            description:    "Qwen 2.5 1.5B Instruct (4-bit Q4_0). Apache 2.0, multilingual, small footprint.",
            license:        "Apache-2.0",
            tags:           _tags2("chat", "small")
        });

        // 4. Strongest small coder.
        list[3] = StarterModel({
            name:           "phi-3-mini-4k-instruct-q4_k_m",
            framework:      "llama.cpp",
            version:        "3.0",
            ipfsCID:        "", // not pinned yet: skipped at registration
            sizeBytes:      2400000000,                       // ~2.2 GB
            inferencePrice: 0,
            description:    "Microsoft Phi-3 Mini 4K Instruct (4-bit Q4_K_M). MIT, strong reasoning + code.",
            license:        "MIT",
            tags:           _tags2("chat", "code")
        });

        // 5. Tiny baseline.
        list[4] = StarterModel({
            name:           "llama-3.2-1b-instruct-q4",
            framework:      "llama.cpp",
            version:        "3.2",
            ipfsCID:        "", // not pinned yet: skipped at registration
            sizeBytes:      750000000,                        // ~0.7 GB
            inferencePrice: 0,
            description:    "Meta Llama 3.2 1B Instruct (4-bit). Llama 3.2 Community License, smallest credible chat.",
            license:        "Llama-3.2-Community",
            tags:           _tags2("chat", "small")
        });

        // 6. Truly permissive tiny.
        list[5] = StarterModel({
            name:           "tinyllama-1.1b-chat-q4_k_m",
            framework:      "llama.cpp",
            version:        "1.1",
            ipfsCID:        "", // not pinned yet: skipped at registration
            sizeBytes:      700000000,                        // ~0.7 GB
            inferencePrice: 0,
            description:    "TinyLlama 1.1B Chat (4-bit Q4_K_M). Apache 2.0.",
            license:        "Apache-2.0",
            tags:           _tags2("chat", "tiny")
        });
    }

    function _loras() internal pure returns (StarterModel[] memory list) {
        list = new StarterModel[](5);

        // Coding-focused LoRAs. All sizes nominal — replace with actual file
        // sizes after pinning. ipfsCID empty until pinned (skipped at registration).
        list[0] = StarterModel({
            name:           "wizardcoder-1b-lora",
            framework:      "peft",
            version:        "1.0",
            ipfsCID:        "", // not pinned yet: skipped at registration
            sizeBytes:      50000000,
            inferencePrice: 0,
            description:    "WizardCoder LoRA adapter targeting general code completion.",
            license:        "Apache-2.0",
            tags:           _tags2("lora", "code")
        });

        list[1] = StarterModel({
            name:           "magicoder-s-ds-lora",
            framework:      "peft",
            version:        "1.0",
            ipfsCID:        "", // not pinned yet: skipped at registration
            sizeBytes:      60000000,
            inferencePrice: 0,
            description:    "Magicoder-S-DS LoRA - instruction-tuned coding adapter.",
            license:        "Apache-2.0",
            tags:           _tags2("lora", "code")
        });

        list[2] = StarterModel({
            name:           "codealpaca-lora",
            framework:      "peft",
            version:        "1.0",
            ipfsCID:        "", // not pinned yet: skipped at registration
            sizeBytes:      40000000,
            inferencePrice: 0,
            description:    "CodeAlpaca-style instruction-following LoRA.",
            license:        "Apache-2.0",
            tags:           _tags2("lora", "code")
        });

        list[3] = StarterModel({
            name:           "deepseek-coder-1.3b-lora",
            framework:      "peft",
            version:        "1.0",
            ipfsCID:        "", // not pinned yet: skipped at registration
            sizeBytes:      55000000,
            inferencePrice: 0,
            description:    "DeepSeek-Coder 1.3B LoRA - compact, code-completion focused.",
            license:        "DeepSeek-License",
            tags:           _tags2("lora", "code")
        });

        list[4] = StarterModel({
            name:           "functionary-agent-lora",
            framework:      "peft",
            version:        "1.0",
            ipfsCID:        "", // not pinned yet: skipped at registration
            sizeBytes:      45000000,
            inferencePrice: 0,
            description:    "Functionary/Glaive-style tool-calling agent LoRA.",
            license:        "Apache-2.0",
            tags:           _tags2("lora", "agent")
        });
    }

    // ──────────────────────────────────────────────────────────────────
    // Run
    // ──────────────────────────────────────────────────────────────────

    function run() external {
        vm.startBroadcast();
        (, address registrar,) = vm.readCallers();
        registerAll(IModelRegistry(registryAddr()), registrar);
        vm.stopBroadcast();
    }

    /// @notice Register every starter model and LoRA with a CID that `registrar`
    ///         has not registered yet, paying the fee the registry reports.
    function registerAll(IModelRegistry registry, address registrar) public {
        uint256 fee = registrationFee(address(registry));
        console.log("ModelRegistry %s fee per model (wei): %s", address(registry), fee);
        _registerBatch(registry, registrar, fee, _models(), "model");
        _registerBatch(registry, registrar, fee, _loras(), "lora");
    }

    /// @notice The starter models, for tests and the reroll-day check.
    function models() external pure returns (StarterModel[] memory) {
        return _models();
    }

    function _registerBatch(
        IModelRegistry registry,
        address registrar,
        uint256 fee,
        StarterModel[] memory items,
        string memory label
    ) internal {
        for (uint256 i = 0; i < items.length; i++) {
            StarterModel memory m = items[i];

            if (bytes(m.ipfsCID).length == 0) {
                console.log("skip %s [%s]: empty CID - pin to IPFS and edit the script", label, m.name);
                continue;
            }
            if (alreadyRegistered(address(registry), registrar, m.ipfsCID)) {
                console.log("skip %s [%s]: this registrar already registered its CID", label, m.name);
                continue;
            }

            // inputShape/outputShape stay empty: free-form fields the wallet UI does not read.
            IModelRegistry.ModelMetadata memory meta = IModelRegistry.ModelMetadata({
                description: m.description,
                inputShape:  new string[](0),
                outputShape: new string[](0),
                parameters:  0,
                license:     m.license,
                tags:        m.tags
            });

            try registry.registerModel{value: fee}(
                m.name,
                m.framework,
                m.version,
                m.ipfsCID,
                m.sizeBytes,
                m.inferencePrice,
                meta
            ) returns (bytes32 modelHash) {
                console.log("registered %s [%s]", label, m.name);
                console.logBytes32(modelHash);
            } catch Error(string memory reason) {
                console.log("FAILED %s [%s]: %s", label, m.name, reason);
            } catch (bytes memory) {
                console.log("FAILED %s [%s]: unknown revert", label, m.name);
            }
        }
    }

    // String-array literals are clunky in Solidity; small helpers keep
    // _models() readable.
    function _tags2(string memory a, string memory b) internal pure returns (string[] memory t) {
        t = new string[](2); t[0] = a; t[1] = b;
    }
    function _tags3(string memory a, string memory b, string memory c) internal pure returns (string[] memory t) {
        t = new string[](3); t[0] = a; t[1] = b; t[2] = c;
    }
}
