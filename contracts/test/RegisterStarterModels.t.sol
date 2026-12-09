// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {IModelRegistry} from "../src/interfaces/IModelRegistry.sol";
import {RegisterStarterModels, IModelRegistryStarterReads} from "../script/RegisterStarterModels.s.sol";

/// X20 (0.6.0 reroll day): the starter script registers the two Gemma models Citrate Core
/// downloads, with the core pins, pays the fee the deployed registry reports, and never
/// registers the same CID twice for one registrar.
contract RegisterStarterModelsTest is Test {
    ModelRegistry internal registry;
    RegisterStarterModels internal script;

    function setUp() public {
        registry = new ModelRegistry(address(this));
        script = new RegisterStarterModels();
        vm.deal(address(script), 100 ether);
    }

    function _withCid() internal view returns (uint256 n) {
        RegisterStarterModels.StarterModel[] memory m = script.models();
        for (uint256 i = 0; i < m.length; i++) if (bytes(m[i].ipfsCID).length > 0) n++;
    }

    function test_gemma_entries_carry_the_core_pins() public view {
        RegisterStarterModels.StarterModel[] memory m = script.models();
        // citrate-core src-tauri/src/model.rs DEFAULT_PIN and SMALL_PIN.
        assertEq(m[0].name, "gemma-4-E4B-it-Q4_0");
        assertEq(m[0].sizeBytes, 4_590_807_392);
        assertEq(m[0].version, "8903cb408c7df39cde2ed15fac397e6d7be92951");
        assertEq(m[0].ipfsCID, "QmPDPu1PiGGToVcJEviGg8XMLT6EffPPFaLri6mnev6yRB");
        assertEq(m[1].name, "gemma-4-E2B-it-Q4_0");
        assertEq(m[1].sizeBytes, 2_841_481_184);
        assertEq(m[1].version, "2a8538c2e2d4687953a86c422c7c623cfd022880");
        assertEq(m[1].ipfsCID, "QmRDDnx3QArkchKyiNZxMeFfcRhotSKnnGCAed8CmTzuxL");
        // Only the Gemma pair is pinned: every other entry is skipped on the reroll day.
        assertEq(_withCid(), 2);
    }

    function test_pays_the_fee_the_registry_reports() public {
        uint256 fee = registry.REGISTRATION_FEE();
        script.registerAll(IModelRegistry(address(registry)), address(script));
        assertEq(address(registry).balance, 2 * fee);
        assertEq(registry.getModelsByOwner(address(script)).length, 2);
    }

    function test_fee_follows_the_registry_not_a_literal() public {
        // A registry reporting another fee (the supply-scale change) gets exactly that fee.
        uint256 reported = registry.REGISTRATION_FEE() * 3;
        vm.mockCall(
            address(registry),
            abi.encodeWithSelector(IModelRegistryStarterReads.REGISTRATION_FEE.selector),
            abi.encode(reported)
        );
        assertEq(script.registrationFee(address(registry)), reported);
        script.registerAll(IModelRegistry(address(registry)), address(script));
        assertEq(address(registry).balance, 2 * reported);
    }

    function test_rerun_registers_nothing_twice() public {
        uint256 fee = registry.REGISTRATION_FEE();
        script.registerAll(IModelRegistry(address(registry)), address(script));
        vm.warp(block.timestamp + 60); // a new block time would make a fresh model hash
        script.registerAll(IModelRegistry(address(registry)), address(script));
        assertEq(registry.getModelsByOwner(address(script)).length, 2);
        assertEq(address(registry).balance, 2 * fee);
        assertTrue(script.alreadyRegistered(address(registry), address(script), script.GEMMA_E4B_CID()));
        assertFalse(script.alreadyRegistered(address(registry), address(0xBEEF), script.GEMMA_E4B_CID()));
    }

    function test_no_fee_getter_is_an_error_not_a_default() public {
        vm.expectRevert();
        script.registrationFee(address(0xDEAD));
    }
}
