// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.26;

import {Test} from "forge-std/Test.sol";
import {SaltEconomics as E} from "../../src/lib/SaltEconomics.sol";
import {ModelRegistry} from "../../src/ModelRegistry.sol";
import {IModelRegistry} from "../../src/interfaces/IModelRegistry.sol";
import {InferenceRouter} from "../../src/InferenceRouter.sol";

/// @title Block0FeeScale: SALT SUPPLY SCALE for the block-0 ModelRegistry and InferenceRouter
/// @notice TOK1B X20 (owner L5 Q2; block-0 keep list, lead decision 2026-11-30). Every SALT
///         amount in these two contracts comes from the generated SaltEconomics constants
///         (economics/salt-economics.toml), at 1/1000 of the 1T-era values, never a literal.
contract Block0FeeScaleTest is Test {
    // The 1T-era values, used only to prove the exact 1/1000 scale.
    uint256 internal constant OLD_REGISTRATION_FEE = 0.1 ether;
    uint256 internal constant OLD_MIN_PROVIDER_STAKE = 100 ether;
    uint256 internal constant SCALE = 1000;

    ModelRegistry internal registry;
    InferenceRouter internal router;
    address internal user = address(0xBB22);

    function setUp() public {
        registry = new ModelRegistry(address(this));
        router = new InferenceRouter(address(0), address(this));
        vm.deal(user, 1000 * E.GRAINS_PER_SALT);
    }

    function _meta() internal pure returns (IModelRegistry.ModelMetadata memory m) {
        string[] memory s = new string[](1);
        s[0] = "x";
        m = IModelRegistry.ModelMetadata({
            description: "d", inputShape: s, outputShape: s, parameters: 1, license: "Apache-2.0", tags: s
        });
    }

    function test_generatedValuesAreTheOneThousandthScale() public pure {
        assertEq(E.FEES_MODEL_REGISTRATION_FEE_GRAINS, 1e14, "0.0001 SALT");
        assertEq(E.FEES_MODEL_REGISTRATION_FEE_GRAINS * SCALE, OLD_REGISTRATION_FEE, "exactly 1/1000");
        assertEq(E.FEES_INFERENCE_PROVIDER_MIN_STAKE_GRAINS, 1e17, "0.1 SALT");
        assertEq(E.FEES_INFERENCE_PROVIDER_MIN_STAKE_GRAINS * SCALE, OLD_MIN_PROVIDER_STAKE, "exactly 1/1000");
        // No rounding to zero at the live scale.
        assertGt(E.FEES_MODEL_REGISTRATION_FEE_GRAINS, 0);
        assertGt(E.FEES_INFERENCE_PROVIDER_MIN_STAKE_GRAINS, 0);
    }

    function test_registryReadsTheGeneratedFee() public view {
        assertEq(registry.REGISTRATION_FEE(), E.FEES_MODEL_REGISTRATION_FEE_GRAINS);
    }

    function test_registryEnforcesTheScaledFee() public {
        uint256 fee = registry.REGISTRATION_FEE();
        vm.prank(user);
        vm.expectRevert(bytes("Insufficient registration fee"));
        registry.registerModel{value: fee - 1}("N", "Fw", "1", "cid", 1, 0, _meta());
        vm.prank(user);
        registry.registerModel{value: fee}("N", "Fw", "1", "cid", 1, 0, _meta());
    }

    function test_routerDefaultStakeIsGenerated() public view {
        assertEq(router.minProviderStake(), E.FEES_INFERENCE_PROVIDER_MIN_STAKE_GRAINS);
    }

    function test_routerEnforcesTheScaledStake() public {
        bytes32[] memory models = new bytes32[](1);
        models[0] = keccak256("m");
        uint256 stake = router.minProviderStake();
        vm.prank(user);
        vm.expectRevert(bytes("Insufficient stake"));
        router.registerProvider{value: stake - 1}("http://p", 1, models);
        vm.prank(user);
        router.registerProvider{value: stake}("http://p", 1, models);
    }
}
