// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {FHE, euint256, externalEuint256} from "@fhevm/solidity/lib/FHE.sol";
import {ZamaEthereumConfig} from "@fhevm/solidity/config/ZamaConfig.sol";

/// @title Zetter - A Dead Man's Switch Protocol (Hardened Version)
contract Zetter is ZamaEthereumConfig {
    
    // Constants for heartbeat validation
    uint256 public constant MIN_HEARTBEAT = 1 minutes;
    uint256 public constant MAX_HEARTBEAT = 100 * 365 days; // 100 years
    
    struct Vault {
        euint256 secret;
        uint256 heartbeat; // Duration in seconds
        uint256 lastPing;  // Timestamp
        address beneficiary;
        bool exists;
        bool claimed;
    }

    // Mapping from Owner Address => Vault ID => Vault
    mapping(address => mapping(uint256 => Vault)) private vaults;
    
    // Track number of vaults per owner
    mapping(address => uint256) public vaultCount;
    
    // Reentrancy guard
    uint256 private locked = 1;

    // Events
    event VaultCreated(address indexed owner, uint256 indexed vaultId, address indexed beneficiary, uint256 heartbeat);
    event Pinged(address indexed owner, uint256 indexed vaultId, uint256 timestamp);
    event Claimed(address indexed owner, uint256 indexed vaultId, address indexed beneficiary);
    event HeartbeatUpdated(address indexed owner, uint256 indexed vaultId, uint256 newHeartbeat);
    event BeneficiaryUpdated(address indexed owner, uint256 indexed vaultId, address newBeneficiary);
    event SecretUpdated(address indexed owner, uint256 indexed vaultId);
    event VaultDeleted(address indexed owner, uint256 indexed vaultId);

    // Errors
    error VaultNotFound();
    error NotAuthorized();
    error NotClaimable();
    error InvalidHeartbeat();
    error AlreadyClaimed();
    error VaultStillActive();
    error ReentrancyGuard();

    modifier nonReentrant() {
        if (locked != 1) revert ReentrancyGuard();
        locked = 2;
        _;
        locked = 1;
    }

    modifier onlyVaultOwner(uint256 _vaultId) {
        if (!vaults[msg.sender][_vaultId].exists) revert VaultNotFound();
        _;
    }

    modifier validHeartbeat(uint256 _heartbeat) {
        if (_heartbeat < MIN_HEARTBEAT || _heartbeat > MAX_HEARTBEAT) {
            revert InvalidHeartbeat();
        }
        _;
    }

    /// @notice Create a new vault with an encrypted secret.
    /// @param _heartbeat Duration in seconds before the switch triggers (1 minute to 100 years).
    /// @param _beneficiary The address that can claim the secret.
    /// @param _secret The encrypted secret (input ciphertext).
    /// @param inputProof The ZK proof for the input.
    /// @return vaultId The ID of the created vault.
    function createVault(
        uint256 _heartbeat,
        address _beneficiary,
        externalEuint256 _secret,
        bytes calldata inputProof
    ) external nonReentrant validHeartbeat(_heartbeat) returns (uint256 vaultId) {
        require(_beneficiary != address(0), "Invalid beneficiary");
        require(_beneficiary != msg.sender, "Cannot be own beneficiary");

        euint256 encryptedSecret = FHE.fromExternal(_secret, inputProof);
        
        // Grant access to the owner (sender)
        FHE.allow(encryptedSecret, msg.sender);
        FHE.allowThis(encryptedSecret);

        vaultId = vaultCount[msg.sender];
        vaultCount[msg.sender]++;

        vaults[msg.sender][vaultId] = Vault({
            secret: encryptedSecret,
            heartbeat: _heartbeat,
            lastPing: block.timestamp,
            beneficiary: _beneficiary,
            exists: true,
            claimed: false
        });

        emit VaultCreated(msg.sender, vaultId, _beneficiary, _heartbeat);
    }

    /// @notice Update the heartbeat duration.
    /// @param _vaultId The vault ID to update.
    /// @param _newHeartbeat New heartbeat duration.
    function setHeartbeat(uint256 _vaultId, uint256 _newHeartbeat) 
        external 
        nonReentrant
        onlyVaultOwner(_vaultId) 
        validHeartbeat(_newHeartbeat) 
    {
        Vault storage vault = vaults[msg.sender][_vaultId];
        
        if (vault.claimed) revert AlreadyClaimed();
        
        vault.heartbeat = _newHeartbeat;
        vault.lastPing = block.timestamp; // Reset timer
        
        emit HeartbeatUpdated(msg.sender, _vaultId, _newHeartbeat);
    }

    /// @notice Update the beneficiary address.
    /// @param _vaultId The vault ID to update.
    /// @param _newBeneficiary New beneficiary address.
    function setBeneficiary(uint256 _vaultId, address _newBeneficiary) 
        external 
        nonReentrant
        onlyVaultOwner(_vaultId) 
    {
        require(_newBeneficiary != address(0), "Invalid beneficiary");
        require(_newBeneficiary != msg.sender, "Cannot be own beneficiary");
        
        Vault storage vault = vaults[msg.sender][_vaultId];
        
        if (vault.claimed) revert AlreadyClaimed();
        
        vault.beneficiary = _newBeneficiary;
        
        emit BeneficiaryUpdated(msg.sender, _vaultId, _newBeneficiary);
    }

    /// @notice Update the encrypted secret.
    /// @param _vaultId The vault ID to update.
    /// @param _newSecret The new encrypted secret.
    /// @param inputProof The ZK proof for the input.
    function updateSecret(
        uint256 _vaultId,
        externalEuint256 _newSecret,
        bytes calldata inputProof
    ) external nonReentrant onlyVaultOwner(_vaultId) {
        Vault storage vault = vaults[msg.sender][_vaultId];
        
        if (vault.claimed) revert AlreadyClaimed();

        euint256 encryptedSecret = FHE.fromExternal(_newSecret, inputProof);
        
        // Grant access to the owner
        FHE.allow(encryptedSecret, msg.sender);
        FHE.allowThis(encryptedSecret);
        
        vault.secret = encryptedSecret;
        vault.lastPing = block.timestamp; // Reset timer on secret update
        
        emit SecretUpdated(msg.sender, _vaultId);
    }

    /// @notice Ping the switch to keep it alive.
    /// @param _vaultId The vault ID to ping.
    function ping(uint256 _vaultId) external nonReentrant onlyVaultOwner(_vaultId) {
        Vault storage vault = vaults[msg.sender][_vaultId];
        
        if (vault.claimed) revert AlreadyClaimed();
        
        vault.lastPing = block.timestamp;
        
        emit Pinged(msg.sender, _vaultId, block.timestamp);
    }

    /// @notice Claim the secret of a specific owner's vault.
    /// @param _owner The address of the vault owner.
    /// @param _vaultId The vault ID to claim.
    function claim(address _owner, uint256 _vaultId) external nonReentrant {
        Vault storage vault = vaults[_owner][_vaultId];
        
        if (!vault.exists) revert VaultNotFound();
        if (msg.sender != vault.beneficiary) revert NotAuthorized();
        if (vault.claimed) revert AlreadyClaimed();
        
        // Check time condition: Current time > Last Ping + Heartbeat
        if (block.timestamp <= vault.lastPing + vault.heartbeat) {
            revert NotClaimable();
        }

        // Grant access to the beneficiary (caller)
        FHE.allow(vault.secret, msg.sender);
        
        vault.claimed = true;
        
        emit Claimed(_owner, _vaultId, msg.sender);
    }

    /// @notice Delete a vault (only after it's been claimed or by owner if not claimed).
    /// @param _vaultId The vault ID to delete.
    function deleteVault(uint256 _vaultId) external nonReentrant onlyVaultOwner(_vaultId) {
        Vault storage vault = vaults[msg.sender][_vaultId];
        
        // Owner can only delete if claimed
        if (!vault.claimed) {
            revert VaultStillActive();
        }
        
        delete vaults[msg.sender][_vaultId];
        
        emit VaultDeleted(msg.sender, _vaultId);
    }

    // --- View Functions ---

    /// @notice Check if a vault exists for an owner.
    /// @param _owner The owner address.
    /// @param _vaultId The vault ID.
    function hasVault(address _owner, uint256 _vaultId) external view returns (bool) {
        return vaults[_owner][_vaultId].exists;
    }

    /// @notice Get public vault details (excluding secret).
    /// @param _owner The owner address.
    /// @param _vaultId The vault ID.
    function getVaultDetails(address _owner, uint256 _vaultId) external view returns (
        uint256 heartbeat, 
        uint256 lastPing, 
        address beneficiary, 
        bool claimed,
        bool isClaimable
    ) {
        Vault storage vault = vaults[_owner][_vaultId];
        if (!vault.exists) revert VaultNotFound();
        
        isClaimable = block.timestamp > vault.lastPing + vault.heartbeat && !vault.claimed;
        
        return (
            vault.heartbeat, 
            vault.lastPing, 
            vault.beneficiary, 
            vault.claimed,
            isClaimable
        );
    }

    /// @notice Get the time remaining until the vault becomes claimable.
    /// @param _owner The owner address.
    /// @param _vaultId The vault ID.
    /// @return timeRemaining Seconds until claimable (0 if already claimable).
    function getTimeUntilClaimable(address _owner, uint256 _vaultId) 
        external 
        view 
        returns (uint256 timeRemaining) 
    {
        Vault storage vault = vaults[_owner][_vaultId];
        if (!vault.exists) revert VaultNotFound();
        
        uint256 claimableTime = vault.lastPing + vault.heartbeat;
        
        if (block.timestamp >= claimableTime) {
            return 0;
        }
        
        return claimableTime - block.timestamp;
    }

    /// @notice Get the encrypted secret with proper access control.
    /// @dev Only callable by owner or beneficiary (if claimable/claimed).
    /// @param _owner The owner address.
    /// @param _vaultId The vault ID.
    function getSecret(address _owner, uint256 _vaultId) external view returns (euint256) {
        Vault storage vault = vaults[_owner][_vaultId];
        if (!vault.exists) revert VaultNotFound();
        
        bool isOwner = msg.sender == _owner;
        bool isBeneficiary = msg.sender == vault.beneficiary;
        bool isClaimableOrClaimed = vault.claimed || 
            block.timestamp > vault.lastPing + vault.heartbeat;
        
        // Access control: Owner can always access, beneficiary only if claimable/claimed
        if (!isOwner && !(isBeneficiary && isClaimableOrClaimed)) {
            revert NotAuthorized();
        }
        
        return vault.secret;
    }

    /// @notice Check if a specific address can claim a vault.
    /// @param _owner The owner address.
    /// @param _vaultId The vault ID.
    /// @param _claimer The address attempting to claim.
    function canClaim(address _owner, uint256 _vaultId, address _claimer) 
        external 
        view 
        returns (bool) 
    {
        Vault storage vault = vaults[_owner][_vaultId];
        
        if (!vault.exists) return false;
        if (vault.claimed) return false;
        if (_claimer != vault.beneficiary) return false;
        if (block.timestamp <= vault.lastPing + vault.heartbeat) return false;
        
        return true;
    }

    /// @notice Get all vault IDs for an owner.
    /// @param _owner The owner address.
    /// @return vaultIds Array of vault IDs (includes deleted vaults, check exists).
    function getOwnerVaults(address _owner) external view returns (uint256[] memory vaultIds) {
        uint256 count = vaultCount[_owner];
        vaultIds = new uint256[](count);
        
        for (uint256 i = 0; i < count; i++) {
            vaultIds[i] = i;
        }
        
        return vaultIds;
    }
}