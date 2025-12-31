// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {FHE, euint256, externalEuint256} from "@fhevm/solidity/lib/FHE.sol";
import {ZamaEthereumConfig} from "@fhevm/solidity/config/ZamaConfig.sol";

/// @title Zetter - A Secure Dead Man's Switch Protocol with Hybrid Storage
/// @notice Supports TEXT (on-chain FHE or off-chain IPFS) and FILE (off-chain IPFS only)
contract Zetter is ZamaEthereumConfig {
    
    // ========================= 
    // CONSTANTS
    // ========================= 
    uint256 public constant MIN_HEARTBEAT = 1 minutes;
    uint256 public constant MAX_HEARTBEAT = 100 * 365 days; // 100 years
    
    // ========================= 
    // ENUMS
    // ========================= 
    enum PayloadType { TEXT, FILE }
    enum StorageMode { ONCHAIN_FHE, OFFCHAIN_IPFS }
    
    // ========================= 
    // STRUCTS
    // ========================= 
    struct Vault {
        address owner;
        address beneficiary;
        uint256 heartbeat;
        uint256 lastPing;
        bool claimed;
        bool exists;
        PayloadType payloadType;
        StorageMode storageMode;
        euint256 secret;  // For ONCHAIN_FHE (content) or OFFCHAIN_IPFS (AES key)
        string cid;       // Only for OFFCHAIN_IPFS
        string vaultName; // Optional user-friendly name
    }

    struct VaultReference {
        address owner;
        uint256 vaultId;
    }

    // ========================= 
    // STORAGE
    // ========================= 
    mapping(address => mapping(uint256 => Vault)) private vaults;
    mapping(address => uint256) public vaultCount;
    mapping(address => VaultReference[]) private beneficiaryVaults;
    
    uint256 private locked = 1;

    // ========================= 
    // EVENTS
    // ========================= 
    event VaultCreated(
        address indexed owner, 
        uint256 indexed vaultId, 
        address indexed beneficiary, 
        uint256 heartbeat,
        PayloadType payloadType,
        StorageMode storageMode
    );
    event Pinged(address indexed owner, uint256 indexed vaultId, uint256 timestamp);
    event Claimed(address indexed owner, uint256 indexed vaultId, address indexed beneficiary);
    event HeartbeatUpdated(address indexed owner, uint256 indexed vaultId, uint256 newHeartbeat);
    event BeneficiaryUpdated(address indexed owner, uint256 indexed vaultId, address oldBeneficiary, address newBeneficiary);
    event SecretUpdated(address indexed owner, uint256 indexed vaultId);
    event CIDUpdated(address indexed owner, uint256 indexed vaultId, string newCID);
    event VaultDeleted(address indexed owner, uint256 indexed vaultId);
    event VaultNamed(address indexed owner, uint256 indexed vaultId, string name);

    // ========================= 
    // ERRORS
    // ========================= 
    error VaultNotFound();
    error NotAuthorized();
    error NotClaimable();
    error InvalidHeartbeat();
    error AlreadyClaimed();
    error VaultStillActive();
    error ReentrancyGuard();
    error InvalidBeneficiary();
    error InvalidStorageMode();
    error InvalidPayloadType();
    error MissingFHEData();
    error MissingCID();

    // ========================= 
    // MODIFIERS
    // ========================= 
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

    // ========================= 
    // INTERNAL HELPERS
    // ========================= 
    function _addToBeneficiaryList(address _beneficiary, address _owner, uint256 _vaultId) internal {
        beneficiaryVaults[_beneficiary].push(VaultReference({
            owner: _owner,
            vaultId: _vaultId
        }));
    }

    function _updateBeneficiaryList(
        address _oldBeneficiary, 
        address _newBeneficiary, 
        address _owner, 
        uint256 _vaultId
    ) internal {
        VaultReference[] storage oldList = beneficiaryVaults[_oldBeneficiary];
        for (uint256 i = 0; i < oldList.length; i++) {
            if (oldList[i].owner == _owner && oldList[i].vaultId == _vaultId) {
                oldList[i] = oldList[oldList.length - 1];
                oldList.pop();
                break;
            }
        }
        _addToBeneficiaryList(_newBeneficiary, _owner, _vaultId);
    }

    function _removeFromBeneficiaryList(address _beneficiary, address _owner, uint256 _vaultId) internal {
        VaultReference[] storage list = beneficiaryVaults[_beneficiary];
        for (uint256 i = 0; i < list.length; i++) {
            if (list[i].owner == _owner && list[i].vaultId == _vaultId) {
                list[i] = list[list.length - 1];
                list.pop();
                break;
            }
        }
    }

    // ========================= 
    // VAULT CREATION - FIXED VERSION
    // ========================= 
    function createVault(
        uint256 _heartbeat,
        address _beneficiary,
        PayloadType _payloadType,
        StorageMode _storageMode,
        externalEuint256 _secret,
        bytes calldata _inputProof,
        string calldata _cid
    ) external nonReentrant validHeartbeat(_heartbeat) returns (uint256 vaultId) {
        
        // ✅ FIX 1: Validate beneficiary
        if (_beneficiary == address(0)) revert InvalidBeneficiary();
        if (_beneficiary == msg.sender) revert InvalidBeneficiary();

        // ✅ FIX 2: STORAGE RULES ENFORCEMENT
        if (_storageMode == StorageMode.ONCHAIN_FHE) {
            // Only TEXT allowed on-chain
            if (_payloadType != PayloadType.TEXT) revert InvalidPayloadType();
            // Must provide FHE data
            if (_inputProof.length == 0) revert MissingFHEData();
        } else if (_storageMode == StorageMode.OFFCHAIN_IPFS) {
            // Must provide CID for off-chain
            if (bytes(_cid).length == 0) revert MissingCID();
            // Must also provide FHE data for encrypted key handle
            if (_inputProof.length == 0) revert MissingFHEData();
        } else {
            revert InvalidStorageMode();
        }

        // Get vault ID
        vaultId = vaultCount[msg.sender];
        vaultCount[msg.sender]++;

        // ✅ FIX 3: ACTUALLY CREATE AND STORE THE VAULT
        Vault storage vault = vaults[msg.sender][vaultId];
        vault.owner = msg.sender;
        vault.beneficiary = _beneficiary;
        vault.heartbeat = _heartbeat;
        vault.lastPing = block.timestamp;
        vault.claimed = false;
        vault.exists = true;  // ← CRITICAL: Mark as exists
        vault.payloadType = _payloadType;
        vault.storageMode = _storageMode;

        // Handle storage based on mode
        if (_storageMode == StorageMode.ONCHAIN_FHE) {
            euint256 encryptedSecret = FHE.fromExternal(_secret, _inputProof);
            FHE.allow(encryptedSecret, msg.sender);
            FHE.allowThis(encryptedSecret);
            vault.secret = encryptedSecret;
            vault.cid = "";
        } else {
            // IPFS mode: Store encrypted AES key handle and grant permissions
            euint256 encryptedSecret = FHE.fromExternal(_secret, _inputProof);
            FHE.allow(encryptedSecret, msg.sender);      // Owner can decrypt
            FHE.allow(encryptedSecret, _beneficiary);    // Beneficiary can decrypt
            FHE.allowThis(encryptedSecret);
            vault.secret = encryptedSecret;
            vault.cid = _cid;
        }

        // ✅ FIX 4: Add to beneficiary tracking
        _addToBeneficiaryList(_beneficiary, msg.sender, vaultId);

        // ✅ FIX 5: Emit event
        emit VaultCreated(
            msg.sender, 
            vaultId, 
            _beneficiary, 
            _heartbeat,
            _payloadType,
            _storageMode
        );
    }

    // ========================= 
    // VAULT MANAGEMENT
    // ========================= 
    function setHeartbeat(uint256 _vaultId, uint256 _newHeartbeat) 
        external 
        nonReentrant
        onlyVaultOwner(_vaultId) 
        validHeartbeat(_newHeartbeat) 
    {
        Vault storage vault = vaults[msg.sender][_vaultId];
        if (vault.claimed) revert AlreadyClaimed();
        
        vault.heartbeat = _newHeartbeat;
        vault.lastPing = block.timestamp;
        
        emit HeartbeatUpdated(msg.sender, _vaultId, _newHeartbeat);
    }

    function setBeneficiary(uint256 _vaultId, address _newBeneficiary) 
        external 
        nonReentrant
        onlyVaultOwner(_vaultId) 
    {
        if (_newBeneficiary == address(0)) revert InvalidBeneficiary();
        if (_newBeneficiary == msg.sender) revert InvalidBeneficiary();
        
        Vault storage vault = vaults[msg.sender][_vaultId];
        if (vault.claimed) revert AlreadyClaimed();
        
        address oldBeneficiary = vault.beneficiary;
        vault.beneficiary = _newBeneficiary;
        
        // Grant FHE access to new beneficiary
        FHE.allow(vault.secret, _newBeneficiary);
        
        _updateBeneficiaryList(oldBeneficiary, _newBeneficiary, msg.sender, _vaultId);
        
        emit BeneficiaryUpdated(msg.sender, _vaultId, oldBeneficiary, _newBeneficiary);
    }

    function updateSecret(
        uint256 _vaultId,
        externalEuint256 _newSecret,
        bytes calldata _inputProof
    ) external nonReentrant onlyVaultOwner(_vaultId) {
        Vault storage vault = vaults[msg.sender][_vaultId];
        
        if (vault.claimed) revert AlreadyClaimed();
        if (vault.storageMode != StorageMode.ONCHAIN_FHE) revert InvalidStorageMode();
        if (vault.payloadType != PayloadType.TEXT) revert InvalidPayloadType();

        euint256 encryptedSecret = FHE.fromExternal(_newSecret, _inputProof);
        FHE.allow(encryptedSecret, msg.sender);
        FHE.allowThis(encryptedSecret);
        
        vault.secret = encryptedSecret;
        vault.lastPing = block.timestamp;
        
        emit SecretUpdated(msg.sender, _vaultId);
    }

    function updateCID(
        uint256 _vaultId,
        string calldata _newCID
    ) external nonReentrant onlyVaultOwner(_vaultId) {
        Vault storage vault = vaults[msg.sender][_vaultId];
        
        if (vault.claimed) revert AlreadyClaimed();
        if (vault.storageMode != StorageMode.OFFCHAIN_IPFS) revert InvalidStorageMode();
        if (bytes(_newCID).length == 0) revert MissingCID();
        
        vault.cid = _newCID;
        vault.lastPing = block.timestamp;
        
        emit CIDUpdated(msg.sender, _vaultId, _newCID);
    }

    function setVaultName(
        uint256 _vaultId,
        string calldata _name
    ) external nonReentrant onlyVaultOwner(_vaultId) {
        Vault storage vault = vaults[msg.sender][_vaultId];
        
        if (vault.claimed) revert AlreadyClaimed();
        
        vault.vaultName = _name;
        
        emit VaultNamed(msg.sender, _vaultId, _name);
    }

    function ping(uint256 _vaultId) 
        external 
        nonReentrant 
        onlyVaultOwner(_vaultId) 
    {
        Vault storage vault = vaults[msg.sender][_vaultId];
        if (vault.claimed) revert AlreadyClaimed();
        
        vault.lastPing = block.timestamp;
        emit Pinged(msg.sender, _vaultId, block.timestamp);
    }

    // ========================= 
    // CLAIMING - COMPLETE FUNCTION
    // ========================= 
    function claim(address _owner, uint256 _vaultId) 
        external 
        nonReentrant 
    {
        Vault storage vault = vaults[_owner][_vaultId];
        
        if (!vault.exists) revert VaultNotFound();
        if (msg.sender != vault.beneficiary) revert NotAuthorized();
        if (vault.claimed) revert AlreadyClaimed();
        
        // Check time condition
        if (block.timestamp <= vault.lastPing + vault.heartbeat) {
            revert NotClaimable();
        }

        // Grant FHE access if on-chain
        if (vault.storageMode == StorageMode.ONCHAIN_FHE) {
            FHE.allow(vault.secret, msg.sender);
        }
        
        vault.claimed = true;
        emit Claimed(_owner, _vaultId, msg.sender);
    }

    function deleteVault(uint256 _vaultId) 
        external 
        nonReentrant 
        onlyVaultOwner(_vaultId) 
    {
        Vault storage vault = vaults[msg.sender][_vaultId];
        
        if (!vault.claimed) {
            revert VaultStillActive();
        }
        
        _removeFromBeneficiaryList(vault.beneficiary, msg.sender, _vaultId);
        delete vaults[msg.sender][_vaultId];
        
        emit VaultDeleted(msg.sender, _vaultId);
    }

    // ========================= 
    // VIEW FUNCTIONS
    // ========================= 
    function hasVault(address _owner, uint256 _vaultId) 
        external 
        view 
        returns (bool) 
    {
        return vaults[_owner][_vaultId].exists;
    }

    function getVaultDetails(address _owner, uint256 _vaultId) 
        external 
        view 
        returns (
            uint256 heartbeat, 
            uint256 lastPing, 
            address beneficiary, 
            bool claimed,
            bool isClaimable,
            PayloadType payloadType,
            StorageMode storageMode
        ) 
    {
        Vault storage vault = vaults[_owner][_vaultId];
        if (!vault.exists) revert VaultNotFound();
        
        isClaimable = block.timestamp > vault.lastPing + vault.heartbeat && !vault.claimed;
        
        return (
            vault.heartbeat, 
            vault.lastPing, 
            vault.beneficiary, 
            vault.claimed,
            isClaimable,
            vault.payloadType,
            vault.storageMode
        );
    }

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

    function getOwnerVaults(address _owner) 
        external 
        view 
        returns (uint256[] memory vaultIds) 
    {
        uint256 count = vaultCount[_owner];
        vaultIds = new uint256[](count);
        
        for (uint256 i = 0; i < count; i++) {
            vaultIds[i] = i;
        }
        
        return vaultIds;
    }

    function getMyBeneficiaryVaults() 
        external 
        view 
        returns (address[] memory owners, uint256[] memory vaultIds) 
    {
        VaultReference[] storage refs = beneficiaryVaults[msg.sender];
        uint256 count = refs.length;
        
        owners = new address[](count);
        vaultIds = new uint256[](count);
        
        for (uint256 i = 0; i < count; i++) {
            owners[i] = refs[i].owner;
            vaultIds[i] = refs[i].vaultId;
        }
        
        return (owners, vaultIds);
    }

    function getBeneficiaryVaults(address _beneficiary) 
        external 
        view 
        returns (address[] memory owners, uint256[] memory vaultIds) 
    {
        VaultReference[] storage refs = beneficiaryVaults[_beneficiary];
        uint256 count = refs.length;
        
        owners = new address[](count);
        vaultIds = new uint256[](count);
        
        for (uint256 i = 0; i < count; i++) {
            owners[i] = refs[i].owner;
            vaultIds[i] = refs[i].vaultId;
        }
        
        return (owners, vaultIds);
    }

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

    // ========================= 
    // PROTECTED DATA ACCESS - FIXED
    // ========================= 
    
    /// @notice Get encrypted secret (works for both ONCHAIN_FHE and OFFCHAIN_IPFS)
    function getSecret(address _owner, uint256 _vaultId) 
        external 
        view 
        returns (euint256) 
    {
        Vault storage vault = vaults[_owner][_vaultId];
        if (!vault.exists) revert VaultNotFound();
        
        bool isOwner = msg.sender == _owner;
        bool isBeneficiary = msg.sender == vault.beneficiary;
        bool isClaimableOrClaimed = vault.claimed || 
            block.timestamp > vault.lastPing + vault.heartbeat;
        
        if (!isOwner && !(isBeneficiary && isClaimableOrClaimed)) {
            revert NotAuthorized();
        }
        
        return vault.secret;
    }

    /// @notice ✅ FIX 7: Get IPFS CID with proper validation
    function getCID(address _owner, uint256 _vaultId) 
        external 
        view 
        returns (string memory) 
    {
        Vault storage vault = vaults[_owner][_vaultId];
        if (!vault.exists) revert VaultNotFound();
        
        // ✅ CRITICAL FIX: Validate storage mode
        if (vault.storageMode != StorageMode.OFFCHAIN_IPFS) revert InvalidStorageMode();
        
        bool isOwner = msg.sender == _owner;
        bool isBeneficiary = msg.sender == vault.beneficiary;
        bool isClaimableOrClaimed = vault.claimed || 
            block.timestamp > vault.lastPing + vault.heartbeat;
        
        if (!isOwner && !(isBeneficiary && isClaimableOrClaimed)) {
            revert NotAuthorized();
        }
        
        return vault.cid;
    }

    /// @notice Get vault name
    function getVaultName(address _owner, uint256 _vaultId) 
        external 
        view 
        returns (string memory) 
    {
        Vault storage vault = vaults[_owner][_vaultId];
        if (!vault.exists) revert VaultNotFound();
        
        return vault.vaultName;
    }
}