#![no_std]

use soroban_sdk::{
    auth::{Context, ContractContext, CustomAccountInterface},
    contract, contractclient, contracterror, contractevent, contractimpl, contracttype,
    crypto::Hash,
    token::TokenClient,
    Address, Bytes, BytesN, Env, MuxedAddress, String, Symbol, TryFromVal, Vec,
};

/// Domain-separation context bound into every NIST FIPS 204 ML-DSA-65 signature
/// verified by QuasarVault on Stellar Protocol 30 ("Bell").
pub const PQ_DOMAIN_CONTEXT: &[u8] = b"QuasarVault:Protocol30:v1";

const INSTANCE_TTL_THRESHOLD: u32 = 17_280;
const INSTANCE_TTL_EXTEND: u32 = 518_400;
const PERSISTENT_TTL_THRESHOLD: u32 = 17_280;
const PERSISTENT_TTL_EXTEND: u32 = 518_400;

#[contractclient(name = "PriceGuardClient")]
pub trait PriceGuardInterface {
    fn quote_usd_value(env: Env, asset: Address, amount: i128, decimals: u32) -> i128;
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum VaultError {
    NotInitialized = 1,
    InvalidConfig = 2,
    VaultFrozen = 3,
    RecoveryDisabled = 4,
    UnauthorizedContext = 5,
    ClassicalKeyMismatch = 6,
    SessionNotFound = 7,
    SessionRevoked = 8,
    SessionExpired = 9,
    SubAccountScopeViolation = 10,
    TokenNotAllowed = 11,
    RecipientNotAllowed = 12,
    OracleGuardRejected = 13,
    PerTxLimitExceeded = 14,
    QuantumSignatureRequired = 15,
    WindowLimitExceeded = 16,
    InvalidAmount = 17,
    WrongDestinationContract = 18,
    InsufficientSubAccountBalance = 19,
    InvoiceAlreadyExists = 20,
    InvoiceNotFound = 21,
    InvoiceExpired = 22,
    InvoiceTokenMismatch = 23,
    MathOverflow = 24,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClassicalPublicKey {
    Ed25519(BytesN<32>),
    Secp256r1(BytesN<65>),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClassicalSig {
    Ed25519(BytesN<64>),
    Secp256r1(BytesN<64>),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum QuasarSignature {
    /// Institutional hybrid dual-signature: classical (Ed25519 / WebAuthn Passkey)
    /// + NIST FIPS 204 ML-DSA-65 post-quantum lattice signature.
    HybridGuardian(ClassicalSig, BytesN<3309>),
    /// Post-quantum-only emergency override: rotates a compromised classical key or
    /// freezes the vault using solely the NIST FIPS 204 ML-DSA-65 root key.
    QuantumRecovery(BytesN<3309>),
    /// Time-bounded, USD-budget-capped, allowlist-scoped AI Agent / Operator session key.
    AgentSession(u32, ClassicalSig),
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultConfig {
    pub classical_guardian: ClassicalPublicKey,
    pub pq_verifying_key: BytesN<1952>,
    pub price_guard: Address,
    pub quantum_threshold_usd_e7: i128,
    pub allow_pq_recovery: bool,
    pub frozen: bool,
    pub total_muxed_deposits: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentPolicyInput {
    pub signer: ClassicalPublicKey,
    pub allowed_sub_account: Option<u64>,
    pub allowed_tokens: Vec<Address>,
    pub allowed_recipients: Vec<Address>,
    pub max_tx_usd_e7: i128,
    pub max_window_usd_e7: i128,
    pub window_seconds: u64,
    pub expires_at: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentPolicy {
    pub session_id: u32,
    pub signer: ClassicalPublicKey,
    pub allowed_sub_account: Option<u64>,
    pub allowed_tokens: Vec<Address>,
    pub allowed_recipients: Vec<Address>,
    pub max_tx_usd_e7: i128,
    pub max_window_usd_e7: i128,
    pub window_seconds: u64,
    pub window_index: u64,
    pub window_spent_usd_e7: i128,
    pub expires_at: u64,
    pub active: bool,
}

#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum InvoiceStatus {
    NoInvoice = 0,
    Pending = 1,
    PartiallyPaid = 2,
    Settled = 3,
    Cancelled = 4,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvoiceRecord {
    pub sub_account_id: u64,
    pub token: Address,
    pub expected_amount: i128,
    pub received_amount: i128,
    pub expires_at: u64,
    pub label: Symbol,
    pub status: InvoiceStatus,
    pub last_payer: Option<Address>,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DepositReceipt {
    pub sub_account_id: u64,
    pub token: Address,
    pub amount: i128,
    pub new_sub_account_balance: i128,
    pub destination_strkey: String,
    pub invoice_status: InvoiceStatus,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Config,
    TokenDecimals(Address),
    AgentSession(u32),
    SubBalance(u64, Address),
    TotalTokenBalance(Address),
    Invoice(u64),
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MuxedDepositEvent {
    #[topic]
    pub sub_account_id: u64,
    #[topic]
    pub token: Address,
    pub depositor: Address,
    pub amount: i128,
    pub destination_strkey: String,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubAccountPayoutEvent {
    #[topic]
    pub sub_account_id: u64,
    #[topic]
    pub token: Address,
    pub recipient_strkey: String,
    pub amount: i128,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentSessionUpdatedEvent {
    #[topic]
    pub session_id: u32,
    pub active: bool,
    pub max_window_usd_e7: i128,
    pub expires_at: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuardianRotatedEvent {
    pub via_quantum_recovery: bool,
    pub frozen: bool,
}

#[contract]
pub struct QuasarVault;

#[contractimpl]
impl QuasarVault {
    pub fn __constructor(
        env: Env,
        classical_guardian: ClassicalPublicKey,
        pq_verifying_key: BytesN<1952>,
        price_guard: Address,
        quantum_threshold_usd_e7: i128,
        allow_pq_recovery: bool,
    ) -> Result<(), VaultError> {
        if quantum_threshold_usd_e7 <= 0 {
            return Err(VaultError::InvalidConfig);
        }
        let cfg = VaultConfig {
            classical_guardian,
            pq_verifying_key,
            price_guard,
            quantum_threshold_usd_e7,
            allow_pq_recovery,
            frozen: false,
            total_muxed_deposits: 0,
        };
        env.storage().instance().set(&DataKey::Config, &cfg);
        bump_instance(&env);
        Ok(())
    }

    pub fn register_token_decimals(
        env: Env,
        token: Address,
        decimals: u32,
    ) -> Result<(), VaultError> {
        env.current_contract_address().require_auth();
        if decimals > 30 {
            return Err(VaultError::InvalidConfig);
        }
        let key = DataKey::TokenDecimals(token);
        env.storage().persistent().set(&key, &decimals);
        bump_persistent(&env, &key);
        bump_instance(&env);
        Ok(())
    }

    pub fn upsert_agent_policy(
        env: Env,
        session_id: u32,
        input: AgentPolicyInput,
    ) -> Result<AgentPolicy, VaultError> {
        env.current_contract_address().require_auth();
        let cfg = load_config(&env)?;
        if input.max_tx_usd_e7 <= 0
            || input.max_window_usd_e7 < input.max_tx_usd_e7
            || input.window_seconds == 0
            || input.max_tx_usd_e7 > cfg.quantum_threshold_usd_e7
        {
            return Err(VaultError::InvalidConfig);
        }
        let now = env.ledger().timestamp();
        let policy = AgentPolicy {
            session_id,
            signer: input.signer,
            allowed_sub_account: input.allowed_sub_account,
            allowed_tokens: input.allowed_tokens,
            allowed_recipients: input.allowed_recipients,
            max_tx_usd_e7: input.max_tx_usd_e7,
            max_window_usd_e7: input.max_window_usd_e7,
            window_seconds: input.window_seconds,
            window_index: now / input.window_seconds,
            window_spent_usd_e7: 0,
            expires_at: input.expires_at,
            active: true,
        };
        let key = DataKey::AgentSession(session_id);
        env.storage().persistent().set(&key, &policy);
        bump_persistent(&env, &key);
        bump_instance(&env);

        AgentSessionUpdatedEvent {
            session_id,
            active: true,
            max_window_usd_e7: policy.max_window_usd_e7,
            expires_at: policy.expires_at,
        }
        .publish(&env);

        Ok(policy)
    }

    pub fn revoke_agent_policy(env: Env, session_id: u32) -> Result<(), VaultError> {
        env.current_contract_address().require_auth();
        let key = DataKey::AgentSession(session_id);
        let mut policy: AgentPolicy = env
            .storage()
            .persistent()
            .get(&key)
            .ok_or(VaultError::SessionNotFound)?;
        policy.active = false;
        env.storage().persistent().set(&key, &policy);
        bump_persistent(&env, &key);
        bump_instance(&env);

        AgentSessionUpdatedEvent {
            session_id,
            active: false,
            max_window_usd_e7: policy.max_window_usd_e7,
            expires_at: policy.expires_at,
        }
        .publish(&env);
        Ok(())
    }

    pub fn set_frozen(env: Env, frozen: bool) -> Result<(), VaultError> {
        env.current_contract_address().require_auth();
        let mut cfg = load_config(&env)?;
        cfg.frozen = frozen;
        env.storage().instance().set(&DataKey::Config, &cfg);
        bump_instance(&env);
        Ok(())
    }

    pub fn rotate_classical_guardian(
        env: Env,
        new_classical_guardian: ClassicalPublicKey,
    ) -> Result<(), VaultError> {
        env.current_contract_address().require_auth();
        let mut cfg = load_config(&env)?;
        cfg.classical_guardian = new_classical_guardian;
        env.storage().instance().set(&DataKey::Config, &cfg);
        bump_instance(&env);

        GuardianRotatedEvent {
            via_quantum_recovery: true,
            frozen: cfg.frozen,
        }
        .publish(&env);
        Ok(())
    }

    pub fn rotate_hybrid_keys(
        env: Env,
        new_classical_guardian: ClassicalPublicKey,
        new_pq_verifying_key: BytesN<1952>,
        new_quantum_threshold_usd_e7: i128,
    ) -> Result<(), VaultError> {
        env.current_contract_address().require_auth();
        if new_quantum_threshold_usd_e7 <= 0 {
            return Err(VaultError::InvalidConfig);
        }
        let mut cfg = load_config(&env)?;
        cfg.classical_guardian = new_classical_guardian;
        cfg.pq_verifying_key = new_pq_verifying_key;
        cfg.quantum_threshold_usd_e7 = new_quantum_threshold_usd_e7;
        env.storage().instance().set(&DataKey::Config, &cfg);
        bump_instance(&env);

        GuardianRotatedEvent {
            via_quantum_recovery: false,
            frozen: cfg.frozen,
        }
        .publish(&env);
        Ok(())
    }

    /// Registers an invoice tied to a 64-bit virtual sub-account (`W...` muxed contract ID).
    pub fn create_invoice(
        env: Env,
        sub_account_id: u64,
        token: Address,
        expected_amount: i128,
        expires_at: u64,
        label: Symbol,
    ) -> Result<InvoiceRecord, VaultError> {
        env.current_contract_address().require_auth();
        if expected_amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        let key = DataKey::Invoice(sub_account_id);
        if let Some(existing) = env.storage().persistent().get::<DataKey, InvoiceRecord>(&key) {
            if existing.status == InvoiceStatus::Pending
                || existing.status == InvoiceStatus::PartiallyPaid
            {
                return Err(VaultError::InvoiceAlreadyExists);
            }
        }
        let record = InvoiceRecord {
            sub_account_id,
            token,
            expected_amount,
            received_amount: 0,
            expires_at,
            label,
            status: InvoiceStatus::Pending,
            last_payer: None,
        };
        env.storage().persistent().set(&key, &record);
        bump_persistent(&env, &key);
        bump_instance(&env);
        Ok(record)
    }

    /// CAP-0084 Muxed Contract Deposit Router: accepts a `MuxedAddress` (`W...` muxed contract
    /// address carrying a 64-bit virtual sub-account / invoice ID, or plain `C...` defaulting
    /// to treasury sub-account `0`), pulls SEP-41 tokens into the single vault contract,
    /// credits the isolated virtual sub-ledger, and reconciles any open invoice.
    pub fn deposit_muxed(
        env: Env,
        depositor: Address,
        destination: MuxedAddress,
        token: Address,
        amount: i128,
    ) -> Result<DepositReceipt, VaultError> {
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        let vault_addr = env.current_contract_address();
        if destination.address() != vault_addr {
            return Err(VaultError::WrongDestinationContract);
        }
        depositor.require_auth();

        let sub_account_id = destination.id().unwrap_or(0);
        let destination_strkey = destination.to_strkey();

        let mut invoice_status = InvoiceStatus::NoInvoice;
        let inv_key = DataKey::Invoice(sub_account_id);
        if let Some(mut inv) = env
            .storage()
            .persistent()
            .get::<DataKey, InvoiceRecord>(&inv_key)
        {
            if inv.status == InvoiceStatus::Pending || inv.status == InvoiceStatus::PartiallyPaid {
                if inv.token != token {
                    return Err(VaultError::InvoiceTokenMismatch);
                }
                let now = env.ledger().timestamp();
                if inv.expires_at > 0 && now > inv.expires_at {
                    return Err(VaultError::InvoiceExpired);
                }
                inv.received_amount = inv
                    .received_amount
                    .checked_add(amount)
                    .ok_or(VaultError::MathOverflow)?;
                inv.last_payer = Some(depositor.clone());
                inv.status = if inv.received_amount >= inv.expected_amount {
                    InvoiceStatus::Settled
                } else {
                    InvoiceStatus::PartiallyPaid
                };
                invoice_status = inv.status;
                env.storage().persistent().set(&inv_key, &inv);
                bump_persistent(&env, &inv_key);
            }
        }

        // Transfer SEP-41 tokens from depositor into this vault contract.
        let token_client = TokenClient::new(&env, &token);
        token_client.transfer(&depositor, &vault_addr, &amount);

        let sub_key = DataKey::SubBalance(sub_account_id, token.clone());
        let prev_sub: i128 = env.storage().persistent().get(&sub_key).unwrap_or(0);
        let new_sub = prev_sub
            .checked_add(amount)
            .ok_or(VaultError::MathOverflow)?;
        env.storage().persistent().set(&sub_key, &new_sub);
        bump_persistent(&env, &sub_key);

        let tot_key = DataKey::TotalTokenBalance(token.clone());
        let prev_tot: i128 = env.storage().persistent().get(&tot_key).unwrap_or(0);
        let new_tot = prev_tot
            .checked_add(amount)
            .ok_or(VaultError::MathOverflow)?;
        env.storage().persistent().set(&tot_key, &new_tot);
        bump_persistent(&env, &tot_key);

        let mut cfg = load_config(&env)?;
        cfg.total_muxed_deposits = cfg.total_muxed_deposits.saturating_add(1);
        env.storage().instance().set(&DataKey::Config, &cfg);
        bump_instance(&env);

        MuxedDepositEvent {
            sub_account_id,
            token: token.clone(),
            depositor,
            amount,
            destination_strkey: destination_strkey.clone(),
        }
        .publish(&env);

        Ok(DepositReceipt {
            sub_account_id,
            token,
            amount,
            new_sub_account_balance: new_sub,
            destination_strkey,
            invoice_status,
        })
    }

    /// Zero-fee internal sub-ledger treasury sweep between virtual muxed sub-accounts.
    pub fn reallocate_subaccount(
        env: Env,
        from_sub_id: u64,
        to_sub_id: u64,
        token: Address,
        amount: i128,
    ) -> Result<(), VaultError> {
        env.current_contract_address().require_auth();
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        let from_key = DataKey::SubBalance(from_sub_id, token.clone());
        let from_bal: i128 = env.storage().persistent().get(&from_key).unwrap_or(0);
        if from_bal < amount {
            return Err(VaultError::InsufficientSubAccountBalance);
        }
        env.storage()
            .persistent()
            .set(&from_key, &(from_bal - amount));
        bump_persistent(&env, &from_key);

        let to_key = DataKey::SubBalance(to_sub_id, token);
        let to_bal: i128 = env.storage().persistent().get(&to_key).unwrap_or(0);
        let next_to = to_bal.checked_add(amount).ok_or(VaultError::MathOverflow)?;
        env.storage().persistent().set(&to_key, &next_to);
        bump_persistent(&env, &to_key);
        bump_instance(&env);
        Ok(())
    }

    /// Authorized outbound treasury or agent payout from a specific virtual sub-account
    /// to any `G...`, `M...`, `C...`, or `W...` `MuxedAddress`.
    /// Requires `current_contract_address().require_auth()`, routing through `__check_auth`.
    pub fn payout_subaccount(
        env: Env,
        sub_account_id: u64,
        token: Address,
        recipient: MuxedAddress,
        amount: i128,
    ) -> Result<(), VaultError> {
        let vault_addr = env.current_contract_address();
        vault_addr.require_auth();

        let cfg = load_config(&env)?;
        if cfg.frozen {
            return Err(VaultError::VaultFrozen);
        }
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }

        let sub_key = DataKey::SubBalance(sub_account_id, token.clone());
        let sub_bal: i128 = env.storage().persistent().get(&sub_key).unwrap_or(0);
        if sub_bal < amount {
            return Err(VaultError::InsufficientSubAccountBalance);
        }
        env.storage()
            .persistent()
            .set(&sub_key, &(sub_bal - amount));
        bump_persistent(&env, &sub_key);

        let tot_key = DataKey::TotalTokenBalance(token.clone());
        let tot_bal: i128 = env.storage().persistent().get(&tot_key).unwrap_or(0);
        env.storage()
            .persistent()
            .set(&tot_key, &tot_bal.saturating_sub(amount));
        bump_persistent(&env, &tot_key);

        let recipient_strkey = recipient.to_strkey();
        TokenClient::new(&env, &token).transfer(&vault_addr, &recipient, &amount);
        bump_instance(&env);

        SubAccountPayoutEvent {
            sub_account_id,
            token,
            recipient_strkey,
            amount,
        }
        .publish(&env);

        Ok(())
    }

    /// Read-only verification preview for NIST FIPS 204 ML-DSA-65 signatures against
    /// the vault's configured post-quantum root public key and domain-separation context.
    pub fn verify_pq_signature(
        env: Env,
        payload: BytesN<32>,
        pq_sig: BytesN<3309>,
    ) -> Result<bool, VaultError> {
        let cfg = load_config(&env)?;
        let msg: Bytes = payload.into();
        let ctx = Bytes::from_slice(&env, PQ_DOMAIN_CONTEXT);
        env.crypto()
            .ml_dsa_65_verify(&cfg.pq_verifying_key, &msg, &pq_sig, &ctx);
        Ok(true)
    }

    pub fn get_config(env: Env) -> Result<VaultConfig, VaultError> {
        load_config(&env)
    }

    pub fn get_subaccount_balance(env: Env, sub_account_id: u64, token: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::SubBalance(sub_account_id, token))
            .unwrap_or(0)
    }

    pub fn get_total_tracked_balance(env: Env, token: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::TotalTokenBalance(token))
            .unwrap_or(0)
    }

    pub fn get_invoice(env: Env, sub_account_id: u64) -> Option<InvoiceRecord> {
        env.storage()
            .persistent()
            .get(&DataKey::Invoice(sub_account_id))
    }

    pub fn get_agent_policy(env: Env, session_id: u32) -> Option<AgentPolicy> {
        env.storage()
            .persistent()
            .get(&DataKey::AgentSession(session_id))
    }
}

#[contractimpl]
impl CustomAccountInterface for QuasarVault {
    type Signature = QuasarSignature;
    type Error = VaultError;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: QuasarSignature,
        auth_contexts: Vec<Context>,
    ) -> Result<(), VaultError> {
        let cfg = load_config(&env)?;
        let vault_addr = env.current_contract_address();

        match signature {
            QuasarSignature::HybridGuardian(classical_sig, pq_sig) => {
                verify_classical(&env, &cfg.classical_guardian, &signature_payload, &classical_sig)?;
                verify_ml_dsa_65(&env, &cfg.pq_verifying_key, &signature_payload, &pq_sig);

                if cfg.frozen {
                    // While frozen, even HybridGuardian can only unfreeze or rotate keys first.
                    for ctx in auth_contexts.iter() {
                        match ctx {
                            Context::Contract(c)
                                if c.contract == vault_addr
                                    && (c.fn_name == Symbol::new(&env, "set_frozen")
                                        || c.fn_name == Symbol::new(&env, "rotate_hybrid_keys")
                                        || c.fn_name
                                            == Symbol::new(&env, "rotate_classical_guardian")) => {}
                            _ => return Err(VaultError::VaultFrozen),
                        }
                    }
                }
                Ok(())
            }

            QuasarSignature::QuantumRecovery(pq_sig) => {
                if !cfg.allow_pq_recovery {
                    return Err(VaultError::RecoveryDisabled);
                }
                verify_ml_dsa_65(&env, &cfg.pq_verifying_key, &signature_payload, &pq_sig);

                // Quantum-only recovery is strictly scoped to emergency freeze & classical key rotation.
                for ctx in auth_contexts.iter() {
                    match ctx {
                        Context::Contract(c)
                            if c.contract == vault_addr
                                && (c.fn_name == Symbol::new(&env, "rotate_classical_guardian")
                                    || c.fn_name == Symbol::new(&env, "set_frozen")) => {}
                        _ => return Err(VaultError::UnauthorizedContext),
                    }
                }
                Ok(())
            }

            QuasarSignature::AgentSession(session_id, classical_sig) => {
                if cfg.frozen {
                    return Err(VaultError::VaultFrozen);
                }
                let session_key = DataKey::AgentSession(session_id);
                let mut policy: AgentPolicy = env
                    .storage()
                    .persistent()
                    .get(&session_key)
                    .ok_or(VaultError::SessionNotFound)?;

                if !policy.active {
                    return Err(VaultError::SessionRevoked);
                }
                let now = env.ledger().timestamp();
                if now >= policy.expires_at {
                    return Err(VaultError::SessionExpired);
                }

                verify_classical(&env, &policy.signer, &signature_payload, &classical_sig)?;

                let cur_window = now / policy.window_seconds;
                if cur_window != policy.window_index {
                    policy.window_index = cur_window;
                    policy.window_spent_usd_e7 = 0;
                }

                let guard_client = PriceGuardClient::new(&env, &cfg.price_guard);
                let mut batch_usd_e7: i128 = 0;

                for ctx in auth_contexts.iter() {
                    let c = match ctx {
                        Context::Contract(c) => c,
                        Context::CreateContractHostFn(_)
                        | Context::CreateContractWithCtorHostFn(_) => {
                            return Err(VaultError::UnauthorizedContext);
                        }
                    };

                    let (sub_opt, token, recipient_addr, amount) =
                        extract_agent_spend(&env, &vault_addr, &c)?;

                    if let Some(allowed_sub) = policy.allowed_sub_account {
                        match sub_opt {
                            Some(actual_sub) if actual_sub == allowed_sub => {}
                            _ => return Err(VaultError::SubAccountScopeViolation),
                        }
                    }

                    if !contains_address(&policy.allowed_tokens, &token) {
                        return Err(VaultError::TokenNotAllowed);
                    }
                    if !contains_address(&policy.allowed_recipients, &recipient_addr) {
                        return Err(VaultError::RecipientNotAllowed);
                    }

                    let decimals = resolve_token_decimals(&env, &token);
                    let tx_usd_e7 = guard_client
                        .try_quote_usd_value(&token, &amount, &decimals)
                        .map_err(|_| VaultError::OracleGuardRejected)?
                        .map_err(|_| VaultError::OracleGuardRejected)?;

                    if tx_usd_e7 > cfg.quantum_threshold_usd_e7 {
                        return Err(VaultError::QuantumSignatureRequired);
                    }
                    if tx_usd_e7 > policy.max_tx_usd_e7 {
                        return Err(VaultError::PerTxLimitExceeded);
                    }

                    batch_usd_e7 = batch_usd_e7
                        .checked_add(tx_usd_e7)
                        .ok_or(VaultError::MathOverflow)?;
                }

                let next_spent = policy
                    .window_spent_usd_e7
                    .checked_add(batch_usd_e7)
                    .ok_or(VaultError::MathOverflow)?;
                if next_spent > policy.max_window_usd_e7 {
                    return Err(VaultError::WindowLimitExceeded);
                }

                policy.window_spent_usd_e7 = next_spent;
                env.storage().persistent().set(&session_key, &policy);
                bump_persistent(&env, &session_key);
                bump_instance(&env);
                Ok(())
            }
        }
    }
}

fn verify_classical(
    env: &Env,
    expected_pk: &ClassicalPublicKey,
    payload: &Hash<32>,
    sig: &ClassicalSig,
) -> Result<(), VaultError> {
    match (expected_pk, sig) {
        (ClassicalPublicKey::Ed25519(pk), ClassicalSig::Ed25519(s)) => {
            let msg: Bytes = payload.to_bytes().into();
            env.crypto().ed25519_verify(pk, &msg, s);
            Ok(())
        }
        (ClassicalPublicKey::Secp256r1(pk), ClassicalSig::Secp256r1(s)) => {
            env.crypto().secp256r1_verify(pk, payload, s);
            Ok(())
        }
        _ => Err(VaultError::ClassicalKeyMismatch),
    }
}

fn verify_ml_dsa_65(
    env: &Env,
    pq_pk: &BytesN<1952>,
    payload: &Hash<32>,
    pq_sig: &BytesN<3309>,
) {
    let msg: Bytes = payload.to_bytes().into();
    let ctx = Bytes::from_slice(env, PQ_DOMAIN_CONTEXT);
    env.crypto().ml_dsa_65_verify(pq_pk, &msg, pq_sig, &ctx);
}

fn extract_agent_spend(
    env: &Env,
    vault_addr: &Address,
    c: &ContractContext,
) -> Result<(Option<u64>, Address, Address, i128), VaultError> {
    if &c.contract == vault_addr && c.fn_name == Symbol::new(env, "payout_subaccount") {
        if c.args.len() != 4 {
            return Err(VaultError::UnauthorizedContext);
        }
        let sub_id = u64::try_from_val(env, &c.args.get_unchecked(0))
            .map_err(|_| VaultError::UnauthorizedContext)?;
        let token = Address::try_from_val(env, &c.args.get_unchecked(1))
            .map_err(|_| VaultError::UnauthorizedContext)?;
        let recipient_muxed = MuxedAddress::try_from_val(env, &c.args.get_unchecked(2))
            .map_err(|_| VaultError::UnauthorizedContext)?;
        let amount = i128::try_from_val(env, &c.args.get_unchecked(3))
            .map_err(|_| VaultError::UnauthorizedContext)?;
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        return Ok((Some(sub_id), token, recipient_muxed.address(), amount));
    }

    // Also support direct SEP-41 `transfer(from, to_muxed, amount)` on allowlisted token contracts
    // when no sub-account scope restriction is set on the policy.
    if &c.contract != vault_addr && c.fn_name == Symbol::new(env, "transfer") {
        if c.args.len() != 3 {
            return Err(VaultError::UnauthorizedContext);
        }
        let from = Address::try_from_val(env, &c.args.get_unchecked(0))
            .map_err(|_| VaultError::UnauthorizedContext)?;
        if &from != vault_addr {
            return Err(VaultError::UnauthorizedContext);
        }
        let to_muxed = MuxedAddress::try_from_val(env, &c.args.get_unchecked(1))
            .map_err(|_| VaultError::UnauthorizedContext)?;
        let amount = i128::try_from_val(env, &c.args.get_unchecked(2))
            .map_err(|_| VaultError::UnauthorizedContext)?;
        if amount <= 0 {
            return Err(VaultError::InvalidAmount);
        }
        return Ok((None, c.contract.clone(), to_muxed.address(), amount));
    }

    Err(VaultError::UnauthorizedContext)
}

fn contains_address(list: &Vec<Address>, target: &Address) -> bool {
    for item in list.iter() {
        if &item == target {
            return true;
        }
    }
    false
}

fn resolve_token_decimals(env: &Env, token: &Address) -> u32 {
    if let Some(d) = env
        .storage()
        .persistent()
        .get::<DataKey, u32>(&DataKey::TokenDecimals(token.clone()))
    {
        return d;
    }
    TokenClient::new(env, token).decimals()
}

fn load_config(env: &Env) -> Result<VaultConfig, VaultError> {
    env.storage()
        .instance()
        .get(&DataKey::Config)
        .ok_or(VaultError::NotInitialized)
}

fn bump_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND);
}

fn bump_persistent(env: &Env, key: &DataKey) {
    env.storage()
        .persistent()
        .extend_ttl(key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey as EdSigningKey};
    use ml_dsa::{MlDsa65, SigningKey as PqSigningKey};
    use p256::ecdsa::{signature::hazmat::PrehashSigner as _, Signature as P256Sig, SigningKey as P256SigningKey};
    use proptest::prelude::*;
    use quasar_price_guard::{QuasarPriceGuard, QuasarPriceGuardClient};
    use soroban_sdk::{
        symbol_short,
        testutils::{Address as _, Ledger as _, MuxedAddress as _},
        token::StellarAssetClient,
        vec, IntoVal,
    };

    fn test_env() -> Env {
        Env::new_with_config(soroban_sdk::testutils::EnvTestConfig {
            capture_snapshot_at_drop: false,
        })
    }

    fn ml_dsa_65_keypair(seed_byte: u8) -> (PqSigningKey<MlDsa65>, [u8; 1952]) {
        let sk = PqSigningKey::<MlDsa65>::from_seed(&[seed_byte; 32].into());
        let vk_encoded = sk.expanded_key().verifying_key().encode();
        let mut pk = [0u8; 1952];
        pk.copy_from_slice(vk_encoded.as_slice());
        (sk, pk)
    }

    fn sign_ml_dsa_65(env: &Env, sk: &PqSigningKey<MlDsa65>, payload: &[u8; 32]) -> BytesN<3309> {
        let sig = sk
            .expanded_key()
            .sign_deterministic(payload, PQ_DOMAIN_CONTEXT)
            .expect("deterministic FIPS 204 ML-DSA-65 sign");
        let mut raw = [0u8; 3309];
        raw.copy_from_slice(sig.encode().as_slice());
        BytesN::from_array(env, &raw)
    }

    #[test]
    fn full_protocol30_hybrid_pq_muxed_and_agent_policy_flow() {
        let env = test_env();
        env.ledger().set_timestamp(1_766_500_000);

        // 1. Deploy Multi-Oracle Median Price Guard & feed 3 fresh USDC=$1.00 observations.
        let oracle_admin = Address::generate(&env);
        let rep1 = Address::generate(&env);
        let rep2 = Address::generate(&env);
        let rep3 = Address::generate(&env);

        let token_admin = Address::generate(&env);
        let sac = env.register_stellar_asset_contract_v2(token_admin.clone());
        let usdc = sac.address();

        env.mock_all_auths();
        let guard_id = env.register(QuasarPriceGuard, (&oracle_admin, 300_u64, 250_u32, 2_u32));
        let guard = QuasarPriceGuardClient::new(&env, &guard_id);
        guard.register_source(&symbol_short!("refl"), &rep1);
        guard.register_source(&symbol_short!("redst"), &rep2);
        guard.register_source(&symbol_short!("chainl"), &rep3);
        guard.submit_price(&symbol_short!("refl"), &usdc, &10_000_000, &1_766_499_990);
        guard.submit_price(&symbol_short!("redst"), &usdc, &10_010_000, &1_766_499_995);
        guard.submit_price(&symbol_short!("chainl"), &usdc, &9_990_000, &1_766_500_000);

        // 2. Deploy QuasarVault with Ed25519 Guardian + NIST FIPS 204 ML-DSA-65 Root ($1,000 PQ threshold).
        let ed_guardian_sk = EdSigningKey::from_bytes(&[7u8; 32]);
        let ed_guardian_pk = BytesN::from_array(&env, &ed_guardian_sk.verifying_key().to_bytes());
        let (pq_sk, pq_pk_arr) = ml_dsa_65_keypair(42);
        let pq_pk = BytesN::from_array(&env, &pq_pk_arr);

        let vault_id = env.register(
            QuasarVault,
            (
                ClassicalPublicKey::Ed25519(ed_guardian_pk),
                pq_pk,
                &guard_id,
                10_000_000_000_i128, // $1,000.0000000 threshold
                true,
            ),
        );
        let vault = QuasarVaultClient::new(&env, &vault_id);

        // 3. Create an invoice on virtual sub-account #2026001 (`W...` muxed contract address!)
        // and settle it via CAP-0084 `MuxedAddress` (`W...` strkey!).
        let customer = Address::generate(&env);
        StellarAssetClient::new(&env, &usdc).mint(&customer, &50_000_000_000); // 5,000 USDC

        let sub_id: u64 = 2_026_001;
        vault.create_invoice(
            &sub_id,
            &usdc,
            &25_000_000_000, // 2,500 USDC invoice
            &1_766_600_000,
            &symbol_short!("INV2026"),
        );

        let muxed_vault_dest = MuxedAddress::new(&vault_id, sub_id);
        let w_strkey = muxed_vault_dest.to_strkey();
        // Verify CAP-0084 `W...` muxed contract address strkey length (69 chars) & prefix!
        assert_eq!(w_strkey.len(), 69);
        let mut raw_w = [0u8; 69];
        w_strkey.copy_into_slice(&mut raw_w);
        assert_eq!(raw_w[0], b'W');

        let receipt = vault.deposit_muxed(&customer, &muxed_vault_dest, &usdc, &25_000_000_000);
        assert_eq!(receipt.sub_account_id, sub_id);
        assert_eq!(receipt.new_sub_account_balance, 25_000_000_000);
        assert_eq!(receipt.invoice_status, InvoiceStatus::Settled);
        assert_eq!(vault.get_subaccount_balance(&sub_id, &usdc), 25_000_000_000);

        // 4. Register an AI Agent Session Key (WebAuthn Passkey secp256r1!) scoped strictly
        // to sub_account #2026001, $300/tx max, $500/day max, merchant allowlist only!
        let passkey_sk = P256SigningKey::from_bytes(&[9u8; 32].into()).unwrap();
        let passkey_uncompressed = passkey_sk.verifying_key().to_encoded_point(false);
        let mut passkey_pk_arr = [0u8; 65];
        passkey_pk_arr.copy_from_slice(passkey_uncompressed.as_bytes());
        let merchant = Address::generate(&env);
        let attacker = Address::generate(&env);

        vault.upsert_agent_policy(
            &1_u32,
            &AgentPolicyInput {
                signer: ClassicalPublicKey::Secp256r1(BytesN::from_array(&env, &passkey_pk_arr)),
                allowed_sub_account: Some(sub_id),
                allowed_tokens: vec![&env, usdc.clone()],
                allowed_recipients: vec![&env, merchant.clone()],
                max_tx_usd_e7: 3_000_000_000,     // $300 max per tx
                max_window_usd_e7: 5_000_000_000, // $500 max per 24h window
                window_seconds: 86_400,
                expires_at: 1_766_586_400,
            },
        );

        // 5. Test real `__check_auth` (NO mocked auths from here on!).
        let payload_arr = [0xAB_u8; 32];
        let payload = BytesN::from_array(&env, &payload_arr);
        let p256_sig: P256Sig = passkey_sk.sign_prehash(&payload_arr).unwrap();
        let mut p256_sig_arr = [0u8; 64];
        p256_sig_arr.copy_from_slice(&p256_sig.to_bytes());
        let agent_sig = QuasarSignature::AgentSession(
            1,
            ClassicalSig::Secp256r1(BytesN::from_array(&env, &p256_sig_arr)),
        );

        // 5a. Agent spending $250 USDC to allowlisted merchant from sub_account #2026001 -> OK!
        let ok_ctx = vec![
            &env,
            Context::Contract(ContractContext {
                contract: vault_id.clone(),
                fn_name: Symbol::new(&env, "payout_subaccount"),
                args: (
                    sub_id,
                    usdc.clone(),
                    MuxedAddress::from(merchant.clone()),
                    2_500_000_000_i128, // 250 USDC
                )
                    .into_val(&env),
            }),
        ];
        assert_eq!(
            env.try_invoke_contract_check_auth::<VaultError>(
                &vault_id,
                &payload,
                agent_sig.clone().into_val(&env),
                &ok_ctx,
            ),
            Ok(())
        );

        // 5b. Agent trying a 2nd $280 spend in same 24h window ($250 + $280 = $530 > $500 cap) -> WindowLimitExceeded!
        let over_window_ctx = vec![
            &env,
            Context::Contract(ContractContext {
                contract: vault_id.clone(),
                fn_name: Symbol::new(&env, "payout_subaccount"),
                args: (
                    sub_id,
                    usdc.clone(),
                    MuxedAddress::from(merchant.clone()),
                    2_800_000_000_i128,
                )
                    .into_val(&env),
            }),
        ];
        assert_eq!(
            env.try_invoke_contract_check_auth::<VaultError>(
                &vault_id,
                &payload,
                agent_sig.clone().into_val(&env),
                &over_window_ctx,
            ),
            Err(Ok(VaultError::WindowLimitExceeded))
        );

        // 5c. Agent trying to pay non-allowlisted attacker -> RecipientNotAllowed!
        let bad_recipient_ctx = vec![
            &env,
            Context::Contract(ContractContext {
                contract: vault_id.clone(),
                fn_name: Symbol::new(&env, "payout_subaccount"),
                args: (
                    sub_id,
                    usdc.clone(),
                    MuxedAddress::from(attacker.clone()),
                    100_000_000_i128,
                )
                    .into_val(&env),
            }),
        ];
        assert_eq!(
            env.try_invoke_contract_check_auth::<VaultError>(
                &vault_id,
                &payload,
                agent_sig.clone().into_val(&env),
                &bad_recipient_ctx,
            ),
            Err(Ok(VaultError::RecipientNotAllowed))
        );

        // 5d. Agent trying to spend from sub_account #0 (treasury root) -> SubAccountScopeViolation!
        let wrong_sub_ctx = vec![
            &env,
            Context::Contract(ContractContext {
                contract: vault_id.clone(),
                fn_name: Symbol::new(&env, "payout_subaccount"),
                args: (
                    0_u64,
                    usdc.clone(),
                    MuxedAddress::from(merchant.clone()),
                    100_000_000_i128,
                )
                    .into_val(&env),
            }),
        ];
        assert_eq!(
            env.try_invoke_contract_check_auth::<VaultError>(
                &vault_id,
                &payload,
                agent_sig.into_val(&env),
                &wrong_sub_ctx,
            ),
            Err(Ok(VaultError::SubAccountScopeViolation))
        );

        // 6. High-value $2,000 USDC payout (> $1,000 PQ threshold) authorized via HybridGuardian
        // (Ed25519 + NIST FIPS 204 ML-DSA-65 post-quantum lattice signature) -> OK!
        let ed_sig = BytesN::from_array(&env, &ed_guardian_sk.sign(&payload_arr).to_bytes());
        let pq_sig = sign_ml_dsa_65(&env, &pq_sk, &payload_arr);
        let hybrid_sig = QuasarSignature::HybridGuardian(ClassicalSig::Ed25519(ed_sig), pq_sig.clone());

        let high_val_ctx = vec![
            &env,
            Context::Contract(ContractContext {
                contract: vault_id.clone(),
                fn_name: Symbol::new(&env, "payout_subaccount"),
                args: (
                    sub_id,
                    usdc.clone(),
                    MuxedAddress::from(attacker),
                    20_000_000_000_i128, // 2,000 USDC
                )
                    .into_val(&env),
            }),
        ];
        assert_eq!(
            env.try_invoke_contract_check_auth::<VaultError>(
                &vault_id,
                &payload,
                hybrid_sig.into_val(&env),
                &high_val_ctx,
            ),
            Ok(())
        );

        // 7. Quantum-only emergency recovery: ML-DSA-65 alone CAN rotate classical guardian,
        // CANNOT authorize arbitrary token outflows!
        let recovery_sig = QuasarSignature::QuantumRecovery(pq_sig);
        assert_eq!(
            env.try_invoke_contract_check_auth::<VaultError>(
                &vault_id,
                &payload,
                recovery_sig.clone().into_val(&env),
                &high_val_ctx,
            ),
            Err(Ok(VaultError::UnauthorizedContext))
        );

        let new_ed_pk = BytesN::from_array(&env, &[99u8; 32]);
        let rotate_ctx = vec![
            &env,
            Context::Contract(ContractContext {
                contract: vault_id.clone(),
                fn_name: Symbol::new(&env, "rotate_classical_guardian"),
                args: (ClassicalPublicKey::Ed25519(new_ed_pk),).into_val(&env),
            }),
        ];
        assert_eq!(
            env.try_invoke_contract_check_auth::<VaultError>(
                &vault_id,
                &payload,
                recovery_sig.into_val(&env),
                &rotate_ctx,
            ),
            Ok(())
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(16))]
        #[test]
        fn prop_muxed_subaccounts_conserve_total_vault_balance(
            sub_a in 1_u64..1_000_000_u64,
            sub_b_offset in 1_u64..1_000_000_u64,
            dep_a in 1_000_i128..1_000_000_000_i128,
            dep_b in 1_000_i128..1_000_000_000_i128,
            sweep_frac in 1_i128..100_i128,
        ) {
            let sub_b = sub_a + sub_b_offset;
            let env = test_env();
            env.mock_all_auths();

            let token_admin = Address::generate(&env);
            let sac = env.register_stellar_asset_contract_v2(token_admin);
            let token = sac.address();
            let guard = Address::generate(&env);

            let (_, pq_pk_arr) = ml_dsa_65_keypair(11);
            let vault_id = env.register(
                QuasarVault,
                (
                    ClassicalPublicKey::Ed25519(BytesN::from_array(&env, &[1u8; 32])),
                    BytesN::from_array(&env, &pq_pk_arr),
                    &guard,
                    10_000_000_000_i128,
                    true,
                ),
            );
            let vault = QuasarVaultClient::new(&env, &vault_id);

            let user = Address::generate(&env);
            StellarAssetClient::new(&env, &token).mint(&user, &(dep_a + dep_b));

            vault.deposit_muxed(&user, &MuxedAddress::new(&vault_id, sub_a), &token, &dep_a);
            vault.deposit_muxed(&user, &MuxedAddress::new(&vault_id, sub_b), &token, &dep_b);

            let sweep = ((dep_a * sweep_frac) / 100).max(1).min(dep_a);
            vault.reallocate_subaccount(&sub_a, &sub_b, &token, &sweep);

            let bal_a = vault.get_subaccount_balance(&sub_a, &token);
            let bal_b = vault.get_subaccount_balance(&sub_b, &token);
            let total = vault.get_total_tracked_balance(&token);
            let onchain = TokenClient::new(&env, &token).balance(&vault_id);

            prop_assert_eq!(bal_a, dep_a - sweep);
            prop_assert_eq!(bal_b, dep_b + sweep);
            prop_assert_eq!(bal_a + bal_b, total);
            prop_assert_eq!(total, onchain);
        }
    }
}
