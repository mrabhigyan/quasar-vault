#![no_std]

use soroban_sdk::{
    contract, contracterror, contractevent, contractimpl, contracttype, Address, Env, Symbol, Vec,
};

const MAX_ORACLE_SOURCES: usize = 16;
const INSTANCE_TTL_THRESHOLD: u32 = 17_280;
const INSTANCE_TTL_EXTEND: u32 = 518_400;
const PERSISTENT_TTL_THRESHOLD: u32 = 17_280;
const PERSISTENT_TTL_EXTEND: u32 = 518_400;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum GuardError {
    NotInitialized = 1,
    InvalidConfig = 2,
    TooManySources = 3,
    UnknownSource = 4,
    InvalidPrice = 5,
    FutureTimestamp = 6,
    QuorumNotMet = 7,
    ExcessiveDeviation = 8,
    InvalidAmount = 9,
    InvalidDecimals = 10,
    MathOverflow = 11,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuardConfig {
    pub admin: Address,
    pub max_staleness_secs: u64,
    pub max_deviation_bps: u32,
    pub min_quorum: u32,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OracleSource {
    pub source_id: Symbol,
    pub reporter: Address,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PriceObservation {
    pub price_usd_e7: i128,
    pub timestamp: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuardedQuote {
    pub asset: Address,
    pub median_price_e7: i128,
    pub min_price_e7: i128,
    pub max_price_e7: i128,
    pub spread_bps: u32,
    pub active_sources: u32,
    pub evaluated_at: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    Config,
    Sources,
    Feed(Symbol, Address),
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OracleRegisteredEvent {
    #[topic]
    pub source_id: Symbol,
    pub reporter: Address,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PriceSubmittedEvent {
    #[topic]
    pub source_id: Symbol,
    #[topic]
    pub asset: Address,
    pub price_usd_e7: i128,
    pub timestamp: u64,
}

#[contractevent]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigUpdatedEvent {
    pub max_staleness_secs: u64,
    pub max_deviation_bps: u32,
    pub min_quorum: u32,
}

#[contract]
pub struct QuasarPriceGuard;

#[contractimpl]
impl QuasarPriceGuard {
    pub fn __constructor(
        env: Env,
        admin: Address,
        max_staleness_secs: u64,
        max_deviation_bps: u32,
        min_quorum: u32,
    ) -> Result<(), GuardError> {
        if min_quorum == 0 || min_quorum as usize > MAX_ORACLE_SOURCES {
            return Err(GuardError::InvalidConfig);
        }
        let cfg = GuardConfig {
            admin,
            max_staleness_secs,
            max_deviation_bps,
            min_quorum,
        };
        env.storage().instance().set(&DataKey::Config, &cfg);
        let empty: Vec<OracleSource> = Vec::new(&env);
        env.storage().instance().set(&DataKey::Sources, &empty);
        bump_instance(&env);
        Ok(())
    }

    pub fn update_config(
        env: Env,
        max_staleness_secs: u64,
        max_deviation_bps: u32,
        min_quorum: u32,
    ) -> Result<(), GuardError> {
        let mut cfg = load_config(&env)?;
        cfg.admin.require_auth();
        if min_quorum == 0 || min_quorum as usize > MAX_ORACLE_SOURCES {
            return Err(GuardError::InvalidConfig);
        }
        cfg.max_staleness_secs = max_staleness_secs;
        cfg.max_deviation_bps = max_deviation_bps;
        cfg.min_quorum = min_quorum;
        env.storage().instance().set(&DataKey::Config, &cfg);
        bump_instance(&env);
        ConfigUpdatedEvent {
            max_staleness_secs,
            max_deviation_bps,
            min_quorum,
        }
        .publish(&env);
        Ok(())
    }

    pub fn register_source(
        env: Env,
        source_id: Symbol,
        reporter: Address,
    ) -> Result<(), GuardError> {
        let cfg = load_config(&env)?;
        cfg.admin.require_auth();

        let mut sources: Vec<OracleSource> = env
            .storage()
            .instance()
            .get(&DataKey::Sources)
            .unwrap_or_else(|| Vec::new(&env));

        let mut updated = false;
        let mut next = Vec::new(&env);
        for item in sources.iter() {
            if item.source_id == source_id {
                next.push_back(OracleSource {
                    source_id: source_id.clone(),
                    reporter: reporter.clone(),
                });
                updated = true;
            } else {
                next.push_back(item);
            }
        }
        if !updated {
            if next.len() as usize >= MAX_ORACLE_SOURCES {
                return Err(GuardError::TooManySources);
            }
            next.push_back(OracleSource {
                source_id: source_id.clone(),
                reporter: reporter.clone(),
            });
        }
        sources = next;
        env.storage().instance().set(&DataKey::Sources, &sources);
        bump_instance(&env);

        OracleRegisteredEvent {
            source_id,
            reporter,
        }
        .publish(&env);
        Ok(())
    }

    pub fn remove_source(env: Env, source_id: Symbol) -> Result<(), GuardError> {
        let cfg = load_config(&env)?;
        cfg.admin.require_auth();

        let sources: Vec<OracleSource> = env
            .storage()
            .instance()
            .get(&DataKey::Sources)
            .unwrap_or_else(|| Vec::new(&env));

        let mut next = Vec::new(&env);
        let mut found = false;
        for item in sources.iter() {
            if item.source_id == source_id {
                found = true;
            } else {
                next.push_back(item);
            }
        }
        if !found {
            return Err(GuardError::UnknownSource);
        }
        env.storage().instance().set(&DataKey::Sources, &next);
        bump_instance(&env);
        Ok(())
    }

    pub fn submit_price(
        env: Env,
        source_id: Symbol,
        asset: Address,
        price_usd_e7: i128,
        timestamp: u64,
    ) -> Result<(), GuardError> {
        if price_usd_e7 <= 0 {
            return Err(GuardError::InvalidPrice);
        }
        let now = env.ledger().timestamp();
        if timestamp > now.saturating_add(30) {
            return Err(GuardError::FutureTimestamp);
        }

        let sources: Vec<OracleSource> = env
            .storage()
            .instance()
            .get(&DataKey::Sources)
            .ok_or(GuardError::NotInitialized)?;

        let mut reporter: Option<Address> = None;
        for item in sources.iter() {
            if item.source_id == source_id {
                reporter = Some(item.reporter);
                break;
            }
        }
        let reporter = reporter.ok_or(GuardError::UnknownSource)?;
        reporter.require_auth();

        let key = DataKey::Feed(source_id.clone(), asset.clone());
        let obs = PriceObservation {
            price_usd_e7,
            timestamp,
        };
        env.storage().persistent().set(&key, &obs);
        env.storage()
            .persistent()
            .extend_ttl(&key, PERSISTENT_TTL_THRESHOLD, PERSISTENT_TTL_EXTEND);
        bump_instance(&env);

        PriceSubmittedEvent {
            source_id,
            asset,
            price_usd_e7,
            timestamp,
        }
        .publish(&env);
        Ok(())
    }

    pub fn guarded_price(env: Env, asset: Address) -> Result<GuardedQuote, GuardError> {
        let cfg = load_config(&env)?;
        let sources: Vec<OracleSource> = env
            .storage()
            .instance()
            .get(&DataKey::Sources)
            .ok_or(GuardError::NotInitialized)?;

        let now = env.ledger().timestamp();
        let mut valid_prices = [0_i128; MAX_ORACLE_SOURCES];
        let mut count: usize = 0;

        for src in sources.iter() {
            let key = DataKey::Feed(src.source_id, asset.clone());
            if let Some(obs) = env.storage().persistent().get::<DataKey, PriceObservation>(&key) {
                let age = now.saturating_sub(obs.timestamp);
                if obs.timestamp <= now.saturating_add(30)
                    && age <= cfg.max_staleness_secs
                    && obs.price_usd_e7 > 0
                    && count < MAX_ORACLE_SOURCES
                {
                    valid_prices[count] = obs.price_usd_e7;
                    count += 1;
                }
            }
        }

        if (count as u32) < cfg.min_quorum {
            return Err(GuardError::QuorumNotMet);
        }

        // Deterministic in-place insertion sort over fresh oracle observations.
        let mut i = 1;
        while i < count {
            let cur = valid_prices[i];
            let mut j = i;
            while j > 0 && valid_prices[j - 1] > cur {
                valid_prices[j] = valid_prices[j - 1];
                j -= 1;
            }
            valid_prices[j] = cur;
            i += 1;
        }

        let min_price_e7 = valid_prices[0];
        let max_price_e7 = valid_prices[count - 1];
        let median_price_e7 = if count % 2 == 1 {
            valid_prices[count / 2]
        } else {
            let lo = valid_prices[(count / 2) - 1];
            let hi = valid_prices[count / 2];
            lo + (hi - lo) / 2
        };

        let diff = max_price_e7
            .checked_sub(min_price_e7)
            .ok_or(GuardError::MathOverflow)?;
        let spread_i128 = diff
            .checked_mul(10_000)
            .ok_or(GuardError::MathOverflow)?
            .checked_div(median_price_e7)
            .ok_or(GuardError::MathOverflow)?;
        let spread_bps = u32::try_from(spread_i128).map_err(|_| GuardError::MathOverflow)?;

        if spread_bps > cfg.max_deviation_bps {
            return Err(GuardError::ExcessiveDeviation);
        }

        Ok(GuardedQuote {
            asset,
            median_price_e7,
            min_price_e7,
            max_price_e7,
            spread_bps,
            active_sources: count as u32,
            evaluated_at: now,
        })
    }

    pub fn quote_usd_value(
        env: Env,
        asset: Address,
        amount: i128,
        decimals: u32,
    ) -> Result<i128, GuardError> {
        if amount < 0 {
            return Err(GuardError::InvalidAmount);
        }
        if decimals > 30 {
            return Err(GuardError::InvalidDecimals);
        }
        if amount == 0 {
            return Ok(0);
        }
        let quote = Self::guarded_price(env, asset)?;
        let scale = 10_i128
            .checked_pow(decimals)
            .ok_or(GuardError::InvalidDecimals)?;

        if let Some(prod) = amount.checked_mul(quote.median_price_e7) {
            return Ok(prod / scale);
        }

        // Overflow-safe decomposition: (amount / scale) * price + ((amount % scale) * price) / scale
        let whole = (amount / scale)
            .checked_mul(quote.median_price_e7)
            .ok_or(GuardError::MathOverflow)?;
        let rem = (amount % scale)
            .checked_mul(quote.median_price_e7)
            .ok_or(GuardError::MathOverflow)?
            / scale;
        whole.checked_add(rem).ok_or(GuardError::MathOverflow)
    }

    pub fn get_config(env: Env) -> Result<GuardConfig, GuardError> {
        load_config(&env)
    }

    pub fn get_sources(env: Env) -> Vec<OracleSource> {
        env.storage()
            .instance()
            .get(&DataKey::Sources)
            .unwrap_or_else(|| Vec::new(&env))
    }

    pub fn get_observation(
        env: Env,
        source_id: Symbol,
        asset: Address,
    ) -> Option<PriceObservation> {
        env.storage()
            .persistent()
            .get(&DataKey::Feed(source_id, asset))
    }
}

fn load_config(env: &Env) -> Result<GuardConfig, GuardError> {
    env.storage()
        .instance()
        .get(&DataKey::Config)
        .ok_or(GuardError::NotInitialized)
}

fn bump_instance(env: &Env) {
    env.storage()
        .instance()
        .extend_ttl(INSTANCE_TTL_THRESHOLD, INSTANCE_TTL_EXTEND);
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use soroban_sdk::{
        symbol_short,
        testutils::{Address as _, Ledger as _},
    };

    fn test_env() -> Env {
        Env::new_with_config(soroban_sdk::testutils::EnvTestConfig {
            capture_snapshot_at_drop: false,
        })
    }

    #[test]
    fn median_staleness_and_deviation_guards_work() {
        let env = test_env();
        env.mock_all_auths();
        env.ledger().set_timestamp(1_766_500_000);

        let admin = Address::generate(&env);
        let r1 = Address::generate(&env);
        let r2 = Address::generate(&env);
        let r3 = Address::generate(&env);
        let xlm = Address::generate(&env);

        let guard_id = env.register(QuasarPriceGuard, (&admin, 120_u64, 300_u32, 2_u32));
        let client = QuasarPriceGuardClient::new(&env, &guard_id);

        client.register_source(&symbol_short!("refl"), &r1);
        client.register_source(&symbol_short!("redst"), &r2);
        client.register_source(&symbol_short!("chainl"), &r3);

        // 3 fresh prices within 3% (300 bps): $0.4000, $0.4040, $0.4080 -> median $0.4040
        client.submit_price(&symbol_short!("refl"), &xlm, &4_000_000, &1_766_499_980);
        client.submit_price(&symbol_short!("redst"), &xlm, &4_080_000, &1_766_499_990);
        client.submit_price(&symbol_short!("chainl"), &xlm, &4_040_000, &1_766_500_000);

        let q = client.guarded_price(&xlm);
        assert_eq!(q.median_price_e7, 4_040_000);
        assert_eq!(q.min_price_e7, 4_000_000);
        assert_eq!(q.max_price_e7, 4_080_000);
        assert_eq!(q.active_sources, 3);
        assert!(q.spread_bps <= 200);

        // 1,000 XLM (7 decimals = 10_000_000_000 stroops) at $0.404 = $404.0000000 (4_040_000_000)
        let usd_val = client.quote_usd_value(&xlm, &10_000_000_000, &7);
        assert_eq!(usd_val, 4_040_000_000);

        // Outlier flash manipulation on r2 ($0.60) -> spread > 300 bps -> circuit breaker trips!
        client.submit_price(&symbol_short!("redst"), &xlm, &6_000_000, &1_766_500_000);
        assert_eq!(
            client.try_guarded_price(&xlm),
            Err(Ok(GuardError::ExcessiveDeviation))
        );

        // Advance clock so manipulated r2 & r1 expire, only 1 fresh feed -> QuorumNotMet
        env.ledger().set_timestamp(1_766_500_200);
        client.submit_price(&symbol_short!("chainl"), &xlm, &4_050_000, &1_766_500_195);
        assert_eq!(
            client.try_guarded_price(&xlm),
            Err(Ok(GuardError::QuorumNotMet))
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]
        #[test]
        fn prop_median_lies_between_min_and_max_and_respects_spread(
            base in 1_000_000_i128..500_000_000_000_i128,
            d1_bps in 0_i128..250_i128,
            d2_bps in 0_i128..250_i128,
            amount in 0_i128..1_000_000_000_000_000_i128,
        ) {
            let env = test_env();
            env.mock_all_auths();
            env.ledger().set_timestamp(1_000_000);

            let admin = Address::generate(&env);
            let r1 = Address::generate(&env);
            let r2 = Address::generate(&env);
            let r3 = Address::generate(&env);
            let asset = Address::generate(&env);

            // Allow up to 600 bps spread so all +/-250 bps perturbations pass
            let guard_id = env.register(QuasarPriceGuard, (&admin, 60_u64, 600_u32, 3_u32));
            let client = QuasarPriceGuardClient::new(&env, &guard_id);

            client.register_source(&symbol_short!("s1"), &r1);
            client.register_source(&symbol_short!("s2"), &r2);
            client.register_source(&symbol_short!("s3"), &r3);

            let p1 = base - (base * d1_bps) / 10_000;
            let p2 = base;
            let p3 = base + (base * d2_bps) / 10_000;

            client.submit_price(&symbol_short!("s1"), &asset, &p3, &999_990);
            client.submit_price(&symbol_short!("s2"), &asset, &p1, &999_995);
            client.submit_price(&symbol_short!("s3"), &asset, &p2, &1_000_000);

            let quote = client.guarded_price(&asset);
            prop_assert_eq!(quote.median_price_e7, base);
            prop_assert_eq!(quote.min_price_e7, p1);
            prop_assert_eq!(quote.max_price_e7, p3);
            prop_assert!(quote.spread_bps <= 600);

            let usd = client.quote_usd_value(&asset, &amount, &7);
            prop_assert!(usd >= 0);
        }
    }
}
