//! feefold (C-5, cover finding): the orphaned-LP-leg fold must not take a BOUND vault's unharvested
//! LP fees. Resolved, terminal-empty market, bound Vault-LP, junior withdraws all principal (tag 102):
//! both backing pots are Empty, but tag 78 still harvests `lp_fee_accrued - lp_fee_withdrawn` into the
//! junior's pot (tag 102 then pays it out). Before the fix `lp_vault_funded_backing_domain_present_view`
//! returned false here and tag 87 (permissionless) / CloseSlab (tag 13) folded that leg to the staker /
//! protocol leg first.
//!
//! Harness (C5Env) is the cover finder's, reused unchanged; the c5a/c5c/c5d bodies are flipped to assert
//! the junior keeps the leg. The truly-orphaned (unbound) control is tests/p1_close_fees.rs (unchanged).
//! Needs INDEP_WRAPPER_SO (the wrapper under test), INDEP_MATCHER_SO, E2E_STAKE_SO.
#![cfg(not(kani))]
#![allow(dead_code, unused_imports, unused_variables, unused_mut, clippy::all)]

mod indep_harness;

use indep_harness::*;
use percolator::POS_SCALE;
use percolator_prog::{
    ix::{CrankObservationHint, Instruction as ProgInstruction},
    state,
};
use solana_sdk::{
    account::Account,
    instruction::{AccountMeta, Instruction},
    program_option::COption,
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
    system_program,
    sysvar,
};
use spl_token::state::{Account as TokenAccount, AccountState, Mint};

const DEVNET_WRAPPER_ID: &str = "6kpg2wi7vwkn7E9rvodXSktYRhna8TWjiZrC1dBek6NM";
const STAKE_ID_STR: &str = "7JrgAUHi4PxaRv5JKHoGAxodDFbozYexpERei66Xgq4V";
const PRICE: u64 = 10_000_000; // $10.00 (e6)
const U: u64 = 1_000_000; // 1 USDC = 10^6 atoms
const UQ: i128 = POS_SCALE as i128; // 1e6 Q = 1 token
const BOUND_COOLDOWN: u64 = percolator_prog::constants::MIN_BOUND_VAULT_REDEMPTION_COOLDOWN_SLOTS;

const fn q_at_10(usd: i128) -> i128 {
    usd * (UQ / 10)
}

fn devnet_so() -> std::path::PathBuf {
    std::env::var_os("INDEP_WRAPPER_SO")
        .map(Into::into)
        .unwrap_or_else(|| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("target/deploy/percolator_prog.so")
        })
}

fn stake_so() -> std::path::PathBuf {
    std::env::var_os("E2E_STAKE_SO")
        .map(Into::into)
        .unwrap_or_else(|| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .unwrap()
                .join("percolator-stake/target/deploy/percolator_stake.so")
        })
}

fn raw(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend_from_slice(body);
    v
}

fn token_balance(env: &V16CuEnv, pk: &Pubkey) -> u64 {
    let acc = env.svm.get_account(pk).expect("token account exists");
    TokenAccount::unpack(&acc.data).expect("unpack token").amount
}

struct C5Env {
    env: V16CuEnv,
    matcher: Pubkey,
    stake_id: Pubkey,
    registry: Pubkey,
    lp_mint: Pubkey,
    ledger0: Pubkey,
    ledger1: Pubkey,
    state_pda: Pubkey,
    lp: Pubkey,
    ctx: Pubkey,
    delegate: Pubkey,
    senior: Option<(Keypair, Pubkey, Pubkey)>, // (kp, lp_ata, usdc_ata)
    pool_pda: Pubkey,
    pool_vault_auth: Pubkey,
    pool_vault: Pubkey,
    pool_lp_mint: Pubkey,
    staked: bool,
    slot: u64,
    price: u64,
    obs_seq: u64,
}

impl C5Env {
    fn new(senior_usd: u64, junior_usd: u64, senior_fee_share_bps: u16, stake_risk_mode: Option<u8>) -> Self {
        std::env::set_var("INDEP_WRAPPER_SO", devnet_so());
        std::env::set_var("INDEP_PROGRAM_ID", DEVNET_WRAPPER_ID);
        let mut env = V16CuEnv::new_with_init_params(V16CuMarketParams {
            max_portfolio_assets: 1,
            initial_price: PRICE,
            ..V16CuMarketParams::default()
        });
        let matcher = Pubkey::new_from_array(
            percolator_prog::constants::CANONICAL_VAULT_LP_MATCHER_PROGRAM.to_bytes(),
        );
        let matcher_bytes = std::fs::read(matcher_program_path()).expect("matcher so");
        env.svm.add_program(matcher, &matcher_bytes);

        let stake_id: Pubkey = STAKE_ID_STR.parse().unwrap();
        let stake_bytes = std::fs::read(stake_so()).expect("stake so");
        env.svm.add_program(stake_id, &stake_bytes);

        // Fresh 1-asset market with 5% base fee split 50% LP / 20% insurance / 30% protocol.
        let pid = env.program_id;
        let market_kp = Keypair::new();
        let market = market_kp.pubkey();
        let mut mint_data = vec![0u8; Mint::LEN];
        Mint::pack(
            Mint {
                mint_authority: COption::None,
                supply: 0,
                decimals: 6,
                is_initialized: true,
                freeze_authority: COption::None,
            },
            &mut mint_data,
        )
        .unwrap();
        env.svm
            .set_account(
                env.mint,
                Account {
                    lamports: 1_000_000_000,
                    data: mint_data,
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let market_len = state::market_account_len_for_capacity(1).unwrap();
        env.svm
            .set_account(
                market,
                Account {
                    lamports: 10_000_000_000,
                    data: vec![0; market_len],
                    owner: pid,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let (vault_authority, _) =
            Pubkey::find_program_address(&[b"vault", market.as_ref()], &pid);
        let ata_program: Pubkey = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL".parse().unwrap();
        let vault = Pubkey::find_program_address(
            &[vault_authority.as_ref(), spl_token::ID.as_ref(), env.mint.as_ref()],
            &ata_program,
        )
        .0;
        let mut vault_data = vec![0u8; TokenAccount::LEN];
        TokenAccount::pack(
            TokenAccount {
                mint: env.mint,
                owner: vault_authority,
                amount: 0,
                delegate: COption::None,
                state: AccountState::Initialized,
                is_native: COption::None,
                delegated_amount: 0,
                close_authority: COption::None,
            },
            &mut vault_data,
        )
        .unwrap();
        env.svm
            .set_account(
                vault,
                Account {
                    lamports: 1_000_000_000,
                    data: vault_data,
                    owner: spl_token::ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        env.market = market;
        env.vault = vault;
        env.vault_authority = vault_authority;

        let slot = 100u64;
        env.svm.warp_to_slot(slot);
        let admin = env.admin.insecure_clone();
        env.send(
            ProgInstruction::InitMarket {
                max_portfolio_assets: 1,
                h_min: 0,
                h_max: 10,
                initial_price: PRICE,
                min_nonzero_mm_req: 10,
                min_nonzero_im_req: 20,
                maintenance_margin_bps: 500,
                initial_margin_bps: 1_000,
                max_trading_fee_bps: 10_000,
                trade_fee_base_bps: 500, // 5% base fee so fees are clean and prominent
                liquidation_fee_bps: 0,
                liquidation_fee_cap: 0,
                min_liquidation_abs: 0,
                max_price_move_bps_per_slot: 300, // 3%/slot (valid under 500 bps MM envelope)
                max_accrual_dt_slots: 1,
                max_abs_funding_e9_per_slot: 0,
                min_funding_lifetime_slots: 1,
                max_account_b_settlement_chunks: 1,
                max_bankrupt_close_chunks: 1,
                max_bankrupt_close_lifetime_slots: 1_000_000,
                maintenance_fee_per_slot: 0,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, true),
                AccountMeta::new_readonly(env.mint, false),
            ],
            &[&admin, &market_kp],
        )
        .expect("InitMarket");

        env.configure_auth_mark_for_asset_as_admin(0, slot, PRICE);

        // Configure 60% LP / 20% insurance / 0% creator (+ fixed 20% protocol = 100%).
        env.send(
            ProgInstruction::UpdateFeeSplit {
                creator_share_bps: 0,
                lp_share_bps: 6_000,
                insurance_share_bps: 2_000,
                authority_epoch: 0,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, false),
            ],
            &[&admin],
        )
        .expect("86 UpdateFeeSplit");

        // Set protocol_fee_authority to admin via upgrade authority (tag 85, bumps epoch 0 -> 1).
        let upgrade = Keypair::new();
        env.svm.airdrop(&upgrade.pubkey(), 10_000_000_000).unwrap();
        let program_data = Pubkey::find_program_address(
            &[pid.as_ref()],
            &solana_sdk::bpf_loader_upgradeable::id(),
        )
        .0;
        let mut pd = vec![0u8; 45];
        pd[0..4].copy_from_slice(&3u32.to_le_bytes());
        pd[12] = 1;
        pd[13..45].copy_from_slice(upgrade.pubkey().as_ref());
        env.svm
            .set_account(
                program_data,
                Account {
                    lamports: 1_000_000_000,
                    data: pd,
                    owner: solana_sdk::bpf_loader_upgradeable::id(),
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        env.send(
            ProgInstruction::SetProtocolFeeAuthority {
                new_authority: admin.pubkey().to_bytes(),
            },
            vec![
                AccountMeta::new_readonly(upgrade.pubkey(), true),
                AccountMeta::new_readonly(program_data, false),
                AccountMeta::new(market, false),
            ],
            &[&upgrade],
        )
        .expect("85 SetProtocolFeeAuthority");

        let (registry, _) = state::derive_lp_vault_registry(&pid, &market);
        let (lp_mint, _) = state::derive_lp_vault_mint(&pid, &market);
        let ledger0 = state::derive_lp_backing_ledger(&pid, &market, 0).0;
        let ledger1 = state::derive_lp_backing_ledger(&pid, &market, 1).0;
        let state_pda = Pubkey::find_program_address(&[b"vault_lp", market.as_ref()], &pid).0;
        let (pool_pda, _) = Pubkey::find_program_address(&[b"stake_pool", market.as_ref()], &stake_id);
        let (pool_vault_auth, _) =
            Pubkey::find_program_address(&[b"vault_auth", pool_pda.as_ref()], &stake_id);

        let mut this = Self {
            env,
            matcher,
            stake_id,
            registry,
            lp_mint,
            ledger0,
            ledger1,
            state_pda,
            lp: Pubkey::default(),
            ctx: Pubkey::default(),
            delegate: Pubkey::default(),
            senior: None,
            pool_pda,
            pool_vault_auth,
            pool_vault: Pubkey::default(),
            pool_lp_mint: Pubkey::default(),
            staked: stake_risk_mode.is_some(),
            slot,
            price: PRICE,
            obs_seq: 10,
        };
        this.setup_bound_vault_and_stake(senior_usd, junior_usd, senior_fee_share_bps, stake_risk_mode);
        this
    }

    fn send(
        &mut self,
        ix: ProgInstruction,
        metas: Vec<AccountMeta>,
        signers: &[&Keypair],
    ) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        self.env.send(ix, metas, signers)
    }

    fn send_raw(
        &mut self,
        program_id: Pubkey,
        data: Vec<u8>,
        metas: Vec<AccountMeta>,
        signers: &[&Keypair],
    ) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        let ix = Instruction {
            program_id,
            accounts: metas,
            data,
        };
        send_raw_tx(&mut self.env.svm, &self.env.payer.insecure_clone(), ix, signers)
    }

    fn setup_bound_vault_and_stake(
        &mut self,
        senior_usd: u64,
        junior_usd: u64,
        senior_fee_share_bps: u16,
        stake_risk_mode: Option<u8>,
    ) {
        let admin = self.env.admin.insecure_clone();
        let pid = self.env.program_id;

        // 1. CreateLpVault (tag 74)
        self.send(
            ProgInstruction::CreateLpVault {
                fee_share_bps: 0,
                redemption_cooldown_slots: BOUND_COOLDOWN,
                oi_reservation_threshold_bps: 0,
                domain: 0,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(self.lp_mint, false),
                AccountMeta::new_readonly(system_program::ID, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(self.env.mint, false),
            ],
            &[&admin],
        )
        .expect("74 CreateLpVault");

        // 2. Optional Earn Senior deposit (tag 75)
        if senior_usd > 0 {
            let senior = Keypair::new();
            self.env.ensure_signer_account(senior.pubkey());
            let lp_ata = self.env.token_account_for_mint(self.lp_mint, senior.pubkey(), 0);
            let usdc_ata = self
                .env
                .token_account_for_mint(self.env.mint, senior.pubkey(), senior_usd * U);
            self.send(
                ProgInstruction::DepositToLpVault {
                    amount: (senior_usd * U) as u128,
                    domain: 0,
                },
                vec![
                    AccountMeta::new(senior.pubkey(), true),
                    AccountMeta::new(self.env.market, false),
                    AccountMeta::new(self.registry, false),
                    AccountMeta::new(self.lp_mint, false),
                    AccountMeta::new(lp_ata, false),
                    AccountMeta::new(usdc_ata, false),
                    AccountMeta::new(self.env.vault, false),
                    AccountMeta::new(self.ledger0, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                    AccountMeta::new_readonly(system_program::ID, false),
                    AccountMeta::new(self.ledger1, false),
                ],
                &[&senior],
            )
            .expect("75 DepositToLpVault");
            self.senior = Some((senior, lp_ata, usdc_ata));
        }

        // 3. InitVaultLp (tag 94)
        let lp_kp = Keypair::new();
        let lp = lp_kp.pubkey();
        self.env
            .svm
            .set_account(
                lp,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![0; self.env.portfolio_account_len],
                    owner: pid,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let ctx = Pubkey::new_unique();
        self.env
            .svm
            .set_account(
                ctx,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![0; 320],
                    owner: self.matcher,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        let delegate = Pubkey::find_program_address(
            &[
                b"matcher",
                self.env.market.as_ref(),
                lp.as_ref(),
                self.registry.as_ref(),
                self.matcher.as_ref(),
                ctx.as_ref(),
            ],
            &pid,
        )
        .0;
        self.env
            .svm
            .set_account(
                delegate,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![],
                    owner: Pubkey::default(),
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        self.lp = lp;
        self.ctx = ctx;
        self.delegate = delegate;

        self.send_raw(
            pid,
            raw(94, &1_000u16.to_le_bytes()), // junior_floor_bps = 10%
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(self.state_pda, false),
                AccountMeta::new(lp, true),
                AccountMeta::new_readonly(system_program::ID, false),
                AccountMeta::new(self.ledger0, false),
                AccountMeta::new(self.ledger1, false),
                AccountMeta::new_readonly(self.matcher, false),
                AccountMeta::new(ctx, false),
                AccountMeta::new_readonly(delegate, false),
            ],
            &[&admin, &lp_kp],
        )
        .expect("94 InitVaultLp");

        // 4. DepositJuniorTranche (tag 96)
        if junior_usd > 0 {
            let j_src = self
                .env
                .token_account_for_mint(self.env.mint, admin.pubkey(), junior_usd * U);
            self.send_raw(
                pid,
                raw(96, &((junior_usd * U) as u128).to_le_bytes()),
                vec![
                    AccountMeta::new(admin.pubkey(), true),
                    AccountMeta::new(self.env.market, false),
                    AccountMeta::new(self.state_pda, false),
                    AccountMeta::new(self.lp, false),
                    AccountMeta::new(j_src, false),
                    AccountMeta::new(self.env.vault, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                ],
                &[&admin],
            )
            .expect("96 DepositJuniorTranche");
        }

        // 5. Optional real percolator-stake v5 pool (risk_mode = 1 FIRST_LOSS or 2 FEE_ONLY)
        if let Some(risk_mode) = stake_risk_mode {
            let pool_lp_mint = Pubkey::new_unique();
            self.env
                .svm
                .set_account(
                    pool_lp_mint,
                    Account {
                        lamports: 1_000_000_000,
                        data: vec![0u8; Mint::LEN],
                        owner: spl_token::ID,
                        executable: false,
                        rent_epoch: 0,
                    },
                )
                .unwrap();
            let pool_vault = Pubkey::new_unique();
            self.env
                .svm
                .set_account(
                    pool_vault,
                    Account {
                        lamports: 1_000_000_000,
                        data: vec![0u8; TokenAccount::LEN],
                        owner: spl_token::ID,
                        executable: false,
                        rent_epoch: 0,
                    },
                )
                .unwrap();
            self.pool_lp_mint = pool_lp_mint;
            self.pool_vault = pool_vault;

            // InitPoolV5: [0][cooldown u64][cap u64][risk_mode][deploy][buf][hyst]
            let (deploy_bps, buf_bps, hyst_bps): (u16, u16, u16) = if risk_mode == 1 {
                (5_000, 3_000, 500)
            } else {
                (0, 0, 0)
            };
            let mut init_data = vec![0u8];
            init_data.extend_from_slice(&2u64.to_le_bytes()); // cooldown_slots
            init_data.extend_from_slice(&0u64.to_le_bytes()); // deposit_cap (0 = uncapped)
            init_data.push(risk_mode);
            init_data.extend_from_slice(&deploy_bps.to_le_bytes());
            init_data.extend_from_slice(&buf_bps.to_le_bytes());
            init_data.extend_from_slice(&hyst_bps.to_le_bytes());
            self.send_raw(
                self.stake_id,
                init_data,
                vec![
                    AccountMeta::new(admin.pubkey(), true),
                    AccountMeta::new(self.env.market, false),
                    AccountMeta::new(self.pool_pda, false),
                    AccountMeta::new(pool_lp_mint, false),
                    AccountMeta::new(pool_vault, false),
                    AccountMeta::new_readonly(self.pool_vault_auth, false),
                    AccountMeta::new_readonly(self.env.mint, false),
                    AccountMeta::new_readonly(pid, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                    AccountMeta::new_readonly(system_program::ID, false),
                    AccountMeta::new_readonly(sysvar::rent::ID, false),
                ],
                &[&admin],
            )
            .expect("stake InitPoolV5");

            // BindInsuranceAuthority (tag 19)
            self.send_raw(
                self.stake_id,
                vec![19u8],
                vec![
                    AccountMeta::new_readonly(admin.pubkey(), true),
                    AccountMeta::new(self.pool_pda, false),
                    AccountMeta::new_readonly(self.pool_vault_auth, false),
                    AccountMeta::new(self.env.market, false),
                    AccountMeta::new_readonly(pid, false),
                ],
                &[&admin],
            )
            .expect("stake BindInsuranceAuthority");
        }
    }

    fn new_trader(&mut self, usd: u64) -> (Keypair, Pubkey, Pubkey) {
        let user = Keypair::new();
        self.env.ensure_signer_account(user.pubkey());
        let pf = self.env.create_portfolio(&user);
        let ata = self.env.deposit(&user, pf, (usd * U) as u128);
        (user, pf, ata)
    }

    fn trade(&mut self, user: &Keypair, pf: Pubkey, size_q: i128) {
        let (lp_id, lp_ms, lp_ep) = self.env.portfolio_identity(self.lp);
        let (u_id, _, u_ep) = self.env.portfolio_identity(pf);
        let limit = if size_q > 0 { u64::MAX } else { 1 };
        let ix = ProgInstruction::TradeCpi {
            account_a_portfolio_id: u_id,
            account_a_position_epoch: u_ep,
            account_b_portfolio_id: lp_id,
            account_b_position_epoch: lp_ep,
            account_b_matcher_sequence: lp_ms,
            asset_index: 0,
            market_id: 1,
            size_q,
            fee_bps: 1_000,
            limit_price: limit,
            backing_fee_cap_bps: 0,
        };
        let metas = vec![
            AccountMeta::new_readonly(user.pubkey(), true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new(pf, false),
            AccountMeta::new(self.lp, false),
            AccountMeta::new_readonly(self.matcher, false),
            AccountMeta::new(self.ctx, false),
            AccountMeta::new_readonly(self.delegate, false),
        ];
        self.send(ix, metas, &[user]).expect("TradeCpi");
    }

    fn push_and_crank(&mut self, next_price: u64, target_pf: Pubkey) {
        self.slot += 1;
        self.obs_seq += 1;
        self.env.svm.warp_to_slot(self.slot);
        let admin = self.env.admin.insecure_clone();
        self.send(
            ProgInstruction::PushAuthMark {
                asset_index: 0,
                market_id: 1,
                now_slot: self.slot,
                mark_e6: next_price,
                observation_sequence: self.obs_seq,
            },
            vec![
                AccountMeta::new_readonly(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
            ],
            &[&admin],
        )
        .expect("63 PushAuthMark");
        self.price = next_price;
        let cranker = Keypair::new();
        self.env.ensure_signer_account(cranker.pubkey());
        let _ = self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot: self.slot,
                observations: vec![CrankObservationHint {
                    asset_index: 0,
                    oracle_accounts: 0,
                }],
            },
            vec![
                AccountMeta::new_readonly(cranker.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(target_pf, false),
            ],
            &[&cranker],
        );
    }

    fn resolve_market(&mut self) {
        self.slot += 1;
        self.env.svm.warp_to_slot(self.slot);
        let admin = self.env.admin.insecure_clone();
        if self.staked {
            self.send_raw(
                self.stake_id,
                vec![24u8], // AdminResolveMarket
                vec![
                    AccountMeta::new_readonly(admin.pubkey(), true),
                    AccountMeta::new_readonly(self.pool_pda, false),
                    AccountMeta::new(self.env.market, false),
                    AccountMeta::new_readonly(self.env.program_id, false),
                ],
                &[&admin],
            )
            .expect("stake AdminResolveMarket");
        } else {
            self.env.resolve();
        }
    }

    fn close_resolved_and_portfolio(&mut self, owner: &Keypair, pf: Pubkey, dest_ata: Pubkey) {
        let mut attempts = 0;
        loop {
            let res = self.send(
                ProgInstruction::CloseResolved {
                    fee_rate_per_slot: 0,
                },
                vec![
                    AccountMeta::new_readonly(owner.pubkey(), true),
                    AccountMeta::new(self.env.market, false),
                    AccountMeta::new(pf, false),
                    AccountMeta::new(dest_ata, false),
                    AccountMeta::new(self.env.vault, false),
                    AccountMeta::new_readonly(self.env.vault_authority, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                ],
                &[owner],
            );
            attempts += 1;
            let data = self.env.svm.get_account(&pf).unwrap().data;
            let capital = self.env.portfolio_state(pf).capital;
            let p_vec = state::portfolio_position_vector(&data).unwrap();
            if res.is_ok() && capital == 0 && p_vec.iter().all(|&(_, _, _, q)| q == 0) {
                break;
            }
            assert!(attempts < 6, "CloseResolved stuck: {res:?}");
        }
        self.env.close_portfolio_with_cu(owner, pf);
    }

    fn settle_and_close_vault_lp(&mut self) {
        let admin = self.env.admin.insecure_clone();
        let j_dest = self.env.token_account_for_mint(self.env.mint, admin.pubkey(), 0);
        let pid = self.env.program_id;
        let mut attempts = 0;
        loop {
            let res = self.send_raw(
                pid,
                raw(101, &[0u8]), // VaultLpSettleResolved(topup = 0)
                vec![
                    AccountMeta::new(admin.pubkey(), true),
                    AccountMeta::new(self.env.market, false),
                    AccountMeta::new_readonly(self.registry, false),
                    AccountMeta::new(self.state_pda, false),
                    AccountMeta::new(self.lp, false),
                    AccountMeta::new(self.ledger0, false),
                    AccountMeta::new(self.ledger1, false),
                    AccountMeta::new(j_dest, false),
                    AccountMeta::new(self.env.vault, false),
                    AccountMeta::new_readonly(self.env.vault_authority, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                    AccountMeta::new_readonly(system_program::ID, false),
                ],
                &[&admin],
            );
            attempts += 1;
            let data = self.env.svm.get_account(&self.lp).unwrap().data;
            let capital = self.env.portfolio_state(self.lp).capital;
            let p_vec = state::portfolio_position_vector(&data).unwrap();
            if res.is_ok() && capital == 0 && p_vec.iter().all(|&(_, _, _, q)| q == 0) {
                break;
            }
            assert!(attempts < 6, "VaultLpSettleResolved stuck: {res:?}");
        }
        // Permissionless Resolved ClosePortfolio on the empty LP portfolio (owner = registry PDA)
        let cranker = Keypair::new();
        self.env.ensure_signer_account(cranker.pubkey());
        let (portfolio_id, expected_sequence, position_epoch) =
            self.env.portfolio_identity(self.lp);
        self.send(
            ProgInstruction::ClosePortfolio {
                portfolio_id,
                expected_sequence,
                position_epoch,
            },
            vec![
                AccountMeta::new(cranker.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.lp, false),
                AccountMeta::new(self.registry, false),
            ],
            &[&cranker],
        )
        .expect("8 ClosePortfolio LP");
    }

    fn read_fee_counters(&self) -> (u128, u128, u128, u128, u128, u128, u128, u64) {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (cfg, group) = state::market_view_mut(&mut data).unwrap();
        (
            cfg.lp_fee_accrued_atoms,
            cfg.lp_fee_withdrawn_atoms,
            cfg.insurance_reserve_accrued_atoms,
            cfg.insurance_reserve_withdrawn_atoms,
            cfg.protocol_fee_accrued_atoms,
            cfg.protocol_fee_withdrawn_atoms,
            group.header.c_tot.get(),
            group.header.materialized_portfolio_count.get(),
        )
    }

    fn read_backing_status_and_fresh(&self) -> ((u8, u64, u128), (u8, u64, u128)) {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (_cfg, group) = state::market_view_mut(&mut data).unwrap();
        let b0 = group.markets[0].engine.backing_long.try_to_runtime().unwrap();
        let b1 = group.markets[0].engine.backing_short.try_to_runtime().unwrap();
        (
            (b0.status as u8, b0.expiry_slot, b0.fresh_unliened_backing_num),
            (b1.status as u8, b1.expiry_slot, b1.fresh_unliened_backing_num),
        )
    }

    fn call_tag87_permissionless(&mut self) -> Result<u64, String> {
        let rando = Keypair::new();
        self.env.ensure_signer_account(rando.pubkey());
        self.send(
            ProgInstruction::WithdrawInsuranceReserveToStake,
            vec![
                AccountMeta::new_readonly(rando.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new_readonly(self.pool_pda, false),
                AccountMeta::new(self.pool_vault, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(self.env.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&rando],
        )
    }

    fn call_tag78(&mut self) -> Result<u64, String> {
        let cranker = Keypair::new();
        self.env.ensure_signer_account(cranker.pubkey());
        self.send(
            ProgInstruction::LpVaultCrankFees { domain: 0 },
            vec![
                AccountMeta::new(cranker.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(self.ledger0, false),
                AccountMeta::new(self.ledger1, false),
                AccountMeta::new_readonly(system_program::ID, false),
                AccountMeta::new(self.state_pda, false),
            ],
            &[&cranker],
        )
    }

    fn call_tag102_release(&mut self, amount: u128) -> (Pubkey, u64) {
        let admin = self.env.admin.insecure_clone();
        let j_dest = self.env.token_account_for_mint(self.env.mint, admin.pubkey(), 0);
        let mut data102 = vec![102u8];
        data102.extend_from_slice(&amount.to_le_bytes());
        data102.extend_from_slice(&0u16.to_le_bytes());
        self.send_raw(
            self.env.program_id,
            data102,
            vec![
                AccountMeta::new_readonly(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new_readonly(self.registry, false),
                AccountMeta::new(self.state_pda, false),
                AccountMeta::new_readonly(self.lp, false),
                AccountMeta::new(self.ledger0, false),
                AccountMeta::new(self.ledger1, false),
                AccountMeta::new(j_dest, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(self.env.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&admin],
        )
        .expect("102 VaultLpReleaseSurplus");
        let got = token_balance(&self.env, &j_dest);
        (j_dest, got)
    }

    /// Build the canonical profitable Junior-only bound Vault-LP terminal-empty state after Junior
    /// withdraws principal via Resolved Tag 102 (which does not require `H == 0`) BEFORE Tag 78:
    /// - Junior deposits $500; Bob opens $100 Long and closes at unchanged $10 price
    ///   (5% base fee on $200 volume = $10 total -> $6.00 LP fee, $2.00 ins fee, $2.00 proto fee).
    /// - Market resolves -> Bob & Vault LP settle and close -> terminal_empty (c_tot == 0, mat == 0).
    /// - Junior withdraws `$500` principal via Tag 102 -> `b0 = Empty (0, 0, 0)`, `b1 = Empty (0, 0, 0)`,
    ///   while `$6.00` unharvested LP fees remain in `cfg.lp_fee_accrued_atoms`.
    fn run_junior_post_tag102_setup(stake_risk_mode: Option<u8>) -> (Self, u128) {
        let mut e = Self::new(0, 500, 0, stake_risk_mode);
        let (bob, bob_pf, bob_ata) = e.new_trader(200);
        e.trade(&bob, bob_pf, q_at_10(100));
        e.trade(&bob, bob_pf, -q_at_10(100));
        e.resolve_market();
        e.close_resolved_and_portfolio(&bob, bob_pf, bob_ata);
        e.settle_and_close_vault_lp();

        let (b0_pre, _) = e.read_backing_status_and_fresh();
        let junior_principal = b0_pre.2 / percolator::BOUND_SCALE;
        assert!(
            junior_principal >= 500 * U as u128,
            "expected >= $500 junior principal, got {junior_principal}"
        );
        let (_, got) = e.call_tag102_release(junior_principal);
        assert_eq!(got as u128, junior_principal);
        let (b0_mid, b1_mid) = e.read_backing_status_and_fresh();
        assert_eq!(b0_mid.0, 0, "bucket 0 is Empty after tag 102");
        assert_eq!(b0_mid.1, 0, "bucket 0 expiry_slot is 0 after tag 102");
        assert_eq!(b1_mid.0, 0, "bucket 1 is Empty");
        (e, junior_principal)
    }
}


/// Tag 87 after tag 102: the LP leg is NOT folded; only the genuine staker leg is swept; tag 78 then
/// still harvests the full LP leg and the junior recovers it via tag 102.
#[test]
fn c5a_tag87_after_tag102_does_not_fold_bound_vault_lp_fees() {
    let (mut e, _) = C5Env::run_junior_post_tag102_setup(Some(1));
    let (lp_acc, lp_wd0, ins_acc0, ins_wd0, _, _, c_tot, mat) = e.read_fee_counters();
    assert_eq!((c_tot, mat), (0, 0));
    assert!(lp_acc >= 5_000_000 && lp_wd0 == 0 && ins_wd0 == 0);
    assert_eq!(token_balance(&e.env, &e.pool_vault), 0);

    e.call_tag87_permissionless().expect("tag 87 sweeps the genuine staker leg");

    let (lp_acc1, lp_wd1, ins_acc1, _, _, _, _, _) = e.read_fee_counters();
    let pool_after = token_balance(&e.env, &e.pool_vault);
    assert_eq!(lp_acc1, lp_acc);
    assert_eq!(lp_wd1, 0, "LP fee leg untouched by tag 87");
    assert_eq!(ins_acc1, ins_acc0, "nothing folded into the staker leg");
    assert_eq!(pool_after as u128, ins_acc0, "stake pool gets only its own leg");

    e.call_tag78().expect("tag 78 harvests the LP leg into the junior's pot");
    let (_, lp_wd2, _, _, _, _, _, _) = e.read_fee_counters();
    let (b0, _) = e.read_backing_status_and_fresh();
    assert_eq!(lp_wd2, lp_acc);
    assert_eq!(b0.0, 1, "bucket 0 Fresh again");
    assert_eq!(b0.2, lp_acc * percolator::BOUND_SCALE);
    let (_, got) = e.call_tag102_release(lp_acc);
    assert_eq!(got as u128, lp_acc, "junior recovers 100% of the LP fees");
}

/// Control: tag 78 before tag 87 (unchanged behaviour on both sides of the fix).
#[test]
fn c5b_control_tag78_first_recovers_100pct_junior_lp_fees() {
    let (mut e, _) = C5Env::run_junior_post_tag102_setup(Some(1));
    let (lp_acc, lp_wd0, ins_acc0, _, _, _, _, _) = e.read_fee_counters();
    assert!(lp_acc >= 5_000_000 && lp_wd0 == 0);
    e.call_tag78().expect("78 LpVaultCrankFees harvests LP fees into Empty pot");
    let (_, lp_wd1, ins_acc1, _, _, _, _, _) = e.read_fee_counters();
    let (b0_after, _) = e.read_backing_status_and_fresh();
    assert_eq!(lp_wd1, lp_acc);
    assert_eq!(ins_acc1, ins_acc0);
    assert_eq!(b0_after.0, 1);
    assert_eq!(b0_after.2, lp_acc * percolator::BOUND_SCALE);
    e.call_tag87_permissionless().expect("tag 87 takes the genuine staker leg only");
    assert_eq!(token_balance(&e.env, &e.pool_vault) as u128, ins_acc0);
    let (_, junior_fee_got) = e.call_tag102_release(lp_acc);
    assert_eq!(junior_fee_got as u128, lp_acc);
}

fn close_slab_unstaked(e: &mut C5Env) -> Result<(), String> {
    let admin = e.env.admin.insecure_clone();
    let dest_ata = e.env.token_account_for_mint(e.env.mint, admin.pubkey(), 0);
    e.send(
        ProgInstruction::CloseSlab { authority_epoch: 0 },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(e.env.market, false),
            AccountMeta::new(e.env.vault, false),
            AccountMeta::new_readonly(e.env.vault_authority, false),
            AccountMeta::new(dest_ata, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new_readonly(e.pool_pda, false),
        ],
        &[&admin],
    )
    .map(|_| ())
    .map_err(|x| format!("{x:?}"))
}

fn withdraw_protocol_fee(e: &mut C5Env, amount: u128, epoch: u64) -> u64 {
    let admin = e.env.admin.insecure_clone();
    let proto_dest = e.env.token_account_for_mint(e.env.mint, admin.pubkey(), 0);
    e.send(
        ProgInstruction::WithdrawProtocolFee { amount, authority_epoch: epoch },
        vec![
            AccountMeta::new_readonly(admin.pubkey(), true),
            AccountMeta::new(e.env.market, false),
            AccountMeta::new(proto_dest, false),
            AccountMeta::new(e.env.vault, false),
            AccountMeta::new_readonly(e.env.vault_authority, false),
            AccountMeta::new_readonly(spl_token::ID, false),
        ],
        &[&admin],
    )
    .expect("84 WithdrawProtocolFee");
    token_balance(&e.env, &proto_dest)
}

/// Tag 13 (unstaked): CloseSlab books the orphaned staker leg to the protocol leg but leaves the bound
/// vault's LP leg alone; tag 84 pays only protocol + staker legs; tag 78 + 102 pay the junior the LP leg.
#[test]
fn c5c_unstaked_close_slab_does_not_rebook_bound_vault_lp_fees() {
    let (mut e, _) = C5Env::run_junior_post_tag102_setup(None);
    let (lp_acc, lp_wd0, ins_acc0, _, proto_acc0, proto_wd0, _, _) = e.read_fee_counters();
    assert!(lp_acc >= 5_000_000 && lp_wd0 == 0 && proto_wd0 == 0);

    close_slab_unstaked(&mut e).expect("13 CloseSlab first call rebooks the genuine orphaned legs");
    let (_, lp_wd1, ins_acc1, ins_wd1, proto_acc1, _, _, _) = e.read_fee_counters();
    assert_eq!(lp_wd1, 0, "LP fee leg stays the junior's");
    assert_eq!(ins_wd1, ins_acc1, "unstaked staker leg is still folded");
    assert_eq!(proto_acc1, proto_acc0 + ins_acc0, "protocol leg gains the staker leg only");

    let proto_got = withdraw_protocol_fee(&mut e, proto_acc1, 1);
    assert_eq!(proto_got as u128, proto_acc0 + ins_acc0, "authority is not paid the LP fees");

    e.call_tag78().expect("78 harvests the LP leg");
    let (_, lp_wd2, _, _, _, _, _, _) = e.read_fee_counters();
    assert_eq!(lp_wd2, lp_acc);
    let (_, got) = e.call_tag102_release(lp_acc);
    assert_eq!(got as u128, lp_acc, "junior recovers 100% of the LP fees");
}

/// Same through percolator-stake AdminCloseSlab (tag 30 -> CPI tag 13) on a FEE_ONLY pool.
#[test]
fn c5d_staked_fee_only_admin_close_slab_does_not_rebook_bound_vault_lp_fees() {
    let (mut e, _) = C5Env::run_junior_post_tag102_setup(Some(2)); // RISK_MODE_FEE_ONLY
    let (lp_acc, lp_wd0, ins_acc0, _, proto_acc0, _, _, _) = e.read_fee_counters();
    assert!(lp_acc >= 5_000_000 && lp_wd0 == 0);

    let admin = e.env.admin.insecure_clone();
    let pool_dest = e.env.token_account_for_mint(e.env.mint, e.pool_pda, 0);
    e.send_raw(
        e.stake_id,
        vec![30u8],
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(e.pool_pda, false),
            AccountMeta::new(e.env.market, false),
            AccountMeta::new(e.env.vault, false),
            AccountMeta::new_readonly(e.env.vault_authority, false),
            AccountMeta::new(pool_dest, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(e.env.mint, false),
            AccountMeta::new(e.pool_vault, false),
            AccountMeta::new_readonly(e.env.program_id, false),
        ],
        &[&admin],
    )
    .expect("stake AdminCloseSlab -> wrapper CloseSlab books the genuine orphaned legs");

    let (_, lp_wd1, ins_acc1, ins_wd1, proto_acc1, _, _, _) = e.read_fee_counters();
    assert_eq!(lp_wd1, 0, "LP fee leg stays the junior's");
    assert_eq!(ins_wd1, ins_acc1, "FEE_ONLY staker leg is still folded into the protocol leg");
    assert_eq!(proto_acc1, proto_acc0 + ins_acc0);

    let proto_got = withdraw_protocol_fee(&mut e, proto_acc1, 1);
    assert_eq!(proto_got as u128, proto_acc0 + ins_acc0, "authority is not paid the LP fees");
    e.call_tag78().expect("78 harvests the LP leg");
    let (b0, _) = e.read_backing_status_and_fresh();
    assert_eq!(b0.2, lp_acc * percolator::BOUND_SCALE);
    let (_, got) = e.call_tag102_release(lp_acc);
    assert_eq!(got as u128, lp_acc, "junior recovers 100% of the LP fees");
}

/// Liveness: the market still closes once the junior has been paid. Unstaked market: CloseSlab (books
/// the genuine legs), tag 84, tag 78, tag 102 (junior takes the LP leg), then CloseSlab drains the
/// bound registry + vault-LP state and tombstones the market.
#[test]
fn c5e_close_slab_completes_after_junior_collects_lp_fees() {
    let (mut e, _) = C5Env::run_junior_post_tag102_setup(None);
    let (lp_acc, _, _, _, proto_acc0, _, _, _) = e.read_fee_counters();
    let admin = e.env.admin.insecure_clone();
    let epoch = |e: &C5Env| {
        state::read_asset_control_sequences(&e.env.svm.get_account(&e.env.market).unwrap().data, 0)
            .unwrap()
            .authority_epoch
    };
    close_slab_unstaked(&mut e).expect("first CloseSlab books the genuine orphaned legs");
    // LP leg still owed -> a CloseSlab now must refuse (fees outstanding), not burn it.
    e.env.svm.expire_blockhash();
    let (_, _, _, _, proto_acc1, _, _, _) = e.read_fee_counters();
    let ep = epoch(&e);
    withdraw_protocol_fee(&mut e, proto_acc1, 1);
    e.env.svm.expire_blockhash();
    let refused = close_slab_unstaked(&mut e);
    assert!(refused.is_err(), "CloseSlab must wait for the junior's LP leg, got {refused:?}");
    assert_eq!(e.read_fee_counters().1, 0, "LP leg still the junior's after the refused close");

    e.call_tag78().expect("78 harvests the LP leg");
    let (_, got) = e.call_tag102_release(lp_acc);
    assert_eq!(got as u128, lp_acc);

    let dest = e.env.token_account_for_mint(e.env.mint, admin.pubkey(), 0);
    let mut closed = false;
    for _ in 0..4 {
        e.env.svm.expire_blockhash();
        let ep = epoch(&e);
        let r = e.send(
            ProgInstruction::CloseSlab { authority_epoch: ep },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(e.env.market, false),
                AccountMeta::new(e.env.vault, false),
                AccountMeta::new_readonly(e.env.vault_authority, false),
                AccountMeta::new(dest, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(e.pool_pda, false),
                AccountMeta::new(e.registry, false),
                AccountMeta::new(e.state_pda, false),
            ],
            &[&admin],
        );
        eprintln!("[C-5E] CloseSlab after junior exit: {r:?}");
        let m = e.env.svm.get_account(&e.env.market).unwrap();
        if r.is_ok() && m.data.len() == percolator_prog::constants::HEADER_LEN {
            closed = true;
            break;
        }
    }
    assert!(closed, "market closes after the junior collected the LP leg");
    assert_eq!(e.env.svm.get_account(&e.registry).map_or(0, |a| a.lamports), 0, "registry drained");
}

// ── nosenior4 (council nosenior-pr859-r3 F2): LP leg first on a LIVE bound market ──────────────

fn r4_make_lp_claim_dry(e: &mut C5Env, atoms: u128) {
    let mut acct = e.env.svm.get_account(&e.env.market).unwrap();
    let mut cfg = state::market_view_mut(&mut acct.data).unwrap().0;
    cfg.lp_fee_accrued_atoms += atoms;
    state::write_wrapper_config(&mut acct.data, &cfg).unwrap();
    e.env.svm.set_account(e.env.market, acct).unwrap();
}

/// The clamped LP harvestable H, as `lp_vault_harvestable_fee_atoms` computes it.
fn r4_clamped_h(e: &C5Env) -> u128 {
    let mut data = e.env.svm.get_account(&e.env.market).unwrap().data;
    let (cfg, group) = state::market_view_mut(&mut data).unwrap();
    let free = group
        .header
        .insurance
        .get()
        .saturating_sub(group.header.source_insurance_credit_reserved_total_atoms.get())
        .saturating_sub(group.header.insurance_domain_budget_remaining_total.get())
        .saturating_sub(group.rent_unrouted_total().unwrap());
    (cfg.lp_fee_accrued_atoms - cfg.lp_fee_withdrawn_atoms).min(free).min(group.header.vault.get())
}

/// r4e: Live bound vault with a bound stake pool. A 20.0M LP backlog hides behind a dry surplus
/// (direct counter write, the only lever). After a $100 round trip the permissionless staker leg
/// (tag 87) is cranked BEFORE tag 78. Fixed: 87 leaves the LP's part of the pool (H unchanged,
/// 87 answers NoInsuranceReserveToClaim) and 78 takes the whole new pool. Once the LP claim is
/// covered, 87 is paid from what is left. RED on e4f7887c: 87 takes its leg first and H drops.
#[test]
fn r4e_tag87_leaves_the_lp_claim_first_on_a_live_bound_market() {
    let mut e = C5Env::new(0, 500, 0, Some(1));
    r4_make_lp_claim_dry(&mut e, 20_000_000);
    let _ = e.call_tag78();
    assert_eq!(r4_clamped_h(&e), 0, "dry: nothing harvestable");
    let (bob, pf, _ata) = e.new_trader(200);
    e.trade(&bob, pf, q_at_10(100));
    e.trade(&bob, pf, -q_at_10(100));
    let h_before = r4_clamped_h(&e);
    let (_, _, _, ins_wd0, _, _, _, _) = e.read_fee_counters();
    let r87 = e.call_tag87_permissionless();
    let h_after = r4_clamped_h(&e);
    let (_, _, _, ins_wd1, _, _, _, _) = e.read_fee_counters();
    eprintln!("[R4E] h_before={h_before} h_after={h_after} tag87={:?} staker_paid={}", r87.as_ref().map_err(|x| &x[..x.len().min(120)]), ins_wd1 - ins_wd0);
    assert!(h_before > 0, "the round trip refilled the pool");
    assert_eq!(h_after, h_before, "tag 87 took the LP's part of the pool");
    assert_eq!(ins_wd1, ins_wd0, "the staker leg waits");
    e.call_tag78().expect("78 takes the refilled pool");
    // enough fees to cover the LP backlog: then the staker leg is paid from the rest
    for _ in 0..6 {
        e.trade(&bob, pf, q_at_10(100));
        e.trade(&bob, pf, -q_at_10(100));
        let _ = e.call_tag87_permissionless();
        let _ = e.call_tag78();
    }
    let (lp_acc, lp_wd, _, ins_wd2, _, _, _, _) = e.read_fee_counters();
    eprintln!("[R4E] lp_left={} staker_paid_total={}", lp_acc - lp_wd, ins_wd2 - ins_wd0);
    assert_eq!(lp_acc, lp_wd, "the LP backlog clears whatever cranks first");
    assert!(ins_wd2 > ins_wd0, "the staker leg is paid once the LP claim is covered");
}
