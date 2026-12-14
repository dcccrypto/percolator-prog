//! gaudit-1213 cover C-7 regression (lane nosenior): one "no real seniors" rule for a bound Earn
//! vault, and no deposit before a crank can change how a pending fee leg is split.
//!
//! Fix under test:
//!  - tag 75 on a bound vault refuses while `harvestable != 0` (VaultLpHarvestPending); the
//!    client bundles tag 78 first, as tag 77 already requires (P3-K1).
//!  - tag 78 uses `vault_lp_v18::no_real_seniors(S)`: fewer than `MIN_REAL_SENIOR_SHARES` minted
//!    shares above the dead floor = no real seniors, the whole leg goes to the junior.
//!  - round 2 (r2a-r2f): the bundled tag 78 form (trailer byte 1) is a no-op success when nothing
//!    is pending, so [78, 75] survives a front-run crank and a fee accruing after the client's read;
//!    tag 94 refuses while a fee leg is pending and real holders exist (crank the non-bound vault first).
//!  - round 3 (r3a-r3e): the bound entry gates (75, 94) also refuse on the RAW fee claim, so a dry
//!    surplus (H == 0, backlog pending) cannot let an entry change how the backlog is split; exits
//!    keep the clamped gate (pinned); a bundled no-op 78 no longer creates an absent ledger PDA;
//!    CU and tag-78 wire log.
//!  - round 4 (r4a-r4d): a Live bound exit that would take real shares below 1M with holders left
//!    waits (84) while a raw LP claim is pending (`exit_flips_to_no_real_seniors`); an honest exit
//!    across 1M with the bundled 78 is not affected; on a bound market tags 84 / 87 / 90 leave the
//!    outstanding LP claim in the free pool first (`lp_first_reserved_atoms`), so the pause ends
//!    whatever the crank order.
//!
//! Fixture (helpers below copied unchanged from the finder's harness
//! ~/gaudit-1213/cover/harness/cover_c7_dead_share_fee_entombment_and_waterfall_overprice.rs):
//! bound vault, Alice $100 senior, junior $500 (or $15 with the default G6 cushion on), LP fees
//! accrued by matcher round trips (5% fee, 60% LP share).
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
};
use spl_token::state::{Account as TokenAccount, AccountState, Mint};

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

fn raw(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend_from_slice(body);
    v
}

fn token_balance(env: &V16CuEnv, pk: &Pubkey) -> u64 {
    let acc = env.svm.get_account(pk).expect("token account exists");
    TokenAccount::unpack(&acc.data).expect("unpack token").amount
}

fn mint_supply(env: &V16CuEnv, pk: &Pubkey) -> u64 {
    let acc = env.svm.get_account(pk).expect("mint account exists");
    Mint::unpack(&acc.data).expect("unpack mint").supply
}

struct C7Env {
    env: V16CuEnv,
    matcher: Pubkey,
    upgrade: Keypair,
    program_data: Pubkey,
    registry: Pubkey,
    lp_mint: Pubkey,
    escrow: Pubkey,
    ledger0: Pubkey,
    ledger1: Pubkey,
    state_pda: Pubkey,
    ext_pda: Pubkey,
    ext_enabled: bool,
    lp: Pubkey,
    ctx: Pubkey,
    delegate: Pubkey,
    alice: (Keypair, Pubkey, Pubkey), // (kp, lp_ata, usdc_ata)
    slot: u64,
    price: u64,
    obs_seq: u64,
}

impl C7Env {
    fn new(alice_usd: u64, junior_usd: u64) -> Self {
        let mut this = Self::new_unbound(alice_usd * U);
        this.bind_vault_lp().expect("94 InitVaultLp");
        this.deposit_junior(junior_usd);
        this
    }

    /// Market + CreateLpVault + Alice's genesis deposit of `alice_atoms`; NOT bound yet.
    fn new_unbound(alice_atoms: u64) -> Self {
        Self::new_unbound_split(alice_atoms, (0, 6_000, 2_000))
    }

    /// `new` with a (creator, lp, insurance) fee split set before any money (r4d).
    fn new_split(alice_usd: u64, junior_usd: u64, split: (u16, u16, u16)) -> Self {
        let mut this = Self::new_unbound_split(alice_usd * U, split);
        this.bind_vault_lp().expect("94 InitVaultLp");
        this.deposit_junior(junior_usd);
        this
    }

    fn new_unbound_split(alice_atoms: u64, split: (u16, u16, u16)) -> Self {
        std::env::set_var("INDEP_WRAPPER_SO", devnet_so());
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
                trade_fee_base_bps: 500, // 5% base fee so LP fee leg is clean & prominent
                liquidation_fee_bps: 0,
                liquidation_fee_cap: 0,
                min_liquidation_abs: 0,
                max_price_move_bps_per_slot: 300,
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

        // 60% LP / 20% insurance / 0% creator (+ 20% protocol = 100%).
        env.send(
            ProgInstruction::UpdateFeeSplit {
                creator_share_bps: split.0,
                lp_share_bps: split.1,
                insurance_share_bps: split.2,
                authority_epoch: 0,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, false),
            ],
            &[&admin],
        )
        .expect("86 UpdateFeeSplit");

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

        let (registry, _) = state::derive_lp_vault_registry(&pid, &market);
        let (lp_mint, _) = state::derive_lp_vault_mint(&pid, &market);
        let (escrow, _) = state::derive_lp_escrow(&pid, &market);
        let ledger0 = state::derive_lp_backing_ledger(&pid, &market, 0).0;
        let ledger1 = state::derive_lp_backing_ledger(&pid, &market, 1).0;
        let state_pda = Pubkey::find_program_address(&[b"vault_lp", market.as_ref()], &pid).0;
        let ext_pda = state::derive_vault_lp_ext(&pid, &market).0;

        let mut this = Self {
            env,
            matcher,
            upgrade,
            program_data,
            registry,
            lp_mint,
            escrow,
            ledger0,
            ledger1,
            state_pda,
            ext_pda,
            ext_enabled: false,
            lp: Pubkey::default(),
            ctx: Pubkey::default(),
            delegate: Pubkey::default(),
            alice: (Keypair::new(), Pubkey::default(), Pubkey::default()),
            slot,
            price: PRICE,
            obs_seq: 10,
        };
        this.create_vault_and_genesis(alice_atoms);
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

    fn create_vault_and_genesis(&mut self, alice_atoms: u64) {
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

        // 2. Genesis Earn Senior Alice deposits before bind (tag 75)
        let alice = Keypair::new();
        self.env.ensure_signer_account(alice.pubkey());
        let alice_lp_ata = self.env.token_account_for_mint(self.lp_mint, alice.pubkey(), 0);
        let alice_usdc_ata =
            self.env
                .token_account_for_mint(self.env.mint, alice.pubkey(), alice_atoms);
        self.send(
            ProgInstruction::DepositToLpVault {
                amount: alice_atoms as u128,
                domain: 0,
            },
            vec![
                AccountMeta::new(alice.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(self.lp_mint, false),
                AccountMeta::new(alice_lp_ata, false),
                AccountMeta::new(alice_usdc_ata, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new(self.ledger0, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(system_program::ID, false),
                AccountMeta::new(self.ledger1, false),
            ],
            &[&alice],
        )
        .expect("75 DepositToLpVault genesis Alice");
        self.alice = (alice, alice_lp_ata, alice_usdc_ata);
    }

    /// 3. InitVaultLp (tag 94).
    fn bind_vault_lp(&mut self) -> Result<u64, String> {
        let admin = self.env.admin.insecure_clone();
        let pid = self.env.program_id;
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
    }

    /// 4. DepositJuniorTranche (tag 96).
    fn deposit_junior(&mut self, junior_usd: u64) {
        let admin = self.env.admin.insecure_clone();
        let pid = self.env.program_id;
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

    fn enable_default_g6_cushion(&mut self) {
        let upgrade = self.upgrade.insecure_clone();
        self.send(
            ProgInstruction::SetVaultLpRiskV19 {
                asset_index: 0,
                skew_slope_e9: 0,
                skew_max_e9: 0,
                lev_cap_q: 0,
                lev_max_imr_bps: 0,
                vault_lp_max_lev_bps: 0,
                approved_matcher_program: self.matcher.to_bytes(),
                alloc_alpha_bps: 5_000,
                alloc_buffer_bps: 3_000,
                // Exact protocol defaults from vault_lp_v18.rs:946-947!
                cushion_target_bps: percolator_prog::vault_lp_v18::CUSHION_TARGET_DEFAULT_BPS, // 2_000 (20%)
                cushion_share_bps: percolator_prog::vault_lp_v18::CUSHION_SHARE_DEFAULT_BPS,   // 5_000 (50%)
            },
            vec![
                AccountMeta::new(upgrade.pubkey(), true),
                AccountMeta::new_readonly(self.program_data, false),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(self.ext_pda, false),
                AccountMeta::new_readonly(system_program::ID, false),
            ],
            &[&upgrade],
        )
        .expect("99 SetVaultLpRiskV19 default G6 cushion");
        self.ext_enabled = true;
    }

    fn deposit_senior_bound(&mut self, user: &Keypair, lp_ata: Pubkey, usdc_ata: Pubkey, amount: u128) -> Result<u64, String> {
        self.send(
            ProgInstruction::DepositToLpVault { amount, domain: 0 },
            vec![
                AccountMeta::new(user.pubkey(), true),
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
                AccountMeta::new(self.state_pda, false),
                AccountMeta::new_readonly(self.lp, false),
            ],
            &[user],
        )
    }

    fn redeem_all_senior(&mut self, user: &Keypair, lp_ata: Pubkey, usdc_ata: Pubkey) -> u64 {
        let shares = token_balance(&self.env, &lp_ata);
        assert!(shares > 0, "expected nonzero senior LP shares to redeem");
        let before_usdc = token_balance(&self.env, &usdc_ata);
        let (redemption_pda, _) =
            state::derive_lp_redemption(&self.env.program_id, &self.registry, &user.pubkey());

        // Tag 76: RequestRedeemLpSharesV22 (AUD-S1-18 requires 9-byte trailer with non-zero floor)
        self.send(
            ProgInstruction::RequestRedeemLpSharesV22 {
                shares: shares as u128,
                min_payout_atoms: 1,
                keeper_ok: 1,
            },
            vec![
                AccountMeta::new(user.pubkey(), true),
                AccountMeta::new_readonly(self.registry, false),
                AccountMeta::new_readonly(self.lp_mint, false),
                AccountMeta::new(lp_ata, false),
                AccountMeta::new(self.escrow, false),
                AccountMeta::new(redemption_pda, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(system_program::ID, false),
            ],
            &[user],
        )
        .expect("76 RequestRedeemLpShares");

        // Warp past bound cooldown + push fresh mark so oracle isn't stale
        self.slot += BOUND_COOLDOWN + 2;
        self.env.svm.warp_to_slot(self.slot);
        self.push_mark_only(self.price);

        // Tag 77: ExecuteRedemption
        let cranker = user.insecure_clone();
        self.send(
            ProgInstruction::ExecuteRedemption { domain: 0 },
            vec![
                AccountMeta::new(cranker.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(redemption_pda, false),
                AccountMeta::new(self.lp_mint, false),
                AccountMeta::new(self.escrow, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(self.env.vault_authority, false),
                AccountMeta::new(self.ledger0, false),
                AccountMeta::new(usdc_ata, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new(self.ledger1, false),
                AccountMeta::new(user.pubkey(), false),
                AccountMeta::new(self.state_pda, false),
                AccountMeta::new_readonly(self.lp, false),
            ],
            &[&cranker],
        )
        .expect("77 ExecuteRedemption");

        token_balance(&self.env, &usdc_ata) - before_usdc
    }

    fn push_mark_only(&mut self, next_price: u64) {
        self.obs_seq += 1;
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

    fn accrue_lp_fees_by_round_trips(&mut self, notional_usd: i128, trips: usize) -> u128 {
        let (trader, pf, ata) = self.new_trader(200);
        for _ in 0..trips {
            self.trade(&trader, pf, q_at_10(notional_usd));
            self.trade(&trader, pf, -q_at_10(notional_usd));
        }
        // Trader withdraws remaining balance & closes portfolio cleanly so market stays tidy
        let rem = self.env.portfolio_state(pf).capital;
        if rem > 0 {
            self.env.withdraw(&trader, pf, rem);
        }
        self.env.close_portfolio_with_cu(&trader, pf);
        self.read_harvestable()
    }

    fn call_tag78(&mut self) -> Result<u64, String> {
        let cranker = Keypair::new();
        self.env.ensure_signer_account(cranker.pubkey());
        let mut metas = vec![
            AccountMeta::new(cranker.pubkey(), true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new(self.registry, false),
            AccountMeta::new(self.ledger0, false),
            AccountMeta::new(self.ledger1, false),
            AccountMeta::new_readonly(system_program::ID, false),
            AccountMeta::new(self.state_pda, false),
        ];
        if self.ext_enabled {
            metas.push(AccountMeta::new(self.ext_pda, false));
            metas.push(AccountMeta::new_readonly(self.lp, false));
        }
        self.send(
            ProgInstruction::LpVaultCrankFees { domain: 0 },
            metas,
            &[&cranker],
        )
    }

    fn resolve_and_settle_vault_lp(&mut self) {
        self.slot += 1;
        self.env.svm.warp_to_slot(self.slot);
        self.env.resolve();

        let admin = self.env.admin.insecure_clone();
        let j_dest = self.env.token_account_for_mint(self.env.mint, admin.pubkey(), 0);
        let pid = self.env.program_id;
        self.send_raw(
            pid,
            raw(101, &[0u8]),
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
        )
        .expect("101 VaultLpSettleResolved");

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

    fn try_tag102_release(&mut self, amount: u128) -> Result<u64, String> {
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
        )?;
        Ok(token_balance(&self.env, &j_dest))
    }

    fn read_registry_and_state(&self) -> (u128, u128, u64) {
        let reg = state::read_lp_vault_registry(&self.env.svm.get_account(&self.registry).unwrap().data).unwrap();
        let st = state::read_vault_lp_state(&self.env.svm.get_account(&self.state_pda).unwrap().data).unwrap();
        let supply = mint_supply(&self.env, &self.lp_mint);
        (reg.total_lp_shares_outstanding, st.senior_claim_atoms, supply)
    }

    fn read_harvestable(&self) -> u128 {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (cfg, _group) = state::market_view_mut(&mut data).unwrap();
        cfg.lp_fee_accrued_atoms - cfg.lp_fee_withdrawn_atoms
    }

    fn read_physical_b0(&self) -> u128 {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (_cfg, group) = state::market_view_mut(&mut data).unwrap();
        group.markets[0].engine.backing_long.try_to_runtime().unwrap().fresh_unliened_backing_num
            / percolator::BOUND_SCALE
    }
}


const HARVEST_PENDING: u32 = percolator_prog::error::PercolatorError::VaultLpHarvestPending as u32;
const MIN_REAL: u128 = percolator_prog::vault_lp_v18::MIN_REAL_SENIOR_SHARES;

fn is_custom(err: &str, code: u32) -> bool {
    err.contains(&format!("Custom({code})"))
}

/// Alice ($100 senior) redeems everything: only the 1_000 dead shares remain (S = C = 1_000).
fn after_alice_exit(junior_usd: u64) -> C7Env {
    let mut e = C7Env::new(100, junior_usd);
    let alice = e.alice.0.insecure_clone();
    let (alice_lp, alice_usdc) = (e.alice.1, e.alice.2);
    assert_eq!(e.redeem_all_senior(&alice, alice_lp, alice_usdc), 99_999_000);
    let (s, c, sup) = e.read_registry_and_state();
    assert_eq!((s, c, sup), (1_000, 1_000, 0), "only the dead floor remains");
    e
}

fn funded(e: &mut C7Env, atoms: u64) -> (Keypair, Pubkey, Pubkey) {
    let kp = Keypair::new();
    e.env.ensure_signer_account(kp.pubkey());
    let lp = e.env.token_account_for_mint(e.lp_mint, kp.pubkey(), 0);
    let usdc = e.env.token_account_for_mint(e.env.mint, kp.pubkey(), atoms);
    (kp, lp, usdc)
}

/// Resolve, settle the vault LP, and let the junior take everything over C (tag 102).
/// Returns what the junior received; one more atom must be refused.
fn junior_full_exit(e: &mut C7Env) -> u64 {
    let (_, c, _) = e.read_registry_and_state();
    e.resolve_and_settle_vault_lp();
    let phys = e.read_physical_b0();
    let got = e.try_tag102_release(phys - c).expect("102 junior exit");
    assert!(e.try_tag102_release(1).is_err(), "nothing above C is left");
    got
}

/// C-7 A, flipped: with the junior's 18.0M leg pending and only dead shares outstanding, a
/// deposit before the crank (attacker dust OR an honest $100) is refused, so it cannot flip the
/// split. After the bundled crank the honest deposit goes through at par and the junior keeps
/// all of its fees. RED on 6dc0c019: the deposit is accepted and 18.0M ends in the dead floor.
#[test]
fn n7a_deposit_before_crank_refused_junior_keeps_pending_leg() {
    let mut e = after_alice_exit(500);
    let h = e.accrue_lp_fees_by_round_trips(100, 3);
    assert_eq!(h, 18_000_000);

    let (rando, r_lp, r_usdc) = funded(&mut e, 18_001);
    let err = e.deposit_senior_bound(&rando, r_lp, r_usdc, 18_001).expect_err(
        "C-7 A: a deposit while the junior's fee leg is pending must be refused",
    );
    assert!(is_custom(&err, HARVEST_PENDING), "want VaultLpHarvestPending, got {err}");
    let (bob, b_lp, b_usdc) = funded(&mut e, 100 * U);
    let err = e
        .deposit_senior_bound(&bob, b_lp, b_usdc, 100 * U as u128)
        .expect_err("C-7 A: an honest deposit before the crank must be refused too");
    assert!(is_custom(&err, HARVEST_PENDING), "want VaultLpHarvestPending, got {err}");
    assert_eq!(e.read_registry_and_state(), (1_000, 1_000, 0), "refusals changed nothing");

    // The client's bundle: 78 first (all of H to the junior: no real seniors), then 75 at par.
    e.call_tag78().expect("78");
    assert_eq!(e.read_harvestable(), 0);
    assert_eq!(e.read_registry_and_state(), (1_000, 1_000, 0), "C untouched by the junior's leg");
    e.deposit_senior_bound(&bob, b_lp, b_usdc, 100 * U as u128).expect("75 after 78");
    assert_eq!(token_balance(&e.env, &b_lp), 100 * U, "par mint: C/S == 1");
    let bob_got = e.redeem_all_senior(&bob, b_lp, b_usdc);
    assert_eq!(bob_got, 100 * U, "Bob gets his principal back, no more, no less");

    let junior_got = junior_full_exit(&mut e);
    eprintln!("[N7A] h={h} bob_got={bob_got} junior_got={junior_got}");
    assert_eq!(junior_got as u128, 500_000_000 + h, "junior keeps $500 + all 18.0M of its fees");
}

/// Honest control (finder's c7b, unchanged): crank first, no deposit. Same on tip and fix.
#[test]
fn n7b_control_crank_first_junior_keeps_pending_leg() {
    let mut e = after_alice_exit(500);
    let h = e.accrue_lp_fees_by_round_trips(100, 3);
    assert_eq!(h, 18_000_000);
    e.call_tag78().expect("78");
    assert_eq!(e.read_registry_and_state(), (1_000, 1_000, 0));
    let junior_got = junior_full_exit(&mut e);
    assert_eq!(junior_got as u128, 518_000_000);
}

/// C-7 B, flipped: a 1-atom deposit while nothing is pending still mints 1 share, but 1 real
/// share is below `MIN_REAL_SENIOR_SHARES`, so the vault still has no real seniors: the next 18.0M
/// leg goes to the junior, not 99.9% into the dead floor. The dust holder gets its 1 atom back.
/// RED on 6dc0c019: 17.98M entombed, the dust share redeems ~17,983 atoms.
#[test]
fn n7c_dust_share_does_not_flip_no_real_seniors() {
    let mut e = after_alice_exit(500);
    assert_eq!(e.read_harvestable(), 0);
    let (rando, r_lp, r_usdc) = funded(&mut e, 1);
    e.deposit_senior_bound(&rando, r_lp, r_usdc, 1).expect("75 1-atom, H == 0");
    assert_eq!(token_balance(&e.env, &r_lp), 1);

    let h = e.accrue_lp_fees_by_round_trips(100, 3);
    assert_eq!(h, 18_000_000);
    e.call_tag78().expect("78");
    let (s, c, _) = e.read_registry_and_state();
    assert_eq!((s, c), (1_001, 1_001), "C-7 B: dust must not pull the junior's leg into C");

    let rando_got = e.redeem_all_senior(&rando, r_lp, r_usdc);
    assert_eq!(rando_got, 1, "the dust share is worth its 1 atom");
    let junior_got = junior_full_exit(&mut e);
    eprintln!("[N7C] h={h} rando_got={rando_got} junior_got={junior_got}");
    assert_eq!(junior_got as u128, 500_000_000 + h);
}

/// Threshold boundary, both sides. One share short of `MIN_REAL_SENIOR_SHARES` real shares: no
/// real seniors (the leg goes to the junior). Exactly `MIN_REAL_SENIOR_SHARES`: real seniors, the
/// leg goes to C as before, and the dead floor's slice is under 0.1% of the leg.
#[test]
fn n7c2_min_real_senior_shares_boundary() {
    for (real, seniors) in [(MIN_REAL - 1, false), (MIN_REAL, true)] {
        let mut e = after_alice_exit(500);
        let (sen, s_lp, s_usdc) = funded(&mut e, real as u64);
        e.deposit_senior_bound(&sen, s_lp, s_usdc, real).expect("75 at par");
        assert_eq!(token_balance(&e.env, &s_lp) as u128, real);
        let h = e.accrue_lp_fees_by_round_trips(100, 3);
        e.call_tag78().expect("78");
        let (s, c, _) = e.read_registry_and_state();
        assert_eq!(s, 1_000 + real);
        let got = e.redeem_all_senior(&sen, s_lp, s_usdc) as u128;
        let (_, c_left, _) = e.read_registry_and_state();
        eprintln!("[N7C2] real={real} h={h} C={c} senior_got={got} dead_floor_c={c_left}");
        if seniors {
            assert_eq!(c, 1_000 + real + h, "real seniors: the whole leg credits C");
            assert!(got > real, "the real senior earns the leg");
            // dead slice = c_left - 1_000 (its own 1_000 atoms of principal)
            assert!((c_left - 1_000) * 1_000 <= h, "dead floor slice <= 0.1% of the leg");
        } else {
            assert_eq!(c, 1_000 + real, "below the floor: the leg is the junior's");
            assert_eq!(got, real);
            assert_eq!(c_left, 1_000);
        }
    }
}

/// C-7 C, flipped: Alice is a real senior, the default G6 cushion is on and 33.6M is pending.
/// Bob's deposit before the crank is refused; after the bundled crank he enters at the
/// post-waterfall C and loses nothing. RED on 6dc0c019: Bob is accepted and redeems -7.19%.
#[test]
fn n7d_deposit_priced_after_waterfall_no_entry_loss() {
    let mut e = C7Env::new(100, 15);
    e.enable_default_g6_cushion();
    let h = e.accrue_lp_fees_by_round_trips(14, 40);
    assert_eq!(h, 33_600_000);
    let (bob, b_lp, b_usdc) = funded(&mut e, 100 * U);
    let err = e
        .deposit_senior_bound(&bob, b_lp, b_usdc, 100 * U as u128)
        .expect_err("C-7 C: Bob before the crank must be refused, not overcharged");
    assert!(is_custom(&err, HARVEST_PENDING), "want VaultLpHarvestPending, got {err}");

    e.call_tag78().expect("78 with G6 ext");
    let (s1, c1, _) = e.read_registry_and_state();
    e.deposit_senior_bound(&bob, b_lp, b_usdc, 100 * U as u128).expect("75 after 78");
    let bob_got = e.redeem_all_senior(&bob, b_lp, b_usdc);
    let alice = e.alice.0.insecure_clone();
    let (alice_lp, alice_usdc) = (e.alice.1, e.alice.2);
    let alice_got = e.redeem_all_senior(&alice, alice_lp, alice_usdc);
    eprintln!("[N7D] h={h} S1={s1} C1={c1} bob_got={bob_got} alice_got={alice_got}");
    assert!(bob_got + 1 >= 100 * U, "Bob loses at most 1 atom of rounding, got {bob_got}");
    assert!(bob_got <= 100 * U, "Bob gains nothing from fees earned before he entered");
    // Alice keeps her senior part of the leg (C1 = her claim + dead floor's).
    assert!(alice_got as u128 > 100 * U as u128, "Alice earned the senior part of the leg");
}

/// The one rule, at its edges (pure; the SBF tests above exercise it through tag 78).
#[test]
fn n7_rule_edges() {
    use percolator_prog::vault_lp_v18::no_real_seniors;
    assert!(no_real_seniors(0), "never deposited");
    assert!(no_real_seniors(1_000), "dead floor only");
    assert!(no_real_seniors(1_000 + MIN_REAL - 1));
    assert!(!no_real_seniors(1_000 + MIN_REAL));
    assert!(!no_real_seniors(u128::MAX));
}

// ── Round 2 (lane nosenior2, council nosenior-pr859-r1 #1 and #3) ──────────────────────────────
// #1: the client bundles tag 78 in front of a bound tag 75. With the plain 3-byte 78 the bundle
// raced: a crank by anyone else first made 78 answer LpVaultNoFeesToCrank (38) and the whole tx
// failed; a lone 75 fails 84 once a fee accrues between the client's read and landing. Fix: the
// bundled form of 78 (trailer byte 1) turns 38 into a success that harvests nothing, and the
// client always bundles it on a bound Live vault. RED on 4f0cf860 (the trailer is refused).
// #3: tag 94 refuses while a fee leg is pending and real holders exist, so the leg reaches the
// pre-bind holders through the non-bound crank before the bound split could give it away.

const NO_FEES: u32 = percolator_prog::error::PercolatorError::LpVaultNoFeesToCrank as u32;

impl C7Env {
    fn ix78(&self, cranker: Pubkey, bundled: bool, bound: bool) -> Instruction {
        let mut m = vec![
            AccountMeta::new(cranker, true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new(self.registry, false),
            AccountMeta::new(self.ledger0, false),
            AccountMeta::new(self.ledger1, false),
            AccountMeta::new_readonly(system_program::ID, false),
        ];
        if bound {
            m.push(AccountMeta::new(self.state_pda, false));
            if self.ext_enabled {
                m.push(AccountMeta::new(self.ext_pda, false));
                m.push(AccountMeta::new_readonly(self.lp, false));
            }
        }
        let data = if bundled {
            ProgInstruction::LpVaultCrankFeesBundled { domain: 0 }.encode()
        } else {
            ProgInstruction::LpVaultCrankFees { domain: 0 }.encode()
        };
        Instruction { program_id: self.env.program_id, accounts: m, data }
    }

    fn ix75(&self, user: Pubkey, lp_ata: Pubkey, usdc_ata: Pubkey, amount: u128) -> Instruction {
        Instruction {
            program_id: self.env.program_id,
            accounts: vec![
                AccountMeta::new(user, true),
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
                AccountMeta::new(self.state_pda, false),
                AccountMeta::new_readonly(self.lp, false),
            ],
            data: ProgInstruction::DepositToLpVault { amount, domain: 0 }.encode(),
        }
    }

    fn send_ixs(&mut self, ixs: Vec<Instruction>, signers: &[&Keypair]) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        let payer = self.env.payer.insecure_clone();
        let mut all = vec![heap_ix(), cu_ix()];
        all.extend(ixs);
        let mut s: Vec<&Keypair> = vec![&payer];
        s.extend_from_slice(signers);
        let tx = solana_sdk::transaction::Transaction::new_signed_with_payer(
            &all,
            Some(&payer.pubkey()),
            &s,
            self.env.svm.latest_blockhash(),
        );
        self.env.svm.send_transaction(tx).map(|m| m.compute_units_consumed).map_err(|x| format!("{x:?}"))
    }

    /// The app's bound deposit: [bundled 78, 75] in one tx, cranked by the depositor.
    fn bundled_deposit(&mut self, user: &Keypair, lp_ata: Pubkey, usdc_ata: Pubkey, amount: u128) -> Result<u64, String> {
        let ixs = vec![self.ix78(user.pubkey(), true, true), self.ix75(user.pubkey(), lp_ata, usdc_ata, amount)];
        self.send_ixs(ixs, &[user])
    }

    fn crank78(&mut self, bundled: bool, bound: bool) -> Result<u64, String> {
        let c = Keypair::new();
        self.env.ensure_signer_account(c.pubkey());
        let ix = self.ix78(c.pubkey(), bundled, bound);
        self.send_ixs(vec![ix], &[&c])
    }

    fn snapshot(&self) -> Vec<Option<Vec<u8>>> {
        [self.env.market, self.registry, self.ledger0, self.ledger1, self.state_pda]
            .iter()
            .map(|k| self.env.svm.get_account(k).map(|a| a.data))
            .collect()
    }

    /// Pre-bind LP fees: trader-vs-trader round trips (TradeNoCpi), both left flat and closed.
    fn accrue_prebind_fees_nocpi(&mut self, notional_usd: i128, trips: usize) -> u128 {
        let (a, pa, _) = self.new_trader(200);
        let (b, pb, _) = self.new_trader(200);
        let px = self.price;
        for _ in 0..trips {
            self.env.svm.expire_blockhash();
            self.env.try_trade_asset_with_cu(0, &a, pa, &b, pb, q_at_10(notional_usd), px, 1_000).expect("nocpi open");
            self.env.svm.expire_blockhash();
            self.env.try_trade_asset_with_cu(0, &a, pa, &b, pb, -q_at_10(notional_usd), px, 1_000).expect("nocpi close");
        }
        for (k, p) in [(&a, pa), (&b, pb)] {
            let rem = self.env.portfolio_state(p).capital;
            if rem > 0 {
                self.env.withdraw(k, p, rem);
            }
            self.env.close_portfolio_with_cu(k, p);
        }
        self.read_harvestable()
    }
}

/// #1 race A: Bob's client read H > 0 and sent [78, 75]; a keeper (or griefer) cranked first.
/// The bundle still lands, Bob mints at par, the junior keeps all of its leg.
#[test]
fn r2a_bundle_survives_front_run_crank() {
    let mut e = after_alice_exit(500);
    let h = e.accrue_lp_fees_by_round_trips(100, 3);
    assert_eq!(h, 18_000_000);
    let (bob, b_lp, b_usdc) = funded(&mut e, 100 * U);
    e.crank78(false, true).expect("front-running plain 78");
    assert_eq!(e.read_harvestable(), 0);
    let cu = e.bundled_deposit(&bob, b_lp, b_usdc, 100 * U as u128).expect("[78 bundled, 75] after a front-run crank");
    assert_eq!(token_balance(&e.env, &b_lp), 100 * U, "par mint");
    let bob_got = e.redeem_all_senior(&bob, b_lp, b_usdc);
    assert_eq!(bob_got, 100 * U);
    let junior_got = junior_full_exit(&mut e);
    eprintln!("[R2A] h={h} bundle_cu={cu} bob_got={bob_got} junior_got={junior_got}");
    assert_eq!(junior_got as u128, 500_000_000 + h, "junior keeps $500 + its whole leg");
}

/// #1 race B: Bob's client read H == 0; a fee accrued before the tx landed. A lone 75 is refused
/// (84, nothing lost); the bundle harvests the new leg (to the junior: no real seniors) and Bob
/// mints at par.
#[test]
fn r2b_bundle_harvests_fee_accrued_after_client_read() {
    let mut e = after_alice_exit(500);
    assert_eq!(e.read_harvestable(), 0, "client reads H == 0");
    let (bob, b_lp, b_usdc) = funded(&mut e, 100 * U);
    let h = e.accrue_lp_fees_by_round_trips(100, 1);
    assert!(h > 0);
    let err = e.deposit_senior_bound(&bob, b_lp, b_usdc, 100 * U as u128).expect_err("lone 75 with a fresh leg");
    assert!(is_custom(&err, HARVEST_PENDING), "want 84, got {err}");
    e.bundled_deposit(&bob, b_lp, b_usdc, 100 * U as u128).expect("[78 bundled, 75] harvests then deposits");
    assert_eq!(e.read_harvestable(), 0);
    assert_eq!(token_balance(&e.env, &b_lp), 100 * U, "par mint: the leg did not enter C");
    let bob_got = e.redeem_all_senior(&bob, b_lp, b_usdc);
    assert_eq!(bob_got, 100 * U);
    let junior_got = junior_full_exit(&mut e);
    eprintln!("[R2B] h={h} bob_got={bob_got} junior_got={junior_got}");
    assert_eq!(junior_got as u128, 500_000_000 + h);
}

/// #1: with nothing pending the bundled 78 succeeds and writes nothing (market, registry, both
/// ledgers, vault-LP state byte-identical); the plain 78 keeps answering 38 (keepers skip on it).
#[test]
fn r2c_bundled_crank_with_nothing_pending_is_a_noop() {
    let mut e = C7Env::new(100, 15);
    assert_eq!(e.read_harvestable(), 0);
    let err = e.crank78(false, true).expect_err("plain 78, nothing pending");
    assert!(is_custom(&err, NO_FEES), "plain form still answers 38, got {err}");
    let before = e.snapshot();
    let cu = e.crank78(true, true).expect("bundled 78, nothing pending");
    assert_eq!(e.snapshot(), before, "bundled no-op wrote nothing");
    // a non-canonical trailer is refused
    let c = Keypair::new();
    e.env.ensure_signer_account(c.pubkey());
    let mut ix = e.ix78(c.pubkey(), true, true);
    *ix.data.last_mut().unwrap() = 2;
    let err = e.send_ixs(vec![ix], &[&c]).expect_err("trailer 2");
    assert!(err.contains("InvalidInstructionData"), "got {err}");
    eprintln!("[R2C] noop_cu={cu}");
}

/// #1 with real seniors and the default G6 cushion (78's ext tail in the bundle): a front-run
/// crank leaves the bundle intact and Bob enters at the post-waterfall price, losing <= 1 atom.
#[test]
fn r2d_bundle_front_run_real_seniors_g6() {
    let mut e = C7Env::new(100, 15);
    e.enable_default_g6_cushion();
    let h = e.accrue_lp_fees_by_round_trips(14, 40);
    assert_eq!(h, 33_600_000);
    let (bob, b_lp, b_usdc) = funded(&mut e, 100 * U);
    e.crank78(false, true).expect("front-running plain 78");
    e.bundled_deposit(&bob, b_lp, b_usdc, 100 * U as u128).expect("bundle after the front-run");
    let bob_got = e.redeem_all_senior(&bob, b_lp, b_usdc);
    eprintln!("[R2D] h={h} bob_got={bob_got}");
    assert!(bob_got + 1 >= 100 * U && bob_got <= 100 * U, "Bob gets his principal, +-0/-1 atom: {bob_got}");
}

/// #3: Dana holds 499,000 shares (< MIN_REAL_SENIOR_SHARES) of a non-bound vault when ~$18 of LP
/// fees are pending. Bind is refused (84) until the non-bound crank has put the leg in her NAV.
#[test]
fn r2e_bind_refused_while_fee_pending_and_holders_exist() {
    let mut e = C7Env::new_unbound(500_000);
    let h = e.accrue_prebind_fees_nocpi(100, 3);
    assert!(h > 0, "pre-bind LP fees");
    let before = e.snapshot();
    let err = e.bind_vault_lp().expect_err("#3: bind with a pending leg and real holders");
    assert!(is_custom(&err, HARVEST_PENDING), "want 84, got {err}");
    assert_eq!(e.snapshot(), before, "refused bind changed nothing");
    // the creator's bundle: [bundled non-bound 78, 94]; here sent as two txs
    e.crank78(true, false).expect("non-bound 78");
    assert_eq!(e.read_harvestable(), 0);
    e.bind_vault_lp().expect("94 after the crank");
    eprintln!("[R2E] h={h}");
}

/// #3 money: whatever the program allows, the creator's flow (bind; on 84 crank first, then bind)
/// must leave Dana her share of the pre-bind leg. RED on 4f0cf860: bind accepts, the bound crank
/// gives the whole leg to the junior (no real seniors) and Dana redeems only her principal.
#[test]
fn r2f_small_prebind_holder_keeps_prebind_fees() {
    let mut e = C7Env::new_unbound(500_000);
    let dana = e.alice.0.insecure_clone();
    let (d_lp, d_usdc) = (e.alice.1, e.alice.2);
    let d_shares = token_balance(&e.env, &d_lp) as u128;
    assert_eq!(d_shares, 499_000);
    let h = e.accrue_prebind_fees_nocpi(100, 3);
    assert!(h > 0);
    match e.bind_vault_lp() {
        Ok(_) => {}
        Err(err) => {
            assert!(is_custom(&err, HARVEST_PENDING), "want 84, got {err}");
            e.crank78(true, false).expect("non-bound 78");
            e.bind_vault_lp().expect("94 after the crank");
        }
    }
    e.deposit_junior(500);
    if e.read_harvestable() != 0 {
        e.crank78(false, true).expect("bound 78");
    }
    let got = e.redeem_all_senior(&dana, d_lp, d_usdc) as u128;
    let fair = (500_000 + h) * d_shares / 500_000;
    eprintln!("[R2F] h={h} dana_got={got} fair={fair}");
    assert!(got + 2 >= fair && got <= fair, "Dana keeps her pro-rata share of the pre-bind leg: got {got}, fair {fair}");
}

// ── Round 3 (lane nosenior3, council nosenior-pr859-r2 F1, F2, F5) ────────────────────────────
// F1: H (`lp_vault_harvestable_fee_atoms`) is clamped to the free surplus. While the surplus is
// dry H reads 0 with a raw backlog still pending, so the H-only entry gates let a bound deposit or
// a bind through; once the clamp lifts, tag 78 splits the backlog by the state at the crank. Fix:
// the bound entry gates (75, 94 with holders) also refuse on the raw claim. The exit gate (77)
// keeps the clamp on purpose (r3c pins it). RED on ebf18e26 (r3a, r3b).
// Dry-surplus lever: `lp_fee_accrued_atoms` is raised with nothing behind it in insurance, the
// state a loss that consumed insurance leaves behind (same direct-write boundary as
// v16_fork_lp_vault_redeem.rs crank_fees_clamps_to_engine_surplus_and_leaves_remainder_claimable).
// The clamp then lifts through real trading fees: each round trip adds its whole fee to the free
// surplus but only the 60% LP leg to the claim, so six $100 round trips cover a 20.0M backlog.
// F2: the bundled 78 on a domain with no ledger created the ledger PDA (240 zero bytes, rent from
// the cranker) and its Ok kept it. Fix: the ledger is created only when the crank books something.
// RED on ebf18e26 (r3d). F5: CU of the app's bundles and the 5-byte 78 rejection, logged (r3e).

impl C7Env {
    /// Raise the LP fee claim by `atoms` with no insurance behind it (dry surplus).
    fn make_surplus_dry(&mut self, atoms: u128) {
        // Only the wrapper config's counter changes (the full read/write_market round trip is
        // lossy for this market's domain authorities).
        let mut acct = self.env.svm.get_account(&self.env.market).unwrap();
        let mut cfg = state::market_view_mut(&mut acct.data).unwrap().0;
        cfg.lp_fee_accrued_atoms += atoms;
        state::write_wrapper_config(&mut acct.data, &cfg).unwrap();
        self.env.svm.set_account(self.env.market, acct).unwrap();
    }

    /// Clamped H == 0: the plain 78 answers 38 (nothing harvestable) while the raw claim is > 0.
    fn assert_dry_backlog(&mut self, bound: bool) -> u128 {
        let err = self.crank78(false, bound).expect_err("dry surplus: nothing harvestable");
        assert!(is_custom(&err, NO_FEES), "want 38, got {err}");
        let raw = self.read_harvestable();
        assert!(raw > 0, "raw backlog pending");
        raw
    }

    fn fee_dist_total(&self) -> u128 {
        state::read_lp_vault_registry(&self.env.svm.get_account(&self.registry).unwrap().data)
            .unwrap()
            .fee_distribution_total_atoms
    }

    fn ix78_domain(&self, cranker: Pubkey, bundled: bool, bound: bool, domain: u16) -> Instruction {
        let mut ix = self.ix78(cranker, bundled, bound);
        ix.data[1..3].copy_from_slice(&domain.to_le_bytes());
        ix
    }

    /// Tag 76 for all of `user`'s shares, then warp past the cooldown; returns the 77 ix.
    fn request_all_and_ix77(&mut self, user: &Keypair, lp_ata: Pubkey, usdc_ata: Pubkey) -> Instruction {
        let shares = token_balance(&self.env, &lp_ata);
        self.request_and_ix77(user, lp_ata, usdc_ata, shares)
    }

    /// Tag 76 for `shares` of `user`'s shares, then warp past the cooldown; returns the 77 ix.
    fn request_and_ix77(&mut self, user: &Keypair, lp_ata: Pubkey, usdc_ata: Pubkey, shares: u64) -> Instruction {
        let (redemption_pda, _) =
            state::derive_lp_redemption(&self.env.program_id, &self.registry, &user.pubkey());
        self.send(
            ProgInstruction::RequestRedeemLpSharesV22 { shares: shares as u128, min_payout_atoms: 1, keeper_ok: 1 },
            vec![
                AccountMeta::new(user.pubkey(), true),
                AccountMeta::new_readonly(self.registry, false),
                AccountMeta::new_readonly(self.lp_mint, false),
                AccountMeta::new(lp_ata, false),
                AccountMeta::new(self.escrow, false),
                AccountMeta::new(redemption_pda, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(system_program::ID, false),
            ],
            &[user],
        )
        .expect("76");
        self.slot += BOUND_COOLDOWN + 2;
        self.env.svm.warp_to_slot(self.slot);
        self.push_mark_only(self.price);
        Instruction {
            program_id: self.env.program_id,
            accounts: vec![
                AccountMeta::new(user.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(redemption_pda, false),
                AccountMeta::new(self.lp_mint, false),
                AccountMeta::new(self.escrow, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(self.env.vault_authority, false),
                AccountMeta::new(self.ledger0, false),
                AccountMeta::new(usdc_ata, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new(self.ledger1, false),
                AccountMeta::new(user.pubkey(), false),
                AccountMeta::new(self.state_pda, false),
                AccountMeta::new_readonly(self.lp, false),
            ],
            data: ProgInstruction::ExecuteRedemption { domain: 0 }.encode(),
        }
    }
}

/// F1 deposit: only the dead floor is outstanding (no real seniors) and a 20.0M backlog hides
/// behind a dry surplus (H == 0). Bob's $100 bundled deposit would lift S past
/// MIN_REAL_SENIOR_SHARES, so when the clamp lifts tag 78 would credit the backlog to C (Bob)
/// instead of the junior. Fixed: the deposit is refused (84) until the backlog is realised; then
/// Bob enters at par and gets exactly his principal, the junior keeps the backlog.
/// RED on ebf18e26: the deposit lands, Bob redeems ~$120.
#[test]
fn r3a_dry_surplus_deposit_cannot_take_hidden_backlog() {
    let mut e = after_alice_exit(500);
    e.make_surplus_dry(20_000_000);
    e.crank78(true, true).expect("bundled 78 takes what the clamp lets through");
    let raw = e.assert_dry_backlog(true);
    let (bob, b_lp, b_usdc) = funded(&mut e, 100 * U);
    let first = e.bundled_deposit(&bob, b_lp, b_usdc, 100 * U as u128);
    eprintln!("[R3A] raw={raw} first_deposit={first:?}");
    // the clamp lifts: new fees refill the surplus
    e.accrue_lp_fees_by_round_trips(100, 6);
    e.crank78(false, true).expect("78 once the surplus is back");
    assert_eq!(e.read_harvestable(), 0, "backlog realised");
    if first.is_err() {
        e.bundled_deposit(&bob, b_lp, b_usdc, 100 * U as u128).expect("[78b, 75] after the backlog is realised");
    }
    let bob_got = e.redeem_all_senior(&bob, b_lp, b_usdc);
    let junior_got = junior_full_exit(&mut e);
    eprintln!("[R3A] bob_got={bob_got} junior_got={junior_got} fee_dist={}", e.fee_dist_total());
    assert_eq!(bob_got, 100 * U, "Bob takes no part of a backlog pending at his entry");
    assert_eq!(junior_got as u128, 500_000_000 + e.fee_dist_total(), "the junior keeps $500 + every leg, backlog included");
    let err = first.expect_err("F1: a bound deposit is refused while a raw backlog is pending");
    assert!(is_custom(&err, HARVEST_PENDING), "want 84, got {err}");
}

/// F1 bind: Dana (499,000 shares of a non-bound vault) owns an 18.0M backlog hidden by a dry
/// surplus. Fixed: bind is refused (84) until the non-bound crank has realised it into her NAV.
/// RED on ebf18e26: bind lands, the bound crank gives the backlog to the junior (no real seniors)
/// and Dana redeems only her principal.
#[test]
fn r3b_dry_surplus_bind_waits_for_prebind_backlog() {
    let mut e = C7Env::new_unbound(500_000);
    let dana = e.alice.0.insecure_clone();
    let (d_lp, d_usdc) = (e.alice.1, e.alice.2);
    let d_shares = token_balance(&e.env, &d_lp) as u128;
    assert_eq!(d_shares, 499_000);
    e.make_surplus_dry(18_000_000);
    let _ = e.crank78(true, false); // non-bound: takes what the clamp lets through (Dana's NAV)
    let raw = e.assert_dry_backlog(false);
    let before = e.snapshot();
    // everything accrued before the bind is the pre-bind holders' (harvested + still pending)
    let mut prebind = e.fee_dist_total() + e.read_harvestable();
    let first = e.bind_vault_lp();
    eprintln!("[R3B] raw={raw} first_bind={first:?}");
    if let Err(err) = &first {
        assert!(is_custom(err, HARVEST_PENDING), "want 84, got {err}");
        assert_eq!(e.snapshot(), before, "refused bind changed nothing");
        // the clamp lifts: new pre-bind fees refill the surplus
        e.accrue_prebind_fees_nocpi(100, 6);
        e.crank78(false, false).expect("non-bound 78 once the surplus is back");
        assert_eq!(e.read_harvestable(), 0);
        prebind = e.fee_dist_total() + e.read_harvestable();
        e.bind_vault_lp().expect("94 after the backlog is realised");
    }
    e.deposit_junior(500);
    if e.read_harvestable() != 0 {
        // bound already: the clamp lifts after the bind
        e.accrue_lp_fees_by_round_trips(100, 6);
        e.crank78(false, true).expect("bound 78 once the surplus is back");
    }
    let got = e.redeem_all_senior(&dana, d_lp, d_usdc) as u128;
    let fair = (500_000 + prebind) * d_shares / 500_000;
    eprintln!("[R3B] prebind={prebind} fee_dist={} dana_got={got} fair={fair}", e.fee_dist_total());
    assert!(got + 2 >= fair && got <= fair, "Dana keeps her share of the pre-bind backlog: got {got}, fair {fair}");
    assert!(first.is_err(), "F1: bind is refused while a raw backlog is pending and holders exist");
}

/// F1 exit pin (the clamp is kept on 77 on purpose): with a dry surplus and a raw backlog, Alice's
/// bound exit is NOT blocked; she leaves at par (C) without a share of the unrealisable backlog,
/// which stays pending for the holders left (#411, as on a non-bound vault). Same on both heads.
#[test]
fn r3c_dry_surplus_exit_not_blocked_pin() {
    let mut e = C7Env::new(100, 15);
    e.make_surplus_dry(20_000_000);
    let _ = e.crank78(true, true);
    let raw = e.assert_dry_backlog(true);
    let alice = e.alice.0.insecure_clone();
    let (a_lp, a_usdc) = (e.alice.1, e.alice.2);
    let before = token_balance(&e.env, &a_usdc);
    let ix77 = e.request_all_and_ix77(&alice, a_lp, a_usdc);
    let ix78 = e.ix78(alice.pubkey(), true, true);
    let cu = e.send_ixs(vec![ix78, ix77], &[&alice]).expect("[78b, 77] with a dry backlog: exit not blocked");
    let got = token_balance(&e.env, &a_usdc) - before;
    eprintln!("[R3C] raw={raw} alice_got={got} cu={cu}");
    assert_eq!(got, 99_999_000, "Alice exits at par");
    assert_eq!(e.read_harvestable(), raw, "the backlog stays pending");
}

/// F2: nothing pending, no ledger on the sibling domain (1). The plain 78 answers 38; the bundled
/// 78 is Ok and writes nothing (the ledger PDA stays absent: no rent taken from the cranker). With
/// a fee pending the crank on domain 1 does create the ledger. Honest [78b, 75] / 77 at par after.
/// RED on ebf18e26: the bundled no-op leaves a 240-byte zero ledger at ledger1.
#[test]
fn r3d_bundled_noop_on_absent_sibling_ledger_creates_nothing() {
    let mut e = C7Env::new(100, 15);
    assert_eq!(e.read_harvestable(), 0);
    let absent = |e: &C7Env| e.env.svm.get_account(&e.ledger1).map_or(true, |a| a.lamports == 0 && a.data.is_empty());
    assert!(absent(&e), "no ledger on domain 1 yet");
    let before = e.snapshot();
    let c = Keypair::new();
    e.env.ensure_signer_account(c.pubkey());
    let lamports0 = e.env.svm.get_balance(&c.pubkey()).unwrap();
    let ix = e.ix78_domain(c.pubkey(), false, true, 1);
    let err = e.send_ixs(vec![ix], &[&c]).expect_err("plain 78 on domain 1, nothing pending");
    assert!(is_custom(&err, NO_FEES), "want 38, got {err}");
    let ix = e.ix78_domain(c.pubkey(), true, true, 1);
    let cu = e.send_ixs(vec![ix], &[&c]).expect("bundled 78 on domain 1, nothing pending");
    let ledger1_after = e.env.svm.get_account(&e.ledger1).map(|a| (a.owner, a.lamports, a.data.len()));
    eprintln!("[R3D] noop_cu={cu} ledger1_after={ledger1_after:?}");
    assert!(absent(&e), "F2: the bundled no-op must not create the sibling ledger PDA");
    assert_eq!(e.snapshot(), before, "bundled no-op wrote nothing");
    // the payer paid both tx fees; the cranker (also a signer, not the payer) paid no rent
    assert_eq!(e.env.svm.get_balance(&c.pubkey()).unwrap(), lamports0, "cranker paid no rent");

    // with a fee pending the crank books into domain 1 and creates its ledger then
    let h = e.accrue_lp_fees_by_round_trips(14, 1);
    assert!(h > 0);
    let ix = e.ix78_domain(c.pubkey(), true, true, 1);
    e.send_ixs(vec![ix], &[&c]).expect("bundled 78 on domain 1 with a fee pending");
    let l1 = e.env.svm.get_account(&e.ledger1).expect("ledger1 created when there is a leg to book");
    assert_eq!(l1.owner, e.env.program_id);
    assert_eq!(l1.data.len(), state::backing_domain_ledger_account_len());
    assert_eq!(e.read_harvestable(), 0);

    let (bob, b_lp, b_usdc) = funded(&mut e, 100 * U);
    e.bundled_deposit(&bob, b_lp, b_usdc, 100 * U as u128).expect("honest [78b, 75]");
    let bob_got = e.redeem_all_senior(&bob, b_lp, b_usdc);
    eprintln!("[R3D] h={h} bob_got={bob_got}");
    assert!(bob_got + 1 >= 100 * U && bob_got <= 100 * U, "Bob at par, got {bob_got}");
}

/// F5 builder log: CU of the shapes the app sends, and the wire rule for tag 78 (3 bytes plain,
/// 4 bytes with trailer 1; any other trailer or a 5th byte is InvalidInstructionData).
#[test]
fn r3e_bundle_cu_and_78_wire_log() {
    let mut e = C7Env::new(100, 15);
    // wire: 5-byte forms and a 0 trailer refused, before any account is read
    for data in [vec![78u8, 0, 0, 1, 0], vec![78u8, 0, 0, 1, 1], vec![78u8, 0, 0, 0]] {
        let c = Keypair::new();
        e.env.ensure_signer_account(c.pubkey());
        let mut ix = e.ix78(c.pubkey(), true, true);
        ix.data = data.clone();
        let err = e.send_ixs(vec![ix], &[&c]).expect_err("non-canonical 78");
        eprintln!("[R3E] wire {data:?} -> {err}");
        assert!(err.contains("InvalidInstructionData"), "{data:?}: got {err}");
    }
    // CU: bundled no-op alone
    let noop = e.crank78(true, true).expect("bundled no-op");
    // CU: [78b, 75] with a fee pending (harvest + deposit)
    let h = e.accrue_lp_fees_by_round_trips(14, 1); // $15 junior: the exposure cap allows ~$14
    let (bob, b_lp, b_usdc) = funded(&mut e, 100 * U);
    let dep_pending = e.bundled_deposit(&bob, b_lp, b_usdc, 100 * U as u128).expect("[78b, 75] fee pending");
    // CU: [78b, 75] with nothing pending
    let (carl, c_lp, c_usdc) = funded(&mut e, 100 * U);
    let dep_noop = e.bundled_deposit(&carl, c_lp, c_usdc, 100 * U as u128).expect("[78b, 75] nothing pending");
    // CU: [78b, 77] and [78b, 78b, 77] with nothing pending (the app's exit; a spammed extra 78b)
    let ix77 = e.request_all_and_ix77(&bob, b_lp, b_usdc);
    let ix78 = e.ix78(bob.pubkey(), true, true);
    let exit1 = e.send_ixs(vec![ix78, ix77], &[&bob]).expect("[78b, 77]");
    let ix77 = e.request_all_and_ix77(&carl, c_lp, c_usdc);
    let (a, b) = (e.ix78(carl.pubkey(), true, true), e.ix78(carl.pubkey(), true, true));
    let exit2 = e.send_ixs(vec![a, b, ix77], &[&carl]).expect("[78b, 78b, 77]");
    eprintln!(
        "[R3E] cu: bundled_noop={noop} deposit_78b_75_fee_pending={dep_pending} (h={h}) \
         deposit_78b_75_nothing_pending={dep_noop} exit_78b_77={exit1} exit_78b_78b_77={exit2}"
    );
    for cu in [noop, dep_pending, dep_noop, exit1, exit2] {
        assert!(cu < 1_400_000, "within the tx CU limit");
    }
}

// ── Round 4 (lane nosenior4, council nosenior-pr859-r3) ─────────────────────────────────────────
// F1: an EXIT during a dry backlog could take real shares below MIN_REAL_SENIOR_SHARES; the later
// tag 78 then gave the whole backlog to the junior and the holders who STAYED lost their share.
// Fix: tag 77 refuses (84) a Live bound exit that would flip the mode with holders left while a
// raw LP claim is pending. F2: tags 84 / 87 / 90 now leave the outstanding LP claim in the free
// pool first on a bound market, so the pause ends once fees refill the pool, whatever cranks first.

/// Carol (500k shares) and Dave (600k shares): real = 1.1M >= MIN_REAL_SENIOR_SHARES.
fn risk_two_small_seniors() -> (C7Env, (Keypair, Pubkey, Pubkey), (Keypair, Pubkey, Pubkey)) {
    let mut e = after_alice_exit(500);
    let carol = funded(&mut e, 500_000);
    e.bundled_deposit(&carol.0, carol.1, carol.2, 500_000).expect("carol 75");
    let dave = funded(&mut e, 600_000);
    e.bundled_deposit(&dave.0, dave.1, dave.2, 600_000).expect("dave 75");
    let (s, c, _) = e.read_registry_and_state();
    eprintln!("[R4] S={s} C={c}");
    assert_eq!(s, 1_000 + 1_100_000);
    assert!(!percolator_prog::vault_lp_v18::no_real_seniors(s), "real seniors mode before the backlog");
    (e, carol, dave)
}

/// F1 (Risk seat's case, adopted with assertions): a 20.0M backlog hides behind a dry surplus.
/// Dave's [78b, 77] would take real shares from 1.1M to 500k. Fixed: refused (84) while the raw
/// claim is pending; once fees refill the pool tag 78 pays the backlog under the real-seniors
/// split, Dave exits with his share, and Carol (who stays) gets hers.
/// RED on e4f7887c: Dave's exit lands, the later 78 gives the backlog to the junior and Carol
/// redeems 500,000 (principal only) against a fair backlog share of 9,082,652.
#[test]
fn r4a_exit_during_dry_backlog_cannot_flip_mode_for_stayers() {
    let (mut e, carol, dave) = risk_two_small_seniors();
    let (s0, _, _) = e.read_registry_and_state();
    let carol_shares = token_balance(&e.env, &carol.1) as u128;
    let dave_shares = token_balance(&e.env, &dave.1) as u128;
    e.make_surplus_dry(20_000_000);
    let _ = e.crank78(true, true);
    let raw = e.assert_dry_backlog(true);
    let ix77 = e.request_all_and_ix77(&dave.0, dave.1, dave.2);
    let ix78 = e.ix78(dave.0.pubkey(), true, true);
    let before = token_balance(&e.env, &dave.2);
    let first = e.send_ixs(vec![ix78.clone(), ix77.clone()], &[&dave.0]);
    let (s1, _, _) = e.read_registry_and_state();
    eprintln!("[R4A] raw={raw} first_exit={first:?} S_after={s1}");
    e.accrue_lp_fees_by_round_trips(100, 6);
    e.crank78(false, true).expect("78 once the surplus is back");
    assert_eq!(e.read_harvestable(), 0, "backlog realised");
    if first.is_err() {
        e.send_ixs(vec![ix78, ix77], &[&dave.0]).expect("Dave's [78b, 77] once the backlog is realised");
    }
    let dave_got = (token_balance(&e.env, &dave.2) - before) as u128;
    let carol_got = e.redeem_all_senior(&carol.0, carol.1, carol.2) as u128;
    let carol_fair = raw * carol_shares / s0;
    let dave_fair = raw * dave_shares / s0;
    let junior_got = junior_full_exit(&mut e) as u128;
    eprintln!(
        "[R4A] carol_got={carol_got} carol_fair_backlog={carol_fair} dave_got={dave_got} \
         dave_fair_backlog={dave_fair} junior_got={junior_got} fee_dist={}",
        e.fee_dist_total()
    );
    assert!(carol_got >= 500_000 + carol_fair, "Carol (stays) keeps her share of the backlog: {carol_got}");
    assert!(dave_got + 1 >= 600_000 + dave_fair, "Dave waits and leaves with his share: {dave_got}");
    let err = first.expect_err("F1: the exit that flips the mode is refused while the raw claim is pending");
    assert!(is_custom(&err, HARVEST_PENDING), "want 84, got {err}");
    assert_eq!(s1, s0, "the refused exit burned nothing");
}

/// F1 edges with a dry backlog pending (Carol 500k, Dave 600k, Erin 50k: 1.15M real): Dave's exit
/// of 150k down to exactly 1M real shares goes through; Carol's 1-share exit at exactly 1M (dust)
/// is refused; Erin's full exit that would leave 950k with holders is refused. The last holder's
/// full exit is r3c (still not blocked). Each exit uses its own holder (a redemption PDA stays
/// after its 77). RED on e4f7887c: the last two exits land.
#[test]
fn r4b_flip_exit_edges_during_dry_backlog() {
    let (mut e, carol, dave) = risk_two_small_seniors();
    let erin = funded(&mut e, 50_000);
    e.bundled_deposit(&erin.0, erin.1, erin.2, 50_000).expect("erin 75");
    e.make_surplus_dry(20_000_000);
    let _ = e.crank78(true, true);
    let raw = e.assert_dry_backlog(true);
    let ix77 = e.request_and_ix77(&dave.0, dave.1, dave.2, 150_000);
    let ix78 = e.ix78(dave.0.pubkey(), true, true);
    e.send_ixs(vec![ix78, ix77], &[&dave.0]).expect("exit down to exactly 1M real is not blocked");
    let (s, _, _) = e.read_registry_and_state();
    assert_eq!(s - 1_000, MIN_REAL, "exactly 1M real shares left");
    let ix77 = e.request_and_ix77(&carol.0, carol.1, carol.2, 1);
    let ix78 = e.ix78(carol.0.pubkey(), true, true);
    let dust = e.send_ixs(vec![ix78, ix77], &[&carol.0]);
    let ix77 = e.request_all_and_ix77(&erin.0, erin.1, erin.2);
    let ix78 = e.ix78(erin.0.pubkey(), true, true);
    let erin_exit = e.send_ixs(vec![ix78, ix77], &[&erin.0]);
    let (s2, _, _) = e.read_registry_and_state();
    eprintln!("[R4B] raw={raw} dust_exit={:?} erin_exit={:?} S={s2}", dust.as_ref().map_err(|x| &x[..x.len().min(90)]), erin_exit.as_ref().map_err(|x| &x[..x.len().min(90)]));
    for (what, r) in [("1-share exit at exactly 1M", dust), ("Erin's exit leaving 950k with holders", erin_exit)] {
        let err = r.expect_err(what);
        assert!(is_custom(&err, HARVEST_PENDING), "{what}: want 84, got {err}");
    }
    assert_eq!(s2, s, "nothing burned");
}

/// F5 honest path (no direct counter write): real fees only. Dave's [78b, 77] takes real shares
/// from 1.1M to 500k; the bundled 78 realises the whole claim in the same tx, so nothing is pending
/// and the exit goes through with Dave's share of the fees. Same on both heads.
#[test]
fn r4c_honest_flip_exit_with_bundled_crank_not_blocked() {
    let (mut e, carol, dave) = risk_two_small_seniors();
    let h = e.accrue_lp_fees_by_round_trips(100, 1);
    assert!(h > 0, "a real fee leg is pending");
    let ix77 = e.request_all_and_ix77(&dave.0, dave.1, dave.2);
    let ix78 = e.ix78(dave.0.pubkey(), true, true);
    let before = token_balance(&e.env, &dave.2);
    e.send_ixs(vec![ix78, ix77], &[&dave.0]).expect("honest [78b, 77] across 1M");
    let dave_got = token_balance(&e.env, &dave.2) - before;
    assert_eq!(e.read_harvestable(), 0, "the bundled 78 realised the claim");
    let (s, _, _) = e.read_registry_and_state();
    assert!(percolator_prog::vault_lp_v18::no_real_seniors(s), "500k real left");
    let carol_got = e.redeem_all_senior(&carol.0, carol.1, carol.2);
    eprintln!("[R4C] h={h} dave_got={dave_got} carol_got={carol_got}");
    assert!(dave_got > 600_000, "Dave leaves with his share of the realised fees");
    assert!(carol_got > 500_000, "Carol keeps hers");
}

impl C7Env {
    /// Tag 85: the protocol fee authority becomes the admin (authority epoch 0 -> 1).
    fn set_protocol_fee_authority_to_admin(&mut self) {
        let admin = self.env.admin.insecure_clone();
        let upgrade = self.upgrade.insecure_clone();
        let (market, pd) = (self.env.market, self.program_data);
        self.send(
            ProgInstruction::SetProtocolFeeAuthority { new_authority: admin.pubkey().to_bytes() },
            vec![
                AccountMeta::new_readonly(upgrade.pubkey(), true),
                AccountMeta::new_readonly(pd, false),
                AccountMeta::new(market, false),
            ],
            &[&upgrade],
        )
        .expect("85 SetProtocolFeeAuthority");
    }

    /// Tag 84, full claim (amount 0); returns the atoms paid.
    fn try_tag84(&mut self) -> Result<u64, String> {
        let admin = self.env.admin.insecure_clone();
        let dest = self.env.token_account_for_mint(self.env.mint, admin.pubkey(), 0);
        let before = token_balance(&self.env, &dest);
        let (market, vault, va) = (self.env.market, self.env.vault, self.env.vault_authority);
        self.send(
            ProgInstruction::WithdrawProtocolFee { amount: 0, authority_epoch: 1 },
            vec![
                AccountMeta::new_readonly(admin.pubkey(), true),
                AccountMeta::new(market, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(vault, false),
                AccountMeta::new_readonly(va, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&admin],
        )?;
        Ok(token_balance(&self.env, &dest) - before)
    }

    fn creator_claimable(&self) -> u128 {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (cfg, group) = state::market_view_mut(&mut data).unwrap();
        let n = core::mem::size_of::<state::AssetOracleProfileV16>();
        let p0: state::AssetOracleProfileV16 = bytemuck::pod_read_unaligned(&group.markets[0].wrapper[..n]);
        p0.creator_fee_claimable_atoms as u128 + cfg.creator_fee_claimable_atoms as u128
    }

    /// Tag 90, the whole claimable creator leg of asset 0 (admin-signed); returns the atoms paid.
    fn try_tag90(&mut self) -> Result<u64, String> {
        let amount = self.creator_claimable();
        if amount == 0 {
            return Ok(0);
        }
        let admin = self.env.admin.insecure_clone();
        let dest = self.env.token_account_for_mint(self.env.mint, admin.pubkey(), 0);
        let before = token_balance(&self.env, &dest);
        let (market, vault, va) = (self.env.market, self.env.vault, self.env.vault_authority);
        self.send(
            ProgInstruction::WithdrawCreatorFee { amount, asset_index: 0, authority_epoch: 0 },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, false),
                AccountMeta::new(dest, false),
                AccountMeta::new(vault, false),
                AccountMeta::new_readonly(va, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&admin],
        )?;
        Ok(token_balance(&self.env, &dest) - before)
    }

    /// The clamped LP harvestable H, as the program computes it (`lp_vault_harvestable_fee_atoms`).
    fn read_clamped_h(&self) -> u128 {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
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
}

/// F2 (attacker seat's case, driven through the REAL handlers): split 12% creator / 48% LP / 20%
/// insurance (+ 20% protocol). A 20.0M LP backlog hides behind a dry surplus (direct counter
/// write, as r3a; the only lever). Each round: one $100 round trip, then the protocol leg (tag 84)
/// and the creator leg (tag 90) are cranked BEFORE the LP's bundled 78. Fixed: neither takes the
/// LP's part of the pool (H after the sweeps == H before), the backlog clears in six rounds, and
/// Bob's [78b, 75] then enters at par. RED on e4f7887c: tag 84 takes its 20% from the pool first,
/// H drops in round 1.
#[test]
fn r4d_lp_claim_served_first_whatever_the_crank_order() {
    let mut e = C7Env::new_split(100, 500, (1_200, 4_800, 2_000));
    let alice = e.alice.0.insecure_clone();
    let (a_lp, a_usdc) = (e.alice.1, e.alice.2);
    assert_eq!(e.redeem_all_senior(&alice, a_lp, a_usdc), 99_999_000);
    e.set_protocol_fee_authority_to_admin();
    e.make_surplus_dry(20_000_000);
    let _ = e.crank78(true, true);
    let raw0 = e.assert_dry_backlog(true);
    let mut trace = vec![];
    for round in 0..6 {
        e.accrue_lp_fees_by_round_trips(100, 1);
        let h_before = e.read_clamped_h();
        let p84 = e.try_tag84();
        let p90 = e.try_tag90();
        let h_after = e.read_clamped_h();
        e.crank78(true, true).expect("bundled 78");
        trace.push((round, h_before, p84.clone(), p90.clone(), h_after, e.read_harvestable()));
        assert_eq!(h_after, h_before, "round {round}: 84/90 took the LP's part of the pool ({p84:?}, {p90:?})");
    }
    eprintln!("[R4D] raw0={raw0} trace(round,h_before,84,90,h_after,raw_after_78)={trace:?}");
    assert_eq!(e.read_harvestable(), 0, "the LP backlog clears whatever cranks first");
    let (bob, b_lp, b_usdc) = funded(&mut e, 100 * U);
    e.bundled_deposit(&bob, b_lp, b_usdc, 100 * U as u128).expect("honest [78b, 75] after the backlog");
    let bob_got = e.redeem_all_senior(&bob, b_lp, b_usdc);
    // the other legs are paid from what the pool holds above the LP claim
    let more84 = e.try_tag84();
    eprintln!("[R4D] bob_got={bob_got} tag84_after={more84:?} creator_left={}", e.creator_claimable());
    assert_eq!(bob_got, 100 * U, "Bob at par");
}
