//! gaudit cover-C-4 A/B/D regression tests (fix 4705b845): a fill that FLIPS the vault LP
//! (-P -> +P, or a thin flip to a smaller opposite size) faces the same "only reduce" gates as a
//! direct open: P3 draw halt `VaultLpPausedForSeniorDraw` (89), Phase 2b Q2
//! `VaultLpSeniorCapitalHalt` (103), the P3-H2 / tag-99 cap `VaultLpExposureCapExceeded` (80) and
//! the vault-LP step-down `VaultLpLeverageStepDown` (78). Before the fix those gates keyed on
//! `|lp_after| > |lp_mid|`, so a flip passed and the taker's later (M-1 exempt) close grew |LP|.
//!
//! Harness: copied from the confirmed reproduction gaudit-1213/repro/cover-C-4/cover_c4_verify.rs.
//! Market / LP / matcher-ctx shells via `set_account` (harness norm); every trade, deposit,
//! allocation and risk-parameter change is a real instruction; price moves are admin oracle pushes
//! plus permissionless cranks. No position, halt or draw state is patched.
//!
//! Each test: (1) the source's direct-open negative control with the exact code; (2) the flip
//! (equal and/or thin) refused with the exact code and |LP| unchanged / never above its value
//! when the halt or cap became live; (3) honest controls: a fill toward flat lands, a taker close
//! that grows |LP| (M-1) lands, and (where cheap) the identical flip lands once the gate is off.
//!
//! Run: `INDEP_WRAPPER_SO=<prog .so> INDEP_MATCHER_SO=<matcher .so> cargo test --features devnet
//!       --test flipfix_c4_regressions -- --nocapture --test-threads=1`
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
    program_pack::Pack,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
};

const PRICE: u64 = 10_000_000; // $10.00 (e6)
const U: u64 = 1_000_000; // 1 USDC = 10^6 atoms
const UQ: i128 = POS_SCALE as i128; // 1e6 Q = 1 token
const BOUND_COOLDOWN: u64 = percolator_prog::constants::MIN_BOUND_VAULT_REDEMPTION_COOLDOWN_SLOTS;

/// Position size in Q whose notional at $10/token is `usd * U`.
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

struct C4Env {
    env: V16CuEnv,
    matcher: Pubkey,
    registry: Pubkey,
    lp_mint: Pubkey,
    ledger0: Pubkey,
    ledger1: Pubkey,
    state_pda: Pubkey,
    ext_pda: Pubkey,
    guard_pda: Pubkey,
    lp: Pubkey,
    ctx: Pubkey,
    delegate: Pubkey,
    upgrade: Keypair,
    program_data: Pubkey,
    slot: u64,
    price: u64,
}

impl C4Env {
    fn new(
        senior_usd: u64,
        junior_usd: u64,
        imr_bps: u64,
        mmr_bps: u64,
        l_launch_x100: u16,
        max_price_move_bps_per_slot: u64,
        vault_lp_max_lev_bps: u32,
        alloc_alpha_bps: u16,
    ) -> Self {
        std::env::set_var("INDEP_WRAPPER_SO", devnet_so());
        let mut env = V16CuEnv::new_with_init_params(V16CuMarketParams {
            max_portfolio_assets: 1,
            initial_price: PRICE,
            ..V16CuMarketParams::default()
        });
        let matcher = Pubkey::new_from_array(
            percolator_prog::constants::CANONICAL_VAULT_LP_MATCHER_PROGRAM.to_bytes(),
        );
        let bytes = std::fs::read(matcher_program_path()).expect("matcher so");
        env.svm.add_program(matcher, &bytes);

        // Create a fresh growth market (InitMarketV19) with clean parameters.
        let pid = env.program_id;
        let market_kp = Keypair::new();
        let market = market_kp.pubkey();
        // Pack 6-decimal USDC mint so InitMarketV19 unpacks valid decimals=6.
        let mut mint_data = vec![0u8; spl_token::state::Mint::LEN];
        spl_token::state::Mint::pack(
            spl_token::state::Mint {
                mint_authority: solana_sdk::program_option::COption::None,
                supply: 0,
                decimals: 6,
                is_initialized: true,
                freeze_authority: solana_sdk::program_option::COption::None,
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
        let market_len = percolator_prog::state::market_account_len_for_capacity(1).unwrap();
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
        let mut vault_data = vec![0u8; spl_token::state::Account::LEN];
        spl_token::state::Account::pack(
            spl_token::state::Account {
                mint: env.mint,
                owner: vault_authority,
                amount: 0,
                delegate: solana_sdk::program_option::COption::None,
                state: spl_token::state::AccountState::Initialized,
                is_native: solana_sdk::program_option::COption::None,
                delegated_amount: 0,
                close_authority: solana_sdk::program_option::COption::None,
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
        // L-2 rule: r_gap >= 50 * max_price_move_bps_per_slot and mmr >= r_gap + liq_fee.
        let r_gap = (max_price_move_bps_per_slot * 50).max(200) as u16;
        let base = ProgInstruction::InitMarket {
            max_portfolio_assets: 1,
            h_min: 0,
            h_max: 10,
            initial_price: PRICE,
            min_nonzero_mm_req: 10,
            min_nonzero_im_req: 20,
            maintenance_margin_bps: mmr_bps,
            initial_margin_bps: imr_bps,
            max_trading_fee_bps: 10_000,
            trade_fee_base_bps: 0,
            liquidation_fee_bps: 100,
            liquidation_fee_cap: 1_000_000_000_000_000,
            min_liquidation_abs: 0,
            max_price_move_bps_per_slot,
            max_accrual_dt_slots: 1,
            max_abs_funding_e9_per_slot: 1,
            min_funding_lifetime_slots: 1,
            max_account_b_settlement_chunks: 1,
            max_bankrupt_close_chunks: 1,
            max_bankrupt_close_lifetime_slots: 1_000_000,
            maintenance_fee_per_slot: 0,
        };
        env.send(
            ProgInstruction::InitMarketV19 {
                market: Box::new(base),
                growth_r_gap_bps: r_gap,
                growth_l_launch_x100: l_launch_x100,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, true),
                AccountMeta::new_readonly(env.mint, false),
            ],
            &[&admin, &market_kp],
        )
        .expect("InitMarketV19");

        env.configure_auth_mark_for_asset_as_admin(0, slot, PRICE);

        let (registry, _) = state::derive_lp_vault_registry(&pid, &market);
        let (lp_mint, _) = state::derive_lp_vault_mint(&pid, &market);
        let ledger0 = state::derive_lp_backing_ledger(&pid, &market, 0).0;
        let ledger1 = state::derive_lp_backing_ledger(&pid, &market, 1).0;
        let state_pda = Pubkey::find_program_address(&[b"vault_lp", market.as_ref()], &pid).0;
        let ext_pda = state::derive_vault_lp_ext(&pid, &market).0;
        let guard_pda = state::derive_lev_guard(&pid, &market).0;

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

        let mut this = Self {
            env,
            matcher,
            registry,
            lp_mint,
            ledger0,
            ledger1,
            state_pda,
            ext_pda,
            guard_pda,
            lp: Pubkey::default(),
            ctx: Pubkey::default(),
            delegate: Pubkey::default(),
            upgrade,
            program_data,
            slot,
            price: PRICE,
        };
        this.bind_vault(senior_usd, junior_usd, vault_lp_max_lev_bps, alloc_alpha_bps);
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
        data: Vec<u8>,
        metas: Vec<AccountMeta>,
        signers: &[&Keypair],
    ) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        let ix = Instruction {
            program_id: self.env.program_id,
            accounts: metas,
            data,
        };
        send_raw_tx(&mut self.env.svm, &self.env.payer.insecure_clone(), ix, signers)
    }

    fn bind_vault(
        &mut self,
        senior_usd: u64,
        junior_usd: u64,
        vault_lp_max_lev_bps: u32,
        alloc_alpha_bps: u16,
    ) {
        let admin = self.env.admin.insecure_clone();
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
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(self.env.mint, false),
            ],
            &[&admin],
        )
        .expect("74 CreateLpVault");

        if senior_usd > 0 {
            let senior = Keypair::new();
            self.env.ensure_signer_account(senior.pubkey());
            let ata = self.env.token_account_for_mint(self.lp_mint, senior.pubkey(), 0);
            let src = self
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
                    AccountMeta::new(ata, false),
                    AccountMeta::new(src, false),
                    AccountMeta::new(self.env.vault, false),
                    AccountMeta::new(self.ledger0, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                    AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                    AccountMeta::new(self.ledger1, false),
                ],
                &[&senior],
            )
            .expect("75 DepositToLpVault");
        }

        let lp_kp = Keypair::new();
        let lp = lp_kp.pubkey();
        let pid = self.env.program_id;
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
            raw(94, &1_000u16.to_le_bytes()),
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(self.state_pda, false),
                AccountMeta::new(lp, true),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new(self.ledger0, false),
                AccountMeta::new(self.ledger1, false),
                AccountMeta::new_readonly(self.matcher, false),
                AccountMeta::new(ctx, false),
                AccountMeta::new_readonly(delegate, false),
            ],
            &[&admin, &lp_kp],
        )
        .expect("94 InitVaultLp");

        if vault_lp_max_lev_bps != 0 || alloc_alpha_bps != 0 {
            let ua = self.upgrade.insecure_clone();
            self.send(
                ProgInstruction::SetVaultLpRiskV19 {
                    asset_index: 0,
                    skew_slope_e9: 0,
                    skew_max_e9: 0,
                    lev_cap_q: 0,
                    lev_max_imr_bps: 0,
                    vault_lp_max_lev_bps,
                    approved_matcher_program: self.matcher.to_bytes(),
                    alloc_alpha_bps,
                    alloc_buffer_bps: 3_000,
                    cushion_target_bps: 0,
                    cushion_share_bps: 0,
                },
                vec![
                    AccountMeta::new(ua.pubkey(), true),
                    AccountMeta::new_readonly(self.program_data, false),
                    AccountMeta::new(self.env.market, false),
                    AccountMeta::new(self.registry, false),
                    AccountMeta::new(self.ext_pda, false),
                    AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                ],
                &[&ua],
            )
            .expect("99 SetVaultLpRiskV19");
        }

        if junior_usd > 0 {
            self.junior_deposit(junior_usd * U)
                .expect("96 DepositJuniorTranche");
        }
    }

    fn junior_deposit(&mut self, amount: u64) -> Result<u64, String> {
        let admin = self.env.admin.insecure_clone();
        let src = self
            .env
            .token_account_for_mint(self.env.mint, admin.pubkey(), amount);
        self.send_raw(
            raw(96, &(amount as u128).to_le_bytes()),
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.state_pda, false),
                AccountMeta::new(self.lp, false),
                AccountMeta::new(src, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new(self.guard_pda, false),
                AccountMeta::new_readonly(self.ext_pda, false),
            ],
            &[&admin],
        )
    }

    fn allocate(&mut self, amount: u128) -> Result<u64, String> {
        let payer = self.env.payer.pubkey();
        let bond_pda = Pubkey::find_program_address(
            &[b"bond_tranche", self.env.market.as_ref()],
            &self.env.program_id,
        )
        .0;
        self.send(
            ProgInstruction::VaultLpAllocate { amount },
            vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(self.state_pda, false),
                AccountMeta::new(self.lp, false),
                AccountMeta::new(self.ledger0, false),
                AccountMeta::new(self.ledger1, false),
                AccountMeta::new(self.ext_pda, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new_readonly(bond_pda, false),
                AccountMeta::new(self.guard_pda, false),
            ],
            &[],
        )
    }

    fn trader(&mut self, capital_usd: u64) -> (Keypair, Pubkey) {
        let k = Keypair::new();
        let p = self.env.create_portfolio(&k);
        let cap = capital_usd * U;
        let src = self
            .env
            .token_account_for_mint(self.env.mint, k.pubkey(), cap);
        let (pid, seq, _) = self.env.portfolio_identity(p);
        self.send(
            ProgInstruction::Deposit {
                portfolio_id: pid,
                expected_sequence: seq,
                amount: cap as u128,
            },
            vec![
                AccountMeta::new(k.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(p, false),
                AccountMeta::new(src, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new(self.guard_pda, false),
                AccountMeta::new_readonly(self.ext_pda, false),
            ],
            &[&k],
        )
        .expect("trader deposit");
        (k, p)
    }

    fn trade(&mut self, taker: &Keypair, tp: Pubkey, size_q: i128) -> Result<u64, String> {
        let (aid, _, aep) = self.env.portfolio_identity(tp);
        let (bid, bseq, bep) = self.env.portfolio_identity(self.lp);
        self.send(
            ProgInstruction::TradeCpi {
                account_a_portfolio_id: aid,
                account_a_position_epoch: aep,
                account_b_portfolio_id: bid,
                account_b_position_epoch: bep,
                market_id: 1,
                account_b_matcher_sequence: bseq,
                asset_index: 0,
                size_q,
                fee_bps: 1_000, // cover any utilisation fee
                limit_price: 0,
                backing_fee_cap_bps: 10_000,
            },
            vec![
                AccountMeta::new(taker.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(tp, false),
                AccountMeta::new(self.lp, false),
                AccountMeta::new_readonly(self.matcher, false),
                AccountMeta::new(self.ctx, false),
                AccountMeta::new_readonly(self.delegate, false),
            ],
            &[taker],
        )
    }

    fn push_and_crank_to(&mut self, target_price: u64, steps: u64, crank_target: Pubkey, final_ports: &[Pubkey]) {
        // Advance asset effective_price 1 slot per crank using a flat/healthy crank_target so
        // the LP is not prematurely liquidated during the climb, then refresh final_ports.
        let payer = self.env.payer.pubkey();
        for _ in 0..steps {
            self.slot += 1;
            self.env.svm.warp_to_slot(self.slot);
            self.env
                .push_auth_mark_for_asset_as_admin(0, self.slot, target_price);
            let _ = self.send(
                ProgInstruction::PermissionlessCrank {
                    now_slot: self.slot,
                    observations: vec![CrankObservationHint {
                        asset_index: 0,
                        oracle_accounts: 0,
                    }],
                },
                vec![
                    AccountMeta::new(payer, true),
                    AccountMeta::new(self.env.market, false),
                    AccountMeta::new(crank_target, false),
                ],
                &[],
            );
            if self.eff_price() == target_price {
                break;
            }
        }
        for &p in final_ports {
            let _ = self.send(
                ProgInstruction::PermissionlessCrank {
                    now_slot: self.slot,
                    observations: vec![CrankObservationHint {
                        asset_index: 0,
                        oracle_accounts: 0,
                    }],
                },
                vec![
                    AccountMeta::new(payer, true),
                    AccountMeta::new(self.env.market, false),
                    AccountMeta::new(p, false),
                ],
                &[],
            );
        }
        self.price = self.eff_price();
    }

    fn eff_price(&self) -> u64 {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (_, group) = state::market_view_mut(&mut data).unwrap();
        group.markets[0].engine.asset.effective_price.get()
    }

    fn pos_q(&self, portfolio: Pubkey) -> i128 {
        let mut data = self.env.svm.get_account(&portfolio).unwrap().data;
        let view = state::portfolio_view_mut_for_market_slots(&mut data, 1).unwrap();
        for leg in view.header.legs.iter() {
            if leg.active != 0 && leg.asset_index.get() == 0 {
                return leg.basis_pos_q.get();
            }
        }
        0
    }

    fn lp_equity(&self) -> u128 {
        let mut data = self.env.svm.get_account(&self.lp).unwrap().data;
        let view = state::portfolio_view_mut_for_market_slots(&mut data, 1).unwrap();
        percolator_prog::vault_lp_v18::conservative_equity(
            view.header.capital.get(),
            view.header.pnl.get(),
            view.header.fee_credits.get(),
        )
        .unwrap()
    }

    fn senior_floor(&self) -> u128 {
        let data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let r = state::asset_growth_range(&data, 0).unwrap();
        let slot0 = r.start - percolator_prog::constants::ASSET_GROWTH_OFF;
        state::p2b_senior_floor_from_wrapper_bytes(
            &data[slot0..slot0 + percolator_prog::constants::ASSET_ORACLE_WRAPPER_LEN],
        )
        .unwrap()
    }

    fn draw_outstanding(&self) -> (u128, u128) {
        let data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let r = state::asset_growth_range(&data, 0).unwrap();
        let slot0 = r.start - percolator_prog::constants::ASSET_GROWTH_OFF;
        let draw = state::asset_vault_lp_draw_from_wrapper_bytes(
            &data[slot0..slot0 + percolator_prog::constants::ASSET_ORACLE_WRAPPER_LEN],
        )
        .unwrap();
        (draw.pending_moved_atoms, draw.outstanding_mirror_atoms)
    }

    fn assert_vault_conservation(&self) {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (_, group) = state::market_view_mut(&mut data).unwrap();
        let vault = group.header.vault.get();
        let c_tot = group.header.c_tot.get();
        let ins = group.header.insurance.get();
        let spl = spl_token::state::Account::unpack(
            &self.env.svm.get_account(&self.env.vault).unwrap().data,
        )
        .unwrap()
        .amount as u128;
        assert_eq!(spl, vault, "SPL vault balance must equal header.vault");
        assert!(
            vault >= c_tot + ins,
            "vault ({vault}) must be >= c_tot ({c_tot}) + ins ({ins})"
        );
    }
}

use percolator_prog::error::PercolatorError as PE;

fn code(e: PE) -> String {
    format!("Custom({})", e as u32)
}

/// The fill must be refused with exactly `e` (e.g. `Custom(103)`).
fn expect_code(r: Result<u64, String>, e: PE, what: &str) {
    let want = code(e);
    match r {
        Ok(_) => panic!("{what}: expected refusal {want}, but the fill LANDED"),
        Err(err) => assert!(
            err.contains(&want),
            "{what}: expected {want}, got: {err}"
        ),
    }
}

impl C4Env {
    /// Tag 99 `SetVaultLpRiskV19` signed by the upgrade authority (real instruction).
    fn set_risk(
        &mut self,
        lev_cap_q: u128,
        lev_max_imr_bps: u16,
        vault_lp_max_lev_bps: u32,
        alloc_alpha_bps: u16,
    ) -> Result<u64, String> {
        let ua = self.upgrade.insecure_clone();
        self.send(
            ProgInstruction::SetVaultLpRiskV19 {
                asset_index: 0,
                skew_slope_e9: 0,
                skew_max_e9: 0,
                lev_cap_q,
                lev_max_imr_bps,
                vault_lp_max_lev_bps,
                approved_matcher_program: self.matcher.to_bytes(),
                alloc_alpha_bps,
                alloc_buffer_bps: 3_000,
                cushion_target_bps: 0,
                cushion_share_bps: 0,
            },
            vec![
                AccountMeta::new(ua.pubkey(), true),
                AccountMeta::new_readonly(self.program_data, false),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(self.ext_pda, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            ],
            &[&ua],
        )
    }

    fn lp_abs(&self) -> u128 {
        self.pos_q(self.lp).unsigned_abs()
    }

    fn crank_all(&mut self, ports: &[Pubkey]) {
        let payer = self.env.payer.pubkey();
        for &p in ports {
            let _ = self.send(
                ProgInstruction::PermissionlessCrank {
                    now_slot: self.slot,
                    observations: vec![CrankObservationHint {
                        asset_index: 0,
                        oracle_accounts: 0,
                    }],
                },
                vec![
                    AccountMeta::new(payer, true),
                    AccountMeta::new(self.env.market, false),
                    AccountMeta::new(p, false),
                ],
                &[],
            );
        }
    }

    fn hlock(&self) -> u8 {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (_, g) = state::market_view_mut(&mut data).unwrap();
        g.header.bankruptcy_hlock_active
    }
}

// ---------------------------------------------------------------------------------------------
// Part A: Phase 2b Q2 VaultLpSeniorCapitalHalt (103). Same stressed state as v_a_tight / v_a_thin.
// ---------------------------------------------------------------------------------------------

struct AState {
    c: C4Env,
    alice: Keypair,
    ap: Pubkey,
    bob: Keypair,
    bp: Pubkey,
    q0: i128,
}

/// Senior $10,000, junior $1,000, alpha 50%; allocate $4,000 senior (T >= $4,000). Alice +20,
/// Charlie +200, price $10 -> $16, Charlie closes: junior exhausted (C_m < T), LP = -20 tokens.
fn setup_a() -> AState {
    let mut c = C4Env::new(10_000, 1_000, 1_000, 500, 1_000, 4, 0, 5_000);
    c.allocate(4_000 * U as u128).expect("103 VaultLpAllocate");
    let floor = c.senior_floor();
    assert!(floor >= 4_000 * U as u128, "Q2 senior floor T >= $4,000, got {floor}");
    let (alice, ap) = c.trader(5_000);
    let (bob, bp) = c.trader(5_000);
    let (charlie, cp) = c.trader(5_000);
    let q0 = q_at_10(200); // 20 tokens
    c.trade(&alice, ap, q0).expect("Alice +20");
    c.trade(&charlie, cp, q_at_10(2_000)).expect("Charlie +200");
    c.push_and_crank_to(16_000_000, 1_300, bp, &[c.lp, ap, cp]);
    assert_eq!(c.eff_price(), 16_000_000, "effective price reached $16");
    c.trade(&charlie, cp, -q_at_10(2_000)).expect("Charlie closes +200");
    let lp_eq = c.lp_equity();
    let floor = c.senior_floor();
    assert!(lp_eq < floor, "Q2 halt live: LP C_m {lp_eq} < T {floor}");
    assert_eq!(c.pos_q(c.lp), -q0, "LP holds -20 tokens");
    // Source's direct-open negative control: Bob +20 (LP -20 -> -40) refused with 103.
    expect_code(c.trade(&bob, bp, q0), PE::VaultLpSeniorCapitalHalt, "A control: direct open");
    AState { c, alice, ap, bob, bp, q0 }
}

#[test]
fn c4a_q2_equal_flip_refused() {
    let AState { mut c, alice, ap, bob, bp, q0 } = setup_a();
    let l0 = c.lp_abs(); // |LP| when the Q2 halt is live (20 tokens)

    // REGRESSION: Bob -40 would flip LP -20 -> +20 (|after| == |before|): refused, LP unchanged.
    expect_code(c.trade(&bob, bp, -2 * q0), PE::VaultLpSeniorCapitalHalt, "A equal flip -40");
    assert_eq!(c.pos_q(c.lp), -q0, "refused flip leaves LP at -20");
    assert_eq!(c.pos_q(bp), 0, "refused flip leaves Bob flat");

    // Honest (b): Bob -10 moves LP toward flat (-20 -> -10) without crossing: lands.
    c.trade(&bob, bp, -q0 / 2).expect("A (b) fill toward flat must land under Q2");
    assert_eq!(c.pos_q(c.lp), -q0 / 2);
    assert!(c.lp_equity() < c.senior_floor(), "Q2 halt still live");
    // From LP -10 a flip (Bob -20 more: LP -10 -> +10) is refused as well.
    expect_code(c.trade(&bob, bp, -q0), PE::VaultLpSeniorCapitalHalt, "A flip from -10");
    // Honest (a): Bob's close grows |LP| (-10 -> -20) but is M-1 exempt: lands.
    c.trade(&bob, bp, q0 / 2).expect("A (a) taker close that grows |LP| must land under Q2");
    assert_eq!(c.pos_q(c.lp), -q0);
    assert!(c.lp_abs() <= l0, "|LP| never above its halt-live value");
    assert!(c.lp_equity() < c.senior_floor(), "Q2 halt still live after the controls");
    // The flip is still refused after the controls.
    expect_code(c.trade(&bob, bp, -2 * q0), PE::VaultLpSeniorCapitalHalt, "A equal flip (again)");
    assert!(c.lp_abs() <= l0, "|LP| never above its halt-live value");
    c.assert_vault_conservation();

    // Honest (c): a $1,000 junior top-up lifts the halt (C_m >= T); the identical flip lands.
    c.junior_deposit(1_000 * U).expect("96 junior top-up");
    assert!(c.lp_equity() >= c.senior_floor(), "Q2 halt lifted");
    c.trade(&bob, bp, -2 * q0).expect("A (c) same flip lands once Q2 is not live");
    assert_eq!(c.pos_q(c.lp), q0, "LP flipped to +20 with the halt off");
    // Existing user's close (Alice +20) after the flip: M-1 exempt, lands.
    c.trade(&alice, ap, -q0).expect("A Alice close");
    assert_eq!(c.pos_q(c.lp), 2 * q0);
    c.assert_vault_conservation();
}

#[test]
fn c4a_q2_thin_flip_refused() {
    let AState { mut c, alice, ap, bob, bp, q0 } = setup_a();
    let l0 = c.lp_abs();
    // REGRESSION: thin flip Bob -36 (LP -20 -> +16, |LP| strictly smaller): refused, LP unchanged.
    expect_code(
        c.trade(&bob, bp, -2 * q0 * 9 / 10),
        PE::VaultLpSeniorCapitalHalt,
        "A thin flip -36",
    );
    assert_eq!(c.pos_q(c.lp), -q0, "refused thin flip leaves LP at -20");
    // A tiny flip (LP -20 -> +1 token) is refused too.
    expect_code(c.trade(&bob, bp, -q0 - UQ), PE::VaultLpSeniorCapitalHalt, "A tiny flip -21");
    assert!(c.lp_abs() <= l0);
    // Honest (b): a fill exactly to flat (Bob -20, LP -20 -> 0) lands.
    c.trade(&bob, bp, -q0).expect("A (b) fill to flat must land under Q2");
    assert_eq!(c.pos_q(c.lp), 0);
    // From flat any open is refused (LP 0 -> +x).
    expect_code(c.trade(&bob, bp, -UQ), PE::VaultLpSeniorCapitalHalt, "A open from flat");
    // Honest (a): the existing user's close (Alice -20) grows |LP| 0 -> +20 (M-1 exempt): lands.
    c.trade(&alice, ap, -q0).expect("A (a) Alice's close must land under Q2");
    assert_eq!(c.pos_q(c.lp), q0);
    assert!(c.lp_abs() <= l0, "|LP| never above its halt-live value");
    assert!(c.lp_equity() < c.senior_floor(), "Q2 halt still live");
    c.assert_vault_conservation();
}

// ---------------------------------------------------------------------------------------------
// Part B: P3 draw halt VaultLpPausedForSeniorDraw (89). Same stressed state as v_b_tight / v_b_thin.
// ---------------------------------------------------------------------------------------------

struct BState {
    c: C4Env,
    alice: Keypair,
    ap: Pubkey,
    bob: Keypair,
    bp: Pubkey,
    q0: i128,
}

/// Senior $10,000, junior $1,000. Alice -10, Charlie +100, price $10 -> $22, Charlie closes -80
/// (physical senior draw pending), junior +$1,000, 15 warm-up cranks, Charlie closes -20 and
/// converts his PnL: draw pending, h-lock 0, LP = +10 tokens opposite Alice -10.
fn setup_b() -> BState {
    let mut c = C4Env::new(10_000, 1_000, 1_000, 700, 1_000, 10, 0, 0);
    let (alice, ap) = c.trader(5_000);
    let (bob, bp) = c.trader(5_000);
    let (charlie, cp) = c.trader(5_000);
    let q0 = q_at_10(100); // 10 tokens
    c.trade(&alice, ap, -q0).expect("Alice -10");
    c.trade(&charlie, cp, 10 * q0).expect("Charlie +100");
    c.push_and_crank_to(22_000_000, 850, bp, &[ap, cp]);
    assert_eq!(c.eff_price(), 22_000_000, "effective price reached $22");
    c.trade(&charlie, cp, -8 * q0).expect("Charlie partial close -80 (senior draw)");
    let (p, o) = c.draw_outstanding();
    assert!(p + o > 0, "physical senior draw pending/outstanding");
    c.junior_deposit(1_000 * U).expect("partial junior recap");
    for _ in 0..15 {
        c.slot += 1;
        c.env.svm.warp_to_slot(c.slot);
        c.env.push_auth_mark_for_asset_as_admin(0, c.slot, 22_000_000);
        c.crank_all(&[bp]);
    }
    c.crank_all(&[c.lp, ap, bp, cp]);
    c.trade(&charlie, cp, -2 * q0).expect("Charlie closes remaining -20");
    let cpnl = {
        let mut d = c.env.svm.get_account(&cp).unwrap().data;
        let v = state::portfolio_view_mut_for_market_slots(&mut d, 1).unwrap();
        v.header.pnl.get()
    };
    assert!(cpnl > 0, "Charlie has positive PnL to convert");
    let (cpid, _, cep) = c.env.portfolio_identity(cp);
    c.send(
        ProgInstruction::ConvertReleasedPnl {
            portfolio_id: cpid,
            position_epoch: cep,
            amount: cpnl as u128,
        },
        vec![
            AccountMeta::new(charlie.pubkey(), true),
            AccountMeta::new(c.env.market, false),
            AccountMeta::new(cp, false),
        ],
        &[&charlie],
    )
    .expect("Charlie ConvertReleasedPnl");
    c.crank_all(&[c.lp, ap, bp, cp]);
    let (p2, o2) = c.draw_outstanding();
    assert!(p2 + o2 > 0, "senior draw still pending/outstanding");
    assert_eq!(c.pos_q(c.lp), q0, "LP holds +10 tokens (opposite Alice -10)");
    assert_eq!(c.hlock(), 0, "temporary engine h-lock cleared");
    // Source's direct-open negative control: Bob -10 (LP +10 -> +20) refused with 89.
    expect_code(c.trade(&bob, bp, -q0), PE::VaultLpPausedForSeniorDraw, "B control: direct open");
    BState { c, alice, ap, bob, bp, q0 }
}

fn draw_live(c: &C4Env) -> bool {
    let (p, o) = c.draw_outstanding();
    p + o > 0
}

#[test]
fn c4b_draw_halt_equal_flip_refused() {
    let BState { mut c, alice, ap, bob, bp, q0 } = setup_b();
    let l0 = c.lp_abs(); // 10 tokens while the draw is pending

    // REGRESSION: Bob +20 would flip LP +10 -> -10: refused with 89, LP unchanged.
    expect_code(c.trade(&bob, bp, 2 * q0), PE::VaultLpPausedForSeniorDraw, "B equal flip +20");
    assert_eq!(c.pos_q(c.lp), q0, "refused flip leaves LP at +10");
    assert_eq!(c.pos_q(bp), 0);

    // Honest (b): Bob +5 moves LP toward flat (+10 -> +5): lands while the draw is pending.
    c.trade(&bob, bp, q0 / 2).expect("B (b) fill toward flat must land under the draw halt");
    assert_eq!(c.pos_q(c.lp), q0 / 2);
    assert!(draw_live(&c), "draw still pending");
    expect_code(c.trade(&bob, bp, q0), PE::VaultLpPausedForSeniorDraw, "B flip from +5");
    // Honest (a): Bob's close grows |LP| (+5 -> +10), M-1 exempt: lands.
    c.trade(&bob, bp, -q0 / 2).expect("B (a) taker close that grows |LP| must land");
    assert_eq!(c.pos_q(c.lp), q0);
    assert!(c.lp_abs() <= l0, "|LP| never above its draw-halt value");
    assert!(draw_live(&c), "draw still pending after the controls");
    expect_code(c.trade(&bob, bp, 2 * q0), PE::VaultLpPausedForSeniorDraw, "B equal flip (again)");
    // Existing user's close (Alice +10, LP +10 -> 0): lands.
    c.trade(&alice, ap, q0).expect("B Alice's close must land under the draw halt");
    assert_eq!(c.pos_q(c.lp), 0);
    assert!(c.lp_abs() <= l0);
    c.assert_vault_conservation();
}

#[test]
fn c4b_draw_halt_thin_flip_refused() {
    let BState { mut c, alice, ap, bob, bp, q0 } = setup_b();
    let l0 = c.lp_abs();
    // REGRESSION: thin flip Bob +18 (LP +10 -> -8): refused with 89, LP unchanged.
    expect_code(
        c.trade(&bob, bp, 2 * q0 * 9 / 10),
        PE::VaultLpPausedForSeniorDraw,
        "B thin flip +18",
    );
    assert_eq!(c.pos_q(c.lp), q0, "refused thin flip leaves LP at +10");
    // Honest (b): a fill exactly to flat (Bob +10, LP +10 -> 0) lands.
    c.trade(&bob, bp, q0).expect("B (b) fill to flat must land under the draw halt");
    assert_eq!(c.pos_q(c.lp), 0);
    expect_code(c.trade(&bob, bp, UQ), PE::VaultLpPausedForSeniorDraw, "B open from flat");
    // Honest (a): the existing user's close (Alice +10) grows |LP| 0 -> -10 (M-1): lands.
    c.trade(&alice, ap, q0).expect("B (a) Alice's close must land under the draw halt");
    assert_eq!(c.pos_q(c.lp), -q0);
    assert!(c.lp_abs() <= l0, "|LP| never above its draw-halt value");
    assert!(draw_live(&c), "draw still pending");
    c.assert_vault_conservation();
}

// ---------------------------------------------------------------------------------------------
// Part D: P3-H2 / tag-99 cap VaultLpExposureCapExceeded (80).
// ---------------------------------------------------------------------------------------------

/// Junior $2,000; tag-99 0.5x ($1,000). Alice +$1,000 (LP -$1,000, within cap). The admin then
/// tightens tag 99 to 0.25x ($500): the LP is over the cap, which is now binding.
fn setup_d() -> (C4Env, Keypair, Pubkey, Keypair, Pubkey) {
    let mut c = C4Env::new(0, 2_000, 1_000, 500, 1_000, 4, 5_000, 0);
    let (alice, ap) = c.trader(5_000);
    let (bob, bp) = c.trader(5_000);
    c.trade(&alice, ap, q_at_10(1_000)).expect("Alice +$1,000 within 0.5x cap");
    assert_eq!(c.pos_q(c.lp), -q_at_10(1_000));
    c.set_risk(0, 0, 2_500, 0).expect("99 tighten cap to 0.25x");
    // Source's direct-open negative control (flat Bob +$100 grows LP): refused with 80.
    expect_code(c.trade(&bob, bp, q_at_10(100)), PE::VaultLpExposureCapExceeded, "D control: direct open");
    (c, alice, ap, bob, bp)
}

#[test]
fn c4d_tag99_cap_flip_refused() {
    let (mut c, alice, ap, bob, bp) = setup_d();
    let l0 = c.lp_abs(); // $1,000 when the $500 cap became binding

    // REGRESSION: Bob -$2,000 would flip LP -$1,000 -> +$1,000 (2x the cap): refused with 80.
    expect_code(c.trade(&bob, bp, -q_at_10(2_000)), PE::VaultLpExposureCapExceeded, "D equal flip");
    // Thin flip Bob -$1,900 (LP -> +$900, still above the $500 cap): refused with 80.
    expect_code(c.trade(&bob, bp, -q_at_10(1_900)), PE::VaultLpExposureCapExceeded, "D thin flip");
    assert_eq!(c.pos_q(c.lp), -q_at_10(1_000), "refused flips leave LP at -$1,000");
    assert_eq!(c.pos_q(bp), 0);

    // Honest (b): over-cap LP stays reducible: Bob -$300 (LP -$1,000 -> -$700) lands.
    c.trade(&bob, bp, -q_at_10(300)).expect("D (b) fill toward flat must land over the cap");
    assert_eq!(c.pos_q(c.lp), -q_at_10(700));
    // Honest (a): Bob's close grows |LP| back to $1,000 (M-1 exempt): lands.
    c.trade(&bob, bp, q_at_10(300)).expect("D (a) taker close that grows |LP| must land");
    assert_eq!(c.pos_q(c.lp), -q_at_10(1_000));
    assert!(c.lp_abs() <= l0, "|LP| never above its value when the cap became binding");
    expect_code(c.trade(&bob, bp, -q_at_10(2_000)), PE::VaultLpExposureCapExceeded, "D equal flip (again)");
    c.assert_vault_conservation();

    // Honest (c): the admin relaxes tag 99 to 2x ($4,000+; |LP| $1,000 and users' short OI
    // $2,000 both fit); the identical flip lands.
    c.set_risk(0, 0, 20_000, 0).expect("99 relax cap to 2x");
    c.trade(&bob, bp, -q_at_10(2_000)).expect("D (c) same flip lands once the cap is not binding");
    assert_eq!(c.pos_q(c.lp), q_at_10(1_000));
    let _ = (&alice, ap);
    c.assert_vault_conservation();
}

// ---------------------------------------------------------------------------------------------
// Step-down: VaultLpLeverageStepDown (78), lev_cap_q set by a real tag-99 instruction.
// ---------------------------------------------------------------------------------------------

#[test]
fn c4_stepdown_flip_refused() {
    // Junior $1,000 growth market; tag 99: lev_cap_q = 20 tokens, lev_max_imr_bps = 100%.
    let mut c = C4Env::new(0, 1_000, 1_000, 500, 1_000, 4, 0, 0);
    let q20 = q_at_10(200); // 20 tokens
    c.set_risk(q20 as u128, 10_000, 0, 0).expect("99 set step-down");
    let (alice, ap) = c.trader(5_000);
    let (bob, bp) = c.trader(150); // $150: enough for base IMR, not for a stepped-up IMR
    c.trade(&alice, ap, q20).expect("Alice +20 (LP -20; Alice covers 100% IMR)");
    assert_eq!(c.pos_q(c.lp), -q20);
    // Direct-open negative control: Bob +20 (LP -20 -> -40) needs 100% IMR = $200 > $150.
    expect_code(c.trade(&bob, bp, q20), PE::VaultLpLeverageStepDown, "SD control: direct open");

    // REGRESSION: Bob -40 flips LP -20 -> +20: stepped IMR 100% on $400 > $150 -> 78.
    expect_code(c.trade(&bob, bp, -2 * q20), PE::VaultLpLeverageStepDown, "SD equal flip");
    // Thin flip Bob -36 (LP -> +16, 80% IMR on $360 = $288 > $150) -> 78.
    expect_code(c.trade(&bob, bp, -2 * q20 * 9 / 10), PE::VaultLpLeverageStepDown, "SD thin flip");
    assert_eq!(c.pos_q(c.lp), -q20, "refused flips leave LP at -20");

    // Honest (b): Bob -10 toward flat (LP -20 -> -10): lands.
    c.trade(&bob, bp, -q20 / 2).expect("SD (b) fill toward flat must land");
    // Honest (a): Bob's close grows |LP| (-10 -> -20): lands.
    c.trade(&bob, bp, q20 / 2).expect("SD (a) taker close must land");
    assert_eq!(c.pos_q(c.lp), -q20);
    c.assert_vault_conservation();

    // Honest (c): the admin clears lev_cap_q; the identical flip lands.
    c.set_risk(0, 0, 0, 0).expect("99 clear step-down");
    c.trade(&bob, bp, -2 * q20).expect("SD (c) same flip lands with no step-down");
    assert_eq!(c.pos_q(c.lp), q20);
    let _ = (&alice, ap);
    c.assert_vault_conservation();
}

/// cover-C-4 D residual (fix extension): with an explicit tag-99 cap the M-1 exempt close let
/// |LP| ratchet past the cap without any opening fill exceeding it (open to the cap, the old
/// crowd closes, open from flat to the cap again, ...). Every fill that moves the LP away from
/// flat must now also keep the users' effective OI on the side the LP faces within the cap.
#[test]
fn c4d_tag99_cap_ratchet_refused() {
    // Junior $2,000; tag-99 0.25x = $500 cap (set at bind, before any trade).
    let mut c = C4Env::new(0, 2_000, 1_000, 500, 1_000, 4, 2_500, 0);
    let (alice, ap) = c.trader(5_000);
    let (bob, bp) = c.trader(5_000);
    let cap_q = q_at_10(500) as u128; // |LP| bound for the whole test (cap $500 at $10)
    // Source's direct-open negative control: $600 open past the $500 cap -> 80.
    expect_code(c.trade(&alice, ap, q_at_10(600)), PE::VaultLpExposureCapExceeded, "R control: direct $600 open");

    // Alice +$500: LP -$500, users long $500: at the cap, lands.
    c.trade(&alice, ap, q_at_10(500)).expect("Alice +$500 at the cap");
    assert_eq!(c.pos_q(c.lp), -q_at_10(500));
    // Flip to exactly the cap (Bob -$1,000, LP -> +$500, users short $1,000): refused 80.
    expect_code(c.trade(&bob, bp, -q_at_10(1_000)), PE::VaultLpExposureCapExceeded, "R flip to +$500");
    assert_eq!(c.pos_q(c.lp), -q_at_10(500), "refused flip leaves LP at -$500");
    assert_eq!(c.pos_q(bp), 0);

    // Honest (b): Bob -$500 moves LP toward flat (-$500 -> 0): lands.
    c.trade(&bob, bp, -q_at_10(500)).expect("R (b) fill toward flat must land");
    assert_eq!(c.pos_q(c.lp), 0);
    // RATCHET step: open from flat within the |LP| cap (LP 0 -> +$500) would put users short
    // at $1,000: refused 80. A small one (+$100 -> users short $600) too.
    expect_code(c.trade(&bob, bp, -q_at_10(500)), PE::VaultLpExposureCapExceeded, "R open from flat -$500");
    expect_code(c.trade(&bob, bp, -q_at_10(100)), PE::VaultLpExposureCapExceeded, "R open from flat -$100");
    assert_eq!(c.pos_q(c.lp), 0);

    // Honest (a): the existing user's close (Alice -$500) grows |LP| 0 -> +$500 (M-1): lands.
    c.trade(&alice, ap, -q_at_10(500)).expect("R (a) Alice's close must land");
    assert_eq!(c.pos_q(c.lp), q_at_10(500));
    assert!(c.lp_abs() <= cap_q, "|LP| never above the cap");
    // Other side of the ratchet: Alice +$500 toward flat (LP +$500 -> 0) lands ...
    c.trade(&alice, ap, q_at_10(500)).expect("R (b) Alice toward flat must land");
    assert_eq!(c.pos_q(c.lp), 0);
    // ... but Alice +$100 more (LP 0 -> -$100, users long $600) is refused 80.
    expect_code(c.trade(&alice, ap, q_at_10(100)), PE::VaultLpExposureCapExceeded, "R open from flat +$100");
    assert_eq!(c.pos_q(c.lp), 0);
    assert!(c.lp_abs() <= cap_q, "|LP| never above the cap");
    c.assert_vault_conservation();

    // Honest (c): the admin relaxes tag 99 to 1x ($2,000+); the identical open lands.
    c.set_risk(0, 0, 10_000, 0).expect("99 relax cap to 1x");
    c.trade(&alice, ap, q_at_10(100)).expect("R (c) same open lands with the cap relaxed");
    assert_eq!(c.pos_q(c.lp), -q_at_10(100));
    c.assert_vault_conservation();
}
