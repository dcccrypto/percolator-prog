//! flipfix round 2 (PR #857, fix 703dd5cf) regression and pin tests, agent twB.
//!
//! 1. Pin (no fix expected): the DEFAULT vault-LP cap (tag-99 `vault_lp_max_lev_bps = 0`) on a
//!    GROWTH asset is lambda_eff, held per side by the growth gate (N-1): after every landed fill
//!    the users' effective OI on each side stays <= N_cap, so |LP| <= N_cap through the ratchet
//!    (open to N_cap, toward-flat fill, open from flat again, the old crowd closes (M-1), repeat).
//! 2. Regression: on a BOUND asset a flip of any size is growth for
//!    (a) `vault_lp_refuse_outside_growth` (TradeNoCpi / BatchTradeNoCpi between two non-vault
//!        portfolios) and (b) the outside-LP branch of `vault_lp_post_fill` (TradeCpi whose
//!        account_b is not the bound vault LP): refused `VaultLpExclusiveCounterparty` (77).
//!    Run on a NON-growth bound asset: on a growth asset the growth gate refuses a NoCpi open or
//!    flip first (`r2_nocpi_flip_growth_asset_code` records which code).
//!
//! Harness: the C4Env of tests/flipfix_c4_regressions.rs copied verbatim, plus a `new_kind(false,
//! ..)` switch that initialises the same market with plain InitMarket (no growth block). Market,
//! LP and matcher-ctx shells via `set_account` exactly as that harness does; every trade, deposit,
//! bind, matcher registration and risk change is a real instruction. No position state is patched.
//!
//! Run: `INDEP_WRAPPER_SO=<prog .so> INDEP_MATCHER_SO=<matcher .so> cargo test --features devnet
//!       --test flipfix_r2_regressions -- --nocapture --test-threads=1`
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
    #[allow(clippy::too_many_arguments)]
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
        Self::new_kind(
            true,
            senior_usd,
            junior_usd,
            imr_bps,
            mmr_bps,
            l_launch_x100,
            max_price_move_bps_per_slot,
            vault_lp_max_lev_bps,
            alloc_alpha_bps,
        )
    }

    /// twB: `growth == false` initialises the same market with plain `InitMarket` (tag 0, no
    /// growth block), i.e. a NON-growth bound asset; everything else is the C4 harness as is.
    #[allow(clippy::too_many_arguments)]
    fn new_kind(
        growth: bool,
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
        let init = if growth {
            ProgInstruction::InitMarketV19 {
                market: Box::new(base),
                growth_r_gap_bps: r_gap,
                growth_l_launch_x100: l_launch_x100,
            }
        } else {
            base
        };
        env.send(
            init,
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, true),
                AccountMeta::new_readonly(env.mint, false),
            ],
            &[&admin, &market_kp],
        )
        .expect("InitMarket / InitMarketV19");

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
// twB helpers
// ---------------------------------------------------------------------------------------------

impl C4Env {
    /// Engine ADL-effective OI (long, short) on asset 0.
    fn oi_sides(&self) -> (u128, u128) {
        let mut data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (_, g) = state::market_view_mut(&mut data).unwrap();
        let a = &g.markets[0].engine.asset;
        (a.oi_eff_long_q.get(), a.oi_eff_short_q.get())
    }

    /// Users' (everyone but the vault LP) OI per side: (long, short).
    fn users_sides(&self) -> (u128, u128) {
        let (l, s) = self.oi_sides();
        let lp = self.pos_q(self.lp);
        (
            percolator_prog::growth_v19::users_side_oi_q(l, lp, true),
            percolator_prog::growth_v19::users_side_oi_q(s, lp, false),
        )
    }

    /// N_cap = floor(C_m * lambda_bps / 1e4 / P) in Q, from the stored growth record and the
    /// vault LP's conservative equity now (growth-1 formula; cross-checked against the clip).
    fn n_cap(&self) -> u128 {
        let data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let imr = {
            let mut d = data.clone();
            let (_, g) = state::market_view_mut(&mut d).unwrap();
            g.header.config.initial_margin_bps.get()
        };
        let g = state::read_asset_growth(&data, 0, imr).unwrap().expect("growth asset");
        percolator_prog::growth_v19::n_cap_q(
            self.lp_equity(),
            g.lambda_bps,
            self.eff_price(),
            POS_SCALE as u128,
        )
        .unwrap()
    }

    /// The N-1 invariant (users per side <= N_cap) and |LP| <= N_cap, after a step.
    fn assert_growth_inv(&self, step: &str) -> u128 {
        let n = self.n_cap();
        let (ul, us) = self.users_sides();
        let lp = self.pos_q(self.lp);
        eprintln!("[{step}] N_cap={n} users_long={ul} users_short={us} LP={lp}");
        assert!(ul <= n, "{step}: users long {ul} > N_cap {n}");
        assert!(us <= n, "{step}: users short {us} > N_cap {n}");
        assert!(lp.unsigned_abs() <= n, "{step}: |LP| {} > N_cap {n}", lp.unsigned_abs());
        n
    }

    fn market_id0(&self) -> u64 {
        state::read_market_trade_preflight(&self.env.svm.get_account(&self.env.market).unwrap().data, 0)
            .unwrap()
            .3
    }

    /// TradeNoCpi: account_a moves by +size_q, account_b by -size_q. Both owners sign.
    fn nocpi(&mut self, ka: &Keypair, a: Pubkey, kb: &Keypair, b: Pubkey, size_q: i128) -> Result<u64, String> {
        let (aid, _, aep) = self.env.portfolio_identity(a);
        let (bid, _, bep) = self.env.portfolio_identity(b);
        let market_id = self.market_id0();
        let price = self.eff_price();
        self.send(
            ProgInstruction::TradeNoCpi {
                account_a_portfolio_id: aid,
                account_a_position_epoch: aep,
                account_b_portfolio_id: bid,
                account_b_position_epoch: bep,
                asset_index: 0,
                market_id,
                size_q,
                exec_price: price,
                fee_bps: 0,
                backing_fee_cap_bps: 10_000,
            },
            vec![
                AccountMeta::new(ka.pubkey(), true),
                AccountMeta::new(kb.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(a, false),
                AccountMeta::new(b, false),
            ],
            &[ka, kb],
        )
    }

    /// BatchTradeNoCpi with one leg on asset 0 (same account layout as TradeNoCpi).
    fn batch_nocpi(&mut self, ka: &Keypair, a: Pubkey, kb: &Keypair, b: Pubkey, size_q: i128) -> Result<u64, String> {
        let (aid, _, aep) = self.env.portfolio_identity(a);
        let (bid, _, bep) = self.env.portfolio_identity(b);
        let market_id = self.market_id0();
        let price = self.eff_price();
        self.send(
            ProgInstruction::BatchTradeNoCpi {
                account_a_portfolio_id: aid,
                account_a_position_epoch: aep,
                account_b_portfolio_id: bid,
                account_b_position_epoch: bep,
                legs: vec![percolator_prog::ix::BatchTradeLeg {
                    asset_index: 0,
                    market_id,
                    size_q,
                    exec_price: price,
                    fee_bps: 0,
                }],
            },
            vec![
                AccountMeta::new(ka.pubkey(), true),
                AccountMeta::new(kb.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(a, false),
                AccountMeta::new(b, false),
            ],
            &[ka, kb],
        )
    }
}

// ---------------------------------------------------------------------------------------------
// 1. Pin: default cap (lev 0) on a growth asset -- the ratchet cannot push |LP| past N_cap.
// ---------------------------------------------------------------------------------------------

/// Junior $1,000, tag 99 untouched (vault_lp_max_lev_bps = 0 => lambda_eff). Every taker has
/// $100,000 so the kinked IMR (up to 100% at u = 1) never binds: only capacity limits a fill.
/// Single TradeCpi CLIPS an open to its side's users-OI room under N_cap (preflight, N-1), so a
/// full side answers a fill of only N_cap's own growth (often 0), Ok, not an error code. N_cap = lambda * C_m / P
/// grows a little with each fill because the utilisation fee (default 5% at u = 1, not
/// zeroable off-band) and the spread are paid to the vault LP; the room is therefore computed
/// from the state just before each open and the fill must equal min(request, room) exactly.
fn open_from_flat(c: &mut C4Env, k: &Keypair, p: Pubkey, req: i128, step: &str) -> i128 {
    assert_eq!(c.pos_q(p), 0, "{step}: taker is flat");
    let n_pre = c.n_cap();
    let (ul, us) = c.users_sides();
    let side = if req > 0 { ul } else { us };
    let room = n_pre.saturating_sub(side);
    let lp_pre = c.pos_q(c.lp);
    c.trade(k, p, req).unwrap_or_else(|e| panic!("{step}: open must not error (clip), got {e}"));
    let fill = c.pos_q(p);
    eprintln!("[{step}] req={req} room_pre={room} (N_cap_pre={n_pre} side_pre={side}) fill={fill}");
    assert_eq!(fill.unsigned_abs(), room.min(req.unsigned_abs()), "{step}: fill == min(request, room)");
    assert_eq!(c.pos_q(c.lp), lp_pre - fill, "{step}: LP moved by -fill");
    fill
}

#[test]
fn r2_default_cap_growth_ratchet_pinned() {
    let mut c = C4Env::new(0, 1_000, 1_000, 500, 1_000, 4, 0, 0);
    let (alice, ap) = c.trader(100_000);
    let (bob, bp) = c.trader(100_000);
    let (carol, cp) = c.trader(100_000);
    let (dave, dp) = c.trader(100_000);
    let n0 = c.n_cap();
    assert!(n0 > 0, "N_cap > 0");
    let big = 2 * n0 as i128; // every open request asks for 2x N_cap
    let mut max_lp = 0u128;
    let track = |c: &C4Env, step: &str, max_lp: &mut u128| {
        c.assert_growth_inv(step);
        *max_lp = (*max_lp).max(c.lp_abs());
    };
    // A re-open on a full side gets exactly N_cap's growth since that side filled: C_m rose by
    // the utilisation fee (default 5% of the open notional at u = 1) and the spread, and
    // N_cap = lambda * C_m / P grows with the LP's own equity by design (not a ratchet). Every
    // full side below holds >= n0, so such a fill is bounded by N_cap(now) - n0.
    let growth_only = |c: &C4Env, f: i128, step: &str| {
        let g = c.n_cap() - n0;
        assert!(f.unsigned_abs() <= g, "{step}: full-side re-open {f} > N_cap growth {g}");
    };

    // Step 1: Alice asks +2N: clipped to the long side's room (N_cap).
    let a1 = open_from_flat(&mut c, &alice, ap, big, "1 Alice open");
    assert_eq!(a1 as u128, n0, "first open fills exactly N_cap");
    track(&c, "1 Alice open", &mut max_lp);

    // Step 2: crowd side full: Carol +2N gets only N_cap's fee growth; she closes it again (M-1).
    let f = open_from_flat(&mut c, &carol, cp, big, "2 Carol on full long");
    growth_only(&c, f, "2");
    track(&c, "2 Carol on full long", &mut max_lp);
    if f != 0 {
        c.trade(&carol, cp, -f).expect("2 Carol closes her dust");
        track(&c, "2 Carol dust close", &mut max_lp);
    }

    // Step 3 (control): Bob opens short, LP toward flat: lands up to the short side's room.
    let b1 = open_from_flat(&mut c, &bob, bp, -big, "3 Bob short (toward flat)");
    assert!(b1.unsigned_abs() >= n0, "toward-flat fill landed in full");
    track(&c, "3 Bob short", &mut max_lp);

    // Step 4: ratchet re-open from (near) flat on either side: both sides full -> only N_cap's fee growth.
    let f = open_from_flat(&mut c, &carol, cp, -big, "4a Carol short");
    growth_only(&c, f, "4a");
    if f != 0 {
        c.trade(&carol, cp, -f).expect("4a Carol closes her dust");
    }
    let f = open_from_flat(&mut c, &carol, cp, big, "4b Carol long");
    growth_only(&c, f, "4b");
    if f != 0 {
        c.trade(&carol, cp, -f).expect("4b Carol closes her dust");
    }
    track(&c, "4 Carol re-open", &mut max_lp);

    // Step 5 (control, M-1): the old crowd (Alice) closes: lands, the LP turns long.
    c.trade(&alice, ap, -a1).expect("5 Alice close (M-1 exempt) must land");
    assert_eq!(c.pos_q(ap), 0);
    track(&c, "5 Alice close", &mut max_lp);

    // Step 6: RATCHET re-open on the side the LP already faces (short): only N_cap's fee growth.
    let f = open_from_flat(&mut c, &dave, dp, -big, "6 Dave ratchet re-open");
    growth_only(&c, f, "6");
    track(&c, "6 Dave ratchet re-open", &mut max_lp);
    if f != 0 {
        c.trade(&dave, dp, -f).expect("6 Dave closes his dust");
        track(&c, "6 Dave dust close", &mut max_lp);
    }

    // Step 7 (control): Dave long moves the LP toward flat: lands.
    let d1 = open_from_flat(&mut c, &dave, dp, big, "7 Dave long (toward flat)");
    assert!(d1 > 0, "toward-flat fill landed");
    track(&c, "7 Dave long", &mut max_lp);

    // Step 8 (control, M-1): Bob (the short crowd) closes: lands.
    c.trade(&bob, bp, -b1).expect("8 Bob close (M-1 exempt) must land");
    assert_eq!(c.pos_q(bp), 0);
    track(&c, "8 Bob close", &mut max_lp);

    // Step 9: second-round ratchet on the long side (LP short facing Dave): only N_cap's fee growth.
    let f = open_from_flat(&mut c, &alice, ap, big, "9 Alice ratchet re-open");
    growth_only(&c, f, "9");
    track(&c, "9 Alice ratchet re-open", &mut max_lp);

    // Step 10 (controls): Carol short toward flat lands; Dave closes (M-1) lands.
    open_from_flat(&mut c, &carol, cp, -big, "10 Carol short (toward flat)");
    track(&c, "10 Carol short", &mut max_lp);
    c.trade(&dave, dp, -d1).expect("10 Dave close (M-1 exempt) must land");
    assert_eq!(c.pos_q(dp), 0);
    track(&c, "10 Dave close", &mut max_lp);

    eprintln!("max |LP| over the ratchet = {max_lp}, N_cap0 = {n0}, N_cap now = {}", c.n_cap());
    assert!(max_lp <= c.n_cap(), "|LP| never above N_cap over the whole ratchet");
    c.assert_vault_conservation();
}

// ---------------------------------------------------------------------------------------------
// 2a. NoCpi flips on a NON-growth bound asset: refused 77 on FIX.
// ---------------------------------------------------------------------------------------------

/// Non-growth market, vault bound, junior $2,000 (default H2 cap 1x = $2,000). Alice +$500 and
/// Bob -$500 both against the vault LP (LP back to flat).
fn setup_nocpi() -> (C4Env, Keypair, Pubkey, Keypair, Pubkey, i128) {
    let mut c = C4Env::new_kind(false, 0, 2_000, 1_000, 500, 1_000, 4, 0, 0);
    let (alice, ap) = c.trader(5_000);
    let (bob, bp) = c.trader(5_000);
    let x = q_at_10(500);
    c.trade(&alice, ap, x).expect("Alice +$500 vs vault LP");
    c.trade(&bob, bp, -x).expect("Bob -$500 vs vault LP");
    assert_eq!((c.pos_q(ap), c.pos_q(bp), c.pos_q(c.lp)), (x, -x, 0));
    (c, alice, ap, bob, bp, x)
}

#[test]
fn r2_nocpi_both_flip_refused_nongrowth() {
    let (mut c, alice, ap, bob, bp, x) = setup_nocpi();
    // Existing negative control: a NoCpi open/grow of both outside sides -> 77.
    expect_code(c.nocpi(&alice, ap, &bob, bp, UQ), PE::VaultLpExclusiveCounterparty, "N control: grow");
    // REGRESSION: equal flip of both (Alice +x -> -x, Bob -x -> +x).
    expect_code(c.nocpi(&alice, ap, &bob, bp, -2 * x), PE::VaultLpExclusiveCounterparty, "N equal flip");
    // REGRESSION: thin flip of both (Alice +x -> -x/2, Bob -x -> +x/2).
    expect_code(c.nocpi(&alice, ap, &bob, bp, -x - x / 2), PE::VaultLpExclusiveCounterparty, "N thin flip");
    // Same through BatchTradeNoCpi.
    expect_code(c.batch_nocpi(&alice, ap, &bob, bp, -2 * x), PE::VaultLpExclusiveCounterparty, "N batch equal flip");
    assert_eq!((c.pos_q(ap), c.pos_q(bp)), (x, -x), "refused flips leave both positions");
    // Controls: a partial reduce of both lands (TradeNoCpi), then a close of both (BatchTradeNoCpi).
    c.nocpi(&alice, ap, &bob, bp, -x / 2).expect("N partial reduce of both must land");
    assert_eq!((c.pos_q(ap), c.pos_q(bp)), (x / 2, -x / 2));
    c.batch_nocpi(&alice, ap, &bob, bp, -x / 2).expect("N batch close of both must land");
    assert_eq!((c.pos_q(ap), c.pos_q(bp), c.pos_q(c.lp)), (0, 0, 0));
    c.assert_vault_conservation();
}

/// Only ONE side flips (Alice +x -> -x) while the other closes (Bob -2x -> 0): still 77.
#[test]
fn r2_nocpi_one_side_flip_refused_nongrowth() {
    let mut c = C4Env::new_kind(false, 0, 2_000, 1_000, 500, 1_000, 4, 0, 0);
    let (alice, ap) = c.trader(5_000);
    let (bob, bp) = c.trader(5_000);
    let x = q_at_10(500);
    c.trade(&alice, ap, x).expect("Alice +$500 vs vault LP");
    c.trade(&bob, bp, -2 * x).expect("Bob -$1,000 vs vault LP");
    assert_eq!(c.pos_q(c.lp), x);
    // REGRESSION: Alice flips +x -> -x, Bob closes -2x -> 0.
    expect_code(c.nocpi(&alice, ap, &bob, bp, -2 * x), PE::VaultLpExclusiveCounterparty, "N1 Alice flip");
    // REGRESSION (sides swapped in the instruction): Bob as account_a closes, Alice as account_b flips.
    expect_code(c.nocpi(&bob, bp, &alice, ap, 2 * x), PE::VaultLpExclusiveCounterparty, "N1 Alice flip (as b)");
    assert_eq!((c.pos_q(ap), c.pos_q(bp)), (x, -2 * x));
    // Control: Alice closes, Bob reduces (-2x -> -x): lands.
    c.nocpi(&alice, ap, &bob, bp, -x).expect("N1 close + reduce must land");
    assert_eq!((c.pos_q(ap), c.pos_q(bp)), (0, -x));
    c.assert_vault_conservation();
}

/// Which code fires for the same NoCpi flip on a GROWTH bound asset (the growth gate runs in
/// the executor, before `vault_lp_refuse_outside_growth`): records it; the reduce still lands.
#[test]
fn r2_nocpi_flip_growth_asset_code() {
    let mut c = C4Env::new(0, 2_000, 1_000, 500, 1_000, 4, 0, 0);
    let (alice, ap) = c.trader(5_000);
    let (bob, bp) = c.trader(5_000);
    let x = q_at_10(500);
    c.trade(&alice, ap, x).expect("Alice +$500 vs vault LP");
    c.trade(&bob, bp, -x).expect("Bob -$500 vs vault LP");
    let r = c.nocpi(&alice, ap, &bob, bp, -2 * x);
    eprintln!("growth-asset NoCpi equal flip -> {r:?}");
    expect_code(r, PE::GrowthNeedsLpCounterparty, "G equal flip");
    expect_code(c.nocpi(&alice, ap, &bob, bp, -x - x / 2), PE::GrowthNeedsLpCounterparty, "G thin flip");
    c.nocpi(&alice, ap, &bob, bp, -x / 2).expect("G partial reduce of both must land");
    assert_eq!((c.pos_q(ap), c.pos_q(bp)), (x / 2, -x / 2));
}

// ---------------------------------------------------------------------------------------------
// 2b. Outside-LP branch of vault_lp_post_fill: TradeCpi against a NON-vault LP on a bound asset.
// ---------------------------------------------------------------------------------------------

/// Reachability: Dave opens +x as a TAKER against the vault LP (a real TradeCpi), then registers
/// a matcher on the same portfolio (SetMatcherConfig + InitMatcherCtx, real instructions), so an
/// outside LP holds a position on the bound asset. Eve (flat) then trades against Dave.
#[test]
fn r2_outside_lp_flip_refused_nongrowth() {
    let mut c = C4Env::new_kind(false, 0, 2_000, 1_000, 500, 1_000, 4, 0, 0);
    let (dave, dp) = c.trader(5_000);
    let (eve, ep) = c.trader(5_000);
    let x = q_at_10(500);
    c.trade(&dave, dp, x).expect("Dave +$500 vs vault LP");
    let matcher = c.matcher;
    let (ctx, del, _) = c.env.init_matcher_context(&dave, matcher, dp);
    let mut vs_dave = |c: &mut C4Env, size: i128| {
        c.env.svm.expire_blockhash();
        c.env
            .try_trade_cpi_with_cu_on_asset(&eve, ep, &dave, dp, matcher, ctx, del, 0, size, 1_000)
    };
    // Existing negative control: Eve -x grows Dave +x -> +2x -> 77.
    expect_code(vs_dave(&mut c, -x), PE::VaultLpExclusiveCounterparty, "O control: outside LP grows");
    // REGRESSION: Eve +2x flips Dave +x -> -x (equal).
    expect_code(vs_dave(&mut c, 2 * x), PE::VaultLpExclusiveCounterparty, "O equal flip");
    // REGRESSION: Eve +1.5x flips Dave +x -> -x/2 (thin).
    expect_code(vs_dave(&mut c, x + x / 2), PE::VaultLpExclusiveCounterparty, "O thin flip");
    assert_eq!((c.pos_q(dp), c.pos_q(ep)), (x, 0), "refused fills leave both");
    // Control: Eve +x/2 reduces Dave +x -> +x/2: lands.
    vs_dave(&mut c, x / 2).expect("O reduce of the outside LP must land");
    assert_eq!((c.pos_q(dp), c.pos_q(ep)), (x / 2, x / 2));
    // Control: Eve +x/2 more closes Dave to flat: lands.
    vs_dave(&mut c, x / 2).expect("O close of the outside LP must land");
    assert_eq!(c.pos_q(dp), 0);
    c.assert_vault_conservation();
}
