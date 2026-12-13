//! levfix 2026-12-13: regressions for gaudit math-C-6 (`lev_trade_post`, `src/v16_program.rs`).
//! Each test is the confirmed reproduction (gaudit-1213/repro/math-C-6) with its assertions
//! flipped: the bypass sequence is attempted as is, refusals are tolerated, every CLOSE must land,
//! and the end state must respect the cap. RED on 7e9c1b65 / f738dd65, GREEN on the fix.
//!
//! A: the size cap measured the LP's net, so two takers kept |LP| <= n_eff on every open and an
//!    exempt close left |LP| at 11x n_eff. Fixed: users' OI on the taker's side <= n_eff (N-1).
//! B: F3 (live W1 round) used `|after| > |before|`, so a flip of the LP at equal size passed and
//!    the exempt close of the flipped leg grew the LP 4x inside the round. Fixed: signed net.
//! C: the young-token short cap credited the users' longs, which may close at any time. Fixed:
//!    the cap is gross (N_dump = β·C_m/m), so the users' short book never ends above it.
//!
//! Harness (env builder, real TradeCpi / LevGuard / DepositJuniorTranche txs, no state patching
//! after setup) copied unchanged from the reproduction. Wrapper: INDEP_WRAPPER_SO or
//! target/deploy/percolator_prog.so (`cargo build-sbf --features devnet`).
#![cfg(not(kani))]
#![allow(dead_code, unused_imports, unused_variables, unused_mut, clippy::all)]

mod indep_harness;

use indep_harness::*;
use percolator::POS_SCALE;
use percolator_prog::{
    ix::{CrankObservationHint, InitMarketPhase4, Instruction as ProgInstruction},
    lev_guard_v22 as lg,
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
const UQ: i128 = POS_SCALE as i128;

/// Position size in Q whose initial notional at PRICE ($10) is `usd * U`.
/// `q * 10_000_000 / 1_000_000 = usd * 1_000_000` => `q = usd * 100_000`.
const fn q_usd(usd: i128) -> i128 {
    usd * (UQ / 10)
}

const BOUND_COOLDOWN: u64 = percolator_prog::constants::MIN_BOUND_VAULT_REDEMPTION_COOLDOWN_SLOTS;
/// Production SDK default ($100 minimum leg notional).
const BAND_MIN_LEG: u64 = 100 * U;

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

struct C6Env {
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
    risk_key: Keypair,
    program_data: Pubkey,
    slot: u64,
    price: u64,
    max_assets: usize,
}

struct TraderAcc {
    owner: Keypair,
    portfolio: Pubkey,
}

impl C6Env {
    fn new(
        junior_usd: u64,
        max_assets: usize,
        mmr_bps: u64,
        imr_bps: u64,
        l_launch_x100: u16,
        band_min_leg: u64,
    ) -> Self {
        std::env::set_var("INDEP_WRAPPER_SO", devnet_so());
        let mut env = V16CuEnv::new_with_init_params(V16CuMarketParams {
            max_portfolio_assets: max_assets as u16,
            initial_price: PRICE,
            ..V16CuMarketParams::default()
        });
        let matcher = Pubkey::new_from_array(
            percolator_prog::constants::CANONICAL_VAULT_LP_MATCHER_PROGRAM.to_bytes(),
        );
        env.svm
            .add_program(matcher, &std::fs::read(matcher_program_path()).expect("matcher so"));

        let pid = env.program_id;
        let market_kp = Keypair::new();
        let market = market_kp.pubkey();
        let (vault_authority, _) = Pubkey::find_program_address(&[b"vault", market.as_ref()], &pid);
        let ata_program: Pubkey = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL".parse().unwrap();
        let vault = Pubkey::find_program_address(
            &[vault_authority.as_ref(), spl_token::ID.as_ref(), env.mint.as_ref()],
            &ata_program,
        )
        .0;
        // 6-decimal USDC mint so $1 = 1_000_000 atoms and N_FLOOR_USD ($200) = 200_000_000 atoms.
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
        let market_len = state::market_account_len_for_capacity(max_assets).unwrap();
        env.svm
            .set_account(
                market,
                Account {
                    lamports: 1_000_000_000,
                    data: vec![0u8; market_len],
                    owner: pid,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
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
        let slot = lg::AGE_MONTH_SLOTS + 1_000;
        env.svm.warp_to_slot(slot);

        let admin = env.admin.insecure_clone();
        let base = ProgInstruction::InitMarket {
            max_portfolio_assets: max_assets as u16,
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
            max_price_move_bps_per_slot: if max_assets == 1 { 50 } else { 4 },
            max_accrual_dt_slots: 1,
            max_abs_funding_e9_per_slot: 1,
            min_funding_lifetime_slots: 1,
            max_account_b_settlement_chunks: 1,
            max_bankrupt_close_chunks: 1,
            max_bankrupt_close_lifetime_slots: 1_000_000,
            maintenance_fee_per_slot: 0,
        };
        // Band safety law requires single-asset for `band_bps > 0` (`PriceBandConfigInvalid = 105`),
        // whereas multi-asset growth markets use `InitMarketV19` (growth without price band) and
        // still support `LevGuard` on their bound vault LP asset.
        let init_ix = if max_assets == 1 {
            ProgInstruction::InitMarketV22 {
                market: Box::new(base),
                growth_r_gap_bps: 400,
                growth_l_launch_x100: l_launch_x100,
                lot_exp: 0,
                phase4: InitMarketPhase4 {
                    rent_max_e9_per_slot: 0,
                    rent_kink_bps: 0,
                    band_bps: 100,
                    band_max_epoch_slots: 600,
                    band_max_pin_slots: 9_000,
                    band_min_leg_notional: band_min_leg,
                },
            }
        } else {
            ProgInstruction::InitMarketV19 {
                market: Box::new(base),
                growth_r_gap_bps: 300,
                growth_l_launch_x100: l_launch_x100,
            }
        };
        env.send(
            init_ix,
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, true),
                AccountMeta::new_readonly(env.mint, false),
            ],
            &[&admin, &market_kp],
        )
        .expect("InitMarket");

        env.configure_auth_mark_for_asset_as_admin(0, slot, PRICE);
        if max_assets >= 2 {
            env.configure_auth_mark_for_asset_as_admin(1, slot, PRICE);
        }

        let (registry, _) = state::derive_lp_vault_registry(&pid, &market);
        let (lp_mint, _) = state::derive_lp_vault_mint(&pid, &market);
        let ledger0 = state::derive_lp_backing_ledger(&pid, &market, 0).0;
        let ledger1 = state::derive_lp_backing_ledger(&pid, &market, 1).0;
        let state_pda = Pubkey::find_program_address(&[b"vault_lp", market.as_ref()], &pid).0;
        let ext_pda = state::derive_vault_lp_ext(&pid, &market).0;
        let guard_pda = state::derive_lev_guard(&pid, &market).0;

        let upgrade = Keypair::new();
        let risk_key = Keypair::new();
        env.svm.airdrop(&upgrade.pubkey(), 10_000_000_000).unwrap();
        env.svm.airdrop(&risk_key.pubkey(), 10_000_000_000).unwrap();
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
            risk_key,
            program_data,
            slot,
            price: PRICE,
            max_assets,
        };
        this.bind_lp_and_stake(junior_usd);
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

    fn bind_lp_and_stake(&mut self, junior_usd: u64) {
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

        // Tag 94 InitVaultLp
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

        let j_src = self.env.token_account_for_mint(self.env.mint, admin.pubkey(), junior_usd * U);
        self.send(
            ProgInstruction::DepositJuniorTranche {
                amount: (junior_usd * U) as u128,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.state_pda, false),
                AccountMeta::new(self.lp, false),
                AccountMeta::new(j_src, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new(self.guard_pda, false),
                AccountMeta::new_readonly(self.ext_pda, false),
            ],
            &[&admin],
        )
        .expect("96 DepositJuniorTranche");
    }

    fn init_lev_guard(&mut self, t0: u64) {
        let ua = self.upgrade.insecure_clone();
        self.send(
            ProgInstruction::LevGuard {
                op: lg::OP_INIT,
                t0,
                key: [0; 32],
                report: [0; 4],
            },
            vec![
                AccountMeta::new(ua.pubkey(), true),
                AccountMeta::new_readonly(self.program_data, false),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.guard_pda, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            ],
            &[&ua],
        )
        .expect("124 LevGuard OP_INIT");
    }

    fn set_risk_key_and_report(&mut self, report: [u16; 4]) {
        let ua = self.upgrade.insecure_clone();
        let rk = self.risk_key.insecure_clone();
        self.send(
            ProgInstruction::LevGuard {
                op: lg::OP_SET_RISK_KEY,
                t0: 0,
                key: rk.pubkey().to_bytes(),
                report: [0; 4],
            },
            vec![
                AccountMeta::new(ua.pubkey(), true),
                AccountMeta::new_readonly(self.program_data, false),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.guard_pda, false),
            ],
            &[&ua],
        )
        .expect("124 OP_SET_RISK_KEY");

        self.send(
            ProgInstruction::LevGuard {
                op: lg::OP_REPORT,
                t0: 0,
                key: [0; 32],
                report,
            },
            vec![
                AccountMeta::new(rk.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.guard_pda, false),
            ],
            &[&rk],
        )
        .expect("124 OP_REPORT");
    }

    fn poke(&mut self) {
        let admin = self.env.admin.pubkey();
        self.send(
            ProgInstruction::LevGuard {
                op: lg::OP_POKE,
                t0: 0,
                key: [0; 32],
                report: [0; 4],
            },
            vec![
                AccountMeta::new_readonly(admin, false),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.guard_pda, false),
                AccountMeta::new(self.lp, false),
                AccountMeta::new_readonly(self.state_pda, false),
                AccountMeta::new_readonly(self.ext_pda, false),
            ],
            &[],
        )
        .expect("124 LevGuard OP_POKE");
    }

    fn w1(&mut self, victims: &[Pubkey]) -> Result<u64, String> {
        let admin = self.env.admin.pubkey();
        let mut metas = vec![
            AccountMeta::new_readonly(admin, false),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new(self.guard_pda, false),
            AccountMeta::new(self.lp, false),
            AccountMeta::new_readonly(self.state_pda, false),
            AccountMeta::new_readonly(self.ext_pda, false),
        ];
        for v in victims {
            metas.push(AccountMeta::new(*v, false));
        }
        self.send(
            ProgInstruction::LevGuard {
                op: lg::OP_LP_STOP,
                t0: 0,
                key: [0; 32],
                report: [0; 4],
            },
            metas,
            &[],
        )
    }

    fn new_trader(&mut self, cap_usd: u64) -> TraderAcc {
        let owner = Keypair::new();
        self.env.ensure_signer_account(owner.pubkey());
        let portfolio = self.env.create_portfolio(&owner);
        self.env.deposit(&owner, portfolio, (cap_usd * U) as u128);
        TraderAcc { owner, portfolio }
    }

    fn trade_cpi(&mut self, t: &TraderAcc, size_q: i128, with_guard: bool) -> Result<u64, String> {
        let (aid, _, aep) = self.env.portfolio_identity(t.portfolio);
        let (bid, _, bep) = self.env.portfolio_identity(self.lp);
        let b_mseq = state::read_portfolio_matcher_sequence(
            &self.env.svm.get_account(&self.lp).unwrap().data,
        )
        .unwrap();
        let mut metas = vec![
            AccountMeta::new(t.owner.pubkey(), true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new(t.portfolio, false),
            AccountMeta::new(self.lp, false),
            AccountMeta::new_readonly(self.matcher, false),
            AccountMeta::new(self.ctx, false),
            AccountMeta::new_readonly(self.delegate, false),
        ];
        if with_guard {
            metas.push(AccountMeta::new(self.guard_pda, false));
        }
        let owner = t.owner.insecure_clone();
        self.send(
            ProgInstruction::TradeCpi {
                account_a_portfolio_id: aid,
                account_a_position_epoch: aep,
                account_b_portfolio_id: bid,
                account_b_position_epoch: bep,
                account_b_matcher_sequence: b_mseq,
                asset_index: 0,
                market_id: 1,
                size_q,
                fee_bps: 700,
                limit_price: 0,
                backing_fee_cap_bps: 10_000,
            },
            metas,
            &[&owner],
        )
    }

    /// `DepositJuniorTranche` by the admin (a creator recap: lifts C_m and N_cap).
    fn recap_junior(&mut self, usd: u64) {
        let admin = self.env.admin.insecure_clone();
        let j_src = self.env.token_account_for_mint(self.env.mint, admin.pubkey(), usd * U);
        self.send(
            ProgInstruction::DepositJuniorTranche { amount: (usd * U) as u128 },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.state_pda, false),
                AccountMeta::new(self.lp, false),
                AccountMeta::new(j_src, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new(self.guard_pda, false),
                AccountMeta::new_readonly(self.ext_pda, false),
            ],
            &[&admin],
        )
        .expect("DepositJuniorTranche recap");
    }

    /// TradeCpi against an arbitrary LP portfolio + matcher context + delegate (same accounts as
    /// `trade_cpi`, which always uses the bound vault LP).
    fn trade_cpi_vs(
        &mut self,
        t: &TraderAcc,
        lp: Pubkey,
        ctx: Pubkey,
        delegate: Pubkey,
        size_q: i128,
        with_guard: bool,
    ) -> Result<u64, String> {
        let (aid, _, aep) = self.env.portfolio_identity(t.portfolio);
        let (bid, _, bep) = self.env.portfolio_identity(lp);
        let b_mseq =
            state::read_portfolio_matcher_sequence(&self.env.svm.get_account(&lp).unwrap().data).unwrap();
        let mut metas = vec![
            AccountMeta::new(t.owner.pubkey(), true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new(t.portfolio, false),
            AccountMeta::new(lp, false),
            AccountMeta::new_readonly(self.matcher, false),
            AccountMeta::new(ctx, false),
            AccountMeta::new_readonly(delegate, false),
        ];
        if with_guard {
            metas.push(AccountMeta::new(self.guard_pda, false));
        }
        let owner = t.owner.insecure_clone();
        self.send(
            ProgInstruction::TradeCpi {
                account_a_portfolio_id: aid,
                account_a_position_epoch: aep,
                account_b_portfolio_id: bid,
                account_b_position_epoch: bep,
                account_b_matcher_sequence: b_mseq,
                asset_index: 0,
                market_id: 1,
                size_q,
                fee_bps: 700,
                limit_price: 0,
                backing_fee_cap_bps: 10_000,
            },
            metas,
            &[&owner],
        )
    }

    fn trade_nocpi_asset1(&mut self, a: &TraderAcc, b: &TraderAcc, size_q: i128) -> Result<u64, String> {
        let (aid, _, aep) = self.env.portfolio_identity(a.portfolio);
        let (bid, _, bep) = self.env.portfolio_identity(b.portfolio);
        let market_data = self.env.svm.get_account(&self.env.market).unwrap().data;
        let (_, g) = state::read_market(&market_data).unwrap();
        let market_id = g.assets[1].market_id;
        let oa = a.owner.insecure_clone();
        let ob = b.owner.insecure_clone();
        self.send(
            ProgInstruction::TradeNoCpi {
                account_a_portfolio_id: aid,
                account_a_position_epoch: aep,
                account_b_portfolio_id: bid,
                account_b_position_epoch: bep,
                asset_index: 1,
                market_id,
                size_q,
                exec_price: PRICE,
                fee_bps: 0,
                backing_fee_cap_bps: 10_000,
            },
            vec![
                AccountMeta::new(oa.pubkey(), true),
                AccountMeta::new(ob.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(a.portfolio, false),
                AccountMeta::new(b.portfolio, false),
            ],
            &[&oa, &ob],
        )
    }

    fn crank_one(&mut self, pf: Pubkey) {
        let _ = self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot: self.slot,
                observations: vec![CrankObservationHint {
                    asset_index: 0,
                    oracle_accounts: 0,
                }],
            },
            vec![
                AccountMeta::new(self.env.payer.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(pf, false),
            ],
            &[],
        );
    }

    fn is_lagged(&self) -> bool {
        let m = self.env.svm.get_account(&self.env.market).unwrap();
        let (_, g) = state::read_market(&m.data).unwrap();
        let a = &g.assets[0];
        a.effective_price != a.raw_oracle_target_price
    }

    fn effective_price(&self) -> u64 {
        let m = self.env.svm.get_account(&self.env.market).unwrap();
        let (_, g) = state::read_market(&m.data).unwrap();
        g.assets[0].effective_price
    }

    fn push_mark_and_catch_up(&mut self, target_price: u64, portfolios: &[Pubkey]) {
        let mut p = self.price;
        while p != target_price {
            if target_price > p {
                p = (p * 101 / 100).max(p + 1).min(target_price);
            } else {
                p = (p * 99 / 100).min(p - 1).max(target_price);
            }
            self.slot += 1;
            self.env.svm.warp_to_slot(self.slot);
            self.env.push_auth_mark_for_asset_as_admin(0, self.slot, p);
            for _ in 0..30 {
                self.crank_one(self.lp);
                for &pf in portfolios {
                    self.crank_one(pf);
                }
                if self.effective_price() == p && !self.is_lagged() {
                    break;
                }
                self.slot += 1;
                self.env.svm.warp_to_slot(self.slot);
                self.env.push_auth_mark_for_asset_as_admin(0, self.slot, p);
            }
            assert_eq!(self.effective_price(), p);
            assert!(!self.is_lagged());
        }
        self.price = target_price;
    }

    fn pos_q(&self, pf: Pubkey, asset_index: usize) -> i128 {
        let m = self.env.svm.get_account(&self.env.market).unwrap();
        let (_, g) = state::read_market(&m.data).unwrap();
        let a = &g.assets[asset_index];
        let p = state::read_portfolio(&self.env.svm.get_account(&pf).unwrap().data).unwrap();
        let leg = &p.legs[asset_index];
        if !leg.active || leg.basis_pos_q == 0 {
            return 0;
        }
        let idx = match leg.side {
            percolator::SideV16::Long => a.a_long,
            percolator::SideV16::Short => a.a_short,
        };
        let eff = leg.basis_pos_q.unsigned_abs() * idx / percolator::ADL_ONE;
        match leg.side {
            percolator::SideV16::Long => eff as i128,
            percolator::SideV16::Short => -(eff as i128),
        }
    }

    fn users_oi(&self) -> (u128, u128) {
        let m = self.env.svm.get_account(&self.env.market).unwrap();
        let (_, g) = state::read_market(&m.data).unwrap();
        let a = &g.assets[0];
        let lp = self.pos_q(self.lp, 0);
        let ul = percolator_prog::growth_v19::users_side_oi_q(a.oi_eff_long_q, lp, true);
        let us = percolator_prog::growth_v19::users_side_oi_q(a.oi_eff_short_q, lp, false);
        (ul, us)
    }

    fn lp_equity(&self) -> u128 {
        let p = state::read_portfolio(&self.env.svm.get_account(&self.lp).unwrap().data).unwrap();
        percolator_prog::vault_lp_v18::conservative_equity(p.capital, p.pnl, p.fee_credits).unwrap()
    }

    fn equity_of(&self, pf: Pubkey) -> u128 {
        let p = state::read_portfolio(&self.env.svm.get_account(&pf).unwrap().data).unwrap();
        percolator_prog::vault_lp_v18::conservative_equity(p.capital, p.pnl, p.fee_credits).unwrap()
    }

    fn guard(&self) -> lg::LevGuardV22 {
        state::read_lev_guard(&self.env.svm.get_account(&self.guard_pda).unwrap().data).unwrap()
    }
}

fn now_slot(e: &C6Env) -> u64 {
    e.env.svm.get_sysvar::<solana_sdk::clock::Clock>().slot
}

fn refused(r: &Result<u64, String>, why: &str) -> bool {
    r.as_ref().err().map_or(false, |m| m.contains(&format!("lev_guard_refused {why}")) && m.contains("Custom(133)"))
}

/// A (math-C-6): under a risk report `n_mult = 0` (n_eff = the $200 floor) the LP must never end
/// past n_eff, whatever the order of opens and (exempt) closes. Reproduction: Alice +$200, then
/// 5 x (Bob -$400, Alice +$400), then Bob closes: |LP| was $2,200 = 11x n_eff.
#[test]
fn levfix_c6a_size_cap_is_per_side_users_oi() {
    let mut e = C6Env::new(10_000, 1, 500, 1_000, 1_000, BAND_MIN_LEG);
    e.init_lev_guard(1);
    e.set_risk_key_and_report([0, 0, 0, 0]);
    let n_eff_q = q_usd(200) as u128;
    let alice = e.new_trader(15_000);
    let bob = e.new_trader(15_000);
    let carol = e.new_trader(15_000);

    // control (both builds): a direct $2,000 open is refused by the size rule
    assert!(refused(&e.trade_cpi(&alice, q_usd(2_000), true), "size"));
    // control (both builds): a balanced book with each side AT n_eff lands, and both close
    e.trade_cpi(&alice, q_usd(200), true).expect("Alice +$200 (users long = n_eff)");
    e.trade_cpi(&carol, q_usd(-200), true).expect("Carol -$200 (users short = n_eff)");
    e.trade_cpi(&carol, q_usd(200), false).expect("Carol close (never refused)");

    // the reproduction, refusals tolerated
    let mut results = Vec::new();
    for _ in 0..5 {
        results.push(e.trade_cpi(&bob, q_usd(-400), true));
        results.push(e.trade_cpi(&alice, q_usd(400), true));
    }
    let bob_pos = e.pos_q(bob.portfolio, 0);
    if bob_pos != 0 {
        e.trade_cpi(&bob, -bob_pos, false).expect("Bob's close always lands");
    }
    let lp = e.pos_q(e.lp, 0);
    let (ul, us) = e.users_oi();
    eprintln!("C-6A regression: lp={lp} users_long={ul} users_short={us} n_eff={n_eff_q}");
    assert!(lp.unsigned_abs() <= n_eff_q, "|LP| {} past n_eff {n_eff_q} after open/open/close", lp.unsigned_abs());
    assert!(ul <= n_eff_q && us <= n_eff_q, "users OI per side ({ul}, {us}) past n_eff {n_eff_q}");
    // the fix refuses the first open that takes a side past n_eff, by the size rule
    assert!(refused(&results[0], "size"), "Bob -$400 (users short $400 > $200): {:?}", results[0]);
    assert!(results.iter().all(|r| r.is_err()), "{results:?}");

    // a close is never refused, guard or not
    e.trade_cpi(&alice, -e.pos_q(alice.portfolio, 0), false).expect("Alice close");
    assert_eq!(e.pos_q(e.lp, 0), 0);
}

/// B (math-C-6): while a W1 round is live the LP's net must not end past the LARGER USER SIDE at
/// round open: `|LP| <= max(users long, users short)` at open. In this test one side is flat at
/// open (users long 20, short 0), so that bound equals `|LP at open|`; with a hedged book the two
/// differ (`levfix_c6b_hedged_book_f3_bound_is_larger_user_side`). Reproduction: Bob -40 flips the LP -20 -> +20 (|after| == |before| passed F3), Alice closes her
/// +20 (exempt), Alice +80 flips it again, Bob closes: LP -80 = 4x inside the live round.
#[test]
fn levfix_c6b_live_round_refuses_lp_flip() {
    let mut e = C6Env::new(4_000, 1, 500, 1_000, 1_000, BAND_MIN_LEG);
    e.init_lev_guard(1);
    e.poke();
    let alice = e.new_trader(20_000);
    let bob = e.new_trader(20_000);
    let bystander = e.new_trader(5_000);
    e.trade_cpi(&alice, q_usd(3_200), true).expect("Alice open $3,200");
    e.push_mark_and_catch_up(18_000_000, &[alice.portfolio]);
    e.trade_cpi(&alice, -300 * UQ, false).expect("Alice partial close to 20 tokens");
    assert_eq!(e.pos_q(e.lp, 0), -20 * UQ);
    e.w1(&[]).expect("OP_LP_STOP opens a round");
    let lp_open = e.pos_q(e.lp, 0);
    // the exact F3 bound is the larger user side at round open (here the long 20; the short is flat)
    let (ul_open, us_open) = e.users_oi();
    assert_eq!((ul_open, us_open), (20 * UQ as u128, 0));
    assert_eq!(ul_open.max(us_open), lp_open.unsigned_abs());
    // creator recap inside the round (lifts N_cap well past 80 tokens: isolates F3 from N_cap)
    let admin = e.env.admin.insecure_clone();
    let j_src = e.env.token_account_for_mint(e.env.mint, admin.pubkey(), 20_000 * U);
    e.send(
        ProgInstruction::DepositJuniorTranche { amount: (20_000 * U) as u128 },
        vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(e.env.market, false),
            AccountMeta::new(e.state_pda, false),
            AccountMeta::new(e.lp, false),
            AccountMeta::new(j_src, false),
            AccountMeta::new(e.env.vault, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(e.guard_pda, false),
            AccountMeta::new_readonly(e.ext_pda, false),
        ],
        &[&admin],
    )
    .expect("DepositJuniorTranche recap during the live round");
    let gd = e.guard();
    assert!(lg::w1_round_live(gd.round_active, gd.round_open_slot, now_slot(&e)), "round live");

    // control (both builds): growing the LP's net is refused
    assert!(refused(&e.trade_cpi(&bystander, 10 * UQ, true), "lp_stop_round"));
    // control (both builds): an open that moves the LP toward flat lands in the round, and its
    // close (which grows the LP back to where it was) is never refused
    e.trade_cpi(&bystander, -10 * UQ, true).expect("bystander -10: LP -20 -> -10 lands");
    assert_eq!(e.pos_q(e.lp, 0), -10 * UQ);
    e.trade_cpi(&bystander, 10 * UQ, false).expect("bystander close");
    assert_eq!(e.pos_q(e.lp, 0), lp_open);

    // the reproduction, refusals tolerated; the closes must land
    let r1 = e.trade_cpi(&bob, -40 * UQ, true);
    e.trade_cpi(&alice, -20 * UQ, false).expect("Alice close 20 (never refused)");
    let r3 = e.trade_cpi(&alice, 80 * UQ, true);
    let bob_pos = e.pos_q(bob.portfolio, 0);
    if bob_pos != 0 {
        e.trade_cpi(&bob, -bob_pos, false).expect("Bob close (never refused)");
    }
    let lp = e.pos_q(e.lp, 0);
    let gd = e.guard();
    let live = lg::w1_round_live(gd.round_active, gd.round_open_slot, now_slot(&e));
    eprintln!("C-6B regression: lp_open={lp_open} lp={lp} live={live} r1={r1:?} r3={r3:?}");
    assert!(live, "the round is still live at the end");
    assert!(lp.unsigned_abs() <= lp_open.unsigned_abs(), "|LP| {} past its round-open {} in a live round", lp.unsigned_abs(), lp_open.unsigned_abs());
    assert!(refused(&r1, "lp_stop_round"), "the flip -20 -> +20 is refused: {r1:?}");
    assert!(refused(&r3, "lp_stop_round"), "an open from a flat LP is refused: {r3:?}");

}

/// C (math-C-6): on a young token the users' short book must end within N_dump = β·C_m/m
/// (β 0.1, m 100 %) with no long behind it. Reproduction: Alice +$9,500, Bob -$1,800 (inside the
/// old long-credited cap $1,950), Alice closes: users short $1,800 vs $1,050 with no longs.
#[test]
fn levfix_c6c_short_cap_is_gross() {
    let mut e = C6Env::new(10_000, 1, 1_000, 1_500, 666, BAND_MIN_LEG);
    let t0_young = e.slot - 2 * lg::SLOTS_PER_DAY;
    e.init_lev_guard(t0_young);
    let alice = e.new_trader(15_000);
    let bob = e.new_trader(15_000);
    let carol = e.new_trader(15_000);
    // N_dump in collateral atoms: β 0.1 under 7 d, m = 100 % (G4: a rug is a 100 % dump).
    let n_dump = |e: &C6Env| e.lp_equity() / 10;
    let notional = |q: u128| q * (PRICE as u128) / POS_SCALE;

    // control (both builds): a direct $1,800 short is refused
    assert!(refused(&e.trade_cpi(&bob, q_usd(-1_800), true), "short_dump_cap"));
    // control (both builds): a short inside N_dump lands, and closes
    e.trade_cpi(&bob, q_usd(-900), true).expect("Bob -$900 inside N_dump");
    e.trade_cpi(&bob, q_usd(900), false).expect("Bob close");

    // the reproduction, refusals tolerated; the close must land
    e.trade_cpi(&alice, q_usd(9_500), true).expect("Alice +$9,500");
    let r = e.trade_cpi(&bob, q_usd(-1_800), true);
    // control (both builds): with longs open, a short inside N_dump still lands
    e.trade_cpi(&carol, q_usd(-100), true).expect("Carol -$100 with longs open");
    e.trade_cpi(&alice, q_usd(-9_500), false).expect("Alice close $9,500 (never refused)");
    let (ul, us) = e.users_oi();
    let cap = n_dump(&e);
    eprintln!("C-6C regression: users_long={ul} users_short={us} short_notional={} n_dump={cap} r={r:?}", notional(us));
    assert_eq!(ul, 0);
    assert!(notional(us) <= cap, "users short ${} past N_dump ${} with no longs", notional(us) / U as u128, cap / U as u128);
    assert!(refused(&r, "short_dump_cap"), "Bob -$1,800 is refused even with longs open: {r:?}");
    // closes always land
    for t in [&bob, &carol] {
        let p = e.pos_q(t.portfolio, 0);
        if p != 0 {
            e.trade_cpi(t, -p, false).expect("close");
        }
    }
    assert_eq!(e.pos_q(e.lp, 0), 0);
}

fn custom(r: &Result<u64, String>, code: u32) -> bool {
    r.as_ref().err().map_or(false, |m| m.contains(&format!("Custom({code})")))
}

/// B, exact bound (council r1 note): the F3 bound is `|LP| <= max(users long, users short)` at
/// round open, not `|LP at open|`. Hedged book: users long 40 / short 20 -> LP -20 at round open.
/// Inside the round Dave opens -20 (LP -20 -> flat: toward flat, allowed), then Alice closes her
/// long 40 (exempt) and the LP ends at +40 = the larger user side, 2x `|LP at open|`. The bound
/// holds, and nothing in the round can push the LP further from flat.
#[test]
fn levfix_c6b_hedged_book_f3_bound_is_larger_user_side() {
    let mut e = C6Env::new(4_000, 1, 500, 1_000, 1_000, BAND_MIN_LEG);
    e.init_lev_guard(1);
    e.poke();
    let alice = e.new_trader(20_000);
    let bob = e.new_trader(20_000);
    let dave = e.new_trader(20_000);
    e.trade_cpi(&alice, q_usd(3_400), true).expect("Alice open $3,400 (340 tokens long)");
    e.trade_cpi(&bob, q_usd(-200), true).expect("Bob short 20 tokens (hedge)");
    e.push_mark_and_catch_up(18_000_000, &[alice.portfolio, bob.portfolio]);
    e.trade_cpi(&alice, -300 * UQ, false).expect("Alice partial close to 40 tokens");
    let lp_open = e.pos_q(e.lp, 0);
    let (ul_open, us_open) = e.users_oi();
    eprintln!("C-6B hedged: round-open lp={lp_open} users_long={ul_open} users_short={us_open}");
    assert_eq!((ul_open, us_open), (40 * UQ as u128, 20 * UQ as u128));
    assert_eq!(lp_open, -20 * UQ);
    e.w1(&[]).expect("OP_LP_STOP opens a round");
    e.recap_junior(20_000); // lifts N_cap well past 80 tokens: isolates F3 from the size rule
    let gd = e.guard();
    assert!(lg::w1_round_live(gd.round_active, gd.round_open_slot, now_slot(&e)), "round live");
    let bound = ul_open.max(us_open);
    assert!(bound > lp_open.unsigned_abs(), "hedged book: the larger side {bound} exceeds |LP at open|");

    // away from flat is refused
    assert!(refused(&e.trade_cpi(&dave, 10 * UQ, true), "lp_stop_round"), "long +10 grows the LP's short");
    // toward flat, to exactly flat: allowed
    e.trade_cpi(&dave, -20 * UQ, true).expect("Dave -20: LP -20 -> flat");
    assert_eq!(e.pos_q(e.lp, 0), 0);
    // from flat nothing opens the LP: both directions are refused
    assert!(refused(&e.trade_cpi(&dave, -10 * UQ, true), "lp_stop_round"), "short +10 opens the LP from flat");
    // Alice's long 40 closes (exempt): the LP lands on the larger user side
    e.trade_cpi(&alice, -40 * UQ, false).expect("Alice close 40 (never refused)");
    let lp = e.pos_q(e.lp, 0);
    let (ul, us) = e.users_oi();
    eprintln!("C-6B hedged: end lp={lp} bound={bound} users_long={ul} users_short={us}");
    assert_eq!(lp, 40 * UQ, "the worst case reachable: LP +40 = the larger user side at round open");
    assert!(lp.unsigned_abs() <= bound, "|LP| {} past the larger user side {bound} at round open", lp.unsigned_abs());
    assert!(ul <= bound && us <= bound, "no user side passes the larger side at round open");
    // further opens that move the LP away from flat are still refused
    assert!(refused(&e.trade_cpi(&dave, -10 * UQ, true), "lp_stop_round"));
    let gd = e.guard();
    assert!(lg::w1_round_live(gd.round_active, gd.round_open_slot, now_slot(&e)), "round still live");
    // closes always land
    for t in [&bob, &dave] {
        let p = e.pos_q(t.portfolio, 0);
        if p != 0 {
            e.trade_cpi(t, -p, false).expect("close");
        }
    }
    assert_eq!(e.pos_q(e.lp, 0), 0);
}

/// Precondition of the per-side size rule (council r1 note): every guarded open faces the bound
/// vault LP. The guard does not check it; the growth gate does for an open (`GrowthNeedsLpCounterparty`
/// 95), with the P3 hook (`VaultLpExclusiveCounterparty` 77) as a second layer. An outside LP (own
/// portfolio, own matcher context) can take neither an open (95) nor a flip (observed 77), and a
/// close against it is refused too (77). Nothing moves the bound LP or the users' OI.
#[test]
fn levfix_c6_outside_lp_open_and_flip_refused_by_growth_gate() {
    let mut e = C6Env::new(10_000, 1, 500, 1_000, 1_000, BAND_MIN_LEG);
    e.init_lev_guard(1);
    e.set_risk_key_and_report([0, 0, 0, 0]);
    let alice = e.new_trader(15_000);
    let bob = e.new_trader(15_000);
    // an outside LP: an ordinary portfolio with its own matcher context (not the bound vault LP)
    let out_owner = Keypair::new();
    e.env.ensure_signer_account(out_owner.pubkey());
    let out_lp = e.env.create_portfolio(&out_owner);
    e.env.deposit(&out_owner, out_lp, (10_000 * U) as u128);
    let matcher = e.matcher;
    let (out_ctx, out_delegate, _) = e.env.init_matcher_context(&out_owner, matcher, out_lp);

    // control: an open against the bound vault LP lands
    e.trade_cpi(&alice, q_usd(100), true).expect("Alice +$100 vs the bound LP");
    let lp0 = e.pos_q(e.lp, 0);
    let oi0 = e.users_oi();
    assert_eq!(lp0, -q_usd(100));

    // an open against the outside LP: refused by the growth gate
    let r_open = e.trade_cpi_vs(&bob, out_lp, out_ctx, out_delegate, q_usd(100), true);
    eprintln!("outside-LP open: {r_open:?}");
    assert!(custom(&r_open, 95), "open vs outside LP -> GrowthNeedsLpCounterparty (95): {r_open:?}");
    // a flip against the outside LP (Alice long 10 tokens -> short 20): refused. Observed on this
    // build: 77 from the P3 hook (the growth gate's 95 is also a refusal of the same fill).
    let r_flip = e.trade_cpi_vs(&alice, out_lp, out_ctx, out_delegate, q_usd(-300), true);
    eprintln!("outside-LP flip: {r_flip:?}");
    assert!(
        custom(&r_flip, 77) || custom(&r_flip, 95),
        "flip vs outside LP refused (77 hook / 95 growth gate): {r_flip:?}"
    );
    // a full close against the outside LP (no guard accounts needed): the P3 hook refuses it
    // (the outside LP would take a position). A partial reduce would also hit the $100 min leg.
    let r_close = e.trade_cpi_vs(&alice, out_lp, out_ctx, out_delegate, q_usd(-100), false);
    eprintln!("outside-LP close: {r_close:?}");
    assert!(custom(&r_close, 77), "close vs outside LP -> VaultLpExclusiveCounterparty (77): {r_close:?}");

    // nothing moved
    assert_eq!(e.pos_q(e.lp, 0), lp0);
    assert_eq!(e.pos_q(out_lp, 0), 0);
    assert_eq!(e.pos_q(alice.portfolio, 0), q_usd(100));
    assert_eq!(e.pos_q(bob.portfolio, 0), 0);
    assert_eq!(e.users_oi(), oi0);
    // and the bound LP still takes Alice's close
    e.trade_cpi(&alice, -q_usd(100), false).expect("Alice close vs the bound LP");
    assert_eq!(e.pos_q(e.lp, 0), 0);
}
