//! Regression for gaudit-1213 math-C-7: on an asset whose P2 fee-request channel is on
//! (`matcher_ext_mode == V1` AND `max_requested_fee_bps != 0`, which tag 94 InitVaultLp pins on a
//! bound growth Vault LP), BatchTradeCpi (tag 67) offers no fee channel, so it must refuse
//! (`GrowthUtilisationFeeRequiresTradeCpi`, code 99) instead of filling without the matcher's
//! requested fee. TradeCpi keeps charging that fee to the taker and crediting the LP.
//! Adapted from the reviewer's `gaudit-1213/repro/math-C-7/.../math_c7_batch_cpi_fee_channel_bypass.rs`.
//!
//! Fixtures: real instructions (InitMarketV22, CreateLpVault, tag 94, DepositJuniorTranche,
//! LevGuard OP_INIT, tag 93, TradeCpi, BatchTradeCpi); `set_account` only for account scaffolding
//! (mint, vault ATA, empty market/LP/ctx accounts) and the mocked ProgramData.
//!
//! Binaries: wrapper INDEP_WRAPPER_SO (default <manifest>/target/deploy/percolator_prog.so),
//! matcher INDEP_MATCHER_SO (default ../percolator-match/target/deploy/percolator_match.so),
//! both read by tests/indep_harness.
#![cfg(not(kani))]
#![allow(dead_code, unused_imports, unused_variables, unused_mut, clippy::all)]

mod indep_harness;

use indep_harness::*;
use percolator::POS_SCALE;
use percolator_prog::{
    error::PercolatorError,
    ix::{BatchTradeCpiLeg, InitMarketPhase4, Instruction as ProgInstruction},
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

const PRICE: u64 = 10_000_000; // $10.00
const U: u64 = 1_000_000;
const UQ: i128 = POS_SCALE as i128;
const fn q_usd(usd: i128) -> i128 {
    usd * (UQ / 10)
}
const BOUND_COOLDOWN: u64 = percolator_prog::constants::MIN_BOUND_VAULT_REDEMPTION_COOLDOWN_SLOTS;
const BAND_MIN_LEG: u64 = 100 * U;

fn devnet_so() -> std::path::PathBuf {
    std::env::var_os("INDEP_WRAPPER_SO")
        .map(Into::into)
        .unwrap_or_else(|| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("target/deploy/percolator_prog.so")
        })
}

fn code99() -> String {
    format!(
        "Custom({})",
        PercolatorError::GrowthUtilisationFeeRequiresTradeCpi as u32
    )
}

fn raw(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend_from_slice(body);
    v
}

struct FeeEnv {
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
}

struct TraderAcc {
    owner: Keypair,
    portfolio: Pubkey,
}

/// Everything a refused fill must leave untouched.
#[derive(PartialEq, Debug)]
struct Snap {
    taker_capital: u128,
    lp_capital: u128,
    taker_pos: i128,
    lp_pos: i128,
    insurance: u128,
    market: Vec<u8>,
    taker_bytes: Vec<u8>,
    lp_bytes: Vec<u8>,
}

impl FeeEnv {
    fn new(junior_usd: u64, trade_fee_base_bps: u64) -> Self {
        std::env::set_var("INDEP_WRAPPER_SO", devnet_so());
        let mut env = V16CuEnv::new_with_init_params(V16CuMarketParams {
            max_portfolio_assets: 1,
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
        let market_len = state::market_account_len_for_capacity(1).unwrap();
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
            max_portfolio_assets: 1,
            h_min: 0,
            h_max: 10,
            initial_price: PRICE,
            min_nonzero_mm_req: 10,
            min_nonzero_im_req: 20,
            maintenance_margin_bps: 500,
            initial_margin_bps: 1_000,
            max_trading_fee_bps: 10_000,
            trade_fee_base_bps,
            liquidation_fee_bps: 100,
            liquidation_fee_cap: 1_000_000_000_000_000,
            min_liquidation_abs: 0,
            max_price_move_bps_per_slot: 50,
            max_accrual_dt_slots: 1,
            max_abs_funding_e9_per_slot: 1,
            min_funding_lifetime_slots: 1,
            max_account_b_settlement_chunks: 1,
            max_bankrupt_close_chunks: 1,
            max_bankrupt_close_lifetime_slots: 1_000_000,
            maintenance_fee_per_slot: 0,
        };
        let init_v22 = ProgInstruction::InitMarketV22 {
            market: Box::new(base),
            growth_r_gap_bps: 400,
            growth_l_launch_x100: 1_000,
            lot_exp: 0,
            phase4: InitMarketPhase4 {
                rent_max_e9_per_slot: 0,
                rent_kink_bps: 0,
                band_bps: 100,
                band_max_epoch_slots: 600,
                band_max_pin_slots: 9_000,
                band_min_leg_notional: BAND_MIN_LEG,
            },
        };
        env.send(
            init_v22,
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(market, true),
                AccountMeta::new_readonly(env.mint, false),
            ],
            &[&admin, &market_kp],
        )
        .expect("InitMarketV22");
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

        // Tag 94 InitVaultLp: pins kind-2 matcher, matcher_ext_mode=1, max_requested_fee_bps=100.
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

    /// Tag 93 SetAssetRiskLimits (upgrade authority): keep every stored P1 limit, set only the
    /// P2 channel fields.
    fn set_channel(&mut self, matcher_ext_mode: u8, max_requested_fee_bps: u16) {
        let stored =
            state::read_asset_risk_limits(&self.env.svm.get_account(&self.env.market).unwrap().data, 0)
                .unwrap();
        let ua = self.upgrade.insecure_clone();
        let (pd, market) = (self.program_data, self.env.market);
        self.send(
            ProgInstruction::SetAssetRiskLimits {
                asset_index: 0,
                exec_band_bps: stored.exec_band_bps,
                lp_exposure_k_bps: stored.lp_exposure_k_bps,
                lp_floor_atoms: stored.lp_floor_atoms,
                side_oi_cap_q: stored.side_oi_cap_q,
                matcher_ext_mode,
                max_requested_fee_bps,
            },
            vec![
                AccountMeta::new(ua.pubkey(), true),
                AccountMeta::new_readonly(pd, false),
                AccountMeta::new(market, false),
            ],
            &[&ua],
        )
        .expect("tag 93 SetAssetRiskLimits");
        let now =
            state::read_asset_risk_limits(&self.env.svm.get_account(&self.env.market).unwrap().data, 0)
                .unwrap();
        assert_eq!(now.matcher_ext_mode, matcher_ext_mode);
        assert_eq!(now.max_requested_fee_bps, max_requested_fee_bps);
        assert_eq!(now.exec_band_bps, stored.exec_band_bps);
        assert_eq!(now.lp_floor_atoms, stored.lp_floor_atoms);
    }

    fn channel(&self) -> (u8, u16) {
        let l =
            state::read_asset_risk_limits(&self.env.svm.get_account(&self.env.market).unwrap().data, 0)
                .unwrap();
        (l.matcher_ext_mode, l.max_requested_fee_bps)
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

    fn batch_trade_cpi_1leg(&mut self, t: &TraderAcc, size_q: i128) -> Result<u64, String> {
        let (aid, _, aep) = self.env.portfolio_identity(t.portfolio);
        let (bid, _, bep) = self.env.portfolio_identity(self.lp);
        let b_mseq = state::read_portfolio_matcher_sequence(
            &self.env.svm.get_account(&self.lp).unwrap().data,
        )
        .unwrap();
        let owner = t.owner.insecure_clone();
        self.send(
            ProgInstruction::BatchTradeCpi {
                account_a_portfolio_id: aid,
                account_a_position_epoch: aep,
                account_b_portfolio_id: bid,
                account_b_position_epoch: bep,
                max_slippage_atoms: u128::MAX,
                max_fee_atoms: u128::MAX,
                account_b_matcher_sequence: b_mseq,
                legs: vec![BatchTradeCpiLeg {
                    asset_index: 0,
                    market_id: 1,
                    size_q,
                    fee_bps: 700,
                    limit_price: 0,
                }],
            },
            vec![
                AccountMeta::new(t.owner.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(t.portfolio, false),
                AccountMeta::new(self.lp, false),
                AccountMeta::new_readonly(self.matcher, false),
                AccountMeta::new(self.ctx, false),
                AccountMeta::new_readonly(self.delegate, false),
            ],
            &[&owner],
        )
    }

    fn capital_of(&self, pf: Pubkey) -> u128 {
        state::read_portfolio(&self.env.svm.get_account(&pf).unwrap().data)
            .unwrap()
            .capital
    }

    fn pos_of(&self, pf: Pubkey) -> i128 {
        let p = self.env.portfolio_state(pf);
        p.legs
            .iter()
            .find(|l| l.active && l.asset_index == 0)
            .map(|l| l.basis_pos_q)
            .unwrap_or(0)
    }

    fn snap(&self, t: &TraderAcc) -> Snap {
        let (_, g) = self.env.market_state();
        Snap {
            taker_capital: self.capital_of(t.portfolio),
            lp_capital: self.capital_of(self.lp),
            taker_pos: self.pos_of(t.portfolio),
            lp_pos: self.pos_of(self.lp),
            insurance: g.insurance,
            market: self.env.svm.get_account(&self.env.market).unwrap().data,
            taker_bytes: self.env.svm.get_account(&t.portfolio).unwrap().data,
            lp_bytes: self.env.svm.get_account(&self.lp).unwrap().data,
        }
    }

    /// 1-leg BatchTradeCpi must be refused with code 99 and change nothing.
    fn assert_batch_refused(&mut self, t: &TraderAcc, size_q: i128, what: &str) {
        let before = self.snap(t);
        let r = self.batch_trade_cpi_1leg(t, size_q);
        let e = r.expect_err(&format!(
            "{what}: 1-leg BatchTradeCpi on a fee-channel asset must be REFUSED"
        ));
        assert!(
            e.contains(&code99()),
            "{what}: expected {} (GrowthUtilisationFeeRequiresTradeCpi), got {e}",
            code99()
        );
        let after = self.snap(t);
        assert_eq!(after.taker_capital, before.taker_capital, "{what}: taker capital moved");
        assert_eq!(after.lp_capital, before.lp_capital, "{what}: LP capital moved");
        assert_eq!(after.taker_pos, before.taker_pos, "{what}: taker position moved");
        assert_eq!(after.lp_pos, before.lp_pos, "{what}: LP position moved");
        assert_eq!(after.insurance, before.insurance, "{what}: insurance moved");
        assert!(after.market == before.market, "{what}: market bytes changed");
        assert!(after.taker_bytes == before.taker_bytes, "{what}: taker bytes changed");
        assert!(after.lp_bytes == before.lp_bytes, "{what}: LP bytes changed");
    }
}

/// Reviewer's c7a, flipped. Bound growth Vault LP (channel V1 / 100 bps, no LevGuard, base fee
/// 0). Control: a TradeCpi $4,000 round trip charges the matcher's requested fee (reviewer's
/// figure 21,200,000 atoms) and credits all of it to the LP. Fix: the identical fill through
/// 1-leg BatchTradeCpi is refused (open and close) with nothing changed, and the same fills
/// through TradeCpi in the same fixture pay the fee to the LP.
#[test]
fn mintfix_c7a_batch_refused_on_fee_channel_lp_tradecpi_pays() {
    let mut e = FeeEnv::new(10_000, 0);
    assert_eq!(e.channel(), (state::MATCHER_EXT_MODE_V1, 100), "fixture: tag 94 pins the channel");
    let t_single = e.new_trader(5_000);
    let t_batch = e.new_trader(5_000);

    // Control: TradeCpi open + close $4,000.
    let lp0 = e.capital_of(e.lp);
    let ts0 = e.capital_of(t_single.portfolio);
    e.trade_cpi(&t_single, q_usd(4_000), false).expect("TradeCpi open $4,000");
    e.trade_cpi(&t_single, q_usd(-4_000), false).expect("TradeCpi close $4,000");
    let ts_paid = ts0 - e.capital_of(t_single.portfolio);
    let lp_earned = e.capital_of(e.lp) - lp0;
    eprintln!("mintfix C-7A TradeCpi round trip: taker paid={ts_paid} LP earned={lp_earned}");
    assert_eq!(ts_paid, 21_200_000, "TradeCpi round trip pays the matcher fee (reviewer figure)");
    assert_eq!(lp_earned, ts_paid, "all of it credited to the Vault LP");

    // Batch open: refused, nothing moves.
    e.assert_batch_refused(&t_batch, q_usd(4_000), "batch open $4,000");

    // Same open via TradeCpi: pays, LP credited.
    let lp1 = e.capital_of(e.lp);
    let tb1 = e.capital_of(t_batch.portfolio);
    e.trade_cpi(&t_batch, q_usd(4_000), false).expect("same open via TradeCpi");
    let open_fee = tb1 - e.capital_of(t_batch.portfolio);
    let open_lp = e.capital_of(e.lp) - lp1;
    assert!(open_fee > 0, "TradeCpi open pays the matcher fee");
    assert_eq!(open_lp, open_fee, "TradeCpi open fee credited to the LP");
    assert_eq!(e.pos_of(t_batch.portfolio), q_usd(4_000));

    // Batch close: refused, nothing moves.
    e.assert_batch_refused(&t_batch, q_usd(-4_000), "batch close $4,000");

    // Same close via TradeCpi: pays, LP credited.
    let lp2 = e.capital_of(e.lp);
    let tb2 = e.capital_of(t_batch.portfolio);
    e.trade_cpi(&t_batch, q_usd(-4_000), false).expect("same close via TradeCpi");
    let close_fee = tb2 - e.capital_of(t_batch.portfolio);
    let close_lp = e.capital_of(e.lp) - lp2;
    assert!(close_fee > 0, "TradeCpi close pays the matcher fee");
    assert_eq!(close_lp, close_fee, "TradeCpi close fee credited to the LP");
    assert_eq!(e.pos_of(t_batch.portfolio), 0);
    eprintln!(
        "mintfix C-7A t_batch via TradeCpi: open fee={open_fee} close fee={close_fee} (total {})",
        open_fee + close_fee
    );
}

/// Reviewer's c7b, flipped. LevGuard market, base fee 30 bps. Control: TradeCpi $4,000 close pays
/// 22,400,000 atoms (12,000,000 base + 10,400,000 matcher fee to the LP). Fix: the 1-leg
/// BatchTradeCpi close (which LevGuard allows, it is not risk-increasing) is refused with nothing
/// changed, and the same close via TradeCpi pays the base fee plus a matcher fee to the LP.
#[test]
fn mintfix_c7b_batch_close_refused_under_lev_guard_tradecpi_close_pays() {
    let mut e = FeeEnv::new(10_000, 30);
    e.init_lev_guard(1);
    assert_eq!(e.channel(), (state::MATCHER_EXT_MODE_V1, 100));
    const BASE_FEE: u128 = 12_000_000; // 30 bps of $4,000

    let t_single = e.new_trader(5_000);
    let t_batch = e.new_trader(5_000);

    e.trade_cpi(&t_single, q_usd(4_000), true).expect("t_single open $4,000");
    let ts_after_open = e.capital_of(t_single.portfolio);
    let lp_before = e.capital_of(e.lp);
    e.trade_cpi(&t_single, q_usd(-4_000), true).expect("t_single TradeCpi close $4,000");
    let ts_close_fee = ts_after_open - e.capital_of(t_single.portfolio);
    let lp_close = e.capital_of(e.lp) - lp_before;
    eprintln!("mintfix C-7B TradeCpi close: fee={ts_close_fee} LP direct={lp_close}");
    assert_eq!(ts_close_fee, 22_400_000, "reviewer figure: base + matcher fee");
    assert_eq!(lp_close, 10_400_000, "reviewer figure: matcher fee credited to the LP");

    e.trade_cpi(&t_batch, q_usd(4_000), true).expect("t_batch open $4,000");
    assert_eq!(e.pos_of(t_batch.portfolio), q_usd(4_000));

    e.assert_batch_refused(&t_batch, q_usd(-4_000), "LevGuard batch close $4,000");

    let tb_after_open = e.capital_of(t_batch.portfolio);
    let lp_before_b = e.capital_of(e.lp);
    e.trade_cpi(&t_batch, q_usd(-4_000), true).expect("same close via TradeCpi");
    let tb_close_fee = tb_after_open - e.capital_of(t_batch.portfolio);
    let lp_close_b = e.capital_of(e.lp) - lp_before_b;
    eprintln!("mintfix C-7B t_batch TradeCpi close: fee={tb_close_fee} LP direct={lp_close_b}");
    assert!(tb_close_fee > BASE_FEE, "TradeCpi close pays more than the base fee");
    assert!(lp_close_b > 0, "LP credited the matcher fee");
    assert_eq!(tb_close_fee - BASE_FEE, lp_close_b, "fee above base goes to the LP");
    assert_eq!(e.pos_of(t_batch.portfolio), 0);
}

/// Fill a $4,000 round trip with 1-leg BatchTradeCpi on one trader and with TradeCpi on another;
/// both must succeed and charge the same (no fee channel on either route).
fn channel_off_round_trip(e: &mut FeeEnv) {
    let t_batch = e.new_trader(5_000);
    let t_single = e.new_trader(5_000);

    let lp0 = e.capital_of(e.lp);
    let tb0 = e.capital_of(t_batch.portfolio);
    e.batch_trade_cpi_1leg(&t_batch, q_usd(4_000))
        .expect("channel off: 1-leg BatchTradeCpi open still fills");
    assert_eq!(e.pos_of(t_batch.portfolio), q_usd(4_000));
    e.batch_trade_cpi_1leg(&t_batch, q_usd(-4_000))
        .expect("channel off: 1-leg BatchTradeCpi close still fills");
    assert_eq!(e.pos_of(t_batch.portfolio), 0);
    let tb_paid = tb0 - e.capital_of(t_batch.portfolio);
    let lp_b = e.capital_of(e.lp) as i128 - lp0 as i128;

    let lp1 = e.capital_of(e.lp);
    let ts0 = e.capital_of(t_single.portfolio);
    e.trade_cpi(&t_single, q_usd(4_000), false).expect("channel off: TradeCpi open");
    e.trade_cpi(&t_single, q_usd(-4_000), false).expect("channel off: TradeCpi close");
    let ts_paid = ts0 - e.capital_of(t_single.portfolio);
    let lp_s = e.capital_of(e.lp) as i128 - lp1 as i128;
    eprintln!(
        "mintfix C-7 channel-off: batch paid={tb_paid} (LP {lp_b}) | TradeCpi paid={ts_paid} (LP {lp_s})"
    );
    assert_eq!(tb_paid, ts_paid, "channel off: both routes charge the same");
    assert_eq!(lp_b, lp_s, "channel off: LP credited the same on both routes");
}

/// Not over-broad: same bound Vault LP fixture, tag 93 sets max_requested_fee_bps = 0 (ext mode
/// stays V1). The batch route still fills.
#[test]
fn mintfix_c7_control_fee_max_zero_batch_still_fills() {
    let mut e = FeeEnv::new(10_000, 0);
    e.set_channel(state::MATCHER_EXT_MODE_V1, 0);
    channel_off_round_trip(&mut e);
}

/// Not over-broad: tag 93 sets matcher_ext_mode = 0 (fee max stays 100). The batch route still
/// fills.
#[test]
fn mintfix_c7_control_ext_mode_off_batch_still_fills() {
    let mut e = FeeEnv::new(10_000, 0);
    e.set_channel(0, 100);
    channel_off_round_trip(&mut e);
}
