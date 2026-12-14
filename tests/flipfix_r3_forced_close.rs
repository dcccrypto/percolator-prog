//! flipfix round 3, council finding (LOW, "ASSUMED reachable"): the band forced closes into the
//! bound vault LP -- tag 118 dust sweep, tag 119 eviction, tag 124 op 5 (lev-guard W1 cut) -- all
//! run `band_forced_reduce_against_vault_lp` then `vault_lp_post_fill`. On a NON-growth bound
//! asset the P3-H2 cap (80, `VaultLpExposureCapExceeded`) keys on raw |LP after| > |LP before|,
//! so a forced close of a victim on the LP's own side (which grows |LP|) would be refused 80 at
//! the cap.
//!
//! Code facts this file pins (SBF, real instructions only): none of the three forced closes can
//! run on a NON-growth bound vault-LP asset at all, so the H2 residual is never reached by them.
//! * 118: `band_leg_is_dust` is false on a band-off market (engine v16.rs `band_leg_is_dust`),
//!   so the handler refuses `EngineNonProgress` before the forced close.
//! * 119: the handler refuses `PriceBandConfigInvalid` (105) on a band-off market.
//! * 124: op 0 (INIT) refuses `LevGuardInvalid` (134) without a growth record, so no guard can
//!   exist; op 5 refuses 134 on the missing guard (and `lev_w1_market_state` would refuse 134
//!   on the missing growth record anyway).
//! A band market exists only through `InitMarketV22`, which always carries the growth block
//! (asset 0's growth record), and a vault LP binds only on a single-asset market (asset 0), so
//! "bound + band + non-growth" is not constructible.
//!
//! Each test builds the council's state on a non-growth bound asset (LP at the H2 cap, victim S
//! short on the LP's own side, so closing S grows |LP| past the cap), shows the H2 residual is
//! live there (S's own TradeCpi close is refused 80), shows the forced close is refused with
//! the eligibility code and moves nothing, relaxes the cap with tag 99 and shows the forced close
//! is STILL refused with the same code (so the refusal is not H2), then lets S's own close land.
//!
//! Harness: C4Env copied from tests/flipfix_c4_regressions.rs (no cross-file import).
//!
//! Run: `INDEP_WRAPPER_SO=<prog .so> INDEP_MATCHER_SO=<matcher .so> cargo test --features devnet
//!       --test flipfix_r3_forced_close -- --nocapture --test-threads=1`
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

    /// flipfix round 2: `growth == false` initialises the same market with the plain `InitMarket`
    /// (no growth record), i.e. a NON-growth bound vault-LP asset; everything else is identical.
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
        .expect(if growth { "InitMarketV19" } else { "InitMarket (non-growth)" });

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
impl C4Env {
    /// math-C-7 (#854): BatchTradeCpi refuses (99) a leg whose asset offers the P2 fee-request
    /// channel, which the bind turns on. The batch-route tests turn it off first with tag 93
    /// (upgrade authority), keeping every other stored limit, as tests/jobgate_open_gate.rs does.
    fn set_fee_request_channel_off(&mut self) {
        let stored =
            state::read_asset_risk_limits(&self.env.svm.get_account(&self.env.market).unwrap().data, 0).unwrap();
        let ua = self.upgrade.insecure_clone();
        self.send(
            ProgInstruction::SetAssetRiskLimits {
                asset_index: 0,
                exec_band_bps: stored.exec_band_bps,
                lp_exposure_k_bps: stored.lp_exposure_k_bps,
                lp_floor_atoms: stored.lp_floor_atoms,
                side_oi_cap_q: stored.side_oi_cap_q,
                matcher_ext_mode: stored.matcher_ext_mode,
                max_requested_fee_bps: 0,
            },
            vec![
                AccountMeta::new(ua.pubkey(), true),
                AccountMeta::new_readonly(self.program_data, false),
                AccountMeta::new(self.env.market, false),
            ],
            &[&ua],
        )
        .expect("tag 93: fee-request channel off");
    }

    /// growth-v19 record version of asset 0 (0 == NON-growth asset).
    fn growth_version(&self) -> u8 {
        let data = self.env.svm.get_account(&self.env.market).unwrap().data;
        state::asset_growth_version(&data, 0).unwrap()
    }
}

// ---------------------------------------------------------------------------------------------
// flipfix round 3: band forced closes (118 / 119 / 124 op 5) on a NON-growth bound vault-LP asset.
// ---------------------------------------------------------------------------------------------

use percolator_prog::lev_guard_v22 as lg;

/// Everything a forced close could move: every listed portfolio's position, capital and pnl,
/// and the market's vault / c_tot / insurance words.
fn snapshot(c: &C4Env, ports: &[Pubkey]) -> Vec<i128> {
    let mut out = Vec::new();
    for &p in ports {
        out.push(c.pos_q(p));
        let mut d = c.env.svm.get_account(&p).unwrap().data;
        let v = state::portfolio_view_mut_for_market_slots(&mut d, 1).unwrap();
        out.push(v.header.capital.get() as i128);
        out.push(v.header.pnl.get());
    }
    let mut data = c.env.svm.get_account(&c.env.market).unwrap().data;
    let (_, g) = state::market_view_mut(&mut data).unwrap();
    out.push(g.header.vault.get() as i128);
    out.push(g.header.c_tot.get() as i128);
    out.push(g.header.insurance.get() as i128);
    out
}

struct FcState {
    c: C4Env,
    alice: Keypair,
    ap: Pubkey,
    s: Keypair,
    sp: Pubkey,
    l: Keypair,
    lp_: Pubkey,
    cq: i128,
}

/// The council's state on a NON-growth bound asset: junior $2,000, tag-99 0.25x = $500 H2 cap.
/// Alice +C (LP -C, at the cap), S -C (LP 0), L +C (LP -C, at the cap). S is short on the LP's
/// own side: closing S (+C) moves the LP -C -> -2C, i.e. grows |LP| to 2x the cap.
fn setup_fc() -> FcState {
    let mut c = C4Env::new_kind(false, 0, 2_000, 1_000, 500, 1_000, 4, 2_500, 0);
    assert_eq!(c.growth_version(), 0, "NON-growth bound vault-LP asset");
    let band = state::market_band_bps(&c.env.svm.get_account(&c.env.market).unwrap().data).unwrap();
    assert_eq!(band, 0, "a non-growth market is band-off (band config is InitMarketV22-only)");
    let cq = q_at_10(500); // C = $500 at $10 = the H2 cap in Q
    let (alice, ap) = c.trader(5_000);
    let (s, sp) = c.trader(5_000);
    let (l, lp_) = c.trader(5_000);
    c.trade(&alice, ap, cq).expect("Alice +C (LP -C, at the cap)");
    c.trade(&s, sp, -cq).expect("S -C toward flat (LP 0)");
    c.trade(&l, lp_, cq).expect("L +C from flat (LP -C, at the cap)");
    assert_eq!(c.pos_q(c.lp), -cq);
    assert_eq!(c.pos_q(sp), -cq, "S is short on the LP's own side");
    // The H2 residual the council describes is LIVE in this state: S's own close grows |LP|
    // past the cap and is refused 80 (the existing r2 evidence, re-checked here).
    let before = snapshot(&c, &[c.lp, ap, sp, lp_]);
    expect_code(c.trade(&s, sp, cq), PE::VaultLpExposureCapExceeded, "control: S's TradeCpi close at the cap");
    assert_eq!(snapshot(&c, &[c.lp, ap, sp, lp_]), before, "refused close moved nothing");
    FcState { c, alice, ap, s, sp, l, lp_, cq }
}

/// Honest control shared by every test (called after tag 99 relaxed the cap to 2x, $4,000): S's own close
/// (LP -C -> -2C) now lands, so the state really was "forced close would grow |LP| past H2".
fn relax_and_close_s(st: &mut FcState) {
    let c = &mut st.c;
    c.trade(&st.s, st.sp, st.cq).expect("control: S's TradeCpi close lands with the cap relaxed");
    assert_eq!(c.pos_q(st.sp), 0);
    assert_eq!(c.pos_q(c.lp), -2 * st.cq);
    c.assert_vault_conservation();
}

impl C4Env {
    /// Tag 118 SweepBandDustLeg (permissionless): `[0] caller [1] market [2] victim [3] bound LP`.
    fn sweep_dust(&mut self, victim: Pubkey) -> Result<u64, String> {
        let (payer, m, lp) = (self.env.payer.pubkey(), self.env.market, self.lp);
        self.send(
            ProgInstruction::SweepBandDustLeg { asset_index: 0 },
            vec![
                AccountMeta::new(payer, false),
                AccountMeta::new(m, false),
                AccountMeta::new(victim, false),
                AccountMeta::new(lp, false),
            ],
            &[],
        )
    }

    /// Tag 119 EvictAndTradeCpi: `[0] victim`, then exactly the TradeCpi accounts.
    fn evict_and_trade(&mut self, victim: Pubkey, taker: &Keypair, tp: Pubkey, size_q: i128) -> Result<u64, String> {
        let (aid, _, aep) = self.env.portfolio_identity(tp);
        let (bid, bseq, bep) = self.env.portfolio_identity(self.lp);
        self.send(
            ProgInstruction::EvictAndTradeCpi {
                trade: Box::new(ProgInstruction::TradeCpi {
                    account_a_portfolio_id: aid,
                    account_a_position_epoch: aep,
                    account_b_portfolio_id: bid,
                    account_b_position_epoch: bep,
                    market_id: 1,
                    account_b_matcher_sequence: bseq,
                    asset_index: 0,
                    size_q,
                    fee_bps: 1_000,
                    limit_price: 0,
                    backing_fee_cap_bps: 10_000,
                }),
            },
            vec![
                AccountMeta::new(victim, false),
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

    /// Tag 124 op 0 INIT by the upgrade authority.
    fn lev_guard_init(&mut self) -> Result<u64, String> {
        let ua = self.upgrade.insecure_clone();
        let (pd, m, g) = (self.program_data, self.env.market, self.guard_pda);
        self.send(
            ProgInstruction::LevGuard { op: lg::OP_INIT, t0: 0, key: [0; 32], report: [0; 4] },
            vec![
                AccountMeta::new(ua.pubkey(), true),
                AccountMeta::new_readonly(pd, false),
                AccountMeta::new(m, false),
                AccountMeta::new(g, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
            ],
            &[&ua],
        )
    }

    /// Tag 124 op 5 LP_STOP (W1, permissionless): `[0] any [1] market [2] guard [3] bound LP
    /// [4] vault_lp_state [5] vault_lp_ext [6..] portfolios to cut`.
    fn lev_w1(&mut self, victims: &[Pubkey]) -> Result<u64, String> {
        let payer = self.env.payer.pubkey();
        let mut metas = vec![
            AccountMeta::new(payer, false),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new(self.guard_pda, false),
            AccountMeta::new(self.lp, false),
            AccountMeta::new(self.state_pda, false),
            AccountMeta::new(self.ext_pda, false),
        ];
        metas.extend(victims.iter().map(|&v| AccountMeta::new(v, false)));
        self.send(
            ProgInstruction::LevGuard { op: lg::OP_LP_STOP, t0: 0, key: [0; 32], report: [0; 4] },
            metas,
            &[],
        )
    }
}

/// Tag 118 on a NON-growth bound asset: the dust sweep never reaches the forced close (a
/// band-off market has no dust, `EngineNonProgress`), for the LP-side victim S (whose close would
/// grow |LP| past H2) and for the opposite-side victim L (toward flat) alike, with the cap
/// binding or relaxed. Nothing moves. H2 (80) is never the refusal.
#[test]
fn r3fc_tag118_nongrowth_unreachable_not_h2() {
    let mut st = setup_fc();
    let ports = [st.c.lp, st.ap, st.sp, st.lp_];
    let before = snapshot(&st.c, &ports);
    let r = st.c.sweep_dust(st.sp);
    eprintln!("118 S (LP side, cap binding): {r:?}");
    expect_code(r, PE::EngineNonProgress, "118 S at the cap");
    let r = st.c.sweep_dust(st.lp_);
    eprintln!("118 L (toward flat, cap binding): {r:?}");
    expect_code(r, PE::EngineNonProgress, "118 L at the cap");
    assert_eq!(snapshot(&st.c, &ports), before, "refused sweeps moved nothing");

    st.c.set_risk(0, 0, 20_000, 0).expect("99 relax cap to 2x");
    let before = snapshot(&st.c, &ports);
    expect_code(st.c.sweep_dust(st.sp), PE::EngineNonProgress, "118 S with the cap relaxed");
    expect_code(st.c.sweep_dust(st.lp_), PE::EngineNonProgress, "118 L with the cap relaxed");
    assert_eq!(snapshot(&st.c, &ports), before, "refused sweeps moved nothing (relaxed)");
    st.c.assert_vault_conservation();
    relax_and_close_s(&mut st);
}

/// Tag 119 on a NON-growth bound asset: eviction is refused `PriceBandConfigInvalid` (105) before
/// the forced close, whether the victim is on the LP's side (S) or not (L), with the cap binding
/// or relaxed. The taker's leg is not opened and nothing moves.
#[test]
fn r3fc_tag119_nongrowth_unreachable_not_h2() {
    let mut st = setup_fc();
    let (t, tp) = st.c.trader(5_000);
    let ports = [st.c.lp, st.ap, st.sp, st.lp_, tp];
    let before = snapshot(&st.c, &ports);
    // Taker T opens on S's side (short) at 2x S's notional.
    let r = st.c.evict_and_trade(st.sp, &t, tp, -2 * st.cq);
    eprintln!("119 victim S (LP side, cap binding): {r:?}");
    expect_code(r, PE::PriceBandConfigInvalid, "119 victim S at the cap");
    let r = st.c.evict_and_trade(st.lp_, &t, tp, 2 * st.cq);
    eprintln!("119 victim L (toward flat, cap binding): {r:?}");
    expect_code(r, PE::PriceBandConfigInvalid, "119 victim L at the cap");
    assert_eq!(snapshot(&st.c, &ports), before, "refused evictions moved nothing");

    st.c.set_risk(0, 0, 20_000, 0).expect("99 relax cap to 2x");
    let before = snapshot(&st.c, &ports);
    expect_code(st.c.evict_and_trade(st.sp, &t, tp, -2 * st.cq), PE::PriceBandConfigInvalid, "119 S relaxed");
    expect_code(st.c.evict_and_trade(st.lp_, &t, tp, 2 * st.cq), PE::PriceBandConfigInvalid, "119 L relaxed");
    assert_eq!(snapshot(&st.c, &ports), before, "refused evictions moved nothing (relaxed)");
    assert_eq!(st.c.pos_q(tp), 0, "taker never got a leg");
    st.c.assert_vault_conservation();
    relax_and_close_s(&mut st);
}

/// Tag 124 on a NON-growth bound asset: no lev guard can be created (op 0 needs the asset's
/// growth record: `LevGuardInvalid`, 134), so op 5 (W1) is refused 134 too, with any victims
/// listed, the cap binding or relaxed. The guard PDA stays empty and nothing moves.
#[test]
fn r3fc_tag124_w1_nongrowth_unreachable_not_h2() {
    let mut st = setup_fc();
    let ports = [st.c.lp, st.ap, st.sp, st.lp_];
    let before = snapshot(&st.c, &ports);
    let r = st.c.lev_guard_init();
    eprintln!("124 op 0 INIT (non-growth): {r:?}");
    expect_code(r, PE::LevGuardInvalid, "124 op 0 on a non-growth asset");
    let g = st.c.env.svm.get_account(&st.c.guard_pda);
    assert!(
        g.as_ref().map(|a| a.data.is_empty() && a.owner != st.c.env.program_id).unwrap_or(true),
        "no lev guard exists"
    );
    let (sp, lp_) = (st.sp, st.lp_);
    let r = st.c.lev_w1(&[sp, lp_]);
    eprintln!("124 op 5 W1 [S, L] (cap binding): {r:?}");
    expect_code(r, PE::LevGuardInvalid, "124 op 5 W1 at the cap");
    expect_code(st.c.lev_w1(&[]), PE::LevGuardInvalid, "124 op 5 W1 nothing listed");
    assert_eq!(snapshot(&st.c, &ports), before, "refused W1 moved nothing");

    st.c.set_risk(0, 0, 20_000, 0).expect("99 relax cap to 2x");
    let before = snapshot(&st.c, &ports);
    expect_code(st.c.lev_w1(&[sp, lp_]), PE::LevGuardInvalid, "124 op 5 W1 relaxed");
    assert_eq!(snapshot(&st.c, &ports), before, "refused W1 moved nothing (relaxed)");
    st.c.assert_vault_conservation();
    relax_and_close_s(&mut st);
}
