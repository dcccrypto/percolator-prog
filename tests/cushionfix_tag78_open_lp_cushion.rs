//! cushionfix (order C-5): tag 78 on a bound vault whose vault LP holds an open position.
//! `lp_vault_crank_fees_book` adds fresh backing (risk_epoch += 1) before `p2b_fee_waterfall`
//! values the vault LP, so a certificate taken before the instruction was always stale there:
//! the G6 cushion share was skipped (100% of the leg to C) and the vesting bit never moved.
//! Fix: the waterfall re-certifies the vault LP in place (as `bond_value_before_leg`, N-1).
//! Real SBF binary, real instructions, no state patching besides account shells and the
//! programdata shim that makes a test key the upgrade authority for tag 99.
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
    pubkey::Pubkey,
    signature::{Keypair, Signer},
};

const PRICE: u64 = 1_000_000;
const U: u64 = 1_000_000;
const UQ: i128 = POS_SCALE as i128;
const BOUND_COOLDOWN: u64 = percolator_prog::constants::MIN_BOUND_VAULT_REDEMPTION_COOLDOWN_SLOTS;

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

struct C5Env {
    env: V16CuEnv,
    matcher: Pubkey,
    registry: Pubkey,
    lp_mint: Pubkey,
    ledger0: Pubkey,
    ledger1: Pubkey,
    state_pda: Pubkey,
    ext_pda: Pubkey,
    lp: Pubkey,
    ctx: Pubkey,
    delegate: Pubkey,
    upgrade: Keypair,
    program_data: Pubkey,
}

impl C5Env {
    fn new() -> Self {
        std::env::set_var("INDEP_WRAPPER_SO", devnet_so());
        let params = V16CuMarketParams {
            max_portfolio_assets: 1,
            initial_price: PRICE,
            max_trading_fee_bps: 200,
            ..V16CuMarketParams::default()
        };
        let mut env = V16CuEnv::new_with_init_params(params);
        let matcher = Pubkey::new_from_array(
            percolator_prog::constants::CANONICAL_VAULT_LP_MATCHER_PROGRAM.to_bytes(),
        );
        env.svm
            .add_program(matcher, &std::fs::read(matcher_program_path()).expect("matcher so"));
        env.svm.warp_to_slot(10);
        env.configure_auth_mark_for_asset_as_admin(0, 10, PRICE);
        let pid = env.program_id;
        let market = env.market;
        let (registry, _) = state::derive_lp_vault_registry(&pid, &market);
        let (lp_mint, _) = state::derive_lp_vault_mint(&pid, &market);
        let ledger0 = state::derive_lp_backing_ledger(&pid, &market, 0).0;
        let ledger1 = state::derive_lp_backing_ledger(&pid, &market, 1).0;
        let state_pda = Pubkey::find_program_address(&[b"vault_lp", market.as_ref()], &pid).0;
        let ext_pda = state::derive_vault_lp_ext(&pid, &market).0;
        let upgrade = Keypair::new();
        env.svm.airdrop(&upgrade.pubkey(), 1_000_000_000).unwrap();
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
        Self {
            env,
            matcher,
            registry,
            lp_mint,
            ledger0,
            ledger1,
            state_pda,
            ext_pda,
            lp: Pubkey::default(),
            ctx: Pubkey::default(),
            delegate: Pubkey::default(),
            upgrade,
            program_data,
        }
    }

    fn send(&mut self, ix: ProgInstruction, metas: Vec<AccountMeta>, signers: &[&Keypair]) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        self.env.send(ix, metas, signers)
    }

    fn send_raw(&mut self, data: Vec<u8>, metas: Vec<AccountMeta>, signers: &[&Keypair]) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        let ix = Instruction {
            program_id: self.env.program_id,
            accounts: metas,
            data,
        };
        send_raw_tx(&mut self.env.svm, &self.env.payer.insecure_clone(), ix, signers)
    }

    fn setup_g6_vault(&mut self) {
        let admin = self.env.admin.insecure_clone();
        // Configure fee split: 32% creator, 36% LP, 12% insurance (sums to 8,000 = 10,000 - 2,000 protocol) + 100 bps base trade fee.
        self.send(
            ProgInstruction::UpdateFeeSplit {
                creator_share_bps: 3_200,
                lp_share_bps: 3_600,
                insurance_share_bps: 1_200,
                authority_epoch: 0,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
            ],
            &[&admin],
        )
        .expect("86 UpdateFeeSplit");
        self.send(
            ProgInstruction::UpdateTradeFeePolicy {
                trade_fee_base_bps: 100,
                policy_sequence: 1,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
            ],
            &[&admin],
        )
        .expect("55 UpdateTradeFeePolicy");

        // Create LP vault, Senior deposit 10,000 USDC, Bind vault LP, Junior deposit 2,000 USDC (20% < 40% target)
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

        let senior = Keypair::new();
        self.env.ensure_signer_account(senior.pubkey());
        let s_ata = self.env.token_account_for_mint(self.lp_mint, senior.pubkey(), 0);
        let s_src = self.env.token_account_for_mint(self.env.mint, senior.pubkey(), 10_000 * U);
        self.send(
            ProgInstruction::DepositToLpVault {
                amount: (10_000 * U) as u128,
                domain: 0,
            },
            vec![
                AccountMeta::new(senior.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(self.lp_mint, false),
                AccountMeta::new(s_ata, false),
                AccountMeta::new(s_src, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new(self.ledger0, false),
                AccountMeta::new_readonly(spl_token::ID, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new(self.ledger1, false),
            ],
            &[&senior],
        )
        .expect("75 Senior 10,000 USDC");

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

        // Junior deposits 2,000 USDC (20% of C = 10,000 USDC)
        let j_src = self.env.token_account_for_mint(self.env.mint, admin.pubkey(), 2_000 * U);
        self.send_raw(
            raw(96, &((2_000 * U) as u128).to_le_bytes()),
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.state_pda, false),
                AccountMeta::new(lp, false),
                AccountMeta::new(j_src, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&admin],
        )
        .expect("96 Junior 2,000 USDC");

        // Set G6 cushion dials: target = 40% of C (4,000 USDC > current 2,000 USDC!), share = 50% of LP fee leg!
        let ua = self.upgrade.insecure_clone();
        self.send(
            ProgInstruction::SetVaultLpRiskV19 {
                asset_index: 0,
                skew_slope_e9: 0,
                skew_max_e9: 0,
                lev_cap_q: 0,
                lev_max_imr_bps: 0,
                vault_lp_max_lev_bps: 50_000,
                approved_matcher_program: self.matcher.to_bytes(),
                alloc_alpha_bps: 5_000,
                alloc_buffer_bps: 3_000,
                cushion_target_bps: 4_000,
                cushion_share_bps: 5_000,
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
        .expect("99 SetVaultLpRiskV19 (G6 cushion 50% share, 40% target)");
    }

    fn trader(&mut self, capital: u64) -> (Keypair, Pubkey) {
        let k = Keypair::new();
        let p = self.env.create_portfolio(&k);
        let src = self.env.token_account_for_mint(self.env.mint, k.pubkey(), capital);
        let (pid, seq, _) = self.env.portfolio_identity(p);
        self.send(
            ProgInstruction::Deposit {
                portfolio_id: pid,
                expected_sequence: seq,
                amount: capital as u128,
            },
            vec![
                AccountMeta::new(k.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(p, false),
                AccountMeta::new(src, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&k],
        )
        .expect("trader deposit");
        (k, p)
    }

    fn trade_vs_lp(&mut self, taker: &Keypair, tp: Pubkey, size_q: i128) -> Result<u64, String> {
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
                fee_bps: 100,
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

    fn crank_lp(&mut self) {
        let s = self.env.svm.get_sysvar::<solana_sdk::clock::Clock>().slot;
        let payer = self.env.payer.pubkey();
        let _ = self.send(
            ProgInstruction::PermissionlessCrank {
                now_slot: s,
                observations: vec![CrankObservationHint {
                    asset_index: 0,
                    oracle_accounts: 0,
                }],
            },
            vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.lp, false),
            ],
            &[],
        );
    }

    fn crank_fees_ext(&mut self, lp_writable: bool) -> Result<u64, String> {
        let payer = self.env.payer.pubkey();
        let lp_meta = if lp_writable {
            AccountMeta::new(self.lp, false)
        } else {
            AccountMeta::new_readonly(self.lp, false)
        };
        self.send(
            ProgInstruction::LpVaultCrankFees { domain: 0 },
            vec![
                AccountMeta::new(payer, true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.registry, false),
                AccountMeta::new(self.ledger0, false),
                AccountMeta::new(self.ledger1, false),
                AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                AccountMeta::new(self.state_pda, false),
                AccountMeta::new(self.ext_pda, false),
                lp_meta,
            ],
            &[],
        )
    }

    fn withdraw_creator_fee(&mut self, amount: u128) -> Result<u64, String> {
        let admin = self.env.admin.insecure_clone();
        let epoch = state::read_asset_control_sequences(
            &self.env.svm.get_account(&self.env.market).unwrap().data,
            0,
        )
        .unwrap()
        .authority_epoch;
        let dst = self.env.token_account_for_mint(self.env.mint, admin.pubkey(), 0);
        self.send(
            ProgInstruction::WithdrawCreatorFee {
                amount,
                asset_index: 0,
                authority_epoch: epoch,
            },
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(dst, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(self.env.vault_authority, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&admin],
        )
    }

    fn vlp_state(&self) -> state::VaultLpStateV18 {
        state::read_vault_lp_state(&self.env.svm.get_account(&self.state_pda).unwrap().data).unwrap()
    }

    fn ext_state(&self) -> state::VaultLpExtV19 {
        state::read_vault_lp_ext(&self.env.svm.get_account(&self.ext_pda).unwrap().data).unwrap()
    }

    fn asset_vlp_flags(&self) -> u8 {
        let data = &self.env.svm.get_account(&self.env.market).unwrap().data;
        state::read_asset_vault_lp(data, 0).unwrap().p2b_flags
    }

    fn junior_deposit(&mut self, amount: u64) -> Result<u64, String> {
        let admin = self.env.admin.insecure_clone();
        let src = self.env.token_account_for_mint(self.env.mint, admin.pubkey(), amount);
        let lp = self.lp;
        self.send_raw(
            raw(96, &(amount as u128).to_le_bytes()),
            vec![
                AccountMeta::new(admin.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.state_pda, false),
                AccountMeta::new(lp, false),
                AccountMeta::new(src, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[&admin],
        )
    }

    fn fee_distribution_total(&self) -> u128 {
        state::read_lp_vault_registry(&self.env.svm.get_account(&self.registry).unwrap().data)
            .unwrap()
            .fee_distribution_total_atoms
    }

    fn pots_principal(&self) -> u128 {
        [self.ledger0, self.ledger1]
            .iter()
            .filter_map(|k| self.env.svm.get_account(k))
            .filter(|a| !a.data.is_empty())
            .map(|a| state::read_backing_domain_ledger(&a.data).unwrap().total_principal_atoms)
            .sum()
    }

    fn lp_fee_leg(&self) -> u128 {
        let (cfg, _) = self.env.market_state();
        cfg.lp_fee_accrued_atoms - cfg.lp_fee_withdrawn_atoms
    }

    fn lp_cert_current(&self) -> bool {
        let g = self.env.market_state().1;
        self.env.portfolio_state(self.lp).health_cert.cert_risk_epoch == g.risk_epoch
    }

    /// Open a 2,000-unit long against the vault LP and crank the LP so its certificate is current.
    fn open_and_certify(&mut self) -> (Keypair, Pubkey) {
        let (trader, tp) = self.trader(5_000 * U);
        self.trade_vs_lp(&trader, tp, 2_000 * UQ).expect("open 2,000 long vs the vault LP");
        self.crank_lp();
        assert!(self.lp_cert_current(), "LP certificate current before tag 78");
        assert!(
            self.env.portfolio_state(self.lp).legs.iter().any(|l| l.active),
            "vault LP holds an open position"
        );
        (trader, tp)
    }
}

const VESTING: u8 = state::ASSET_VAULT_LP_P2B_CREATOR_FEE_VESTING;

/// One tag-78 harvest with the accounting it moved.
struct Harvest {
    leg: u128,
    senior: u128,
    cushion: u128,
    distributed: u128,
    pots: u128,
    vault_tokens_before: u64,
    vault_tokens_after: u64,
    logs: Vec<String>,
}

fn harvest(e: &mut C5Env, lp_writable: bool) -> Result<Harvest, String> {
    let leg = e.lp_fee_leg();
    assert!(leg > 0, "LP fee leg must be nonzero");
    let c0 = e.vlp_state().senior_claim_atoms;
    let k0 = e.ext_state().cushion_accrued_atoms;
    let d0 = e.fee_distribution_total();
    let p0 = e.pots_principal();
    let t0 = e.env.token_amount(e.env.vault);
    e.crank_fees_ext(lp_writable)?;
    let logs = last_logs();
    Ok(Harvest {
        leg,
        senior: e.vlp_state().senior_claim_atoms - c0,
        cushion: e.ext_state().cushion_accrued_atoms - k0,
        distributed: e.fee_distribution_total() - d0,
        pots: e.pots_principal() - p0,
        vault_tokens_before: t0,
        vault_tokens_after: e.env.token_amount(e.env.vault),
        logs,
    })
}

/// Value conservation across the waterfall: the leg is harvested once, split senior + cushion
/// with nothing created or lost, lands in the pots, and no SPL moves.
fn assert_conserved(h: &Harvest, what: &str) {
    assert_eq!(h.distributed, h.leg, "{what}: registry booked exactly the harvested leg");
    assert_eq!(h.senior + h.cushion, h.leg, "{what}: senior + cushion == leg");
    assert_eq!(h.pots, h.leg, "{what}: the leg lands in the vault pots as principal");
    assert_eq!(h.vault_tokens_before, h.vault_tokens_after, "{what}: no SPL moves");
}

fn waterfall_ran(h: &Harvest) -> bool {
    h.logs.iter().any(|l| l.contains("p2b_fee_waterfall available="))
        && !h.logs.iter().any(|l| l.contains("p2b_cushion skipped"))
}

/// REGRESSION (RED on 7e9c1b65): open LP, junior 20% < 40% target. The cushion takes 50% of
/// the leg, the seniors 50%, vesting is armed and tag 90 refuses with 102. The vault LP's
/// certificate is current after tag 78 (re-certified in place).
#[test]
fn cushionfix_c5_open_lp_tag78_routes_cushion_and_arms_vesting() {
    let mut e = C5Env::new();
    e.setup_g6_vault();
    let _t = e.open_and_certify();
    let h = harvest(&mut e, true).expect("78 with an open vault LP");
    println!(
        "[open LP] leg={} senior={} cushion={} flags={:#x}",
        h.leg, h.senior, h.cushion, e.asset_vlp_flags()
    );
    assert!(waterfall_ran(&h), "the G6 waterfall ran (no stale skip): {:?}", h.logs);
    assert_eq!(h.cushion, h.leg / 2, "cushion share 50% of the leg");
    assert_eq!(h.senior, h.leg - h.leg / 2, "seniors get the rest");
    assert_conserved(&h, "open LP");
    assert!(e.lp_cert_current(), "vault LP re-certified by tag 78");
    assert_ne!(e.asset_vlp_flags() & VESTING, 0, "vesting armed below target");
    let r = e.withdraw_creator_fee(1).unwrap_err();
    assert!(r.contains("Custom(102)"), "tag 90 refused while vesting: {r}");
}

/// CONTROL (unchanged by the fix): the same vault with a flat LP routes 50% / 50%, arms vesting.
#[test]
fn cushionfix_c5_flat_lp_control_unchanged() {
    let mut e = C5Env::new();
    e.setup_g6_vault();
    let (trader, tp) = e.trader(5_000 * U);
    e.trade_vs_lp(&trader, tp, 2_000 * UQ).expect("open");
    e.trade_vs_lp(&trader, tp, -2_000 * UQ).expect("close: vault LP flat");
    assert!(!e.env.portfolio_state(e.lp).legs.iter().any(|l| l.active), "vault LP flat");
    let h = harvest(&mut e, true).expect("78 with a flat vault LP");
    println!("[flat LP] leg={} senior={} cushion={}", h.leg, h.senior, h.cushion);
    assert!(waterfall_ran(&h), "waterfall ran: {:?}", h.logs);
    assert_eq!(h.cushion, h.leg / 2);
    assert_eq!(h.senior, h.leg - h.leg / 2);
    assert_conserved(&h, "flat LP");
    assert_ne!(e.asset_vlp_flags() & VESTING, 0);
    let r = e.withdraw_creator_fee(1).unwrap_err();
    assert!(r.contains("Custom(102)"), "{r}");
    // read-only [8] is still accepted when no re-certification is needed (flat LP)
    e.trade_vs_lp(&trader, tp, 1_000 * UQ).expect("open again");
    e.trade_vs_lp(&trader, tp, -1_000 * UQ).expect("close again");
    let h2 = harvest(&mut e, false).expect("78 with a flat, read-only vault LP");
    assert!(waterfall_ran(&h2));
    assert_conserved(&h2, "flat LP, read-only [8]");
}

/// Fail closed, never misroute: an open LP passed READ-ONLY cannot be re-certified, so tag 78
/// refuses (85) and nothing moves (RED on 7e9c1b65: it harvested with 100% to the seniors).
/// The same call with [8] writable then succeeds with the 50% cushion.
#[test]
fn cushionfix_c5_open_lp_readonly_fails_closed() {
    let mut e = C5Env::new();
    e.setup_g6_vault();
    let _t = e.open_and_certify();
    let c0 = e.vlp_state().senior_claim_atoms;
    let k0 = e.ext_state().cushion_accrued_atoms;
    let leg0 = e.lp_fee_leg();
    let r = e.crank_fees_ext(false);
    println!("[open LP, read-only [8]] {r:?}");
    let err = r.expect_err("open LP read-only must fail closed");
    assert!(err.contains("Custom(85)"), "VaultLpValuationStale: {err}");
    assert_eq!(e.vlp_state().senior_claim_atoms, c0, "C unchanged");
    assert_eq!(e.ext_state().cushion_accrued_atoms, k0, "cushion unchanged");
    assert_eq!(e.lp_fee_leg(), leg0, "leg not harvested");
    let h = harvest(&mut e, true).expect("78 writable");
    assert_eq!(h.cushion, h.leg / 2);
    assert_conserved(&h, "open LP retry writable");
}

/// Vesting bit follows the cushion in both directions while the LP stays open: armed below
/// target; once the junior is topped up past target the next open-LP harvest clears it (all
/// of the leg to the seniors, cushion 0) and tag 90 pays.
#[test]
fn cushionfix_c5_open_lp_vesting_flag_follows_target() {
    let mut e = C5Env::new();
    e.setup_g6_vault();
    let (trader, tp) = e.open_and_certify();
    let h1 = harvest(&mut e, true).expect("78 below target");
    assert!(waterfall_ran(&h1));
    assert_eq!(h1.cushion, h1.leg / 2);
    assert_ne!(e.asset_vlp_flags() & VESTING, 0, "armed below target");
    // junior 2,000 -> 6,000 USDC: above the 40% x C (~4,000 USDC) target
    e.junior_deposit(4_000 * U).expect("96 junior top-up");
    // more fees with the LP still open (add to the long)
    e.trade_vs_lp(&trader, tp, 500 * UQ).expect("add 500 long");
    assert!(e.env.portfolio_state(e.lp).legs.iter().any(|l| l.active));
    let h2 = harvest(&mut e, true).expect("78 above target");
    println!("[above target] leg={} senior={} cushion={} flags={:#x}", h2.leg, h2.senior, h2.cushion, e.asset_vlp_flags());
    assert!(waterfall_ran(&h2), "{:?}", h2.logs);
    assert_eq!(h2.cushion, 0, "cushion at target takes nothing");
    assert_eq!(h2.senior, h2.leg);
    assert_conserved(&h2, "above target");
    assert_eq!(e.asset_vlp_flags() & VESTING, 0, "vesting cleared at target");
    e.withdraw_creator_fee(1).expect("tag 90 pays once vested");
}
