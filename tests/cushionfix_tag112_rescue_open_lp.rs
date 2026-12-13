//! cushionfix (order C-4 A + B): tag 112 RescueDeposit on an impaired bound vault.
//! A: Phase 3 (`rescue_pot_deposit`) adds fresh backing (risk_epoch += 1), then Phase 3b re-read
//!    the vault LP through `vault_lp_equity_lag_bounds_ro`, which refuses a certificate one epoch
//!    old: every bound rescue with an open vault LP failed 85 after the SPL transfer.
//!    Fix: Phase 3b reuses Phase 1's vault-LP reading (the deposit touches only the pots).
//! B: Phase 6 raised C by dC without refreshing the stored Q2 senior floor T = C - nav.
//!    Fix: refresh it at the end of Phase 6.
//! Real SBF binary, real instructions, no state patching besides account shells, admin mark pushes
//! and the programdata shim that makes a test key the upgrade authority for tag 99.
#![cfg(not(kani))]
#![allow(dead_code, unused_imports, unused_variables, unused_mut, clippy::all)]

mod indep_harness;

use indep_harness::*;
use percolator::POS_SCALE;
use percolator_prog::{
    beta_gate_v22 as bg,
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
const U: u64 = 1_000_000; // 1 USDC (6 decimals)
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

fn gated_so() -> std::path::PathBuf {
    std::env::var_os("BETA_GATE_SO")
        .map(Into::into)
        .unwrap_or_else(|| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("target/deploy/percolator_prog_beta_gate.so")
        })
}

fn raw(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    v.extend_from_slice(body);
    v
}

struct RescueEnv {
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

impl RescueEnv {
    fn new() -> Self {
        std::env::set_var("INDEP_WRAPPER_SO", devnet_so());
        let params = V16CuMarketParams {
            max_portfolio_assets: 1,
            initial_price: PRICE,
            ..V16CuMarketParams::default()
        };
        let mut env = V16CuEnv::new_with_init_params(params);
        let matcher = Pubkey::new_from_array(
            percolator_prog::constants::CANONICAL_VAULT_LP_MATCHER_PROGRAM.to_bytes(),
        );
        let bytes = std::fs::read(matcher_program_path()).expect("matcher so");
        env.svm.add_program(matcher, &bytes);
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

    fn send(
        &mut self,
        ix: ProgInstruction,
        metas: Vec<AccountMeta>,
        signers: &[&Keypair],
    ) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        self.env.send(ix, metas, signers)
    }

    fn slot(&self) -> u64 {
        self.env.svm.get_sysvar::<solana_sdk::clock::Clock>().slot
    }

    fn vlp_state(&self) -> state::VaultLpStateV18 {
        state::read_vault_lp_state(&self.env.svm.get_account(&self.state_pda).unwrap().data)
            .unwrap()
    }

    fn senior_floor(&self) -> u128 {
        let data = &self.env.svm.get_account(&self.env.market).unwrap().data;
        let r = state::asset_growth_range(data, 0).unwrap();
        let slot0 = r.start - percolator_prog::constants::ASSET_GROWTH_OFF;
        state::p2b_senior_floor_from_wrapper_bytes(
            &data[slot0..slot0 + percolator_prog::constants::ASSET_ORACLE_WRAPPER_LEN],
        )
        .unwrap()
    }

    fn create_and_bind_vault(&mut self, senior_amt: u64, junior_amt: u64) -> Keypair {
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

        let senior = Keypair::new();
        self.env.ensure_signer_account(senior.pubkey());
        let ata = self.env.token_account_for_mint(self.lp_mint, senior.pubkey(), 0);
        let src = self.env.token_account_for_mint(self.env.mint, senior.pubkey(), senior_amt);
        self.send(
            ProgInstruction::DepositToLpVault {
                amount: senior_amt as u128,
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

        // Bind vault LP (tag 94)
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

        let floor_bps: u16 = 1_000;
        self.send_raw(
            raw(94, &floor_bps.to_le_bytes()),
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

        // Configure P2b dials (alpha=50%, buffer=20%) so VaultLpAllocate (103) can move senior principal into LP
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

        if junior_amt > 0 {
            self.junior_deposit(&admin, junior_amt).expect("96 DepositJuniorTranche");
        }
        senior
    }

    fn junior_deposit(&mut self, who: &Keypair, amount: u64) -> Result<u64, String> {
        let src = self.env.token_account_for_mint(self.env.mint, who.pubkey(), amount);
        self.send_raw(
            raw(96, &(amount as u128).to_le_bytes()),
            vec![
                AccountMeta::new(who.pubkey(), true),
                AccountMeta::new(self.env.market, false),
                AccountMeta::new(self.state_pda, false),
                AccountMeta::new(self.lp, false),
                AccountMeta::new(src, false),
                AccountMeta::new(self.env.vault, false),
                AccountMeta::new_readonly(spl_token::ID, false),
            ],
            &[who],
        )
    }

    fn allocate(&mut self, amount: u128) -> Result<u64, String> {
        let payer = self.env.payer.pubkey();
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
            ],
            &[],
        )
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
                fee_bps: 0,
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

    fn push_and_crank(&mut self, mark: u64, ports: &[Pubkey]) {
        let s = self.slot() + 1;
        self.env.svm.warp_to_slot(s);
        self.env.push_auth_mark_for_asset_as_admin(0, s, mark);
        for &p in ports {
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
                    AccountMeta::new(p, false),
                ],
                &[],
            );
        }
    }

    fn rescue_deposit(&mut self, who: &Keypair, amount: u64, lp_writable: bool) -> Result<u64, String> {
        self.env.ensure_signer_account(who.pubkey());
        let ata = self.env.token_account_for_mint(self.lp_mint, who.pubkey(), 0);
        let src = self.env.token_account_for_mint(self.env.mint, who.pubkey(), amount);
        let lp_meta = if lp_writable {
            AccountMeta::new(self.lp, false)
        } else {
            AccountMeta::new_readonly(self.lp, false)
        };
        self.send(
            ProgInstruction::RescueDeposit {
                tranche: 0,
                amount,
                min_shares: 1,
            },
            vec![
                AccountMeta::new(who.pubkey(), true),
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
                AccountMeta::new(self.state_pda, false),
                lp_meta,
            ],
            &[who],
        )
    }
}

fn shares_outstanding(e: &RescueEnv) -> u128 {
    state::read_lp_vault_registry(&e.env.svm.get_account(&e.registry).unwrap().data)
        .unwrap()
        .total_lp_shares_outstanding
}

/// `name=<u128>` from the tag-112 `p4_rescue` log line.
fn rescue_log_field(name: &str) -> u128 {
    let logs = last_logs();
    let line = logs
        .iter()
        .find(|l| l.contains("p4_rescue x="))
        .unwrap_or_else(|| panic!("p4_rescue log missing: {logs:?}"));
    let key = format!(" {name}=");
    let at = line.find(&key).unwrap_or_else(|| panic!("{name} missing in {line}")) + key.len();
    line[at..].split(|c: char| !c.is_ascii_digit()).next().unwrap().parse().unwrap()
}

/// Impaired bound vault (V = 440 < C = 500 USDC) whose vault LP is SHORT 350 lots, certificate
/// current. Returns (trader, trader portfolio).
fn impaired_open_lp(e: &mut RescueEnv) -> (Keypair, Pubkey) {
    e.create_and_bind_vault(500 * U, 150 * U);
    e.allocate(200 * U as u128).expect("103 VaultLpAllocate");
    let (trader, tp) = e.trader(500 * U);
    e.trade_vs_lp(&trader, tp, 500 * UQ).expect("open long vs the vault LP");
    let lp = e.lp;
    e.push_and_crank(1_600_000, &[tp, lp]);
    let g = e.env.market_state().1;
    let lpst = e.env.portfolio_state(lp);
    assert_eq!(lpst.health_cert.cert_risk_epoch, g.risk_epoch, "LP certificate current");
    assert!(lpst.legs.iter().any(|l| l.active), "vault LP holds an open position");
    (trader, tp)
}

/// One rescue with its L-RES numbers checked against the program's own log: x_eff == x (the
/// deposit adds exactly x to the pots), m = floor(x * S / v), dC = floor(m * C / S).
fn rescue_checked(e: &mut RescueEnv, amount: u64, lp_writable: bool, what: &str) {
    let s0 = shares_outstanding(e);
    let c0 = e.vlp_state().senior_claim_atoms;
    let lp_before = e.env.portfolio_state(e.lp);
    let rescuer = Keypair::new();
    let r = e.rescue_deposit(&rescuer, amount, lp_writable);
    println!("[{what}] RescueDeposit({amount}) -> {r:?}");
    r.unwrap_or_else(|err| panic!("{what}: rescue must succeed: {err}"));
    let x_eff = rescue_log_field("x_eff");
    let v = rescue_log_field("v");
    let minted = rescue_log_field("minted");
    let dc = rescue_log_field("dC");
    assert_eq!(x_eff, amount as u128, "{what}: x_eff == x");
    assert!(v < c0, "{what}: priced at the impaired value");
    assert_eq!(minted, (amount as u128) * s0 / v, "{what}: m = floor(x * S / v)");
    assert_eq!(shares_outstanding(e) - s0, minted, "{what}: registry S += m");
    assert_eq!(dc, minted * c0 / s0, "{what}: dC = floor(m * C / S)");
    assert_eq!(e.vlp_state().senior_claim_atoms - c0, dc, "{what}: C += dC");
    // the rescue never touches the vault LP portfolio
    let lp_after = e.env.portfolio_state(e.lp);
    assert_eq!(lp_after.capital, lp_before.capital, "{what}: LP capital untouched");
    assert_eq!(lp_after.pnl, lp_before.pnl, "{what}: LP pnl untouched");
}

/// REGRESSION C-4 A (RED on 7e9c1b65: Custom(85) after the SPL transfer): a bound rescue
/// succeeds while the vault LP holds an open position, with [12] writable and read-only.
#[test]
fn cushionfix_c4a_rescue_succeeds_with_open_vault_lp() {
    let mut e = RescueEnv::new();
    let (_trader, tp) = impaired_open_lp(&mut e);
    rescue_checked(&mut e, 100 * U, true, "open LP, [12] writable");
    // the rescue's own backing add made the certificate one epoch old: re-crank (as the keeper
    // bundles), then the read-only form
    let lp = e.lp;
    e.push_and_crank(1_600_000, &[tp, lp]);
    rescue_checked(&mut e, 100 * U, false, "open LP, [12] read-only");
}

/// CONTROL C-4 A (unchanged): same impairment, vault LP flat: the rescue succeeds with the same
/// L-RES numbers.
#[test]
fn cushionfix_c4a_flat_lp_control_unchanged() {
    let mut e = RescueEnv::new();
    let (trader, tp) = impaired_open_lp(&mut e);
    e.trade_vs_lp(&trader, tp, -350 * UQ).expect("close: vault LP flat");
    let lp = e.lp;
    e.push_and_crank(1_600_000, &[tp, lp]);
    assert!(!e.env.portfolio_state(lp).legs.iter().any(|l| l.active), "flat");
    rescue_checked(&mut e, 100 * U, true, "flat LP");
}

/// A stale certificate is still refused BEFORE any money moves (Phase 1 is unchanged). With
/// [12] writable the draw step re-certifies an LP with inventory first, so the refusal is
/// pinned on the read-only form: no crank after the first rescue's epoch bump -> 85, no transfer.
#[test]
fn cushionfix_c4a_stale_cert_still_refused_before_transfer() {
    let mut e = RescueEnv::new();
    let (_trader, _tp) = impaired_open_lp(&mut e);
    rescue_checked(&mut e, 100 * U, true, "first rescue");
    // no re-crank: the first rescue advanced risk_epoch, so the LP certificate is stale now
    let rescuer = Keypair::new();
    let err = e.rescue_deposit(&rescuer, 100 * U, false).unwrap_err();
    assert!(err.contains("Custom(85)"), "stale certificate refused: {err}");
    // ... and the writable form re-certifies in the draw step and succeeds
    rescue_checked(&mut e, 100 * U, true, "second rescue, [12] writable, no crank");
    let logs = last_logs();
    assert!(
        !logs.iter().any(|l| l.contains("Instruction: Transfer")),
        "refused before the SPL transfer: {logs:?}"
    );
}

/// REGRESSION C-4 B (RED on 7e9c1b65: stored floor stayed ~200 USDC, the trade passed): after a
/// bound rescue raises C the stored Q2 floor is C - nav, so a junior top-up past the OLD floor
/// does not lift the halt while V < C.
#[test]
fn cushionfix_c4b_rescue_refreshes_senior_floor() {
    let mut e = RescueEnv::new();
    e.create_and_bind_vault(500 * U, 150 * U);
    e.allocate(200 * U as u128).expect("103 VaultLpAllocate");
    let floor0 = e.senior_floor();
    let (trader, tp) = e.trader(500 * U);
    e.trade_vs_lp(&trader, tp, 500 * UQ).expect("open long");
    let lp = e.lp;
    e.push_and_crank(1_600_000, &[tp, lp]);
    e.trade_vs_lp(&trader, tp, -350 * UQ).expect("close long");
    e.push_and_crank(1_600_000, &[tp, lp]);
    let halt = e.trade_vs_lp(&trader, tp, 10 * UQ).unwrap_err();
    assert!(halt.contains("Custom(103)"), "Q2 halt before the rescue: {halt}");

    let rescuer = Keypair::new();
    e.rescue_deposit(&rescuer, 4_400 * U, true).expect("112 RescueDeposit 4,400 USDC");
    let c_after = e.vlp_state().senior_claim_atoms;
    let floor_after = e.senior_floor();
    // nav after = 300 + 4,400 USDC of pot principal
    let true_floor = c_after.saturating_sub(4_700 * U as u128);
    println!("[C-4B] floor0={floor0} C={c_after} true_floor~{true_floor} stored={floor_after}");
    assert!(floor_after > floor0 + 500 * U as u128, "stored floor raised with C");
    assert!(
        floor_after.abs_diff(true_floor) <= U as u128,
        "stored floor == C - nav (within 1 USDC of the test's nav estimate)"
    );

    let admin = e.env.admin.insecure_clone();
    e.junior_deposit(&admin, 65 * U).expect("96 junior deposit 65 USDC");
    let r = e.trade_vs_lp(&trader, tp, 10 * UQ);
    println!("[C-4B] trade after +65 USDC junior with V < C: {r:?}");
    let err = r.expect_err("Q2 halt must still hold while V < C");
    assert!(err.contains("Custom(103)"), "VaultLpSeniorCapitalHalt: {err}");
}

