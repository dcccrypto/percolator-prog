#![cfg(not(kani))]
#![allow(dead_code, unused_imports, unused_variables, unused_mut)]
//! sync-1ec11db W2: after CloseSlab succeeds, can the market's aux PDAs still return their rent?
//!
//! Runs the REAL wrapper BPF (`P1_WRAPPER_SO`, default target/deploy/percolator_prog.so) in
//! LiteSVM (wrapper + SPL token only; no stake / nft / matcher program is needed).
//!
//! Aux PDA kinds that can exist on a market CloseSlab will accept (a market with no funded
//! LP-vault backing domain, so the dead-share floor does not apply):
//!   * InsuranceUnits  (tag 116, ["ins_units", market])
//!   * CreatorFeePayee (tag 125, ["creator_fee_payee", market, asset])
//!   * LpVaultRegistry (tag 74 CreateLpVault with NO deposit, ["lp_vault", market]); the only
//!     program instruction that returns its rent is CloseLpVault (tag 80), which reads the market
//!     config and therefore only works BEFORE CloseSlab (afterwards the market is a 16-byte
//!     tombstone).
//! Kinds that need a bound vault LP (VaultLpState / VaultLpExt tag 94, lev guard, bond
//! tranche / positions) or an external AMM pool (depth source) are not exercised here; see the
//! report: they are read-only conclusions.
//!
//! Assertion style: each PDA must either (a) make CloseSlab refuse while it is open, or
//! (b) be reclaimable after CloseSlab (lamports leave the PDA). A kind for which neither holds
//! is reported as "ORPHANED" and fails the test. No src/ change is made to hide a finding.

mod indep_harness;

use indep_harness::*;
use percolator_prog::{ix::Instruction as ProgInstruction, state};
use solana_sdk::{
    instruction::AccountMeta,
    pubkey::Pubkey,
    signature::{Keypair, Signer},
};

const PRICE: u64 = 1_000_000;

fn wrapper_so() -> std::path::PathBuf {
    if let Some(p) = std::env::var_os("P1_WRAPPER_SO") {
        return p.into();
    }
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target/deploy/percolator_prog.so")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    InsuranceUnits,
    CreatorFeePayee,
    LpVaultRegistry,
}

struct W {
    env: V16CuEnv,
}

fn lamports(env: &V16CuEnv, k: &Pubkey) -> u64 {
    env.svm.get_account(k).map_or(0, |a| a.lamports)
}
fn program_owned_nonempty(env: &V16CuEnv, k: &Pubkey) -> bool {
    env.svm
        .get_account(k)
        .map_or(false, |a| a.owner == env.program_id && !a.data.is_empty() && a.lamports > 0)
}

impl W {
    fn new() -> Self {
        std::env::set_var("INDEP_WRAPPER_SO", wrapper_so());
        let mut env = V16CuEnv::new();
        env.svm.warp_to_slot(1);
        env.configure_auth_mark_for_asset_as_admin(0, 1, PRICE);
        W { env }
    }

    fn pda(&self, k: Kind) -> Pubkey {
        let (pid, m) = (&self.env.program_id, &self.env.market);
        match k {
            Kind::InsuranceUnits => state::derive_insurance_units(pid, m).0,
            Kind::CreatorFeePayee => state::derive_creator_fee_payee(pid, m, 0).0,
            Kind::LpVaultRegistry => state::derive_lp_vault_registry(pid, m).0,
        }
    }

    fn create(&mut self, k: Kind) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        let admin = self.env.admin.insecure_clone();
        let (market, pid) = (self.env.market, self.env.program_id);
        match k {
            Kind::InsuranceUnits => {
                let metas = vec![
                    AccountMeta::new(self.env.payer.pubkey(), true),
                    AccountMeta::new(market, false),
                    AccountMeta::new(self.pda(k), false),
                    AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                ];
                self.env.send(ProgInstruction::InitInsuranceUnits, metas, &[])
            }
            Kind::CreatorFeePayee => {
                let market_id = state::read_asset_lifecycle_generation_preflight(
                    &self.env.svm.get_account(&market).unwrap().data,
                    0,
                    false,
                )
                .unwrap()
                .0;
                let authority_epoch = self.env.control_sequences(0).authority_epoch;
                let metas = vec![
                    AccountMeta::new(admin.pubkey(), true),
                    AccountMeta::new(market, false),
                    AccountMeta::new(self.pda(k), false),
                    AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                ];
                self.env.send(
                    ProgInstruction::SetCreatorFeePayee {
                        asset_index: 0,
                        market_id,
                        payee: Pubkey::new_unique().to_bytes(),
                        authority_epoch,
                    },
                    metas,
                    &[&admin],
                )
            }
            Kind::LpVaultRegistry => {
                let lp_mint = state::derive_lp_vault_mint(&pid, &market).0;
                let metas = vec![
                    AccountMeta::new(admin.pubkey(), true),
                    AccountMeta::new(market, false),
                    AccountMeta::new(self.pda(k), false),
                    AccountMeta::new(lp_mint, false),
                    AccountMeta::new_readonly(solana_sdk::system_program::ID, false),
                    AccountMeta::new_readonly(spl_token::ID, false),
                    AccountMeta::new_readonly(self.env.mint, false),
                ];
                self.env.send(
                    ProgInstruction::CreateLpVault {
                        fee_share_bps: 0,
                        redemption_cooldown_slots: 0,
                        oi_reservation_threshold_bps: 0,
                        domain: 0,
                    },
                    metas,
                    &[&admin],
                )
            }
        }
    }

    /// The only program instruction that returns an aux PDA's rent: CloseLpVault (tag 80) for the
    /// registry. Returns None when the program has no close instruction for this kind.
    fn try_close(&mut self, k: Kind) -> Option<Result<u64, String>> {
        self.env.svm.expire_blockhash();
        let admin = self.env.admin.insecure_clone();
        match k {
            Kind::LpVaultRegistry => {
                let lp_mint = state::derive_lp_vault_mint(&self.env.program_id, &self.env.market).0;
                let metas = vec![
                    AccountMeta::new(admin.pubkey(), true),
                    AccountMeta::new_readonly(self.env.market, false),
                    AccountMeta::new(self.pda(k), false),
                    AccountMeta::new_readonly(lp_mint, false),
                ];
                Some(self.env.send(ProgInstruction::CloseLpVault, metas, &[&admin]))
            }
            Kind::InsuranceUnits | Kind::CreatorFeePayee => None,
        }
    }

    fn resolve_and_close_slab(&mut self) -> Result<u64, String> {
        self.env.svm.expire_blockhash();
        self.env.resolve();
        self.env.svm.expire_blockhash();
        let admin = self.env.admin.insecure_clone();
        let dest = self.env.token_account_for_mint(self.env.mint, admin.pubkey(), 0);
        let authority_epoch = self.env.control_sequences(0).authority_epoch;
        let metas = vec![
            AccountMeta::new(admin.pubkey(), true),
            AccountMeta::new(self.env.market, false),
            AccountMeta::new(self.env.vault, false),
            AccountMeta::new_readonly(self.env.vault_authority, false),
            AccountMeta::new(dest, false),
            AccountMeta::new_readonly(spl_token::ID, false),
            AccountMeta::new(self.env.mint, false),
        ];
        self.env.send(ProgInstruction::CloseSlab { authority_epoch }, metas, &[&admin])
    }

    fn market_is_tombstone(&self) -> bool {
        let d = self.env.svm.get_account(&self.env.market).unwrap().data;
        d.len() == percolator_prog::constants::HEADER_LEN
            && d[10] == percolator_prog::constants::KIND_CLOSED_MARKET
    }
}

/// Outcome per kind: Ok(note) when reclaimable or CloseSlab refused; Err(note) when orphaned.
fn run_kinds(kinds: &[Kind]) -> Vec<(Kind, Result<String, String>)> {
    let mut w = W::new();
    let mut created = Vec::new();
    for &k in kinds {
        let r = w.create(k);
        eprintln!("create {k:?}: {r:?}");
        r.unwrap_or_else(|e| panic!("create {k:?} must succeed on a closable market: {e}"));
        let pda = w.pda(k);
        assert!(program_owned_nonempty(&w.env, &pda), "{k:?} PDA exists");
        created.push((k, pda, lamports(&w.env, &pda)));
    }
    let close = w.resolve_and_close_slab();
    eprintln!("CloseSlab with {kinds:?} open: {close:?}");
    let mut out = Vec::new();
    if close.is_err() {
        // (a) CloseSlab refuses while the aux PDAs are open: acceptable (rent not orphaned).
        assert!(!w.market_is_tombstone(), "refused CloseSlab must leave the market live");
        for (k, _, lam) in created {
            out.push((k, Ok(format!("CloseSlab refused ({:?}); {lam} lamports still reclaimable pre-close", close))));
        }
        return out;
    }
    assert!(w.market_is_tombstone(), "CloseSlab succeeded => tombstone");
    for (k, pda, lam) in created {
        let before = lamports(&w.env, &pda);
        let attempt = w.try_close(k);
        let after = lamports(&w.env, &pda);
        eprintln!("post-CloseSlab close attempt {k:?}: {attempt:?} lamports {before} -> {after}");
        if after < before {
            out.push((k, Ok(format!("reclaimed {} lamports after CloseSlab", before - after))));
        } else {
            let why = match attempt {
                None => "no program instruction closes this PDA".to_string(),
                Some(r) => format!("close attempt after CloseSlab failed: {r:?}"),
            };
            out.push((k, Err(format!("ORPHANED {before} lamports ({why})"))));
        }
    }
    out
}

fn assert_all_reclaimable(res: &[(Kind, Result<String, String>)]) {
    let bad: Vec<String> = res
        .iter()
        .filter_map(|(k, r)| r.as_ref().err().map(|e| format!("{k:?}: {e}")))
        .collect();
    for (k, r) in res {
        eprintln!("RESULT {k:?}: {r:?}");
    }
    assert!(
        bad.is_empty(),
        "CloseSlab succeeded while aux PDAs were open and nothing can return their rent: {bad:?}"
    );
}

#[test]
#[ignore = "sync-1ec11db W2-3 FINDING (open, not fixed here): CloseSlab succeeds while InsuranceUnits / CreatorFeePayee / an unclosed LpVaultRegistry PDA exist and nothing returns their rent afterwards; red on 3a204a1b. Run with --ignored"]
fn close_slab_then_reclaim_aux_pda_rent() {
    let res = run_kinds(&[Kind::InsuranceUnits, Kind::CreatorFeePayee, Kind::LpVaultRegistry]);
    assert_all_reclaimable(&res);
}

#[test]
#[ignore = "sync-1ec11db W2-3 FINDING (open, not fixed here): CloseSlab succeeds while InsuranceUnits / CreatorFeePayee / an unclosed LpVaultRegistry PDA exist and nothing returns their rent afterwards; red on 3a204a1b. Run with --ignored"]
fn insurance_units_rent_reclaimable_after_close_slab() {
    assert_all_reclaimable(&run_kinds(&[Kind::InsuranceUnits]));
}

#[test]
#[ignore = "sync-1ec11db W2-3 FINDING (open, not fixed here): CloseSlab succeeds while InsuranceUnits / CreatorFeePayee / an unclosed LpVaultRegistry PDA exist and nothing returns their rent afterwards; red on 3a204a1b. Run with --ignored"]
fn creator_fee_payee_rent_reclaimable_after_close_slab() {
    assert_all_reclaimable(&run_kinds(&[Kind::CreatorFeePayee]));
}

#[test]
#[ignore = "sync-1ec11db W2-3 FINDING (open, not fixed here): CloseSlab succeeds while InsuranceUnits / CreatorFeePayee / an unclosed LpVaultRegistry PDA exist and nothing returns their rent afterwards; red on 3a204a1b. Run with --ignored"]
fn lp_vault_registry_rent_reclaimable_after_close_slab() {
    assert_all_reclaimable(&run_kinds(&[Kind::LpVaultRegistry]));
}

/// Control: the registry's rent IS returned when the vault is closed BEFORE CloseSlab (tag 80).
#[test]
fn control_close_lp_vault_before_close_slab_returns_registry_rent() {
    let mut w = W::new();
    w.create(Kind::LpVaultRegistry).expect("74");
    let pda = w.pda(Kind::LpVaultRegistry);
    let lam = lamports(&w.env, &pda);
    assert!(lam > 0);
    let admin_before = lamports(&w.env, &w.env.admin.pubkey());
    w.try_close(Kind::LpVaultRegistry).unwrap().expect("tag 80 before CloseSlab");
    assert_eq!(lamports(&w.env, &pda), 0, "registry drained");
    assert_eq!(lamports(&w.env, &w.env.admin.pubkey()), admin_before + lam, "rent to admin");
    w.resolve_and_close_slab().expect("CloseSlab once the registry is closed");
    assert!(w.market_is_tombstone());
}
